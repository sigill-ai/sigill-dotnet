// Licensed to Sigill under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Sigill.Sdk.McpGateway;

/// <summary>
/// The gateway of spec/agent-mcp-gateway-v1.md: the only MCP server the client sees, the MCP client of every configured
/// server, and the producer of one run whose every decision is the SDK guard's.
/// </summary>
internal sealed class Gateway
{
    private static readonly TimeSpan ListTimeout = TimeSpan.FromSeconds(30);

    private readonly GatewayConfig _config;
    private readonly IReadOnlyList<ServerProcess> _servers;
    private readonly ClientOutput _out;
    private readonly Log _log;
    private readonly string _version;
    private readonly SigillClient _client;
    private readonly SealCounter _seals;
    private readonly IPolicyEngine _engine;
    private readonly HashSet<string> _consequential;

    // The run (§8) and its one lock (§6.1).
    private readonly SemaphoreSlim _runLock = new(1, 1);
    private AgentRun? _run;
    private volatile bool _broken;
    private volatile bool _closing;
    private volatile bool _ending;
    private int _failedStarts;
    private volatile bool _starting;
    private Action<AgentRun>? _onRun;

    // Client requests from arrival until answered or cancelled (§3.3, §6.5).
    private readonly Dictionary<string, CallState> _outstanding = new(StringComparer.Ordinal);
    private readonly HashSet<Task> _tasks = new();

    private sealed class CallState(RpcId id, bool isToolCall)
    {
        public RpcId Id { get; } = id;
        public bool IsToolCall { get; } = isToolCall;
        public bool Answered;
        public bool Cancelled;
        public PendingRequest? Pending;
        public ServerProcess? Server;
    }

    private Gateway(GatewayConfig config, IReadOnlyList<ServerProcess> servers, ClientOutput output, Log log, string version,
        string apiKey, HttpMessageHandler? sigill, IPolicyEngine engine)
    {
        _config = config;
        _servers = servers;
        _out = output;
        _log = log;
        _version = version;
        _engine = engine;
        // No redirects: the key's access and the run's envelopes go to the configured host or nowhere (as the SDK's own client).
        _seals = new SealCounter(sigill ?? new HttpClientHandler { AllowAutoRedirect = false });
        var http = new HttpClient(_seals) { BaseAddress = config.BaseUrl, Timeout = TimeSpan.FromSeconds(30) };
        http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (apiKey.Contains("sgk_", StringComparison.Ordinal)) _client = SigillClient.WithKey(http, apiKey);
        else
        {
            log.Write("API keys stop after 31 January 2027. Connect this gateway under Connections at sigill.ai and set SIGILL_KEY instead");
            http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", apiKey);
            _client = new SigillClient(http);
        }
        _consequential = ConsequentialTools(config.ControlSet);
        foreach (var s in servers)
        {
            s.ListChanged = () => _out.Write(Messages.Notification("notifications/tools/list_changed"));
            s.Progress = OnProgress;
        }
    }

    private bool Halted => _run?.IsHalted == true;
    private bool Broken => _broken || _run?.IsBroken == true;

    /// <summary><c>run</c> (§10.1): starts and initializes every server, then serves the client until stdin closes or a signal.</summary>
    public static async Task<int> RunAsync(GatewayConfig config, string apiKey, Stream stdin, Stream stdout, Log log, string version,
        HttpMessageHandler? sigill, IPolicyEngine engine, CancellationToken abort, Action<AgentRun>? onRun = null)
    {
        var servers = config.Servers.Select(c => new ServerProcess(c, log)).ToList();
        var started = await Task.WhenAll(servers.Select(s => s.StartAsync(version))).ConfigureAwait(false);
        if (!started.Any(ok => ok))
        {
            log.Write("no server initialized");
            return 1;
        }
        var gateway = new Gateway(config, servers, new ClientOutput(stdout), log, version, apiKey, sigill, engine) { _onRun = onRun };
        var reading = gateway.ReadClientAsync(stdin);
        var signalled = Task.Delay(Timeout.Infinite, abort).ContinueWith(_ => { }, TaskScheduler.Default);
        var first = await Task.WhenAny(reading, signalled).ConfigureAwait(false);
        await gateway.ShutdownAsync(first == reading ? "completed" : "aborted").ConfigureAwait(false);
        return 0;
    }

    /// <summary><c>pin</c> (§10.2): each server in turn started, initialized, listed and stopped; the Tool entities on stdout.</summary>
    public static async Task<int> PinAsync(GatewayConfig config, Stream stdout, Log log, string version)
    {
        var kept = new List<KeptTool>();
        foreach (var c in config.Servers)
        {
            var server = new ServerProcess(c, log);
            if (!await server.StartAsync(version).ConfigureAwait(false)) return 1;
            var list = await FetchAsync(server, log).ConfigureAwait(false);
            await server.StopAsync().ConfigureAwait(false);
            if (list is null) return 1;
            kept.AddRange(list.Kept);
        }
        var bytes = Encoding.UTF8.GetBytes(ToolLists.PinOutput(kept));
        await stdout.WriteAsync(bytes).ConfigureAwait(false);
        await stdout.FlushAsync().ConfigureAwait(false);
        return 0;
    }

    // ── The client ──

    private async Task ReadClientAsync(Stream stdin)
    {
        try
        {
            await foreach (var line in LineReader.ReadAsync(stdin, CancellationToken.None).ConfigureAwait(false))
            {
                if (_closing) return; // a signal ends the session: nothing more is read
                if (line is null) _out.Write(Messages.Error(null, -32700, "Parse error")); // longer than 16 MiB: not parsed (§3.2)
                else Dispatch(line);
            }
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException) { } // stdin is gone: the client closed it
    }

    private void Dispatch(byte[] line)
    {
        var message = ClientMessage.Classify(line, key => { lock (_outstanding) return _outstanding.ContainsKey(key); });
        switch (message)
        {
            case ClientMessage.Answer { Message: { } answer }:
                _out.Write(answer);
                break;
            case ClientMessage.Answer a:
                _log.Write(a.Log ?? "dropped a client message");
                break;
            case ClientMessage.Notification { Method: "notifications/initialized" }:
                break;
            case ClientMessage.Notification { Method: "notifications/cancelled" } n:
                CancelCall(n.Params);
                break;
            case ClientMessage.Notification:
                _log.Write("dropped a client notification");
                break;
            case ClientMessage.Request r when Messages.OwnAnswer(r, _version) is { } own:
                _out.Write(own);
                break;
            case ClientMessage.Request { Method: "tools/list" } r:
                Track(r, isToolCall: false, ListForClientAsync);
                break;
            case ClientMessage.Request r:
                Track(r, isToolCall: true, CallAsync);
                break;
        }
    }

    private void Track(ClientMessage.Request r, bool isToolCall, Func<CallState, JsonElement?, Task> handler)
    {
        var state = new CallState(r.Id, isToolCall);
        lock (_outstanding) _outstanding[r.Id.Key] = state;
        var task = Task.Run(async () =>
        {
            try { await handler(state, r.Params).ConfigureAwait(false); }
            catch (Exception ex)
            {
                _log.Write($"internal error ({ex.GetType().Name})");
                if (isToolCall) _broken = true; // fail closed: nothing more is forwarded
                Answer(state, isToolCall ? Messages.Refusal(state.Id.Value, "unavailable", null, Halted)
                    : Messages.Error(state.Id.Value, -32603, "Internal error"));
            }
        });
        lock (_tasks) _tasks.Add(task);
        // Pruned once done: a finished request keeps nothing (its params, its arguments) alive.
        _ = task.ContinueWith(t => { lock (_tasks) _tasks.Remove(t); }, TaskScheduler.Default);
    }

    private void Answer(CallState state, JsonObject message)
    {
        lock (_outstanding)
        {
            if (state.Answered) return;
            state.Answered = true;
            _outstanding.Remove(state.Id.Key);
        }
        _out.Write(message);
    }

    /// <summary>§6.5: a cancellation of an outstanding <c>tools/call</c> stops it; the client gets no answer.</summary>
    private void CancelCall(JsonElement? @params)
    {
        if (@params is not { } p || !p.TryGetProperty("requestId", out var rid) || Json.ValidId(rid) is not { } id) return;
        PendingRequest? pending;
        ServerProcess? server;
        lock (_outstanding)
        {
            if (!_outstanding.TryGetValue(id.Key, out var state) || !state.IsToolCall || state.Answered) return;
            state.Answered = state.Cancelled = true;
            _outstanding.Remove(id.Key);
            (pending, server) = (state.Pending, state.Server);
        }
        if (pending is not null) server!.Cancel(pending);
    }

    // ── tools/list (§4.4, §5.2) ──

    private async Task ListForClientAsync(CallState state, JsonElement? _)
    {
        var lists = new List<IReadOnlyList<KeptTool>>();
        foreach (var s in _servers) // one after another, in configuration order
            lists.Add((s.Running ? await ListAsync(s, force: true).ConfigureAwait(false) : null) ?? Array.Empty<KeptTool>());
        Answer(state, Messages.Result(state.Id.Value, ToolLists.ClientResult(lists)));
    }

    /// <summary>Lists a server (always when <paramref name="force"/>, else only without a list or with a stale one) and keeps the result.</summary>
    private async Task<IReadOnlyList<KeptTool>?> ListAsync(ServerProcess server, bool force)
    {
        await server.ListLock.WaitAsync().ConfigureAwait(false);
        try
        {
            if (!force && server.Kept is not null && !server.Stale) return null;
            server.Stale = false; // a list_changed that arrives while listing makes it stale again
            var list = await FetchAsync(server, _log).ConfigureAwait(false);
            server.Kept = list?.Kept.ToDictionary(k => k.Name, StringComparer.Ordinal);
            return list?.Kept;
        }
        finally { server.ListLock.Release(); }
    }

    /// <summary>Every page of a server's list, joined and processed; null when the list fails (logged).</summary>
    private static async Task<ServerTools?> FetchAsync(ServerProcess server, Log log)
    {
        var entries = new List<JsonElement>();
        var cursors = new HashSet<string>(StringComparer.Ordinal);
        string? cursor = null;
        for (var page = 0; ; page++)
        {
            if (page == 100)
            {
                log.Write($"server {server.Name}: tools/list failed (more than 100 pages)");
                return null;
            }
            var request = server.Send("tools/list", cursor is null ? null : new JsonObject { ["cursor"] = cursor }, ListTimeout);
            JsonElement response;
            try { response = await request.Done.Task.ConfigureAwait(false); }
            catch (ServerRequestFailed ex)
            {
                log.Write($"server {server.Name}: tools/list failed ({ex.Message})");
                return null;
            }
            if (!response.TryGetProperty("result", out var result) || ToolLists.Page(result) is not { } p)
            {
                log.Write($"server {server.Name}: tools/list failed (an error, or a page without a tools array or with a cursor that is not a string)");
                return null;
            }
            entries.AddRange(p.Tools);
            if (p.NextCursor is null) break;
            if (!cursors.Add(p.NextCursor))
            {
                log.Write($"server {server.Name}: tools/list failed (a repeated cursor)");
                return null;
            }
            cursor = p.NextCursor;
        }
        var list = ToolLists.Process(server.Name, entries);
        foreach (var d in list.Dropped) log.Write($"server {server.Name}: dropped tools/list entry {d.Index} ({d.Reason})");
        return list;
    }

    // ── tools/call (§6) ──

    private IServerView? View(string name) => _servers.FirstOrDefault(s => s.Name == name);

    private async Task CallAsync(CallState state, JsonElement? @params)
    {
        // §3.4: the gateway's own answers, in the table's order; relisting first when §5.2 says so.
        var (answer, serverName, toolName) = CallChecks.Target(state.Id, @params, View);
        if (answer is not null)
        {
            Answer(state, answer);
            return;
        }
        var server = _servers.First(s => s.Name == serverName);
        if (server.Kept is null || server.Stale) await ListAsync(server, force: false).ConfigureAwait(false);
        var (entryAnswer, entry, arguments) = CallChecks.Entry(state.Id, @params, server, toolName!);
        if (entryAnswer is not null)
        {
            Answer(state, entryAnswer);
            return;
        }
        var toolId = entry!.ToolId;
        var argumentBytes = Messages.ArgumentBytes(arguments);
        RpcId? progress = @params is { } p && p.TryGetProperty("_meta", out var meta) && meta.ValueKind == JsonValueKind.Object
            && meta.TryGetProperty("progressToken", out var token) ? Json.ValidId(token) : null;

        var epoch = Volatile.Read(ref _failedStarts);
        if (_starting) _log.Write($"call {toolId}: waits for the run's start");
        ToolCall? call;
        PendingRequest? pending = null;
        JsonObject? refusal;
        await _runLock.WaitAsync().ConfigureAwait(false);
        try
        {
            (refusal, call) = await DecideAsync(state, toolId, argumentBytes, entry, epoch).ConfigureAwait(false);
            // Step 4: check the run state again; the write is an enqueue onto the server's writer queue.
            if (refusal is null && call is not null)
            {
                if (Halted || Broken) refusal = StateRefusal(state, toolId);
                else if (_ending) refusal = Messages.Error(state.Id.Value, -32603, "Server timeout"); // §8.2: the session is over
                else
                    lock (_outstanding)
                        if (!state.Cancelled)
                        {
                            var forwarded = new JsonObject { ["name"] = entry.Name };
                            if (arguments is not null) forwarded["arguments"] = JsonNode.Parse(argumentBytes);
                            if (progress is not null) forwarded["_meta"] = new JsonObject { ["progressToken"] = progress.Value.DeepClone() };
                            state.Server = server;
                            pending = state.Pending = server.Send("tools/call", forwarded, TimeSpan.FromSeconds(_config.CallTimeoutSeconds),
                                allowed: () => !Halted && !Broken, progress);
                        }
            }
        }
        finally { _runLock.Release(); }
        if (refusal is not null)
        {
            Answer(state, refusal);
            return;
        }
        if (pending is null) return; // cancelled by the client before it was forwarded

        // Step 5: the server's answer.
        JsonElement response;
        try { response = await pending.Done.Task.ConfigureAwait(false); }
        catch (TaskCanceledException) { return; } // cancelled by the client: neither sealed nor relayed
        catch (NotWritten)
        {
            Answer(state, StateRefusal(state, toolId));
            return;
        }
        catch (ServerRequestFailed ex)
        {
            _log.Write($"call {toolId} (use {call!.UseId}): {ex.Message}");
            Answer(state, Messages.Error(state.Id.Value, -32603, ex.Message));
            return;
        }
        var resultBytes = Messages.ResultBytes(response)!; // a malformed response failed the request (§3.6)
        JsonObject reply;
        await _runLock.WaitAsync().ConfigureAwait(false);
        try
        {
            if (state.Cancelled) return;
            if (Halted || Broken) reply = StateRefusal(state, toolId);
            else
            {
                try
                {
                    await call!.CompleteAsync(resultBytes, "application/json").ConfigureAwait(false);
                    reply = Relay(state, resultBytes);
                }
                // A halt rule on this tool_result: the result is in the evidence, so it is relayed.
                catch (RunHaltedException) when (HasResult(call!)) { reply = Relay(state, resultBytes); }
                catch (RunHaltedException) { reply = StateRefusal(state, toolId); }
                catch (Exception ex)
                {
                    _broken = true;
                    _log.Write($"call {toolId} (use {call!.UseId}): the result could not be sealed ({ex.GetType().Name})");
                    reply = StateRefusal(state, toolId);
                }
            }
        }
        finally { _runLock.Release(); }
        Answer(state, reply);
    }

    /// <summary>Steps 1–3 under the run lock: the run state, the start and the guard. A refusal, or the allowed call (neither when cancelled).</summary>
    private async Task<(JsonObject? Refusal, ToolCall? Call)> DecideAsync(CallState state, string toolId, byte[] argumentBytes, KeptTool entry, int epoch)
    {
        if (Halted) return (Messages.Refusal(state.Id.Value, "halted", null, true), null);
        if (Broken) return (Messages.Refusal(state.Id.Value, "unavailable", null, false), null);
        if (_run is null)
        {
            // Concurrent first calls start the run once: a call that waited for a start that failed takes its outcome.
            if (Volatile.Read(ref _failedStarts) != epoch) return (Messages.Refusal(state.Id.Value, "unavailable", null, false), null);
            if (await StartAsync(state).ConfigureAwait(false) is { } refused) return (refused, null);
        }
        if (state.Cancelled) return (null, null);
        try
        {
            var call = await _run!.BeginToolCallAsync(toolId, argumentBytes, consequential: _consequential.Contains(toolId),
                definition: entry.Definition).ConfigureAwait(false);
            _log.Write($"call {toolId} (use {call.UseId}, seq {call.Artifact.Seq}): allowed");
            return (null, call);
        }
        catch (PolicyDeniedException denied)
        {
            _log.Write($"call {toolId} (use {denied.UseId}, seq {denied.Seq}): refused ({denied.Reason})");
            return (Messages.Refusal(state.Id.Value, denied.Reason, denied.Rules, denied.Halted || Halted), null);
        }
        catch (RunHaltedException)
        {
            return (Messages.Refusal(state.Id.Value, "halted", null, true), null);
        }
        catch (Exception ex)
        {
            // §8.4: a sealing failure, or the SDK's refusal of an event, stops the chain.
            _broken = true;
            _log.Write($"call {toolId}: could not be sealed ({ex.GetType().Name}); the run can no longer be recorded");
            return (Messages.Refusal(state.Id.Value, "unavailable", null, Halted), null);
        }
    }

    private JsonObject StateRefusal(CallState state, string toolId)
    {
        var reason = Halted ? "halted" : "unavailable";
        _log.Write($"call {toolId}: refused ({reason})");
        return Messages.Refusal(state.Id.Value, reason, null, Halted);
    }

    private static JsonObject Relay(CallState state, byte[] resultBytes)
    {
        var sealedMember = JsonNode.Parse(resultBytes)!.AsObject().Single();
        var message = new JsonObject { ["jsonrpc"] = "2.0", ["id"] = state.Id.Value.DeepClone() };
        message[sealedMember.Key] = sealedMember.Value!.DeepClone();
        return message;
    }

    private bool HasResult(ToolCall call) => _run!.Artifacts.Any(a =>
        a.StepType == "tool_result" && (a.Envelope["step"]?["tool"]?["useId"] as JsonValue)?.GetValue<string>() == call.UseId);

    /// <summary>§8.1: opens the run with the guard. A refusal, or null when the run started.</summary>
    private async Task<JsonObject?> StartAsync(CallState state)
    {
        var sealedBefore = _seals.Count;
        _starting = true;
        try
        {
            var c = _config;
            _run = await AgentRun.StartAsync(_client, new AgentDefinition
            {
                AgentId = c.AgentId, AgentVersion = c.AgentVersion, Configuration = c.Configuration,
            }, new AgentRunOptions
            {
                CertificateId = c.CertificateId,
                Activity = c.Activity,
                ControlSet = AgentPolicy.ControlSetFromDocument(c.ControlSet),
                TimestampPolicy = c.TimestampPolicy,
                Qualified = c.Qualified,
                DeliverRun = c.Deliver,
                DisclosePolicy = c.DisclosePolicy,
                Enforcement = new AgentEnforcement(_engine) { OnEvent = e => _log.Write(
                    $"guard: {e.Kind}{(e.Reason is null ? "" : " " + e.Reason)}{(e.Rules.Count > 0 ? " rules " + string.Join(", ", e.Rules) : "")} at seq {e.Seq}"
                    + (e.Tool is null ? "" : $" (tool {e.Tool}, use {e.UseId})")) },
            }).ConfigureAwait(false);
            _onRun?.Invoke(_run);
            _log.Write($"run started ({_run.CorrelationId})");
            return null;
        }
        catch (StartRefusedException refused)
        {
            _run = refused.Run;
            _onRun?.Invoke(_run);
            _log.Write($"the guard refused the start of the run ({refused.Reason}); the run is halted");
            return Messages.Refusal(state.Id.Value, refused.Reason, RecordRules(refused.Run), runHalted: true);
        }
        catch (Exception ex)
        {
            // Nothing sealed yet: the next call starts again. Anything sealed: the run can no longer be recorded (§8.4).
            if (_seals.Count > sealedBefore) _broken = true;
            else Interlocked.Increment(ref _failedStarts);
            _log.Write($"the run could not be started ({ex.GetType().Name})");
            return Messages.Refusal(state.Id.Value, "unavailable", null, runHalted: false);
        }
        finally { _starting = false; }
    }

    /// <summary>The rules of the run's (last) enforcement record.</summary>
    private static IReadOnlyList<string> RecordRules(AgentRun run) =>
        (run.Artifacts.LastOrDefault(a => a.StepType == "authorization")?.Envelope["step"]?["rules"] as JsonArray)?
            .Select(r => r!.GetValue<string>()).ToList() ?? new List<string>();

    /// <summary>§3.5: a server's progress, numbers only, for a call still in its routing table, while the run records.</summary>
    private void OnProgress(ServerProcess server, JsonElement @params)
    {
        if (Halted || Broken || !@params.TryGetProperty("progressToken", out var token) || server.ByProgressToken(token) is not { } call) return;
        if (!@params.TryGetProperty("progress", out var progress) || progress.ValueKind != JsonValueKind.Number) return;
        var forwarded = new JsonObject { ["progressToken"] = call.ProgressToken!.DeepClone(), ["progress"] = Json.Node(progress) };
        if (@params.TryGetProperty("total", out var total))
        {
            if (total.ValueKind != JsonValueKind.Number) return;
            forwarded["total"] = Json.Node(total);
        }
        _out.Write(Messages.Notification("notifications/progress", forwarded));
    }

    /// <summary>The ids of the control set's Tool entities with <c>attrs.consequential: true</c> (§6.1 step 3).</summary>
    private static HashSet<string> ConsequentialTools(byte[] controlSet)
    {
        var tools = new HashSet<string>(StringComparer.Ordinal);
        using var doc = JsonDocument.Parse(controlSet);
        // cedar.entities is optional: without it no tool is consequential.
        if (!doc.RootElement.TryGetProperty("cedar", out var cedar) || !cedar.TryGetProperty("entities", out var entities)) return tools;
        foreach (var e in entities.EnumerateArray())
            if (e.GetProperty("uid").GetProperty("type").GetString() == "Tool"
                && e.TryGetProperty("attrs", out var attrs) && attrs.TryGetProperty("consequential", out var c) && c.ValueKind == JsonValueKind.True)
                tools.Add(e.GetProperty("uid").GetProperty("id").GetString()!);
        return tools;
    }

    // ── The end (§8.2) ──

    private async Task ShutdownAsync(string disposition)
    {
        _closing = true;
        Task[] tasks;
        lock (_tasks) tasks = _tasks.ToArray();
        // Up to 10 seconds for the responses of forwarded calls, sealed as they arrive; what is still outstanding then fails.
        await Task.WhenAny(Task.WhenAll(tasks), Task.Delay(TimeSpan.FromSeconds(10))).ConfigureAwait(false);
        _ending = true;
        foreach (var s in _servers) s.FailOutstanding();
        lock (_tasks) tasks = _tasks.ToArray();
        try { await Task.WhenAll(tasks).ConfigureAwait(false); } catch (Exception) { }
        await _runLock.WaitAsync().ConfigureAwait(false);
        try
        {
            // A halted run is closed already: FinishAsync seals nothing for it and only completes its delivery.
            if (_run is not null && !Broken)
            {
                var halted = Halted;
                await _run.FinishAsync(disposition).ConfigureAwait(false);
                _log.Write(halted ? "run ended (halted)" : $"run ended ({disposition})");
            }
        }
        catch (Exception ex) { _log.Write($"run_end could not be sealed ({ex.GetType().Name})"); }
        finally { _runLock.Release(); }
        await Task.WhenAll(_servers.Select(s => s.StopAsync())).ConfigureAwait(false);
        _client.Dispose();
    }
}

/// <summary>The gateway's stdout: MCP messages only, one JCS line each (§3.1, §10.1).</summary>
internal sealed class ClientOutput(Stream stdout)
{
    public void Write(JsonObject message)
    {
        var line = Json.Line(message);
        lock (this)
        {
            try
            {
                stdout.Write(line);
                stdout.Flush();
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException) { } // the client is gone
        }
    }
}

/// <summary>Counts seals the service issued, to tell a start that failed before anything was sealed from one that failed after (§8.1).</summary>
internal sealed class SealCounter(HttpMessageHandler inner) : DelegatingHandler(inner)
{
    private int _count;
    public int Count => Volatile.Read(ref _count);

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        if (response.IsSuccessStatusCode && request.RequestUri?.AbsolutePath.EndsWith("/seal/sign-hashes", StringComparison.Ordinal) == true)
            Interlocked.Increment(ref _count);
        return response;
    }
}
