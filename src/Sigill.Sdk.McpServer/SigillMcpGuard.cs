// Licensed to Sigill under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Text.Json.Nodes;
using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;
using Sigill.Sdk.Policy;

namespace Sigill.Sdk.McpServer;

/// <summary>
/// Who a <c>tools/call</c> is for, as the host knows it (<c>spec/agent-mcp-server-middleware-v1.md</c> §3). Only
/// <see cref="Agent"/> and <see cref="Activity"/> are sealed. The other identifiers choose the session's run and its
/// control set and never leave the process: pass opaque ids.
/// </summary>
public sealed record McpRunContext
{
    /// <summary>The agent session this call belongs to: one run per session. Any stable, opaque key of the host's.</summary>
    public required string Session { get; init; }
    public required AgentDefinition Agent { get; init; }
    public string? Tenant { get; init; }
    public string? Client { get; init; }
    public string? User { get; init; }
    public string Activity { get; init; } = "mcp-session";

    /// <summary>What the agent acts under, e.g. the access token's claims: sealed as a digest only (role <c>authority</c>).</summary>
    public byte[]? Authority { get; init; }
    public string AuthorityContentType { get; init; } = "application/json";
}

/// <summary>How the host classifies a tool. A tool the host does not classify is consequential.</summary>
public sealed record ToolClass(string? Operation = null, bool Consequential = true);

/// <summary>What <see cref="SigillMcpGuard"/> is configured with.</summary>
public sealed class SigillMcpGuardOptions
{
    /// <summary>The Sigill client the runs are sealed with.</summary>
    public required ISigillAiEvidenceClient Client { get; init; }

    /// <summary>The seal certificate of every run.</summary>
    public required Guid CertificateId { get; init; }

    /// <summary>Who a <c>tools/call</c> is for. It fails closed: an exception, or no usable context, refuses the call.</summary>
    public required Func<RequestContext<CallToolRequestParams>, CancellationToken, ValueTask<McpRunContext>> ResolveRunContext { get; init; }

    /// <summary>The control set that applies to a run — a Control Set v2 (<see cref="AgentPolicy.ControlSetFromDocument"/>) —
    /// or null when the host has none (§8). Anything else refuses the call. Asked once per run; wrap it in
    /// <see cref="CachedControlSets"/> when it is not cheap.</summary>
    public required Func<McpRunContext, CancellationToken, ValueTask<AgentControlSet?>> ControlSets { get; init; }

    /// <summary>What a run starts with when <see cref="ControlSets"/> has none: <c>deny</c> (default),
    /// <c>deny_consequential</c> or <c>observe</c> (<see cref="SigillMcpGuard.FallbackControlSets"/>).</summary>
    public string OnMissing { get; init; } = "deny";

    /// <summary>Default: every tool is consequential.</summary>
    public Func<string, ToolClass>? ClassifyTool { get; init; }

    /// <summary>The Cedar core. Default: a <see cref="CedarEngine"/> the guard owns.</summary>
    public IPolicyEngine? Engine { get; init; }

    /// <summary>A session without a tool call for this long is ended (<c>completed</c>).</summary>
    public TimeSpan IdleTime { get; init; } = TimeSpan.FromMinutes(30);

    public AgentTimestampPolicy? TimestampPolicy { get; init; }
    public bool Qualified { get; init; }
    public bool DeliverRun { get; init; }
    public bool DisclosePolicy { get; init; }

    /// <summary>Keep argument and result bytes in memory so the bundle handed to <see cref="OnRunEnd"/> holds them.
    /// They never leave the process.</summary>
    public bool RetainPayloads { get; init; }

    /// <summary>(session, bundle) when a session's run ends: where the host stores it with its own records.</summary>
    public Action<string, AgentRunBundle>? OnRunEnd { get; init; }

    /// <summary>(stage, exception) for every failure the guard answers with <c>unavailable</c> — the caller is told
    /// nothing more. Stage: context, control_set, start, tool_call, tool, tool_result or run_end. The exception can
    /// quote the call (a number that has no canonical form): keep it in your own logs.</summary>
    public Action<string, Exception>? OnError { get; init; }

    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
}

/// <summary>
/// The guard inside an MCP server (<c>spec/agent-mcp-server-middleware-v1.md</c>): add <see cref="Filter"/> to the
/// server's call-tool filters and every <c>tools/call</c> is sealed and decided before its tool runs, a refused call
/// never reaches the tool, and the result is sealed after it. The tools contain no Sigill code. Add it as the last
/// call-tool filter, so that nothing changes a call between its decision and its tool.
/// </summary>
public sealed class SigillMcpGuard : IAsyncDisposable
{
    private const string RefusalMeta = "ai.sigill/refusal";

    /// <summary>The control set a run starts with when the host has none (§8), by <see cref="SigillMcpGuardOptions.OnMissing"/>
    /// value: fixed documents, the same bytes in every SDK.</summary>
    public static IReadOnlyDictionary<string, AgentControlSet> FallbackControlSets { get; } =
        new[] { "deny", "deny_consequential", "observe" }.ToDictionary(mode => mode, mode =>
        {
            using var stream = typeof(SigillMcpGuard).Assembly.GetManifestResourceStream("fallback-" + mode)!;
            using var bytes = new MemoryStream();
            stream.CopyTo(bytes);
            return AgentPolicy.ControlSetFromDocument(bytes.ToArray());
        });

    private readonly SigillMcpGuardOptions _o;
    private readonly IPolicyEngine _engine;
    private readonly CedarEngine? _ownEngine;
    private readonly Dictionary<string, Session> _sessions = new(StringComparer.Ordinal);

    private bool _closed;
    private Task _sweeping = Task.CompletedTask; // the runs of idle sessions being ended, off every request's path

    private sealed class Session((string?, string?, string, string?) owner, long now)
    {
        public readonly (string?, string?, string, string?) Owner = owner; // of the call that opened it: the run is theirs alone
        public readonly SemaphoreSlim Gate = new(1, 1);
        public AgentRun? Run;
        public Task<AgentControlSet>? Mandate; // the one lookup of the run's control set, shared by the calls that wait for it
        public long Last = now;
        public int Active; // calls in flight: a session whose tool is still running is not idle
        public volatile bool Ended; // taken out of the table (ended, idle or shut down): nothing more starts on it
    }

    public SigillMcpGuard(SigillMcpGuardOptions options)
    {
        _o = options ?? throw new ArgumentNullException(nameof(options));
        if (!FallbackControlSets.ContainsKey(options.OnMissing))
            throw new ArgumentException("OnMissing must be deny, deny_consequential or observe.", nameof(options));
        _engine = options.Engine ?? (_ownEngine = new CedarEngine());
    }

    /// <summary>The call-tool filter: <c>options.Filters.Request.CallToolFilters.Add(guard.Filter)</c>, or
    /// <c>builder.WithRequestFilters(f => f.AddCallToolFilter(guard.Filter))</c>.</summary>
    public McpRequestFilter<CallToolRequestParams, CallToolResult> Filter => next => (context, ct) => CallAsync(context, next, ct);

    /// <summary>Ends the session's run and returns its bundle (null without a run). The next call starts a new run. A
    /// call of the session that is still in flight is refused, or gets no result (§7.3): end a session when it is quiet.</summary>
    public async Task<AgentRunBundle?> EndSessionAsync(string session, string disposition = "completed")
    {
        Session? state;
        lock (_sessions)
            if (_sessions.Remove(session, out state)) state.Ended = true;
        return state is null ? null : await FinishAsync(session, state, disposition).ConfigureAwait(false);
    }

    /// <summary>Ends every open run as <c>aborted</c>: dispose the guard when the server shuts down. Every later call is refused.</summary>
    public async ValueTask DisposeAsync()
    {
        KeyValuePair<string, Session>[] open;
        lock (_sessions)
        {
            _closed = true;
            open = _sessions.ToArray();
            foreach (var (_, state) in open) state.Ended = true;
            _sessions.Clear();
        }
        foreach (var (key, state) in open) await FinishAsync(key, state, "aborted").ConfigureAwait(false);
        Task sweeping;
        lock (_sessions) sweeping = _sweeping;
        await sweeping.ConfigureAwait(false); // the idle runs that were being ended
        _ownEngine?.Dispose();
    }

    /// <summary>The SHA-256 a control set pins as a tool's <c>definitionSha256</c> (§4): of the JCS form of its <c>tools/list</c> entry.</summary>
    public static string DefinitionSha256(Tool tool) => Convert.ToHexString(SHA256.HashData(DefinitionBytes(tool))).ToLowerInvariant();

    /// <summary>The <c>Tool</c> entities for <c>cedar.entities</c> of a control set, with each tool's <c>definitionSha256</c>.</summary>
    public static JsonArray PinEntities(IEnumerable<Tool> tools, Func<string, bool>? consequential = null) =>
        new(tools.OrderBy(t => t.Name, StringComparer.Ordinal).Select(t => (JsonNode)new JsonObject
        {
            ["uid"] = new JsonObject { ["type"] = "Tool", ["id"] = t.Name },
            ["attrs"] = new JsonObject { ["consequential"] = consequential?.Invoke(t.Name) ?? true, ["definitionSha256"] = DefinitionSha256(t) },
            ["parents"] = new JsonArray(),
        }).ToArray());

    private void Notify(string stage, Exception error)
    {
        try { _o.OnError?.Invoke(stage, error); }
        catch (Exception) { /* the host's callback never breaks the server */ }
    }

    /// <summary>Fail closed, and tell the host why: the caller only learns <c>unavailable</c>.</summary>
    private CallToolResult Failed(string stage, Exception error)
    {
        Notify(stage, error);
        return Refuse("unavailable");
    }

    // ── the filter ──────────────────────────────────────────────────────────

    private static readonly Regex ToolName = new(@"\A[A-Za-z0-9_.-]{1,128}\z", RegexOptions.CultureInvariant); // Gateway v1 §4.3

    private async ValueTask<CallToolResult> CallAsync(RequestContext<CallToolRequestParams> context,
        McpRequestHandler<CallToolRequestParams, CallToolResult> next, CancellationToken ct)
    {
        string name;
        byte[] arguments;
        byte[]? definition;
        McpRunContext run;
        ToolClass cls;
        try
        {
            name = context.Params?.Name ?? "";
            if (!ToolName.IsMatch(name)) throw new ArgumentException("tools/call without a tool name of 1-128 characters A-Z a-z 0-9 _ . -");
            // The library matched the tool before this filter ran: the name decided is the name of the tool that will run.
            var matched = context.MatchedPrimitive as McpServerTool;
            if (matched is not null && matched.ProtocolTool.Name != name)
                throw new InvalidOperationException("The request's tool name is not the name of the tool the server matched.");
            var given = new JsonObject();
            foreach (var (key, value) in context.Params!.Arguments ?? new Dictionary<string, JsonElement>())
            {
                RequireBytes(value);
                given[key] = JsonNode.Parse(value.GetRawText());
            }
            arguments = Jcs(given); // the bytes of Gateway v1 §6.2
            run = await _o.ResolveRunContext(context, ct).ConfigureAwait(false);
            if (run is null || string.IsNullOrEmpty(run.Session) || run.Agent is null)
                throw new InvalidOperationException("ResolveRunContext must return a run context with a session and an agent.");
            cls = _o.ClassifyTool is null ? new ToolClass()
                : _o.ClassifyTool(name) ?? throw new InvalidOperationException("ClassifyTool must return a ToolClass.");
            definition = matched is null ? null : DefinitionBytes(matched.ProtocolTool);
            // The tool runs with the value of the sealed bytes, not with another reading of the request (§5 step 5).
            context.Params.Arguments = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(arguments)!;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception e) { return Failed("context", e); } // who is calling, or what is called, is not known: fail closed (§5 step 1)

        Sweep();
        var owner = (run.Tenant, run.Client, run.Agent.AgentId, run.User);
        Session? session;
        var others = false;
        lock (_sessions)
        {
            if (_closed) return Refuse("unavailable"); // the guard is shut down
            var now = _o.TimeProvider.GetTimestamp();
            if (!_sessions.TryGetValue(run.Session, out session)) _sessions[run.Session] = session = new Session(owner, now);
            if (session.Owner != owner) others = true; // a run is under one mandate: never another tenant's, client's or user's calls
            else
            {
                session.Last = now;
                session.Active++;
            }
        }
        if (others) return Failed("context", new InvalidOperationException("The session was opened for another tenant, client, agent or user."));
        try
        {
            var (call, refusal) = await DecideAsync(session, run, name, arguments, cls, definition, ct).ConfigureAwait(false);
            if (call is null) return refusal!;
            var sessionRun = session.Run;
            if (session.Ended || sessionRun is null || sessionRun.IsBroken) return Refuse("unavailable"); // what happened while this call waited
            if (sessionRun.IsHalted) return Refuse("halted", runHalted: true);
            CallToolResult result;
            try { result = await next(context, ct).ConfigureAwait(false); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; } // the request is gone: nobody to answer
            catch (McpProtocolException error) // the tool's own answer (§4): its code and message are sealed, and it is passed on
            {
                var answer = new JsonObject { ["error"] = new JsonObject { ["code"] = (int)error.ErrorCode, ["message"] = error.Message } };
                if (await SealAsync(session, call, () => Jcs(answer)).ConfigureAwait(false) is { } refused) return refused;
                throw;
            }
            catch (Exception error) { return Failed("tool", error); } // no answer of the tool's to seal, so none is relayed
            return await SealAsync(session, call, () =>
            {
                if (result.Meta?.ContainsKey(RefusalMeta) == true) // a tool does not speak as the guard (§6)
                    throw new InvalidOperationException($"The tool's result carries _meta['{RefusalMeta}'].");
                var written = JsonSerializer.SerializeToElement(result, McpJsonUtilities.DefaultOptions);
                RequireBytes(written);
                return Jcs(new JsonObject { ["result"] = JsonNode.Parse(written.GetRawText()) });
            }).ConfigureAwait(false) ?? result;
        }
        finally
        {
            lock (_sessions)
            {
                session.Active--;
                session.Last = _o.TimeProvider.GetTimestamp();
            }
        }
    }

    // ── per session ─────────────────────────────────────────────────────────

    /// <summary>Takes idle sessions out of the table. Their runs are ended in the background, one after another: no
    /// request waits for another session's <c>run_end</c>, and none can cancel it.</summary>
    private void Sweep()
    {
        lock (_sessions)
        {
            var now = _o.TimeProvider.GetTimestamp();
            var idle = _sessions.Where(s => s.Value.Active == 0 && _o.TimeProvider.GetElapsedTime(s.Value.Last, now) >= _o.IdleTime).ToList();
            if (idle.Count == 0) return;
            foreach (var (key, state) in idle)
            {
                state.Ended = true;
                _sessions.Remove(key);
            }
            var before = _sweeping;
            _sweeping = Task.Run(async () =>
            {
                await before.ConfigureAwait(false);
                foreach (var (key, state) in idle) await FinishAsync(key, state, "completed").ConfigureAwait(false); // never throws
            });
        }
    }

    private async Task<AgentRunBundle?> FinishAsync(string key, Session state, string disposition)
    {
        AgentRunBundle bundle;
        await state.Gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (state.Run is not { } run) return null;
            try { bundle = await run.FinishAsync(disposition).ConfigureAwait(false); } // a halted run is closed already: this only completes its delivery
            catch (Exception e) // a run that cannot be closed stays open; its evidence is what was sealed
            {
                Notify("run_end", e);
                bundle = run.ToBundle();
            }
        }
        finally { state.Gate.Release(); }
        try { _o.OnRunEnd?.Invoke(key, bundle); }
        catch (Exception) { /* the host's callback never breaks the server */ }
        return bundle;
    }

    /// <summary>§5 steps 2–4 under the session's lock: the sealed call when it is allowed, else the refusal. The request's
    /// cancellation does not reach the recorder: a seal that was started is finished, so a cancelled call never stops the chain.</summary>
    private async Task<(ToolCall? Call, CallToolResult? Refusal)> DecideAsync(Session state, McpRunContext ctx,
        string name, byte[] arguments, ToolClass cls, byte[]? definition, CancellationToken ct)
    {
        // The control set is looked up once per run (§8), outside the session's gate: ending a session, a shutdown
        // above all, does not wait for a host's resolver. The calls that arrive meanwhile share the one lookup.
        AgentControlSet? controlSet = null;
        if (state.Run is null && !state.Ended)
        {
            Task<AgentControlSet> mandate;
            lock (state) mandate = state.Mandate ??= ResolveAsync(ctx);
            try { controlSet = await mandate.WaitAsync(ct).ConfigureAwait(false); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception e)
            {
                lock (state)
                    if (state.Mandate == mandate) state.Mandate = null; // asked again by the next call
                return (null, Failed("control_set", e)); // the mandate is not known: no run, and the tool does not run
            }
        }
        await state.Gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (state.Ended) return (null, Refuse("unavailable")); // the session ended while this call waited: nothing starts on it
            if (state.Run is null)
            {
                if (controlSet is null) return (null, Refuse("unavailable")); // another call of this session started, and lost, the run meanwhile
                try
                {
                    state.Run = await AgentRun.StartAsync(_o.Client, ctx.Agent, new AgentRunOptions
                    {
                        CertificateId = _o.CertificateId, Activity = ctx.Activity, ControlSet = controlSet,
                        Authority = ctx.Authority, AuthorityContentType = ctx.AuthorityContentType,
                        TimestampPolicy = _o.TimestampPolicy ?? new(), Qualified = _o.Qualified, DeliverRun = _o.DeliverRun,
                        DisclosePolicy = _o.DisclosePolicy, RetainPayloads = _o.RetainPayloads, Enforcement = new AgentEnforcement(_engine),
                    }).ConfigureAwait(false);
                }
                catch (StartRefusedException refused)
                {
                    state.Run = refused.Run;
                    if (refused.Reason == "unavailable") Notify("start", refused);
                    var rules = (refused.Run.Artifacts.LastOrDefault(a => a.StepType == "authorization")?.Envelope["step"]?["rules"] as JsonArray)?
                        .Select(r => r!.GetValue<string>()).ToList();
                    return (null, Refuse(refused.Reason, rules, runHalted: true));
                }
                catch (Exception e) { return (null, Failed("start", e)); } // nothing to continue: the next call starts again
            }
            var run = state.Run;
            if (run.IsBroken) return (null, Refuse("unavailable"));
            if (run.IsHalted || run.IsFinished) return (null, Refuse("halted", runHalted: true));
            try
            {
                return (await run.BeginToolCallAsync(name, arguments, cls.Operation, cls.Consequential,
                    definition: run.SchemaVersion == "4" ? definition : null).ConfigureAwait(false), null); // a tool-definition object needs a v4 run
            }
            catch (PolicyDeniedException denied)
            {
                if (denied.Reason == "unavailable") Notify("tool_call", denied);
                return (null, Refuse(denied.Reason, denied.Rules, denied.Halted));
            }
            catch (RunHaltedException) { return (null, Refuse("halted", runHalted: true)); }
            catch (Exception e) { return (null, Failed("tool_call", e)); } // not sealed, so not run; a sealing failure also stops the chain (§7.2)
        }
        finally { state.Gate.Release(); }
    }

    /// <summary>The run's control set: what the host has, the fallback when it has none, and nothing else (§8). Not
    /// cancelled with the call that happened to ask first.</summary>
    private async Task<AgentControlSet> ResolveAsync(McpRunContext ctx)
    {
        var controlSet = await _o.ControlSets(ctx, CancellationToken.None).ConfigureAwait(false) ?? FallbackControlSets[_o.OnMissing];
        return SaysWhatTheGuardDoes(controlSet) ? controlSet // any other document starts a run that nothing guards
            : throw new InvalidOperationException("ControlSets must return a Control Set v2 with its `enforcement` member (AgentPolicy.ControlSetFromDocument), or null.");
    }

    /// <summary>§5 step 6: null when the result is sealed, else the refusal that replaces it. A result that cannot be
    /// written as bytes cannot be sealed either.</summary>
    private async Task<CallToolResult?> SealAsync(Session state, ToolCall call, Func<byte[]> bytes)
    {
        await state.Gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (state.Ended) return Refuse("unavailable"); // the session ended while the tool ran: its run is closed, or about to be (§7.3)
            await call.CompleteAsync(bytes(), "application/json").ConfigureAwait(false);
            return null;
        }
        catch (RunHaltedException) { return Refuse("halted", runHalted: true); }
        catch (Exception e) { return Failed("tool_result", e); } // a result that cannot be sealed is not relayed
        finally { state.Gate.Release(); }
    }

    // ── bytes and refusals ──────────────────────────────────────────────────

    private static byte[] Jcs(JsonObject o) => EnvelopeHashing.Canonicalize(o);

    /// <summary>§8: a Control Set v2 that states its enforcement. Without the member the guard only observes — the host
    /// says so (<c>"mode": "observe"</c>) or it is an omission, and an omission does not start a run.</summary>
    private static bool SaysWhatTheGuardDoes(AgentControlSet controlSet)
    {
        if (controlSet.ContentType != AgentPolicy.ControlSetContentType) return false;
        try
        {
            return JsonNode.Parse(controlSet.Content) is JsonObject o && o["schemaVersion"] is JsonValue v
                && v.TryGetValue<string>(out var version) && version == "2" && o["enforcement"] is JsonObject;
        }
        catch (Exception e) when (e is JsonException or ArgumentException) { return false; } // not JSON, or a repeated member name
    }

    /// <summary>§4: a value has no bytes when it holds a number that is an integer beyond ±(2^53 − 1), however it is
    /// written, or that is not finite (the rule of Control Set v2 §2), or an object that repeats a member name — so
    /// that every SDK seals the same bytes or none, and the tool is given what was sealed.</summary>
    private static void RequireBytes(JsonElement e)
    {
        switch (e.ValueKind)
        {
            case JsonValueKind.Object:
                var names = new HashSet<string>(StringComparer.Ordinal);
                foreach (var p in e.EnumerateObject())
                {
                    if (!names.Add(p.Name)) throw new ArgumentException("An object repeats a member name: the value has no canonical bytes.");
                    RequireBytes(p.Value);
                }
                break;
            case JsonValueKind.Array:
                foreach (var item in e.EnumerateArray()) RequireBytes(item);
                break;
            case JsonValueKind.Number:
                if (!e.TryGetDouble(out var d) || !double.IsFinite(d) || (Math.Floor(d) == d && Math.Abs(d) > 9007199254740991d))
                    throw new ArgumentException("A number is an integer beyond ±(2^53 − 1), or not finite: the value has no canonical bytes.");
                break;
        }
    }

    private static byte[] DefinitionBytes(Tool tool)
    {
        var written = JsonSerializer.SerializeToElement(tool, McpJsonUtilities.DefaultOptions);
        RequireBytes(written);
        return Jcs(JsonNode.Parse(written.GetRawText())!.AsObject());
    }

    /// <summary>§6: the refusal of Gateway v1 §7, said by the guard.</summary>
    internal static CallToolResult Refuse(string reason, IReadOnlyList<string>? rules = null, bool runHalted = false)
    {
        var ids = rules is { Count: > 0 } ? string.Join(", ", rules) : "";
        var many = rules is { Count: > 1 } ? "rules" : "rule";
        var sentence = reason switch
        {
            "rule" => $"Denied by policy {many} {ids}. The tool was not run.",
            "rule_error" => $"Policy {many} {ids} could not be evaluated. The tool was not run.",
            "unknown_tool" => "The tool is not declared in the control set. The tool was not run.",
            "tool_changed" => "The tool's definition differs from the one pinned in the control set. The tool was not run.",
            "configuration_locked" => "The agent's configuration differs from the one locked in the control set. The tool was not run.",
            "halted" => "The run was halted. No result is returned.",
            _ => "The call could not be evaluated or recorded. No result is returned.", // unavailable
        };
        var meta = new JsonObject { ["reason"] = reason, ["runHalted"] = runHalted };
        if (rules is { Count: > 0 }) meta["rules"] = new JsonArray(rules.Select(r => (JsonNode)r).ToArray());
        return new CallToolResult
        {
            Content = [new TextContentBlock { Text = $"Sigill guard refused this tool call ({reason}). {sentence}"
                + (runHalted && reason != "halted" ? " The run is halted: every further tool call will be refused." : "") }],
            IsError = true,
            Meta = new JsonObject { [RefusalMeta] = meta },
        };
    }
}

/// <summary>
/// A resolver in front of another (§8): one answer per (tenant, client, agent id, user) for a time to live, "none"
/// included. A run keeps the control set it started with; a changed mandate applies to the next run.
/// </summary>
public sealed class CachedControlSets(Func<McpRunContext, CancellationToken, ValueTask<AgentControlSet?>> inner,
    TimeSpan? ttl = null, int maxEntries = 10_000, TimeProvider? timeProvider = null)
{
    private readonly TimeSpan _ttl = ttl ?? TimeSpan.FromMinutes(5);
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;
    private readonly Dictionary<(string?, string?, string, string?), (long At, AgentControlSet? Value)> _entries = new();

    /// <summary>Pass it as <see cref="SigillMcpGuardOptions.ControlSets"/>.</summary>
    public async ValueTask<AgentControlSet?> ResolveAsync(McpRunContext context, CancellationToken cancellationToken = default)
    {
        var key = (context.Tenant, context.Client, context.Agent.AgentId, context.User);
        var now = _time.GetTimestamp();
        lock (_entries)
            if (_entries.TryGetValue(key, out var hit) && _time.GetElapsedTime(hit.At, now) < _ttl) return hit.Value;
        var value = await inner(context, cancellationToken).ConfigureAwait(false);
        lock (_entries)
        {
            if (_entries.Count >= maxEntries && !_entries.ContainsKey(key)) _entries.Remove(_entries.MinBy(e => e.Value.At).Key); // the oldest entry
            _entries[key] = (now, value);
        }
        return value;
    }
}
