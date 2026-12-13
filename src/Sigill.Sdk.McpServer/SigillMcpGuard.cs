// Licensed to Sigill under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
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

    /// <summary>The control set that applies to a run, or null when the host has none (§8). Asked once per run;
    /// wrap it in <see cref="CachedControlSets"/> when it is not cheap.</summary>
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
    /// nothing more. Stage: context, control_set, start, tool_call, tool_result or run_end.</summary>
    public Action<string, Exception>? OnError { get; init; }

    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
}

/// <summary>
/// The guard inside an MCP server (<c>spec/agent-mcp-server-middleware-v1.md</c>): add <see cref="Filter"/> to the
/// server's call-tool filters and every <c>tools/call</c> is sealed and decided before its tool runs, a refused call
/// never reaches the tool, and the result is sealed after it. The tools contain no Sigill code.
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

    private sealed class Session(long now)
    {
        public readonly SemaphoreSlim Gate = new(1, 1);
        public AgentRun? Run;
        public long Last = now;
        public int Active; // calls in flight: a session whose tool is still running is not idle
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

    /// <summary>Ends the session's run and returns its bundle (null without a run). The next call starts a new run.</summary>
    public async Task<AgentRunBundle?> EndSessionAsync(string session, string disposition = "completed")
    {
        Session? state;
        lock (_sessions) _sessions.Remove(session, out state);
        return state is null ? null : await FinishAsync(session, state, disposition).ConfigureAwait(false);
    }

    /// <summary>Ends every open run as <c>aborted</c>: dispose the guard when the server shuts down.</summary>
    public async ValueTask DisposeAsync()
    {
        KeyValuePair<string, Session>[] open;
        lock (_sessions)
        {
            open = _sessions.ToArray();
            _sessions.Clear();
        }
        foreach (var (key, state) in open) await FinishAsync(key, state, "aborted").ConfigureAwait(false);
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

    /// <summary>Fail closed, and tell the host why: the caller only learns <c>unavailable</c>.</summary>
    private CallToolResult Failed(string stage, Exception error)
    {
        try { _o.OnError?.Invoke(stage, error); }
        catch (Exception) { /* the host's callback never breaks the server */ }
        return Refuse("unavailable");
    }

    // ── the filter ──────────────────────────────────────────────────────────

    private async ValueTask<CallToolResult> CallAsync(RequestContext<CallToolRequestParams> context,
        McpRequestHandler<CallToolRequestParams, CallToolResult> next, CancellationToken ct)
    {
        if (context.Params?.Name is not { } name) return await next(context, ct).ConfigureAwait(false); // the server rejects it itself
        byte[] arguments;
        byte[]? definition;
        McpRunContext run;
        ToolClass cls;
        try
        {
            arguments = Jcs(context.Params.Arguments is { } a ? JsonSerializer.SerializeToNode(a, McpJsonUtilities.DefaultOptions)!.AsObject() : new JsonObject());
            run = await _o.ResolveRunContext(context, ct).ConfigureAwait(false);
            if (run is null || string.IsNullOrEmpty(run.Session) || run.Agent is null)
                throw new InvalidOperationException("ResolveRunContext must return a run context with a session and an agent.");
            cls = _o.ClassifyTool?.Invoke(name) ?? new ToolClass();
            definition = context.MatchedPrimitive is McpServerTool tool ? DefinitionBytes(tool.ProtocolTool) : null;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception e) { return Failed("context", e); } // who is calling, or what is called, is not known: fail closed (§5 step 1)

        await SweepAsync().ConfigureAwait(false);
        var session = Enter(run.Session);
        try
        {
            AgentControlSet? controlSet = null;
            if (session.Run is null)
            {
                try { controlSet = await _o.ControlSets(run, ct).ConfigureAwait(false) ?? FallbackControlSets[_o.OnMissing]; }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                catch (Exception e) { return Failed("control_set", e); } // the mandate is not known: no run, and the tool does not run
            }
            var (call, refusal) = await DecideAsync(session, run, controlSet, name, arguments, cls, definition).ConfigureAwait(false);
            if (call is null) return refusal!;
            CallToolResult result;
            try { result = await next(context, ct).ConfigureAwait(false); }
            catch (McpProtocolException error) // a protocol error is the call's result (Gateway v1 §6.3); anything else seals none
            {
                var wrapped = new JsonObject { ["error"] = new JsonObject { ["code"] = (int)error.ErrorCode, ["message"] = error.Message } };
                if (await SealAsync(session, call, Jcs(wrapped)).ConfigureAwait(false) is { } refused) return refused;
                throw;
            }
            var bytes = Jcs(new JsonObject { ["result"] = JsonSerializer.SerializeToNode(result, McpJsonUtilities.DefaultOptions) });
            return await SealAsync(session, call, bytes).ConfigureAwait(false) ?? result;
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

    private Session Enter(string key)
    {
        lock (_sessions)
        {
            var now = _o.TimeProvider.GetTimestamp();
            if (!_sessions.TryGetValue(key, out var state)) _sessions[key] = state = new Session(now);
            state.Last = now;
            state.Active++;
            return state;
        }
    }

    private async Task SweepAsync()
    {
        List<KeyValuePair<string, Session>> idle;
        lock (_sessions)
        {
            var now = _o.TimeProvider.GetTimestamp();
            idle = _sessions.Where(s => s.Value.Active == 0 && _o.TimeProvider.GetElapsedTime(s.Value.Last, now) >= _o.IdleTime).ToList();
            foreach (var (key, _) in idle) _sessions.Remove(key);
        }
        foreach (var (key, state) in idle) await FinishAsync(key, state, "completed").ConfigureAwait(false);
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
                Failed("run_end", e);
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
    private async Task<(ToolCall? Call, CallToolResult? Refusal)> DecideAsync(Session state, McpRunContext ctx, AgentControlSet? controlSet,
        string name, byte[] arguments, ToolClass cls, byte[]? definition)
    {
        await state.Gate.WaitAsync().ConfigureAwait(false);
        try
        {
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
            catch (PolicyDeniedException denied) { return (null, Refuse(denied.Reason, denied.Rules, denied.Halted)); }
            catch (RunHaltedException) { return (null, Refuse("halted", runHalted: true)); }
            catch (Exception e) { return (null, Failed("tool_call", e)); } // not sealed, so not run; a sealing failure also stops the chain (§7.2)
        }
        finally { state.Gate.Release(); }
    }

    /// <summary>§5 step 6: null when the result is sealed, else the refusal that replaces it.</summary>
    private async Task<CallToolResult?> SealAsync(Session state, ToolCall call, byte[] result)
    {
        await state.Gate.WaitAsync().ConfigureAwait(false);
        try
        {
            await call.CompleteAsync(result, "application/json").ConfigureAwait(false);
            return null;
        }
        catch (RunHaltedException) { return Refuse("halted", runHalted: true); }
        catch (Exception e) { return Failed("tool_result", e); } // a result that cannot be sealed is not relayed
        finally { state.Gate.Release(); }
    }

    // ── bytes and refusals ──────────────────────────────────────────────────

    private static byte[] Jcs(JsonObject o) => EnvelopeHashing.Canonicalize(o);

    private static byte[] DefinitionBytes(Tool tool) => Jcs(JsonSerializer.SerializeToNode(tool, McpJsonUtilities.DefaultOptions)!.AsObject());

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
