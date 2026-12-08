// Licensed to Sigill under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Sigill.Sdk.McpGateway;

/// <summary>Server names, tool names and tool ids (§4.1–§4.3).</summary>
internal static class ToolIds
{
    // \z, not $: $ also matches before a final newline (§4.3).
    private static readonly Regex Server = new(@"^[A-Za-z0-9]+(?:[_-][A-Za-z0-9]+)*\z", RegexOptions.CultureInvariant);
    private static readonly Regex Tool = new(@"^[A-Za-z0-9_.-]{1,128}\z", RegexOptions.CultureInvariant);
    private static readonly Regex Id = new(@"^mcp__([A-Za-z0-9]+(?:[_-][A-Za-z0-9]+)*)__([A-Za-z0-9_.-]{1,128})\z", RegexOptions.CultureInvariant);

    public static bool IsServerName(string s) => s.Length is >= 1 and <= 64 && Server.IsMatch(s);
    public static bool IsToolName(string s) => Tool.IsMatch(s);
    public static string Form(string server, string tool) => "mcp__" + server + "__" + tool;

    /// <summary>Reads a whole string as a tool id; false for anything else.</summary>
    public static bool TryRead(string toolId, out string server, out string tool)
    {
        var m = Id.Match(toolId);
        server = m.Groups[1].Value;
        tool = m.Groups[2].Value;
        return m.Success && server.Length <= 64 && Form(server, tool) == toolId;
    }
}

/// <summary>A kept <c>tools/list</c> entry (§4.4, §5.1).</summary>
internal sealed record KeptTool(int Index, string Name, string ToolId, byte[] Definition, string DefinitionSha256, JsonObject ClientEntry);

/// <summary>An entry the gateway drops (§4.4).</summary>
internal sealed record DroppedEntry(int Index, string Reason);

/// <summary>One server's joined list after §4.4.</summary>
internal sealed record ServerTools(IReadOnlyList<KeptTool> Kept, IReadOnlyList<DroppedEntry> Dropped);

internal static class ToolLists
{
    /// <summary>§4.4 steps 1–4 over a server's joined list.</summary>
    public static ServerTools Process(string server, IReadOnlyList<JsonElement> entries)
    {
        string? NameOf(JsonElement e) =>
            e.ValueKind == JsonValueKind.Object && e.TryGetProperty("name", out var n) && n.ValueKind == JsonValueKind.String
            && Json.TryString(n) is { } s && ToolIds.IsToolName(s) ? s : null;
        var counts = entries.Select(NameOf).OfType<string>().GroupBy(n => n, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.Ordinal);
        var kept = new List<KeptTool>();
        var dropped = new List<DroppedEntry>();
        for (var i = 0; i < entries.Count; i++)
        {
            var e = entries[i];
            if (e.ValueKind != JsonValueKind.Object) { dropped.Add(new(i, "not_object")); continue; }
            if (NameOf(e) is not { } name) { dropped.Add(new(i, "invalid_name")); continue; }
            if (counts[name] > 1) { dropped.Add(new(i, "duplicate_name")); continue; }
            var definition = Json.Jcs(e);
            var client = (JsonObject)Json.Node(e)!;
            client["name"] = ToolIds.Form(server, name);
            kept.Add(new KeptTool(i, name, ToolIds.Form(server, name), definition, Json.Sha256Hex(definition), client));
        }
        return new ServerTools(kept, dropped);
    }

    /// <summary>A page's <c>tools</c> and <c>nextCursor</c> (§4.4); null when the page fails the list.</summary>
    public static (IReadOnlyList<JsonElement> Tools, string? NextCursor)? Page(JsonElement result)
    {
        if (!Json.Has(result, "tools", out var tools) || tools.ValueKind != JsonValueKind.Array) return null;
        string? cursor = null;
        if (result.TryGetProperty("nextCursor", out var c))
        {
            // Absent ends the list; anything but a string cannot be followed.
            if (c.ValueKind != JsonValueKind.String) return null;
            cursor = c.GetString();
        }
        return (tools.EnumerateArray().ToList(), cursor);
    }

    /// <summary>The <c>result</c> of the client's <c>tools/list</c> (§4.4): every kept entry, servers in configuration order.</summary>
    public static JsonObject ClientResult(IEnumerable<IReadOnlyList<KeptTool>> servers) =>
        new() { ["tools"] = new JsonArray(servers.SelectMany(s => s).Select(k => (JsonNode)k.ClientEntry.DeepClone()).ToArray()) };

    /// <summary>The exact stdout of <c>pin</c> (§10.2).</summary>
    public static string PinOutput(IEnumerable<KeptTool> kept)
    {
        var lines = kept.OrderBy(k => k.ToolId, StringComparer.Ordinal).Select(k => "  " + Encoding.UTF8.GetString(Json.Jcs(new JsonObject
        {
            ["uid"] = new JsonObject { ["type"] = "Tool", ["id"] = k.ToolId },
            ["attrs"] = new JsonObject { ["definitionSha256"] = k.DefinitionSha256 },
            ["parents"] = new JsonArray(),
        })));
        return "[\n" + string.Join(",\n", lines) + "\n]\n";
    }
}

/// <summary>Messages the gateway writes, and the bytes it seals (§3.4, §6.2, §6.3, §7).</summary>
internal static class Messages
{
    public const string ProtocolVersion = "2025-06-18";

    public static JsonObject Result(JsonNode? id, JsonNode result) => new() { ["jsonrpc"] = "2.0", ["id"] = id, ["result"] = result };

    public static JsonObject Error(JsonNode? id, int code, string message) =>
        new() { ["jsonrpc"] = "2.0", ["id"] = id, ["error"] = new JsonObject { ["code"] = code, ["message"] = message } };

    public static JsonObject Notification(string method, JsonObject? @params = null)
    {
        var m = new JsonObject { ["jsonrpc"] = "2.0", ["method"] = method };
        if (@params is not null) m["params"] = @params;
        return m;
    }

    public static JsonObject Request(long id, string method, JsonObject? @params)
    {
        var m = new JsonObject { ["jsonrpc"] = "2.0", ["id"] = id, ["method"] = method };
        if (@params is not null) m["params"] = @params;
        return m;
    }

    public static JsonObject InitializeResult(string version) => new()
    {
        ["protocolVersion"] = ProtocolVersion,
        ["capabilities"] = new JsonObject { ["tools"] = new JsonObject { ["listChanged"] = true } },
        ["serverInfo"] = new JsonObject { ["name"] = "sigill-mcp-gateway", ["version"] = version },
    };

    public static JsonObject InitializeParams(string version) => new()
    {
        ["protocolVersion"] = ProtocolVersion,
        ["capabilities"] = new JsonObject(),
        ["clientInfo"] = new JsonObject { ["name"] = "sigill-mcp-gateway", ["version"] = version },
    };

    /// <summary>
    /// The answers of §3.4 that need nothing but the request: <c>initialize</c>, <c>ping</c>, a <c>tools/list</c> with a cursor and
    /// any method outside the allow-list. Null for <c>tools/list</c> and <c>tools/call</c>, which the gateway handles.
    /// </summary>
    public static JsonObject? OwnAnswer(ClientMessage.Request r, string version) => r.Method switch
    {
        "initialize" => Result(r.Id.Value, InitializeResult(version)),
        "ping" => Result(r.Id.Value, new JsonObject()),
        "tools/list" when r.Params is { } p && p.TryGetProperty("cursor", out _) => Error(r.Id.Value, -32602, "Invalid cursor"),
        "tools/list" or "tools/call" => null,
        _ => Error(r.Id.Value, -32601, "Method not found"),
    };

    /// <summary>§6.2: JCS of <c>params.arguments</c>, or <c>{}</c> when absent.</summary>
    public static byte[] ArgumentBytes(JsonElement? arguments) => arguments is { } a ? Json.Jcs(a) : "{}"u8.ToArray();

    /// <summary>§6.3: JCS of <c>{"result": …}</c> or <c>{"error": …}</c>; null for a malformed response (§3.6).</summary>
    public static byte[]? ResultBytes(JsonElement response)
    {
        var hasResult = response.TryGetProperty("result", out var result);
        var hasError = response.TryGetProperty("error", out var error);
        if (hasResult == hasError || response.TryGetProperty("method", out _)) return null;
        var value = hasResult ? result : error;
        if (value.ValueKind != JsonValueKind.Object) return null;
        return Json.Jcs(new JsonObject { [hasResult ? "result" : "error"] = Json.Node(value) });
    }

    /// <summary>A refusal (§7): a tool error result, never content of the call.</summary>
    public static JsonObject Refusal(JsonNode? id, string reason, IReadOnlyList<string>? rules, bool runHalted)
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
        var text = $"Sigill gateway refused this tool call ({reason}). {sentence}"
            + (runHalted && reason != "halted" ? " The run is halted: every further tool call will be refused." : "");
        var meta = new JsonObject { ["reason"] = reason, ["runHalted"] = runHalted };
        if (rules is { Count: > 0 }) meta["rules"] = new JsonArray(rules.Select(r => (JsonNode)r).ToArray());
        return Result(id, new JsonObject
        {
            ["content"] = new JsonArray(new JsonObject { ["type"] = "text", ["text"] = text }),
            ["isError"] = true,
            ["_meta"] = new JsonObject { ["ai.sigill/refusal"] = meta },
        });
    }
}

/// <summary>A client line after §3.2–§3.3.</summary>
internal abstract record ClientMessage
{
    /// <summary>Answered at once (<see cref="Message"/>), or dropped and logged when it is null.</summary>
    public sealed record Answer(JsonObject? Message, string? Log = null) : ClientMessage;
    public sealed record Request(RpcId Id, string Method, JsonElement? Params) : ClientMessage;
    public sealed record Notification(string Method, JsonElement? Params) : ClientMessage;

    /// <summary>§3.2, then §3.3 steps 1–6, in order.</summary>
    public static ClientMessage Classify(byte[] line, Func<string, bool> outstanding)
    {
        var parsed = Json.Parse(line);
        if (parsed.Kind == LineKind.NotJson) return new Answer(Messages.Error(null, -32700, "Parse error"));
        var invalid = (JsonNode? id) => new Answer(Messages.Error(id, -32600, "Invalid Request"));
        if (parsed.Kind == LineKind.NotStrict)
            return invalid(Json.SingleValidId(parsed.Root) is { } i && !outstanding(i.Key) ? i.Value : null);
        var m = parsed.Root;
        if (m.ValueKind != JsonValueKind.Object) return invalid(null);
        RpcId? rpcId = null;
        if (m.TryGetProperty("id", out var idElement))
        {
            rpcId = Json.ValidId(idElement);
            if (rpcId is null || outstanding(rpcId.Key)) return invalid(null);
        }
        ClientMessage InvalidOrDrop(string why) => rpcId is null ? new Answer(null, why) : invalid(rpcId.Value);
        var hasMethod = m.TryGetProperty("method", out var method);
        var hasResult = m.TryGetProperty("result", out _) || m.TryGetProperty("error", out _);
        if (!(m.TryGetProperty("jsonrpc", out var v) && v.ValueKind == JsonValueKind.String && v.GetString() == "2.0")
            || hasMethod && hasResult || !hasMethod && !hasResult)
            return InvalidOrDrop("dropped an invalid client notification");
        if (hasResult) return new Answer(null, "dropped a response from the client");
        var hasParams = m.TryGetProperty("params", out var @params);
        if (method.ValueKind != JsonValueKind.String || hasParams && @params.ValueKind != JsonValueKind.Object)
            return InvalidOrDrop("dropped an invalid client notification");
        return rpcId is null ? new Notification(method.GetString()!, hasParams ? @params : null)
            : new Request(rpcId, method.GetString()!, hasParams ? @params : null);
    }
}

/// <summary>What the gateway knows of a configured server when it checks a call (§3.4).</summary>
internal interface IServerView
{
    bool Running { get; }
    IReadOnlyDictionary<string, KeptTool>? Kept { get; }
}

/// <summary>The checks of §3.4 for <c>tools/call</c>, in the table's order.</summary>
internal static class CallChecks
{
    private static readonly HashSet<string> ParamMembers = new(StringComparer.Ordinal) { "name", "arguments", "_meta" };

    /// <summary>Members, then the server: an answer, or the server and tool to look up (after relisting when §5.2 says so).</summary>
    public static (JsonObject? Answer, string? Server, string? Tool) Target(RpcId id, JsonElement? @params, Func<string, IServerView?> servers)
    {
        if (@params is { } p && p.EnumerateObject().Any(x => !ParamMembers.Contains(x.Name)))
            return (Messages.Error(id.Value, -32602, "Invalid params"), null, null);
        var name = @params is { } q && q.TryGetProperty("name", out var n) && n.ValueKind == JsonValueKind.String ? n.GetString() : null;
        if (name is null || !ToolIds.TryRead(name, out var server, out var tool) || servers(server) is not { } view)
            return (Messages.Error(id.Value, -32602, "Unknown tool"), null, null);
        if (!view.Running) return (Messages.Error(id.Value, -32603, "Server not running"), null, null);
        return (null, server, tool);
    }

    /// <summary>The kept entry and the arguments: an answer, or the entry the call carries (§5.2).</summary>
    public static (JsonObject? Answer, KeptTool? Tool, JsonElement? Arguments) Entry(RpcId id, JsonElement? @params, IServerView view, string tool)
    {
        if (view.Kept is not { } kept || !kept.TryGetValue(tool, out var entry)) return (Messages.Error(id.Value, -32602, "Unknown tool"), null, null);
        if (@params is { } p && p.TryGetProperty("arguments", out var a))
            return a.ValueKind == JsonValueKind.Object ? (null, entry, a) : (Messages.Error(id.Value, -32602, "Invalid arguments"), null, null);
        return (null, entry, null);
    }
}
