// Licensed to Sigill under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using FluentAssertions;
using Sigill.Sdk.Internal;
using Sigill.Sdk.McpGateway;
using Xunit;

namespace Sigill.Sdk.Tests;

/// <summary>
/// Vector 16 (spec/agent-mcp-gateway-v1.md): strict parsing with the SDK's own strict parser and the gateway's, tool-id
/// reading with the spec's pattern and the gateway's, the digests the gateway hands the guard with the SDK's canonicalizer,
/// and the gateway's pure functions: the client's tools/list, dropped entries, pin output, argument and result bytes,
/// refusals and the gateway's own answers.
/// </summary>
public class McpGatewayVectorTests
{
    // \z, not $: $ also matches before a trailing newline.
    private static readonly Regex ToolId = new(@"^mcp__([A-Za-z0-9]+(?:[_-][A-Za-z0-9]+)*)__([A-Za-z0-9_.-]{1,128})\z");
    private static string Dir => Path.Combine(SpecRoot.TestVectorsDir, "16-mcp-gateway");
    private static JsonNode Cases => JsonNode.Parse(File.ReadAllText(Path.Combine(Dir, "cases.json")))!;
    private static JsonNode Expected => JsonNode.Parse(File.ReadAllText(Path.Combine(Dir, "expected.json")))!;

    private static string Sha256(byte[] b) => Convert.ToHexString(SHA256.HashData(b)).ToLowerInvariant();
    private static string Str(JsonNode? n) => n!.GetValue<string>();
    private static bool Accepts(string text) => AgentPolicy.Parse(Encoding.UTF8.GetBytes(text), out _) is not null;

    private static JsonNode Find(string section, string name) =>
        Expected[section]!.AsArray().Single(n => Str(n!["name"]) == name)!;

    private static string CaseText(string section, string name) =>
        Str(Cases[section]!.AsArray().Single(c => Str(c!["name"]) == name)!["text"]);

    public static IEnumerable<object[]> Definitions() =>
        Expected["definitions"]!.AsArray().Select(d => new object[] { Str(d!["toolId"]) });

    public static IEnumerable<object[]> Names(string section) =>
        Cases[section]!.AsArray().Select(c => new object[] { Str(c!["name"]) });

    [Theory]
    [InlineData("accept", "accepted")]
    [InlineData("reject", "rejected")]
    public void Strict_parsing_matches_the_sdk_strict_parser(string kind, string expected)
    {
        var cases = Cases["strictJson"]![kind]!.AsArray().ToList();
        cases.Where(c => Accepts(Str(c!["text"])) == (kind == "accept")).Select(c => Str(c!["name"]))
            .Should().Equal(cases.Select(c => Str(c!["name"])));
        Expected["strictJson"]![expected]!.AsArray().Select(Str).Should().Equal(cases.Select(c => Str(c!["name"])));
    }

    [Fact]
    public void A_server_whose_list_is_not_strict_fails()
    {
        var failed = Expected["failedServers"]!.AsArray().Select(Str).ToHashSet();
        foreach (var server in Cases["servers"]!.AsArray().Select(Str))
            Accepts(File.ReadAllText(Path.Combine(Dir, "tools-list", server + ".json"))).Should().Be(!failed.Contains(server), server);
    }

    [Fact]
    public void Tool_ids_are_read_as_whole_strings()
    {
        foreach (var p in Expected["toolIds"]!["pairs"]!.AsArray())
            $"mcp__{Str(p!["server"])}__{Str(p["tool"])}".Should().Be(Str(p["toolId"]));
        foreach (var p in Expected["toolIds"]!["parse"]!.AsArray())
        {
            var m = ToolId.Match(Str(p!["toolId"]));
            var ok = m.Success && m.Groups[1].Length <= 64;
            ok.Should().Be(p["invalid"] is null, Str(p["toolId"]));
            if (ok) (m.Groups[1].Value, m.Groups[2].Value).Should().Be((Str(p["server"]), Str(p["tool"])));
        }
    }

    [Theory]
    [MemberData(nameof(Definitions))]
    public void Definition_digest_is_sha256_of_jcs_of_the_entry_as_received(string toolId)
    {
        var d = Expected["definitions"]!.AsArray().Single(n => Str(n!["toolId"]) == toolId)!;
        using var list = JsonDocument.Parse(File.ReadAllText(Path.Combine(Dir, "tools-list", Str(d["server"]) + ".json")));
        var entry = list.RootElement.GetProperty("tools")[d["index"]!.GetValue<int>()];

        var canonical = JsonCanonicalizer.Canonicalize(entry);
        canonical.Should().Equal(Encoding.UTF8.GetBytes(Str(d["canonical"])));
        Sha256(canonical).Should().Be(Str(d["definitionSha256"]));
    }

    [Fact]
    public void Pin_output_digests_are_the_definition_digests()
    {
        var lines = File.ReadAllText(Path.Combine(Dir, "pin-output.txt"), new UTF8Encoding(false)).Split('\n');
        var pinned = lines.Skip(1).Take(lines.Length - 3)
            .Select(l => JsonNode.Parse(l.Trim().TrimEnd(','))!)
            .ToDictionary(e => Str(e["uid"]!["id"]), e => Str(e["attrs"]!["definitionSha256"]));
        pinned.Should().BeEquivalentTo(Expected["definitions"]!.AsArray().ToDictionary(
            d => Str(d!["toolId"]), d => Str(d!["definitionSha256"])));
    }

    [Theory]
    [MemberData(nameof(Names), "arguments")]
    public void Argument_bytes_are_jcs_of_params_arguments(string name)
    {
        var text = Cases["arguments"]!.AsArray().Single(c => Str(c!["name"]) == name)!["text"]?.GetValue<string>();
        var want = Find("arguments", name);

        var canonical = JsonCanonicalizer.Canonicalize(text ?? "{}");
        canonical.Should().Equal(Encoding.UTF8.GetBytes(Str(want["canonical"])));
        Sha256(canonical).Should().Be(Str(want["argumentsSha256"]));
    }

    [Theory]
    [MemberData(nameof(Names), "results")]
    public void Result_bytes_are_jcs_of_the_result_or_error_member(string name)
    {
        var want = Find("results", name);
        using var msg = JsonDocument.Parse(CaseText("results", name));
        var hasResult = msg.RootElement.TryGetProperty("result", out var r);
        var hasError = msg.RootElement.TryGetProperty("error", out var e);
        var value = hasResult ? r : e;
        if (want["invalid"] is not null)
        {
            (hasResult == hasError || value.ValueKind != JsonValueKind.Object).Should().BeTrue();
            return;
        }

        var canonical = JsonCanonicalizer.Canonicalize($"{{\"{(hasResult ? "result" : "error")}\":{value.GetRawText()}}}");
        canonical.Should().Equal(Encoding.UTF8.GetBytes(Str(want["canonical"])));
        Sha256(canonical).Should().Be(Str(want["resultSha256"]));
    }

    // ── The gateway's pure functions (phase 2) ──

    private static byte[] Utf8(string s) => Encoding.UTF8.GetBytes(s);
    private static JsonElement Element(string text) => JsonDocument.Parse(text).RootElement.Clone();
    private static byte[] JcsOf(JsonNode? n) => Json.Jcs((JsonObject)n!.DeepClone());

    private sealed record View(bool Running, IReadOnlyDictionary<string, KeptTool>? Kept) : IServerView;

    /// <summary>Each configured server's list as the gateway reads it: null for a list that fails.</summary>
    private static List<(string Server, ServerTools? Tools)> Lists() =>
        Cases["servers"]!.AsArray().Select(Str).Select(server =>
        {
            var parsed = Json.Parse(File.ReadAllBytes(Path.Combine(Dir, "tools-list", server + ".json")));
            var page = parsed.Kind == LineKind.Strict ? ToolLists.Page(parsed.Root) : null;
            return (server, page is { } p ? ToolLists.Process(server, p.Tools) : null);
        }).ToList();

    [Theory]
    [InlineData("accept", true)]
    [InlineData("reject", false)]
    public void The_gateways_strict_parser_matches_the_vector(string kind, bool strict)
    {
        foreach (var c in Cases["strictJson"]![kind]!.AsArray())
        {
            var parsed = Json.Parse(Utf8(Str(c!["text"])));
            (parsed.Kind == LineKind.Strict).Should().Be(strict, Str(c["name"]));
            // Whatever is strict, the gateway can canonicalize and list: 64 levels included.
            if (strict) ToolLists.ClientResult(new[] { ToolLists.Process("s", ToolLists.Page(parsed.Root)!.Value.Tools).Kept }).Should().NotBeNull();
        }
    }

    [Fact]
    public void The_gateway_forms_and_reads_tool_ids_and_names()
    {
        foreach (var p in Expected["toolIds"]!["pairs"]!.AsArray())
        {
            ToolIds.Form(Str(p!["server"]), Str(p["tool"])).Should().Be(Str(p["toolId"]));
            ToolIds.IsServerName(Str(p["server"])).Should().BeTrue();
            ToolIds.IsToolName(Str(p["tool"])).Should().BeTrue();
        }
        foreach (var p in Expected["toolIds"]!["parse"]!.AsArray())
        {
            ToolIds.TryRead(Str(p!["toolId"]), out var server, out var tool).Should().Be(p["invalid"] is null, Str(p["toolId"]));
            if (p["invalid"] is null) (server, tool).Should().Be((Str(p["server"]), Str(p["tool"])));
        }
        Cases["toolIds"]!["invalidServers"]!.AsArray().Select(Str).Should().OnlyContain(s => !ToolIds.IsServerName(s));
        Cases["toolIds"]!["invalidTools"]!.AsArray().Select(Str).Should().OnlyContain(t => !ToolIds.IsToolName(t));
    }

    [Fact]
    public void Kept_and_dropped_entries_failed_lists_and_the_client_tools_list()
    {
        var lists = Lists();
        lists.Where(l => l.Tools is null).Select(l => l.Server).Should().Equal(Expected["failedServers"]!.AsArray().Select(Str));
        var kept = lists.Where(l => l.Tools is not null).SelectMany(l => l.Tools!.Kept.Select(k => (l.Server, k))).ToList();
        var want = Expected["definitions"]!.AsArray();
        kept.Should().HaveCount(want.Count);
        foreach (var (w, (server, k)) in want.Zip(kept))
        {
            (server, k.Index, k.ToolId, k.DefinitionSha256).Should().Be((Str(w!["server"]), w["index"]!.GetValue<int>(), Str(w["toolId"]), Str(w["definitionSha256"])));
            k.Definition.Should().Equal(Utf8(Str(w["canonical"])));
        }
        lists.Where(l => l.Tools is not null).SelectMany(l => l.Tools!.Dropped.Select(d => $"{l.Server}/{d.Index}/{d.Reason}"))
            .Should().Equal(Expected["dropped"]!.AsArray().Select(d => $"{Str(d!["server"])}/{d["index"]}/{Str(d["reason"])}"));

        var client = ToolLists.ClientResult(lists.Select(l => l.Tools?.Kept ?? Array.Empty<KeptTool>()));
        Json.Jcs(client).Should().Equal(Utf8(Str(Expected["clientToolsListResult"])));

        foreach (var c in Cases["invalidLists"]!.AsArray())
            ToolLists.Page(Element(Str(c!["text"]))).Should().BeNull(Str(c["name"]));
        Expected["invalidLists"]!.AsArray().Select(Str).Should().Equal(Cases["invalidLists"]!.AsArray().Select(c => Str(c!["name"])));
    }

    [Fact]
    public void Pin_output_is_exact()
    {
        var kept = Lists().Where(l => l.Tools is not null).SelectMany(l => l.Tools!.Kept);
        Utf8(ToolLists.PinOutput(kept)).Should().Equal(File.ReadAllBytes(Path.Combine(Dir, "pin-output.txt")));
        ToolLists.PinOutput(Array.Empty<KeptTool>()).Should().Be("[\n\n]\n");
    }

    [Fact]
    public void The_gateway_passes_on_and_seals_argument_and_result_bytes()
    {
        foreach (var c in Cases["arguments"]!.AsArray())
        {
            var text = c!["text"]?.GetValue<string>();
            var bytes = Messages.ArgumentBytes(text is null ? null : Element(text));
            bytes.Should().Equal(Utf8(Str(Find("arguments", Str(c["name"]))["canonical"])), Str(c["name"]));
        }
        foreach (var c in Cases["results"]!.AsArray())
        {
            var want = Find("results", Str(c!["name"]));
            var bytes = Messages.ResultBytes(Element(Str(c["text"])));
            if (want["invalid"] is not null) bytes.Should().BeNull(Str(c["name"]));
            else bytes.Should().Equal(Utf8(Str(want["canonical"])), Str(c["name"]));
        }
    }

    [Fact]
    public void Refusals_are_exact()
    {
        foreach (var c in Cases["refusals"]!.AsArray())
        {
            var rules = c!["rules"]?.AsArray().Select(Str).ToList();
            var refusal = Messages.Refusal(c["id"]!.DeepClone(), Str(c["reason"]), rules, c["runHalted"]!.GetValue<bool>());
            Json.Jcs(refusal).Should().Equal(JcsOf(Find("refusals", Str(c["name"]))["message"]), Str(c["name"]));
        }
    }

    [Fact]
    public void The_gateways_own_answers_are_exact()
    {
        var version = Str(Cases["gatewayVersion"]);
        var outstanding = Cases["gatewayAnswers"]!["outstanding"]!.AsArray()
            .Select(n => Json.ValidId(Element($"[{n!.ToJsonString()}]")[0])!.Key).ToHashSet();
        var views = Lists().ToDictionary(l => l.Server,
            l => (IServerView)new View(true, l.Tools?.Kept.ToDictionary(k => k.Name, StringComparer.Ordinal)));
        IServerView? Lookup(string server) => views.TryGetValue(server, out var v) ? v : null;
        JsonObject? CallAnswer(ClientMessage.Request r) =>
            CallChecks.Target(r.Id, r.Params, Lookup) is var (answer, server, tool) && answer is null
                ? CallChecks.Entry(r.Id, r.Params, Lookup(server!)!, tool!).Answer : answer;

        foreach (var c in Cases["gatewayAnswers"]!["lines"]!.AsArray())
        {
            var name = Str(c!["name"]);
            JsonObject? answer = ClientMessage.Classify(Utf8(Str(c["line"])), outstanding.Contains) switch
            {
                ClientMessage.Answer a => a.Message,
                ClientMessage.Request r when Messages.OwnAnswer(r, version) is { } own => own,
                ClientMessage.Request { Method: "tools/call" } r => CallAnswer(r),
                _ => null,
            };
            var want = Expected["gatewayAnswers"]!.AsArray().Single(a => Str(a!["name"]) == name)!["message"];
            if (want is null) answer.Should().BeNull(name);
            else Json.Jcs(answer!).Should().Equal(JcsOf(want), name);
        }

        // A server that has exited (or failed to initialize): its tools are answered Server not running.
        var call = (ClientMessage.Request)ClientMessage.Classify(
            Utf8("""{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mcp__fs__read_file"}}"""), _ => false);
        CallChecks.Target(call.Id, call.Params, _ => new View(false, null)).Answer!.ToJsonString()
            .Should().Be("""{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"Server not running"}}""");
    }
}
