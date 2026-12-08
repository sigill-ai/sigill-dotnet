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
using Xunit;

namespace Sigill.Sdk.Tests;

/// <summary>
/// Vector 16 (spec/agent-mcp-gateway-v1.md): what the SDK can already check — strict parsing with the SDK's own strict
/// parser, tool-id reading with the spec's pattern, and the digests the gateway hands the guard with the SDK's
/// canonicalizer. Checks that need the gateway itself are pending until it exists (phase 2).
/// </summary>
public class McpGatewayVectorTests
{
    private const string Pending = "pending phase 2: needs the gateway (spec/agent-mcp-gateway-v1.md)";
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

    [Fact(Skip = Pending)]
    public void Dropped_entries_client_list_pin_format_refusals_and_gateway_answers()
    {
        // The client's tools/list (§4.4), pin formatting (§10.2), refusals (§7) and the gateway's own answers (§3.4)
        // are checked against expected.json once the gateway is implemented.
    }
}
