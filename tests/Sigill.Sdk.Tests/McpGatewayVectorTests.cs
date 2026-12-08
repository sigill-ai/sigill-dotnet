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
using FluentAssertions;
using Sigill.Sdk.Internal;
using Xunit;

namespace Sigill.Sdk.Tests;

/// <summary>
/// Vector 16 (spec/agent-mcp-gateway-v1.md): the digests the gateway hands the guard, checked with the SDK's own
/// canonicalizer. Checks that need the gateway itself are pending until it exists (phase 2).
/// </summary>
public class McpGatewayVectorTests
{
    private const string Pending = "pending phase 2: needs the gateway (spec/agent-mcp-gateway-v1.md)";
    private static string Dir => Path.Combine(SpecRoot.TestVectorsDir, "16-mcp-gateway");
    private static JsonNode Cases => JsonNode.Parse(File.ReadAllText(Path.Combine(Dir, "cases.json")))!;
    private static JsonNode Expected => JsonNode.Parse(File.ReadAllText(Path.Combine(Dir, "expected.json")))!;

    private static string Sha256(byte[] b) => Convert.ToHexString(SHA256.HashData(b)).ToLowerInvariant();

    private static JsonNode Find(string section, string name) =>
        Expected[section]!.AsArray().Single(n => n!["name"]!.GetValue<string>() == name)!;

    public static IEnumerable<object[]> Definitions() =>
        Expected["definitions"]!.AsArray().Select(d => new object[] { d!["toolId"]!.GetValue<string>() });

    public static IEnumerable<object[]> Names(string section) =>
        Cases[section]!.AsArray().Select(c => new object[] { c!["name"]!.GetValue<string>() });

    [Theory]
    [MemberData(nameof(Definitions))]
    public void Definition_digest_is_sha256_of_jcs_of_the_entry_as_received(string toolId)
    {
        var d = Expected["definitions"]!.AsArray().Single(n => n!["toolId"]!.GetValue<string>() == toolId)!;
        using var list = JsonDocument.Parse(File.ReadAllText(Path.Combine(Dir, "tools-list", d["server"]!.GetValue<string>() + ".json")));
        var entry = list.RootElement.GetProperty("tools")[d["index"]!.GetValue<int>()];

        var canonical = JsonCanonicalizer.Canonicalize(entry);
        canonical.Should().Equal(Encoding.UTF8.GetBytes(d["canonical"]!.GetValue<string>()));
        Sha256(canonical).Should().Be(d["definitionSha256"]!.GetValue<string>());
    }

    [Fact]
    public void Pin_output_digests_are_the_definition_digests()
    {
        var lines = File.ReadAllText(Path.Combine(Dir, "pin-output.txt"), new UTF8Encoding(false)).Split('\n');
        var pinned = lines.Skip(1).Take(lines.Length - 3)
            .Select(l => JsonNode.Parse(l.Trim().TrimEnd(','))!)
            .ToDictionary(e => e["uid"]!["id"]!.GetValue<string>(), e => e["attrs"]!["definitionSha256"]!.GetValue<string>());
        pinned.Should().BeEquivalentTo(Expected["definitions"]!.AsArray().ToDictionary(
            d => d!["toolId"]!.GetValue<string>(), d => d!["definitionSha256"]!.GetValue<string>()));
    }

    [Theory]
    [MemberData(nameof(Names), "arguments")]
    public void Argument_bytes_are_jcs_of_params_arguments(string name)
    {
        var text = Cases["arguments"]!.AsArray().Single(c => c!["name"]!.GetValue<string>() == name)!["text"]?.GetValue<string>();
        var want = Find("arguments", name);

        var canonical = JsonCanonicalizer.Canonicalize(text ?? "{}");
        canonical.Should().Equal(Encoding.UTF8.GetBytes(want["canonical"]!.GetValue<string>()));
        Sha256(canonical).Should().Be(want["argumentsSha256"]!.GetValue<string>());
    }

    [Theory]
    [MemberData(nameof(Names), "results")]
    public void Result_bytes_are_jcs_of_the_result_or_error_member(string name)
    {
        var line = Cases["results"]!.AsArray().Single(c => c!["name"]!.GetValue<string>() == name)!["text"]!.GetValue<string>();
        var want = Find("results", name);
        using var msg = JsonDocument.Parse(line);
        var member = msg.RootElement.TryGetProperty("result", out var r) ? ("result", r) : ("error", msg.RootElement.GetProperty("error"));

        var canonical = JsonCanonicalizer.Canonicalize($"{{\"{member.Item1}\":{member.Item2.GetRawText()}}}");
        canonical.Should().Equal(Encoding.UTF8.GetBytes(want["canonical"]!.GetValue<string>()));
        Sha256(canonical).Should().Be(want["resultSha256"]!.GetValue<string>());
    }

    [Fact(Skip = Pending)]
    public void Tool_ids_dropped_entries_client_list_refusals_and_protocol_errors()
    {
        // Tool ids (§4), strict parsing (§3.2), the client's tools/list (§4.4), pin formatting (§10.2), refusals (§7)
        // and the gateway's own answers (§3.4) are checked against expected.json once the gateway is implemented.
    }
}
