// Licensed to Sigill under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

// The MCP gateway end to end (spec/agent-mcp-gateway-v1.md): the gateway runs in-process on pipes, its servers are the fake MCP
// server (tests/Sigill.Sdk.McpGateway.FakeServer) as real child processes over stdio, sealing is the recorder tests' stub
// sealer and the guard is the official Cedar core.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Pipelines;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using FluentAssertions;
using Sigill.Sdk.McpGateway;
using Xunit;

namespace Sigill.Sdk.Tests;

public class McpGatewayTests
{
    private static readonly string FakeServer = Path.Combine(AppContext.BaseDirectory, "Sigill.Sdk.McpGateway.FakeServer.dll");
    private static string Vector16 => Path.Combine(SpecRoot.TestVectorsDir, "16-mcp-gateway");

    private static readonly string[] ToolNames = { "read_file", "write_file", "wipe", "changed", "undeclared", "sleep", "exit", "progress", "rpc_error", "env" };

    private static string ToolsList() =>
        new JsonObject { ["tools"] = new JsonArray(ToolNames.Select(n => (JsonNode)new JsonObject
        {
            ["name"] = n, ["description"] = "The " + n + " tool.", ["inputSchema"] = new JsonObject { ["type"] = "object" },
        }).ToArray()) }.ToJsonString();

    private static JsonObject Rule(string id, string effect, string tool) => new()
    {
        ["effect"] = "forbid",
        ["principal"] = new JsonObject { ["op"] = "All" },
        ["action"] = new JsonObject { ["op"] = "==", ["entity"] = new JsonObject { ["type"] = "Action", ["id"] = "tool_call" } },
        ["resource"] = new JsonObject { ["op"] = "==", ["entity"] = new JsonObject { ["type"] = "Tool", ["id"] = tool } },
        ["conditions"] = new JsonArray(),
        ["annotations"] = new JsonObject { ["id"] = id, ["effect"] = effect },
    };

    /// <summary>A Control Set v2 that pins every tool of the fake server but <c>undeclared</c>, and <c>changed</c> with a wrong digest.</summary>
    private static string ControlSet(string mode = "enforce", JsonObject? locked = null)
    {
        var listed = JsonDocument.Parse(ToolsList()).RootElement.GetProperty("tools").EnumerateArray().ToList();
        var kept = ToolLists.Process("fs", listed).Kept;
        var entities = new JsonArray(kept.Where(k => k.Name != "undeclared").Select(k => (JsonNode)new JsonObject
        {
            ["uid"] = new JsonObject { ["type"] = "Tool", ["id"] = k.ToolId },
            ["attrs"] = k.Name == "write_file"
                ? new JsonObject { ["consequential"] = true, ["definitionSha256"] = k.DefinitionSha256 }
                : new JsonObject { ["definitionSha256"] = k.Name == "changed" ? new string('0', 64) : k.DefinitionSha256 },
            ["parents"] = new JsonArray(),
        }).ToArray());
        var enforcement = new JsonObject { ["mode"] = mode, ["defaultEffect"] = "deny", ["unknownTools"] = "deny", ["onRuleError"] = "deny" };
        if (locked is not null) enforcement["lockedConfiguration"] = locked;
        return new JsonObject
        {
            ["schemaVersion"] = "2", ["id"] = "mcp-gateway-test", ["version"] = "1", ["controls"] = new JsonArray(),
            ["cedar"] = new JsonObject
            {
                ["policies"] = new JsonObject { ["staticPolicies"] = new JsonObject
                {
                    ["no-writes"] = Rule("no-writes", "deny", "mcp__fs__write_file"),
                    ["halt-wipe"] = Rule("halt-wipe", "halt", "mcp__fs__wipe"),
                } },
                ["schemaSha256"] = AgentPolicy.CedarSchemaV2Sha256,
                ["entities"] = entities,
            },
            ["enforcement"] = enforcement,
        }.ToJsonString();
    }

    private static JsonObject Server(string name, string toolsFile, params string[] extra) => new()
    {
        ["name"] = name, ["command"] = "dotnet",
        ["args"] = new JsonArray(new[] { FakeServer, toolsFile }.Concat(extra).Select(a => (JsonNode)a).ToArray()),
        ["env"] = new JsonObject { ["FAKE_ENV"] = "1" },
    };

    /// <summary>A directory with the configuration, the control set and the fake server's list.</summary>
    private static string Config(Action<JsonObject>? change = null, string? controlSet = null, int callTimeout = 300)
    {
        var dir = Path.Combine(Path.GetTempPath(), "sigill-mcp-gateway-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, "tools.json"), ToolsList());
        File.WriteAllText(Path.Combine(dir, "control-set.json"), controlSet ?? ControlSet());
        File.WriteAllText(Path.Combine(dir, "system.txt"), "You are a test agent.");
        var config = new JsonObject
        {
            ["configVersion"] = "1",
            ["certificateId"] = "11111111-2222-3333-4444-555555555555",
            ["agent"] = new JsonObject { ["id"] = "urn:example:agent:mcp-test", ["version"] = "1.0.0" },
            ["controlSet"] = "control-set.json",
            ["configuration"] = new JsonObject { ["instruction-set"] = "system.txt" },
            ["deliver"] = false,
            ["callTimeoutSeconds"] = callTimeout,
            ["servers"] = new JsonArray(Server("fs", Path.Combine(dir, "tools.json"))),
        };
        change?.Invoke(config);
        var path = Path.Combine(dir, "gateway.json");
        File.WriteAllText(path, config.ToJsonString());
        return path;
    }

    /// <summary>The gateway in-process: the test is its MCP client on a pair of pipes.</summary>
    private sealed class Session
    {
        private readonly Pipe _in = new(new PipeOptions(pauseWriterThreshold: 0));
        private readonly Pipe _out = new(new PipeOptions(pauseWriterThreshold: 0));
        private readonly Stream _toGateway;
        private readonly StreamReader _fromGateway;
        public StringWriter Stderr { get; } = new();
        public AgentRunTests.StubSealer Sealer { get; } = new() { GenTime = () => DateTime.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture) };
        public CancellationTokenSource Abort { get; } = new();
        public AgentRun? Run { get; private set; }
        public Task<int> Exit { get; }

        public Session(string config, string command = "run")
        {
            _toGateway = _in.Writer.AsStream();
            _fromGateway = new StreamReader(_out.Reader.AsStream(), new UTF8Encoding(false));
            Exit = Task.Run(async () =>
            {
                try
                {
                    return await Program.RunAsync(new[] { command, "--config", config }, _in.Reader.AsStream(), _out.Writer.AsStream(),
                        TextWriter.Synchronized(Stderr), "test-api-key", Sealer, TestEngine.Shared, Abort.Token, r => Run = r);
                }
                finally { await _out.Writer.CompleteAsync(); }
            });
        }

        public async Task SendAsync(string line)
        {
            await _toGateway.WriteAsync(Encoding.UTF8.GetBytes(line + "\n"));
            await _toGateway.FlushAsync();
        }

        /// <summary>The next line the gateway writes, exactly; null when it closed its stdout.</summary>
        public async Task<string?> NextAsync()
        {
            var line = await _fromGateway.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(30));
            return line;
        }

        /// <summary>A tools/call; its answer exactly as written (JCS).</summary>
        public async Task<string> CallAsync(object id, string tool, string arguments = "{}", string? meta = null)
        {
            var idText = id is string s ? JsonSerializer.Serialize(s) : id.ToString();
            await SendAsync("{\"jsonrpc\":\"2.0\",\"id\":" + idText + ",\"method\":\"tools/call\",\"params\":{\"name\":\"" + tool
                + "\",\"arguments\":" + arguments + (meta is null ? "" : ",\"_meta\":" + meta) + "}}");
            return (await NextAsync())!;
        }

        public async Task<int> CloseAsync()
        {
            await _in.Writer.CompleteAsync();
            var code = await Exit.WaitAsync(TimeSpan.FromSeconds(60));
            (await _fromGateway.ReadToEndAsync()).Should().BeEmpty("nothing is written after the session ends");
            return code;
        }

        public Task<string> ReadToEndAsync() => _fromGateway.ReadToEndAsync();

        public string[] StepTypes() => Run!.Artifacts.Select(a => a.StepType!).ToArray();
    }

    private static string RefusalReason(string answer) => JsonNode.Parse(answer)!["result"]!["_meta"]!["ai.sigill/refusal"]!["reason"]!.GetValue<string>();
    private static bool RunHalted(string answer) => JsonNode.Parse(answer)!["result"]!["_meta"]!["ai.sigill/refusal"]!["runHalted"]!.GetValue<bool>();
    private static string ServerCalls(Session s) => string.Join("\n", s.Stderr.ToString().Split('\n').Select(l => l.TrimEnd('\r')).Where(l => l.StartsWith("[fs] call ", StringComparison.Ordinal)));

    [Fact]
    public async Task An_allowed_call_is_sealed_forwarded_and_its_sealed_result_relayed()
    {
        var s = new Session(Config());
        await s.SendAsync("""{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}""");
        (await s.NextAsync()).Should().Be("""{"id":0,"jsonrpc":"2.0","result":{"capabilities":{"tools":{"listChanged":true}},"protocolVersion":"2025-06-18","serverInfo":{"name":"sigill-mcp-gateway","version":"""
            + JsonSerializer.Serialize(Program.Version) + "}}}");
        await s.SendAsync("""{"jsonrpc":"2.0","method":"notifications/initialized"}""");
        await s.SendAsync("""{"jsonrpc":"2.0","id":1,"method":"tools/list"}""");
        var list = JsonNode.Parse((await s.NextAsync())!)!;
        list["result"]!["tools"]!.AsArray().Select(t => t!["name"]!.GetValue<string>()).Should().Equal(ToolNames.Select(n => "mcp__fs__" + n));
        s.Run.Should().BeNull("a session without tool calls records nothing");

        // Arguments travel in their JCS form: what the server runs with is what was sealed (§6.2).
        var answer = await s.CallAsync(2, "mcp__fs__read_file", """{"path": "/tmp/a", "n": 1.0}""");
        answer.Should().Be("""{"id":2,"jsonrpc":"2.0","result":{"content":[{"text":"{\"n\":1,\"path\":\"/tmp/a\"}","type":"text"}],"isError":false}}""");
        // A JSON-RPC error of the server is a result too: sealed, then relayed with the client's id.
        (await s.CallAsync("e", "mcp__fs__rpc_error")).Should().Be("""{"error":{"code":-32000,"message":"tool failed"},"id":"e","jsonrpc":"2.0"}""");

        (await s.CloseAsync()).Should().Be(0);
        s.StepTypes().Should().Equal("run_start", "tool_call", "tool_result", "tool_call", "tool_result", "run_end");
        s.Run!.Artifacts[^1].Envelope["step"]!["runDisposition"]!.GetValue<string>().Should().Be("completed");
        var call = s.Run.Artifacts[1];
        call.Envelope["step"]!["tool"]!["name"]!.GetValue<string>().Should().Be("mcp__fs__read_file");
        call.Envelope["objects"]!.AsArray().Select(o => o!["role"]!.GetValue<string>()).Should().Equal("tool-arguments", "tool-definition");
        call.ObjectDigests.Values.Should().Contain(EnvelopeHashing.HashHex("""{"n":1,"path":"/tmp/a"}"""u8.ToArray()));
        var verdict = await AgentRunVerifier.VerifyWithEngineAsync(s.Run.ToBundle(), AgentRunTests.StubVerify, TestEngine.Shared);
        verdict.Verdict.Should().Be("run_finalized", string.Join(" | ", verdict.Findings));
        // Only digests left: no argument or result text reached the sealing service.
        string.Join("\n", s.Sealer.Requests.Select(r => r.ToJsonString())).Should().NotContain("/tmp/a").And.NotContain("tool failed");
    }

    [Fact]
    public async Task A_denied_call_is_refused_with_its_record_sealed_and_never_reaches_the_server()
    {
        var s = new Session(Config());
        var answer = await s.CallAsync(7, "mcp__fs__write_file", """{"path":"/etc/passwd"}""");
        answer.Should().Be("""{"id":7,"jsonrpc":"2.0","result":{"_meta":{"ai.sigill/refusal":{"reason":"rule","rules":["no-writes"],"runHalted":false}},"content":[{"text":"Sigill gateway refused this tool call (rule). Denied by policy rule no-writes. The tool was not run.","type":"text"}],"isError":true}}""");
        // unknown_tool: listed by the server, not declared in the control set; tool_changed: pinned with another digest.
        var unknown = await s.CallAsync(8, "mcp__fs__undeclared");
        RefusalReason(unknown).Should().Be("unknown_tool");
        RefusalReason(await s.CallAsync(9, "mcp__fs__changed")).Should().Be("tool_changed");
        // The gateway's own Unknown tool: not listed at all — nothing is sealed for it.
        (await s.CallAsync(10, "mcp__fs__nope")).Should().Be("""{"error":{"code":-32602,"message":"Unknown tool"},"id":10,"jsonrpc":"2.0"}""");
        (await s.CloseAsync()).Should().Be(0);

        ServerCalls(s).Should().BeEmpty("no denied call is forwarded");
        s.StepTypes().Should().Equal("run_start", "tool_call", "authorization", "tool_call", "authorization", "tool_call", "authorization", "run_end");
        s.Run!.Artifacts[2].Envelope["step"]!["enforcer"]!["reason"]!.GetValue<string>().Should().Be("rule");
        s.Run.Artifacts[1].Envelope["step"]!["consequential"]!.GetValue<bool>().Should().BeTrue("the Tool entity says consequential");
    }

    [Fact]
    public async Task A_halt_refuses_every_later_call_and_ends_the_run_halted()
    {
        var s = new Session(Config());
        (await s.CallAsync(1, "mcp__fs__read_file")).Should().Contain("isError\":false");
        var halt = await s.CallAsync(2, "mcp__fs__wipe");
        (RefusalReason(halt), RunHalted(halt)).Should().Be(("rule", true));
        JsonNode.Parse(halt)!["result"]!["content"]![0]!["text"]!.GetValue<string>().Should().EndWith("The run is halted: every further tool call will be refused.");
        (await s.CallAsync(3, "mcp__fs__read_file")).Should().Be("""{"id":3,"jsonrpc":"2.0","result":{"_meta":{"ai.sigill/refusal":{"reason":"halted","runHalted":true}},"content":[{"text":"Sigill gateway refused this tool call (halted). The run was halted. No result is returned.","type":"text"}],"isError":true}}""");
        (await s.CloseAsync()).Should().Be(0);

        s.StepTypes().Should().Equal("run_start", "tool_call", "tool_result", "tool_call", "authorization", "run_end");
        s.Run!.Artifacts[^1].Envelope["step"]!["runDisposition"]!.GetValue<string>().Should().Be("halted");
        ServerCalls(s).Should().Be("[fs] call read_file");
    }

    [Fact]
    public async Task Observe_mode_records_and_forwards_what_enforce_would_refuse()
    {
        var s = new Session(Config(controlSet: ControlSet(mode: "observe")));
        (await s.CallAsync(1, "mcp__fs__write_file")).Should().Contain("isError\":false");
        (await s.CallAsync(2, "mcp__fs__undeclared")).Should().Contain("isError\":false");
        (await s.CloseAsync()).Should().Be(0);
        s.StepTypes().Should().Equal("run_start", "tool_call", "tool_result", "tool_call", "tool_result", "run_end");
    }

    [Fact]
    public async Task A_locked_configuration_refuses_the_start_and_halts()
    {
        var locked = new JsonObject { ["instruction-set"] = EnvelopeHashing.HashHex("another prompt"u8.ToArray()) };
        var s = new Session(Config(controlSet: ControlSet(locked: locked)));
        var refused = await s.CallAsync(1, "mcp__fs__read_file");
        (RefusalReason(refused), RunHalted(refused)).Should().Be(("configuration_locked", true));
        RefusalReason(await s.CallAsync(2, "mcp__fs__read_file")).Should().Be("halted");
        (await s.CloseAsync()).Should().Be(0);
        s.StepTypes().Should().Equal("run_start", "authorization", "run_end");
        ServerCalls(s).Should().BeEmpty();
    }

    [Fact]
    public async Task When_Sigill_cannot_seal_the_call_is_refused_and_nothing_is_forwarded()
    {
        var s = new Session(Config());
        s.Sealer.FailOnCall = 0;
        s.Sealer.FailAlways = true;
        var answer = await s.CallAsync(1, "mcp__fs__read_file");
        answer.Should().Be("""{"id":1,"jsonrpc":"2.0","result":{"_meta":{"ai.sigill/refusal":{"reason":"unavailable","runHalted":false}},"content":[{"text":"Sigill gateway refused this tool call (unavailable). The call could not be evaluated or recorded. No result is returned.","type":"text"}],"isError":true}}""");
        // Nothing was sealed, so the next call starts the run again — and is refused again.
        RefusalReason(await s.CallAsync(2, "mcp__fs__read_file")).Should().Be("unavailable");
        s.Sealer.Requests.Should().HaveCount(2);
        (await s.CloseAsync()).Should().Be(0);
        ServerCalls(s).Should().BeEmpty();
        s.Run.Should().BeNull();
    }

    [Fact]
    public async Task A_sealing_failure_mid_run_stops_the_chain_and_every_later_call()
    {
        var s = new Session(Config());
        (await s.CallAsync(1, "mcp__fs__read_file")).Should().Contain("isError\":false");
        s.Sealer.FailOnCall = s.Sealer.Requests.Count; // the next tool_call
        s.Sealer.FailAlways = true;
        RefusalReason(await s.CallAsync(2, "mcp__fs__read_file")).Should().Be("unavailable");
        RefusalReason(await s.CallAsync(3, "mcp__fs__read_file")).Should().Be("unavailable");
        var sealedRequests = s.Sealer.Requests.Count;
        (await s.CloseAsync()).Should().Be(0);
        s.Sealer.Requests.Should().HaveCount(sealedRequests, "nothing is sealed after the failure, run_end included");
        s.Run!.IsFinished.Should().BeFalse();
        ServerCalls(s).Should().Be("[fs] call read_file");
    }

    [Fact]
    public async Task A_server_timeout_and_a_server_exit_are_answered_and_the_calls_stay_without_results()
    {
        var s = new Session(Config(callTimeout: 1));
        (await s.CallAsync(1, "mcp__fs__sleep")).Should().Be("""{"error":{"code":-32603,"message":"Server timeout"},"id":1,"jsonrpc":"2.0"}""");
        (await s.CallAsync(2, "mcp__fs__exit")).Should().Be("""{"error":{"code":-32603,"message":"Server exited"},"id":2,"jsonrpc":"2.0"}""");
        (await s.CallAsync(3, "mcp__fs__read_file")).Should().Be("""{"error":{"code":-32603,"message":"Server not running"},"id":3,"jsonrpc":"2.0"}""");
        (await s.CloseAsync()).Should().Be(0);
        s.StepTypes().Should().Equal("run_start", "tool_call", "tool_call", "run_end");
    }

    [Fact]
    public async Task Progress_passes_as_numbers_only_and_the_api_key_never_reaches_a_server()
    {
        var s = new Session(Config());
        await s.SendAsync("""{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mcp__fs__progress","arguments":{},"_meta":{"progressToken":"tok","other":"x"}}}""");
        (await s.NextAsync()).Should().Be("""{"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1,"progressToken":"tok","total":2}}""");
        JsonNode.Parse((await s.NextAsync())!)!["id"]!.GetValue<int>().Should().Be(1, "then the result; the other token's progress is dropped");

        Environment.SetEnvironmentVariable("Sigill_Api_Key", "must-not-pass");
        try { JsonNode.Parse(await s.CallAsync(2, "mcp__fs__env"))!["result"]!["content"]![0]!["text"]!.GetValue<string>().Should().Be("FAKE_ENV"); }
        finally { Environment.SetEnvironmentVariable("Sigill_Api_Key", null); }
        (await s.CloseAsync()).Should().Be(0);
        s.Stderr.ToString().Should().Contain("[fs] fake server ready").And.NotContain("test-api-key");
    }

    [Fact]
    public async Task A_signal_ends_the_run_aborted()
    {
        var s = new Session(Config());
        (await s.CallAsync(1, "mcp__fs__read_file")).Should().Contain("isError\":false");
        s.Abort.Cancel();
        (await s.Exit.WaitAsync(TimeSpan.FromSeconds(60))).Should().Be(0);
        s.Run!.Artifacts[^1].Envelope["step"]!["runDisposition"]!.GetValue<string>().Should().Be("aborted");
    }

    [Fact]
    public async Task Pin_prints_the_vectors_tool_entities_exactly_and_nothing_when_a_list_fails()
    {
        string Tools(string server) => Path.Combine(Vector16, "tools-list", server + ".json");
        // crm-api is listed one entry per page: pages are joined (§4.4).
        var servers = new JsonArray(Server("fs", Tools("fs")), Server("crm-api", Tools("crm-api"), "--page-size", "1"), Server("my_tools", Tools("my_tools")));
        var s = new Session(Config(c => c["servers"] = servers), "pin");
        (await s.Exit.WaitAsync(TimeSpan.FromSeconds(60))).Should().Be(0);
        (await s.ReadToEndAsync()).Should().Be(File.ReadAllText(Path.Combine(Vector16, "pin-output.txt"), new UTF8Encoding(false)));
        s.Stderr.ToString().Should().Contain("server my_tools: dropped tools/list entry 2 (not_object)");

        servers.Add(Server("broken", Tools("broken")));
        var failed = new Session(Config(c => c["servers"] = servers.DeepClone()), "pin");
        (await failed.Exit.WaitAsync(TimeSpan.FromSeconds(60))).Should().Be(1);
        (await failed.NextAsync()).Should().BeNull("nothing is printed when a list fails");
    }

    [Fact]
    public async Task A_cancelled_call_gets_no_answer_and_its_result_is_never_sealed()
    {
        var s = new Session(Config());
        await s.SendAsync("""{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"mcp__fs__sleep"}}""");
        while (!ServerCalls(s).Contains("sleep")) await Task.Delay(20); // forwarded
        await s.SendAsync("""{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":5}}""");
        // Id 5 is no longer outstanding: it can be used again, and nothing is ever answered for the cancelled call.
        await s.SendAsync("""{"jsonrpc":"2.0","id":5,"method":"ping"}""");
        (await s.NextAsync()).Should().Be("""{"id":5,"jsonrpc":"2.0","result":{}}""");
        (await s.CloseAsync()).Should().Be(0);
        s.StepTypes().Should().Equal("run_start", "tool_call", "run_end");
    }

    public static IEnumerable<object[]> InvalidConfigurations() => new (string Name, Action<JsonObject> Change)[]
    {
        ("unknown member", c => c["extra"] = true),
        ("configVersion", c => c["configVersion"] = "2"),
        ("server name", c => c["servers"]![0]!["name"] = "my__server"),
        ("names equal ignoring case", c => c["servers"]!.AsArray().Add(new JsonObject { ["name"] = "FS", ["command"] = "x" })),
        ("API key in env, any case", c => c["servers"]![0]!["env"] = new JsonObject { ["sigill_api_key"] = "k" }),
        ("http to a remote host", c => c["baseUrl"] = "http://example.com"),
        ("call timeout", c => c["callTimeoutSeconds"] = 0),
        ("not a v2 control set", c => c["controlSet"] = Path.Combine(SpecRoot.TestVectorsDir, "11-policy-control-set", "control-set.json")),
        ("no servers", c => c["servers"] = new JsonArray()),
    }.Select(x => new object[] { x.Name, x.Change });

    [Theory]
    [MemberData(nameof(InvalidConfigurations))]
    public async Task An_invalid_configuration_exits_with_status_2(string name, Action<JsonObject> change)
    {
        var stderr = new StringWriter();
        var code = await Program.RunAsync(new[] { "run", "--config", Config(change) }, Stream.Null, Stream.Null, stderr, "k", null, TestEngine.Shared, default);
        code.Should().Be(2, name + ": " + stderr);
        stderr.ToString().Should().Contain("invalid configuration");
    }

    [Fact]
    public async Task Without_an_api_key_run_exits_2_and_when_no_server_initializes_it_exits_1()
    {
        (await Program.RunAsync(new[] { "run", "--config", Config() }, Stream.Null, Stream.Null, new StringWriter(), null, null, TestEngine.Shared, default))
            .Should().Be(2);
        var stderr = new StringWriter();
        var wrongVersion = Config(c => { var args = c["servers"]![0]!["args"]!.AsArray(); args.Add("--protocol"); args.Add("2025-11-25"); }); // not spoken (§3.7)
        (await Program.RunAsync(new[] { "run", "--config", wrongVersion }, Stream.Null, Stream.Null, stderr, "k", null, TestEngine.Shared, default))
            .Should().Be(1);
        stderr.ToString().Should().Contain("server fs: failed to initialize (answered initialize with another protocolVersion)");
    }

    [Fact]
    public void The_tool_runs_as_a_process()
    {
        var psi = new System.Diagnostics.ProcessStartInfo("dotnet") { RedirectStandardOutput = true, RedirectStandardError = true };
        psi.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "Sigill.Sdk.McpGateway.dll"));
        psi.ArgumentList.Add("--version");
        using var p = System.Diagnostics.Process.Start(psi)!;
        p.StandardOutput.ReadToEnd().Should().Be(Program.Version + "\n");
        p.WaitForExit();
        p.ExitCode.Should().Be(0);
    }

    [Fact]
    public void The_api_key_variable_is_matched_ignoring_ascii_case_only()
    {
        GatewayConfig.IsApiKeyName("sigill_Api_KEY").Should().BeTrue();
        GatewayConfig.IsApiKeyName("SIG\u0131LL_API_KEY").Should().BeFalse("U+0131 upper-cases to I, but not in ASCII");
        GatewayConfig.IsApiKeyName("SIGILL_API_KEY_2").Should().BeFalse();
    }
}
