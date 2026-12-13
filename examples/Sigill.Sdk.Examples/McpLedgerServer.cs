// Licensed to Sigill under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

using System.IO.Pipelines;
using System.Text;
using System.Text.Json.Nodes;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;
using Sigill.Sdk.McpServer;
using McpServerHost = ModelContextProtocol.Server.McpServer; // inside Sigill.Sdk.*, "McpServer" is the package's namespace

namespace Sigill.Sdk.Examples;

/// <summary>
/// An MCP server with the guard inside: an accounting firm's ledger offered to agents
/// (<c>spec/agent-mcp-server-middleware-v1.md</c>). ACME AS keeps the books for two clients. The bakery has let agents
/// post vouchers and send invoices; the plumber has only let them read. One server serves both, and the three tools
/// contain no Sigill code: the guard's filter seals and decides every call before its tool runs, under the control
/// set of the client the call concerns. A refused call never reaches the tool.
/// </summary>
public static class McpLedgerServer
{
    public const string Name = "mcp-server";
    private static readonly string[] Writes = ["post_voucher", "send_invoice"];

    private static readonly AgentDefinition Agent = new()
    {
        AgentId = "urn:example:agent:bookkeeper", AgentVersion = "1.0.0",
        Configuration = new AgentConfiguration
        {
            InstructionSet = Encoding.UTF8.GetBytes("You keep the books for the clients of ACME AS."),
            ToolManifest = Encoding.UTF8.GetBytes("""{"tools":["read_ledger","post_voucher","send_invoice"]}"""),
        },
    };

    /// <summary>What a client has let agents do, as a control set. The host owns these: here they are built on the
    /// spot, a real platform stores the document each client approved. The control set's id is sealed and sent: it
    /// names the kind of mandate, never the client.</summary>
    public static byte[] Mandate(bool mayWrite)
    {
        static JsonObject Forbid(string id, JsonObject resource) => new()
        {
            ["effect"] = "forbid", ["principal"] = new JsonObject { ["op"] = "All" },
            ["action"] = new JsonObject { ["op"] = "==", ["entity"] = new JsonObject { ["type"] = "Action", ["id"] = "tool_call" } },
            ["resource"] = resource, ["conditions"] = new JsonArray(),
            ["annotations"] = new JsonObject { ["id"] = id, ["effect"] = "deny" },
        };
        static JsonObject Tool(string name) => new()
        {
            ["uid"] = new JsonObject { ["type"] = "Tool", ["id"] = name },
            ["attrs"] = new JsonObject { ["consequential"] = name != "read_ledger" },
            ["parents"] = Writes.Contains(name) ? new JsonArray(new JsonObject { ["type"] = "ToolGroup", ["id"] = "writes" }) : new JsonArray(),
        };
        // Nobody's mandate covers closing the year.
        var policies = new JsonObject { ["no-year-end"] = Forbid("no-year-end", new JsonObject { ["op"] = "==", ["entity"] = new JsonObject { ["type"] = "Tool", ["id"] = "close_year" } }) };
        if (!mayWrite) policies["read-only"] = Forbid("read-only", new JsonObject { ["op"] = "in", ["entity"] = new JsonObject { ["type"] = "ToolGroup", ["id"] = "writes" } });
        return Encoding.UTF8.GetBytes(new JsonObject
        {
            ["schemaVersion"] = "2", ["id"] = mayWrite ? "mandate-full" : "mandate-read-only", ["version"] = "1", ["controls"] = new JsonArray(),
            ["cedar"] = new JsonObject
            {
                ["policies"] = new JsonObject { ["staticPolicies"] = policies },
                ["schemaSha256"] = "69b76d3d758c0850b0a549c246f15e6d4602e3d349f2384e35bda13b1a389825",
                ["entities"] = new JsonArray(Tool("read_ledger"), Tool("post_voucher"), Tool("send_invoice"), Tool("close_year"),
                    new JsonObject { ["uid"] = new JsonObject { ["type"] = "ToolGroup", ["id"] = "writes" }, ["attrs"] = new JsonObject(), ["parents"] = new JsonArray() }),
            },
            ["enforcement"] = new JsonObject { ["mode"] = "enforce", ["unknownTools"] = "deny" },
        }.ToJsonString());
    }

    /// <summary>The guard and the server's options. <paramref name="bundles"/> receives each session's finished run: a
    /// real platform stores it with its own records, which is also where a run is found again by client or voucher.</summary>
    public static (McpServerOptions Options, SigillMcpGuard Guard) Build(ISigillAiEvidenceClient client, Guid certificateId, IPolicyEngine engine,
        IDictionary<string, AgentRunBundle> bundles)
    {
        var mandates = new Dictionary<string, byte[]> { ["bakery"] = Mandate(mayWrite: true), ["plumber"] = Mandate(mayWrite: false) };
        var controlSets = new CachedControlSets((run, _) =>
            new(mandates.TryGetValue(run.Client ?? "", out var document) ? AgentPolicy.ControlSetFromDocument(document) : null)); // null: no mandate
        var guard = new SigillMcpGuard(new SigillMcpGuardOptions
        {
            Client = client, CertificateId = certificateId, Engine = engine,
            // The host's own knowledge of the call. This example reads the client from the tool's arguments; a real
            // platform takes the tenant, the user and the session from the authenticated request (context.User),
            // never from what the caller sends.
            ResolveRunContext = (context, _) =>
            {
                var company = context.Params?.Arguments is { } a && a.TryGetValue("client", out var c) ? c.GetString() ?? "" : "";
                return new(new McpRunContext { Session = "demo:" + company, Agent = Agent, Tenant = "acme", Client = company, User = "accountant-7", Activity = "bookkeeping" });
            },
            ControlSets = controlSets.ResolveAsync,
            OnMissing = "deny",
            ClassifyTool = name => new ToolClass(Writes.Contains(name) ? "write" : "read", Writes.Contains(name)),
            OnRunEnd = (session, bundle) => bundles[session] = bundle,
            OnError = (stage, error) => Console.Error.WriteLine($"guard: {stage} failed ({error.GetType().Name}: {error.Message})"), // for the operator, never the caller
        });
        var options = new McpServerOptions { ToolCollection = [] };
        // ── the tools: no Sigill code ──
        options.ToolCollection.Add(McpServerTool.Create((string client) => $"{client}: 3 vouchers this month",
            new McpServerToolCreateOptions { Name = "read_ledger", Description = "Read a client's ledger." }));
        options.ToolCollection.Add(McpServerTool.Create((string client, int voucher, string amount) => $"voucher {voucher} posted for {client}",
            new McpServerToolCreateOptions { Name = "post_voucher", Description = "Post a voucher to a client's ledger." }));
        options.ToolCollection.Add(McpServerTool.Create((string client, int invoice, string amount) => $"invoice {invoice} sent for {client}",
            new McpServerToolCreateOptions { Name = "send_invoice", Description = "Send an invoice on a client's behalf." }));
        options.Filters.Request.CallToolFilters.Add(guard.Filter); // the one registration; last, so nothing comes between it and the tools
        return (options, guard);
    }

    /// <summary>Plays the story against the server, in this process, and verifies the runs it produced.</summary>
    public static async Task<IReadOnlyList<AgentRunVerificationResult>> RunAsync(SigillClient client, Guid certificateId, IPolicyEngine engine,
        BlindObjectsVerifier verify, TextWriter output, CancellationToken cancellationToken = default)
    {
        var bundles = new Dictionary<string, AgentRunBundle>();
        var (options, guard) = Build(client, certificateId, engine, bundles);
        Pipe toServer = new(), toClient = new();
        await using var server = McpServerHost.Create(new StreamServerTransport(toServer.Reader.AsStream(), toClient.Writer.AsStream()), options);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _ = server.RunAsync(stop.Token);
        await using (var agent = await McpClient.CreateAsync(new StreamClientTransport(toServer.Writer.AsStream(), toClient.Reader.AsStream()), cancellationToken: cancellationToken))
        {
            foreach (var (tool, arguments) in new (string, Dictionary<string, object?>)[]
            {
                ("post_voucher", new() { ["client"] = "bakery", ["voucher"] = 4471, ["amount"] = "1250.00" }),   // the bakery allows it
                ("read_ledger", new() { ["client"] = "plumber" }),                                              // reading is fine
                ("send_invoice", new() { ["client"] = "plumber", ["invoice"] = 4471, ["amount"] = "1250.00" }), // the plumber does not
                ("read_ledger", new() { ["client"] = "florist" }),                                              // no mandate at all
            })
            {
                var result = await agent.CallToolAsync(tool, arguments, cancellationToken: cancellationToken);
                output.WriteLine($"{tool}({arguments["client"]}): {(result.IsError == true ? "REFUSED" : "ok")} — {((TextContentBlock)result.Content[0]).Text}");
            }
        }
        await guard.DisposeAsync(); // the server shuts down: every open run is ended (a quiet session ends by itself, completed)
        stop.Cancel();
        var results = new List<AgentRunVerificationResult>();
        foreach (var bundle in bundles.Values)
        {
            var result = await AgentRunVerifier.VerifyWithEngineAsync(bundle, verify, engine, cancellationToken: cancellationToken);
            output.WriteLine($"run {bundle.CorrelationId} under {bundle.ControlArtifact!.Envelope["controlSet"]!["id"]}: "
                + string.Join(" ", bundle.Artifacts.Select(a => a.StepType)) + $" — verdict {result.Verdict}, enforcement {result.Checks["enforcement"]}");
            results.Add(result);
        }
        return results;
    }
}
