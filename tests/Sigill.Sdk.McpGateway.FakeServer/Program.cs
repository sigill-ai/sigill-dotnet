// Licensed to Sigill under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

// fake-mcp-server <tools/list result file> [--page-size N] [--protocol VERSION]
// Answers initialize, tools/list (from the file, paged when asked) and tools/call by the tool's name:
// "sleep" never answers, "exit" exits, "progress" reports progress first, "rpc_error" answers a JSON-RPC error,
// "env" names the API-key variables it can see, "stall" stops reading stdin until the file named by its "release" argument
// exists; any other tool answers with the arguments exactly as it received them.

using System.Text.Json;
using System.Text.Json.Nodes;

var file = args[0];
var pageSize = args.SkipWhile(a => a != "--page-size").Skip(1).Select(int.Parse).FirstOrDefault();
var protocol = args.SkipWhile(a => a != "--protocol").Skip(1).FirstOrDefault() ?? "2025-06-18";
// JSON strings hold no raw line breaks, so the file's text minus its line breaks is one line with the same tools.
var tools = File.ReadAllText(file).Replace("\r", " ").Replace("\n", " ");
var stdout = Console.OpenStandardOutput();

void Send(string line)
{
    var bytes = System.Text.Encoding.UTF8.GetBytes(line + "\n");
    lock (stdout) { stdout.Write(bytes); stdout.Flush(); }
}

Console.Error.WriteLine("fake server ready");
using var stdin = new StreamReader(Console.OpenStandardInput());
while (stdin.ReadLine() is { } line)
{
    using var doc = JsonDocument.Parse(line);
    var m = doc.RootElement;
    if (!m.TryGetProperty("method", out var method) || !m.TryGetProperty("id", out var idElement)) continue; // notifications, responses
    var id = idElement.GetRawText();
    var p = m.TryGetProperty("params", out var pr) ? pr : default;
    switch (method.GetString())
    {
        case "initialize":
            Send("{\"jsonrpc\":\"2.0\",\"id\":" + (id) + ",\"result\":{\"protocolVersion\":\"" + (protocol) + "\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"fake\",\"version\":\"1\"}}}");
            break;
        case "tools/list" when pageSize == 0:
            Send("{\"jsonrpc\":\"2.0\",\"id\":" + (id) + ",\"result\":" + tools + "}");
            break;
        case "tools/list":
            var all = JsonNode.Parse(tools)!["tools"]!.AsArray();
            var start = p.ValueKind == JsonValueKind.Object && p.TryGetProperty("cursor", out var c) ? int.Parse(c.GetString()!) : 0;
            var page = new JsonArray(all.Skip(start).Take(pageSize).Select(t => t?.DeepClone()).ToArray());
            var result = new JsonObject { ["tools"] = page };
            if (start + pageSize < all.Count) result["nextCursor"] = (start + pageSize).ToString();
            Send("{\"jsonrpc\":\"2.0\",\"id\":" + (id) + ",\"result\":" + result.ToJsonString() + "}");
            break;
        case "tools/call":
            var name = p.GetProperty("name").GetString();
            Console.Error.WriteLine("call " + name);
            var arguments = p.TryGetProperty("arguments", out var a) ? a.GetRawText() : "null";
            switch (name)
            {
                case "sleep":
                    break;
                case "stall":
                    var release = p.GetProperty("arguments").GetProperty("release").GetString()!;
                    while (!File.Exists(release)) Thread.Sleep(20);
                    goto default;
                case "exit":
                    Environment.Exit(3);
                    break;
                case "progress":
                    var token = p.GetProperty("_meta").GetProperty("progressToken").GetRawText();
                    Send("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progressToken\":" + (token) + ",\"progress\":1,\"total\":2.0,\"message\":\"half way\"}}");
                    Send("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progressToken\":\"not-forwarded\",\"progress\":1}}");
                    goto default;
                case "rpc_error":
                    Send("{\"jsonrpc\":\"2.0\",\"id\":" + (id) + ",\"error\":{\"code\":-32000,\"message\":\"tool failed\"}}");
                    break;
                case "env":
                    var seen = string.Join(",", Environment.GetEnvironmentVariables().Keys.Cast<string>()
                        .Where(k => k.Equals("SIGILL_API_KEY", StringComparison.OrdinalIgnoreCase) || k.Equals("SIGILL_KEY", StringComparison.OrdinalIgnoreCase) || k == "FAKE_ENV").OrderBy(k => k, StringComparer.Ordinal));
                    Send("{\"jsonrpc\":\"2.0\",\"id\":" + (id) + ",\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"" + (seen) + "\"}]}}");
                    break;
                default:
                    Send("{\"jsonrpc\":\"2.0\",\"id\":" + (id) + ",\"result\":{\"content\":[{\"type\":\"text\",\"text\":" + JsonSerializer.Serialize(arguments) + "}],\"isError\":false}}");
                    break;
            }
            break;
        default:
            Send("{\"jsonrpc\":\"2.0\",\"id\":" + (id) + ",\"error\":{\"code\":-32601,\"message\":\"Method not found\"}}");
            break;
    }
}
