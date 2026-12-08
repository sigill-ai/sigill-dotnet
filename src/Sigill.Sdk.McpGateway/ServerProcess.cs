// Licensed to Sigill under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Channels;

namespace Sigill.Sdk.McpGateway;

/// <summary>Why a request to a server failed (§3.6): its message is what the client is told.</summary>
internal sealed class ServerRequestFailed(string message) : Exception(message);

/// <summary>A queued <c>tools/call</c> the writer did not write: the run was halted or broken meanwhile (§6.1).</summary>
internal sealed class NotWritten() : Exception("not written");

/// <summary>A request the gateway sent a server, in that server's routing table until it is answered or fails (§3.3).</summary>
internal sealed class PendingRequest(long id, string? progressKey, JsonNode? progressToken)
{
    public long Id { get; } = id;
    public string Key => "n" + Id;
    public string? ProgressKey { get; } = progressKey;
    public JsonNode? ProgressToken { get; } = progressToken;
    public TaskCompletionSource<JsonElement> Done { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public Timer? Timer { get; set; }
}

/// <summary>
/// One configured MCP server as a child process: the gateway is its client. Every peer is read continuously; writes go
/// through the server's own writer queue (§6.1), so nothing that holds the run lock waits on the server.
/// </summary>
internal sealed class ServerProcess : IServerView
{
    private readonly ServerConfig _config;
    private readonly Log _log;
    private readonly Channel<(byte[] Line, PendingRequest? Request, Func<bool>? Allowed)> _out =
        Channel.CreateUnbounded<(byte[], PendingRequest?, Func<bool>?)>(new UnboundedChannelOptions { SingleReader = true });
    private readonly Dictionary<string, PendingRequest> _pending = new(StringComparer.Ordinal);
    private Process? _process;
    private Task _writer = Task.CompletedTask;
    private Task _reader = Task.CompletedTask;
    private long _nextId;
    private volatile bool _exited;
    private volatile bool _initialized;

    public ServerProcess(ServerConfig config, Log log)
    {
        _config = config;
        _log = log;
    }

    public string Name => _config.Name;
    public bool Running => _initialized && !_exited;
    public IReadOnlyDictionary<string, KeptTool>? Kept { get; set; }

    /// <summary>A <c>notifications/tools/list_changed</c> arrived since the last list was asked for (§5.2).</summary>
    public volatile bool Stale;

    /// <summary>One list at a time per server.</summary>
    public SemaphoreSlim ListLock { get; } = new(1, 1);

    /// <summary>The server sent <c>notifications/tools/list_changed</c>.</summary>
    public Action? ListChanged { get; set; }

    /// <summary>The server sent <c>notifications/progress</c> (its params).</summary>
    public Action<ServerProcess, JsonElement>? Progress { get; set; }

    /// <summary>Starts the process and initializes it (§3.7); false when it fails to initialize (it is then stopped).</summary>
    public async Task<bool> StartAsync(string version)
    {
        // §9: a bare name is looked up in PATH only — never in the working directory or the gateway's own directory, where
        // ProcessStartInfo would look first. The process is started by its absolute path.
        var command = Path.IsPathRooted(_config.Command) ? _config.Command
            : CommandPath.Resolve(_config.Command, Environment.GetEnvironmentVariable("PATH"), Environment.GetEnvironmentVariable("PATHEXT"));
        if (command is null)
        {
            _log.Write($"server {Name}: failed to start (command not found in PATH)");
            _exited = true;
            return false;
        }
        var psi = new ProcessStartInfo(command)
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(false),
            StandardErrorEncoding = new UTF8Encoding(false),
        };
        foreach (var a in _config.Args) psi.ArgumentList.Add(a);
        // The gateway's environment minus the API key, under any case of its name (§9), plus the server's env.
        foreach (var key in psi.Environment.Keys.Where(GatewayConfig.IsApiKeyName).ToList()) psi.Environment.Remove(key);
        foreach (var kv in _config.Env) psi.Environment[kv.Key] = kv.Value;
        try { _process = Process.Start(psi) ?? throw new InvalidOperationException("no process"); }
        catch (Exception ex)
        {
            _log.Write($"server {Name}: failed to start ({ex.GetType().Name})");
            _exited = true;
            return false;
        }
        _writer = Task.Run(WriteLoopAsync);
        _reader = Task.Run(ReadLoopAsync);
        _ = Task.Run(StderrLoopAsync);

        var init = Send("initialize", Messages.InitializeParams(version), TimeSpan.FromSeconds(30));
        string? problem = null;
        try
        {
            var response = await init.Done.Task.ConfigureAwait(false);
            if (!response.TryGetProperty("result", out var result)) problem = "answered initialize with an error";
            else if (!(result.TryGetProperty("protocolVersion", out var v) && v.ValueKind == JsonValueKind.String && v.GetString() == Messages.ProtocolVersion))
                problem = "answered initialize with another protocolVersion";
        }
        catch (ServerRequestFailed ex) { problem = "initialize failed: " + ex.Message; }
        if (problem is not null)
        {
            _log.Write($"server {Name}: failed to initialize ({problem})");
            await StopAsync().ConfigureAwait(false);
            return false;
        }
        Notify("notifications/initialized");
        _initialized = true;
        return true;
    }

    /// <summary>
    /// Sends a request with an id of the gateway's own and puts it in the routing table. The writer drops it, failing it with
    /// <see cref="NotWritten"/>, when <paramref name="allowed"/> says no at the moment it would write it.
    /// </summary>
    public PendingRequest Send(string method, JsonObject? @params, TimeSpan timeout, Func<bool>? allowed = null, RpcId? progress = null)
    {
        var p = new PendingRequest(Interlocked.Increment(ref _nextId), progress?.Key, progress?.Value);
        lock (_pending)
        {
            if (_exited)
            {
                p.Done.TrySetException(new ServerRequestFailed("Server exited"));
                return p;
            }
            _pending[p.Key] = p;
        }
        p.Timer = new Timer(_ => Fail(p, "Server timeout", cancel: true), null, timeout, Timeout.InfiniteTimeSpan);
        _out.Writer.TryWrite((Json.Line(Messages.Request(p.Id, method, @params)), p, allowed));
        return p;
    }

    /// <summary>The client cancelled the call: out of the table, and the server is told (§6.5).</summary>
    public void Cancel(PendingRequest p)
    {
        if (!Remove(p)) return;
        p.Done.TrySetCanceled();
        Notify("notifications/cancelled", new JsonObject { ["requestId"] = p.Id });
    }

    /// <summary>Fails every outstanding request as timed out (the end of the run, §8.2).</summary>
    public void FailOutstanding()
    {
        List<PendingRequest> all;
        lock (_pending) all = _pending.Values.ToList();
        foreach (var p in all) Fail(p, "Server timeout", cancel: true);
    }

    /// <summary>The forwarded call whose progress token this is, while it is in the routing table (§3.5).</summary>
    public PendingRequest? ByProgressToken(JsonElement token)
    {
        if (Json.ValidId(token) is not { } id) return null;
        lock (_pending) return _pending.Values.FirstOrDefault(p => p.ProgressKey == id.Key);
    }

    public void Notify(string method, JsonObject? @params = null) =>
        _out.Writer.TryWrite((Json.Line(Messages.Notification(method, @params)), null, null));

    /// <summary>Closes the server's stdin, waits up to 5 seconds, and terminates it if it is still running (§8.2).</summary>
    public async Task StopAsync()
    {
        _initialized = false;
        _out.Writer.TryComplete();
        if (_process is null) return;
        // At most 5 seconds in all: a short wait for what is queued, stdin closed, then the rest of the 5 s for the exit.
        using var wait = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try { await _writer.WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); } catch (Exception) { }
        try { _process.StandardInput.Close(); } catch (Exception) { }
        try { await _process.WaitForExitAsync(wait.Token).ConfigureAwait(false); }
        catch (OperationCanceledException)
        {
            _log.Write($"server {Name}: still running 5 s after its stdin was closed; terminating it");
            try { _process.Kill(entireProcessTree: true); } catch (Exception) { }
        }
        try { await _reader.WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); } catch (Exception) { }
    }

    private bool Remove(PendingRequest p)
    {
        lock (_pending)
            if (!_pending.Remove(p.Key)) return false;
        p.Timer?.Dispose();
        return true;
    }

    private void Fail(PendingRequest p, string message, bool cancel)
    {
        if (!Remove(p)) return;
        p.Done.TrySetException(new ServerRequestFailed(message));
        if (cancel && !_exited) Notify("notifications/cancelled", new JsonObject { ["requestId"] = p.Id });
    }

    private async Task WriteLoopAsync()
    {
        var stdin = _process!.StandardInput.BaseStream;
        await foreach (var (line, request, allowed) in _out.Reader.ReadAllAsync().ConfigureAwait(false))
        {
            if (request is not null)
            {
                bool live;
                lock (_pending) live = _pending.ContainsKey(request.Key);
                if (!live) continue; // cancelled or timed out while queued: never written
                if (allowed is not null && !allowed())
                {
                    if (Remove(request)) request.Done.TrySetException(new NotWritten());
                    continue;
                }
            }
            try
            {
                await stdin.WriteAsync(line).ConfigureAwait(false);
                await stdin.FlushAsync().ConfigureAwait(false);
            }
            catch (Exception) { } // the server is gone: the reader sees its exit
        }
    }

    private async Task ReadLoopAsync()
    {
        try
        {
            await foreach (var line in LineReader.ReadAsync(_process!.StandardOutput.BaseStream, CancellationToken.None).ConfigureAwait(false))
            {
                if (line is null) _log.Write($"server {Name}: discarded a line longer than 16 MiB"); // fails no request (§3.2)
                else Handle(line);
            }
        }
        catch (Exception) { }
        // §8.2: a server that exits fails its outstanding requests; later calls to it are answered under §3.4.
        List<PendingRequest> all;
        lock (_pending)
        {
            _exited = true; // under the lock: Send cannot add a request this loop no longer fails
            all = _pending.Values.ToList();
        }
        foreach (var p in all) Fail(p, "Server exited", cancel: false);
        if (_initialized) _log.Write($"server {Name}: exited");
    }

    private async Task StderrLoopAsync()
    {
        try
        {
            while (await _process!.StandardError.ReadLineAsync().ConfigureAwait(false) is { } line) _log.Server(Name, line);
        }
        catch (Exception) { }
    }

    private void Handle(byte[] line)
    {
        var parsed = Json.Parse(line);
        if (parsed.Kind != LineKind.Strict)
        {
            _log.Write($"server {Name}: dropped a line that is not {(parsed.Kind == LineKind.NotJson ? "JSON" : "strict JSON")}");
            PendingRequest? named = null;
            if (parsed.Kind == LineKind.NotStrict && parsed.LooseId is { } badId)
                lock (_pending) _pending.TryGetValue(badId.Key, out named);
            if (named is not null) Fail(named, "Invalid server response", cancel: false);
            return;
        }
        var m = parsed.Root;
        if (m.ValueKind != JsonValueKind.Object)
        {
            _log.Write($"server {Name}: dropped a message that is not an object");
            return;
        }
        var hasId = m.TryGetProperty("id", out var idElement);
        var hasMethod = m.TryGetProperty("method", out var method);
        if (m.TryGetProperty("result", out _) || m.TryGetProperty("error", out _) || hasId && !hasMethod)
        {
            PendingRequest? p = null;
            if (hasId && Json.ValidId(idElement) is { } id)
                lock (_pending) _pending.TryGetValue(id.Key, out p);
            if (p is null || !Remove(p))
            {
                _log.Write($"server {Name}: dropped a response to no outstanding request");
                return;
            }
            if (Messages.ResultBytes(m) is null) p.Done.TrySetException(new ServerRequestFailed("Invalid server response"));
            else p.Done.TrySetResult(m);
            return;
        }
        if (method.ValueKind != JsonValueKind.String) return;
        JsonElement? @params = m.TryGetProperty("params", out var pr) ? pr : null;
        if (hasId)
        {
            // §3.5: a server's ping is answered; every other request is refused.
            if (Json.ValidId(idElement) is not { } id) return;
            var answer = method.GetString() == "ping" ? Messages.Result(id.Value, new JsonObject())
                : Messages.Error(id.Value, -32601, "Method not found");
            _out.Writer.TryWrite((Json.Line(answer), null, null));
            return;
        }
        switch (method.GetString())
        {
            case "notifications/tools/list_changed":
                Stale = true;
                ListChanged?.Invoke();
                break;
            case "notifications/progress" when @params is { ValueKind: JsonValueKind.Object } progress:
                Progress?.Invoke(this, progress);
                break;
        }
    }
}

/// <summary>
/// The lookup of a bare command name in PATH (§9): each absolute PATH directory in order, the first executable file; on
/// Windows with the PATHEXT extensions when the name has none. Batch files (.bat, .cmd) are never found this way: Windows runs
/// them through cmd.exe, whose quoting of arguments differs; name such a file by its path to run it.
/// </summary>
internal static class CommandPath
{
    public static string? Resolve(string name, string? path, string? pathExt)
    {
        string[] extensions = !OperatingSystem.IsWindows() || Path.HasExtension(name) ? new[] { "" }
            : (string.IsNullOrEmpty(pathExt) ? ".COM;.EXE" : pathExt).Split(';', StringSplitOptions.RemoveEmptyEntries);
        foreach (var dir in (path ?? "").Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            if (!Path.IsPathFullyQualified(dir)) continue; // a relative entry (".", "") would be the working directory
            foreach (var ext in extensions)
            {
                var candidate = Path.Combine(dir, name + ext);
                if (!File.Exists(candidate)) continue;
                if (OperatingSystem.IsWindows())
                {
                    var e = Path.GetExtension(candidate);
                    if (e.Equals(".bat", StringComparison.OrdinalIgnoreCase) || e.Equals(".cmd", StringComparison.OrdinalIgnoreCase)) continue;
                    return candidate;
                }
                if ((File.GetUnixFileMode(candidate) & (UnixFileMode.UserExecute | UnixFileMode.GroupExecute | UnixFileMode.OtherExecute)) != 0)
                    return candidate;
            }
        }
        return null;
    }
}

/// <summary>
/// Reads a stream as lines of bytes, split on <c>\n</c>, a <c>\r</c> before it removed (§3.1). A line longer than
/// <see cref="MaxLine"/> bytes (its <c>\n</c> and a <c>\r</c> before it not counted) is not parsed (§3.2): it is yielded as
/// null, and no more than the limit of it is ever held.
/// </summary>
internal static class LineReader
{
    public const int MaxLine = 16 * 1024 * 1024;

    public static async IAsyncEnumerable<byte[]?> ReadAsync(Stream stream, [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct,
        int maxLine = MaxLine)
    {
        var buffer = new byte[64 * 1024];
        var line = new MemoryStream();
        var overlong = false;
        int n;
        while ((n = await stream.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
        {
            var start = 0;
            while (start < n)
            {
                var nl = Array.IndexOf(buffer, (byte)'\n', start, n - start);
                var end = nl < 0 ? n : nl;
                // Room for one byte more than the limit: a \r before the \n is not counted.
                if (!overlong && line.Length + (end - start) > (long)maxLine + 1) overlong = true;
                if (overlong) line.SetLength(0);
                else line.Write(buffer, start, end - start);
                if (nl < 0) break;
                yield return Take(line, ref overlong, maxLine);
                start = nl + 1;
            }
        }
        if (line.Length > 0 || overlong) yield return Take(line, ref overlong, maxLine); // a last line without its \n
    }

    private static byte[]? Take(MemoryStream line, ref bool overlong, int maxLine)
    {
        var bytes = line.ToArray();
        line.SetLength(0);
        if (bytes.Length > 0 && bytes[^1] == '\r') bytes = bytes[..^1];
        var tooLong = overlong || bytes.Length > maxLine;
        overlong = false;
        return tooLong ? null : bytes;
    }
}

/// <summary>The gateway's stderr: its own lines, and each server's stderr lines prefixed with the server's name (§3.1, §11).</summary>
internal sealed class Log(TextWriter stderr)
{
    public void Write(string message)
    {
        lock (this) { stderr.WriteLine("sigill-mcp-gateway: " + message); stderr.Flush(); }
    }

    public void Server(string name, string line)
    {
        lock (this) { stderr.WriteLine($"[{name}] {line}"); stderr.Flush(); }
    }
}
