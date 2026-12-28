// Licensed to Sigill under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;

namespace Sigill.Sdk.McpGateway;

/// <summary>One configured server (§9).</summary>
internal sealed record ServerConfig(string Name, string Command, IReadOnlyList<string> Args, IReadOnlyDictionary<string, string> Env);

/// <summary>The configuration file (§9), validated whole before any server starts.</summary>
internal sealed record GatewayConfig
{
    public required IReadOnlyList<ServerConfig> Servers { get; init; }
    public Uri BaseUrl { get; init; } = new(SigillClient.DefaultBaseUrl);
    public Guid CertificateId { get; init; }
    public string AgentId { get; init; } = "";
    public string AgentVersion { get; init; } = "";
    public string Activity { get; init; } = "mcp-session";
    public byte[] ControlSet { get; init; } = Array.Empty<byte>();
    public AgentConfiguration Configuration { get; init; } = new();
    public AgentTimestampPolicy TimestampPolicy { get; init; } = new();
    public bool Qualified { get; init; }
    public bool Deliver { get; init; } = true;
    public bool DisclosePolicy { get; init; }
    public int CallTimeoutSeconds { get; init; } = 300;

    private static readonly string[] TopMembers =
    {
        "configVersion", "baseUrl", "certificateId", "agent", "activity", "controlSet", "configuration", "timestampPolicy",
        "qualified", "deliver", "disclosePolicy", "callTimeoutSeconds", "servers",
    };

    /// <summary>
    /// Reads and validates <paramref name="path"/>. With <paramref name="pinOnly"/> only <c>configVersion</c> and <c>servers</c>
    /// are read (§10.2). Throws <see cref="ConfigException"/> naming the problem.
    /// </summary>
    public static GatewayConfig Load(string path, bool pinOnly)
    {
        byte[] bytes;
        try { bytes = File.ReadAllBytes(path); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { throw new ConfigException($"cannot read the configuration: {ex.Message}"); }
        var parsed = Json.Parse(bytes);
        if (parsed.Kind != LineKind.Strict || parsed.Root.ValueKind != JsonValueKind.Object)
            throw new ConfigException("the configuration is not a strict JSON object");
        var root = parsed.Root;
        var dir = Path.GetDirectoryName(Path.GetFullPath(path))!;
        if (!pinOnly) Members(root, "the configuration", TopMembers);
        if (Str(root, "configVersion", required: true) != "1") throw new ConfigException("configVersion must be \"1\"");
        var servers = ReadServers(root, dir);
        if (pinOnly) return new GatewayConfig { Servers = servers };

        var baseUrl = Str(root, "baseUrl") ?? SigillClient.DefaultBaseUrl;
        if (!Uri.TryCreate(baseUrl, UriKind.Absolute, out var uri)
            || !(uri.Scheme == "https" || uri.Scheme == "http" && uri.Host is "localhost" or "127.0.0.1" or "[::1]"))
            throw new ConfigException("baseUrl must be an https URL (http only to localhost, 127.0.0.1 or [::1])");
        // Exactly 8-4-4-4-12 hex digits, either case: no braces, no surrounding spaces (which TryParseExact would trim).
        var certificateText = Str(root, "certificateId", required: true)!;
        if (!System.Text.RegularExpressions.Regex.IsMatch(certificateText, @"^[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\z")
            || !Guid.TryParseExact(certificateText, "D", out var certificateId))
            throw new ConfigException("certificateId must be a certificate id (a UUID)");
        var agent = Obj(root, "agent", required: true)!.Value;
        Members(agent, "agent", "id", "version");
        var controlSet = ReadFile(dir, Str(root, "controlSet", required: true)!, "controlSet");
        var problems = AgentPolicy.Validate(controlSet);
        if (problems.Count > 0) throw new ConfigException("controlSet is not a valid policy control set: " + string.Join("; ", problems));
        if (!Json.Has(Json.Parse(controlSet).Root, "schemaVersion", out var sv) || sv.ValueKind != JsonValueKind.String || sv.GetString() != "2")
            throw new ConfigException("controlSet must be a Control Set v2 document (schemaVersion \"2\")");

        var configuration = new AgentConfiguration();
        if (Obj(root, "configuration") is { } c)
        {
            Members(c, "configuration", "instruction-set", "tool-manifest", "execution-policy", "model-config");
            byte[]? Role(string role) => Str(c, role) is { } p ? ReadFile(dir, p, "configuration." + role) : null;
            configuration = new AgentConfiguration
            {
                InstructionSet = Role("instruction-set"), ToolManifest = Role("tool-manifest"),
                ExecutionPolicy = Role("execution-policy"), ModelConfig = Role("model-config"),
            };
        }
        var timestampPolicy = new AgentTimestampPolicy();
        if (Obj(root, "timestampPolicy") is { } t)
        {
            Members(t, "timestampPolicy", "profile", "everyEvents", "everySeconds", "consequential");
            var profile = Str(t, "profile", required: true);
            if (profile is not ("throughput" or "per-event")) throw new ConfigException("timestampPolicy.profile must be throughput or per-event");
            timestampPolicy = new AgentTimestampPolicy
            {
                Profile = profile,
                EveryEvents = Int(t, "everyEvents", 0, int.MaxValue, required: true)!.Value,
                EverySeconds = Int(t, "everySeconds", 0, int.MaxValue, required: true)!.Value,
                Consequential = Bool(t, "consequential", required: true)!.Value,
            };
        }
        return new GatewayConfig
        {
            Servers = servers,
            BaseUrl = uri,
            CertificateId = certificateId,
            AgentId = Str(agent, "id", required: true)!,
            AgentVersion = Str(agent, "version", required: true)!,
            Activity = Str(root, "activity") ?? "mcp-session",
            ControlSet = controlSet,
            Configuration = configuration,
            TimestampPolicy = timestampPolicy,
            Qualified = Bool(root, "qualified") ?? false,
            Deliver = Bool(root, "deliver") ?? true,
            DisclosePolicy = Bool(root, "disclosePolicy") ?? false,
            CallTimeoutSeconds = Int(root, "callTimeoutSeconds", 1, 86400) ?? 300,
        };
    }

    private static IReadOnlyList<ServerConfig> ReadServers(JsonElement root, string dir)
    {
        if (!root.TryGetProperty("servers", out var list) || list.ValueKind != JsonValueKind.Array || list.GetArrayLength() is < 1 or > 32)
            throw new ConfigException("servers must be an array of 1 to 32 servers");
        var servers = new List<ServerConfig>();
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var s in list.EnumerateArray())
        {
            if (s.ValueKind != JsonValueKind.Object) throw new ConfigException("each server must be an object");
            Members(s, "a server", "name", "command", "args", "env");
            var name = Str(s, "name", required: true)!;
            if (!ToolIds.IsServerName(name)) throw new ConfigException("a server name must be 1-64 letters and digits, with single _ or - between them");
            if (!names.Add(name)) throw new ConfigException($"server name {name} is used twice (names are compared ignoring case)");
            var command = Str(s, "command", required: true)!;
            if (command.Length == 0) throw new ConfigException($"server {name}: command is empty");
            // A relative path (it contains a separator) is relative to the configuration's directory; a bare name is looked up in PATH.
            var isPath = command.Contains('/') || OperatingSystem.IsWindows() && command.Contains('\\');
            if (isPath && !Path.IsPathRooted(command)) command = Path.GetFullPath(Path.Combine(dir, command));
            var args = new List<string>();
            if (s.TryGetProperty("args", out var a))
            {
                if (a.ValueKind != JsonValueKind.Array || a.EnumerateArray().Any(x => x.ValueKind != JsonValueKind.String))
                    throw new ConfigException($"server {name}: args must be an array of strings");
                args.AddRange(a.EnumerateArray().Select(x => x.GetString()!));
            }
            var env = new Dictionary<string, string>(StringComparer.Ordinal);
            if (s.TryGetProperty("env", out var e))
            {
                if (e.ValueKind != JsonValueKind.Object || e.EnumerateObject().Any(x => x.Value.ValueKind != JsonValueKind.String))
                    throw new ConfigException($"server {name}: env must be an object of strings");
                foreach (var v in e.EnumerateObject())
                {
                    if (IsApiKeyName(v.Name)) throw new ConfigException($"server {name}: env must not set SIGILL_KEY or SIGILL_API_KEY");
                    env[v.Name] = v.Value.GetString()!;
                }
            }
            servers.Add(new ServerConfig(name, command, args, env));
        }
        return servers;
    }

    /// <summary>The API key's variable, by name ignoring ASCII case (§9, §11).</summary>
    public static bool IsApiKeyName(string name) =>
        name.All(char.IsAscii) && (string.Equals(name, "SIGILL_KEY", StringComparison.OrdinalIgnoreCase)
            || string.Equals(name, "SIGILL_API_KEY", StringComparison.OrdinalIgnoreCase)); // ASCII case only: not U+0131 for I

    private static void Members(JsonElement o, string what, params string[] allowed)
    {
        foreach (var p in o.EnumerateObject())
            if (!allowed.Contains(p.Name, StringComparer.Ordinal)) throw new ConfigException($"{what} has an unknown member {p.Name}");
    }

    private static string? Str(JsonElement o, string name, bool required = false)
    {
        if (!o.TryGetProperty(name, out var v)) return required ? throw new ConfigException($"{name} is required") : null;
        return v.ValueKind == JsonValueKind.String && v.GetString()!.Length > 0 ? v.GetString() : throw new ConfigException($"{name} must be a non-empty string");
    }

    private static bool? Bool(JsonElement o, string name, bool required = false)
    {
        if (!o.TryGetProperty(name, out var v)) return required ? throw new ConfigException($"{name} is required") : null;
        return v.ValueKind is JsonValueKind.True or JsonValueKind.False ? v.GetBoolean() : throw new ConfigException($"{name} must be true or false");
    }

    private static int? Int(JsonElement o, string name, int min, int max, bool required = false)
    {
        if (!o.TryGetProperty(name, out var v)) return required ? throw new ConfigException($"{name} is required") : null;
        // An integer by value (300 and 300.0 alike), within the range.
        return v.ValueKind == JsonValueKind.Number && Json.ValidId(v) is { Value: var n } && n.GetValue<long>() is var i && i >= min && i <= max
            ? (int)i : throw new ConfigException($"{name} must be an integer from {min} to {max}");
    }

    private static JsonElement? Obj(JsonElement o, string name, bool required = false)
    {
        if (!o.TryGetProperty(name, out var v)) return required ? throw new ConfigException($"{name} is required") : null;
        return v.ValueKind == JsonValueKind.Object ? v : throw new ConfigException($"{name} must be an object");
    }

    private static byte[] ReadFile(string dir, string path, string what)
    {
        try { return File.ReadAllBytes(Path.Combine(dir, path)); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { throw new ConfigException($"{what}: cannot read the file: {ex.Message}"); }
    }
}

/// <summary>An invalid configuration (exit status 2).</summary>
internal sealed class ConfigException(string message) : Exception(message);
