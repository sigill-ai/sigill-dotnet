// Licensed to Sigill under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using Sigill.Sdk.Policy;

namespace Sigill.Sdk.McpGateway;

/// <summary><c>sigill-mcp-gateway run|pin --config &lt;path&gt;</c>, <c>sigill-mcp-gateway --version</c> (§10).</summary>
internal static class Program
{
    /// <summary>The gateway's version: the package version, without build metadata.</summary>
    public static string Version { get; } =
        typeof(Program).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0] ?? "0.0.0";

    public static async Task<int> Main(string[] args)
    {
        using var abort = new CancellationTokenSource();
        // §8.2: SIGINT, SIGTERM, SIGHUP; on Windows Ctrl+C (SIGINT), Ctrl+Break (SIGQUIT) and closing the console (SIGHUP).
        var signals = new List<PosixSignal> { PosixSignal.SIGINT, PosixSignal.SIGTERM, PosixSignal.SIGHUP };
        if (OperatingSystem.IsWindows()) signals.Add(PosixSignal.SIGQUIT);
        var registrations = new List<PosixSignalRegistration>();
        foreach (var signal in signals)
        {
            try
            {
                registrations.Add(PosixSignalRegistration.Create(signal, ctx =>
                {
                    ctx.Cancel = true; // the gateway ends the run itself
                    abort.Cancel();
                }));
            }
            catch (PlatformNotSupportedException) { } // not on this platform: its default applies
        }
        try
        {
            var key = Environment.GetEnvironmentVariable("SIGILL_KEY");
            if (!string.IsNullOrEmpty(key) && !key.Contains("sgk_", StringComparison.Ordinal)) // never sent as if it were an API key
            {
                Console.Error.WriteLine("SIGILL_KEY is not a whole key from Sigill");
                return 2;
            }
            return await RunAsync(args, Console.OpenStandardInput(), Console.OpenStandardOutput(), Console.Error,
                string.IsNullOrEmpty(key) ? Environment.GetEnvironmentVariable("SIGILL_API_KEY") : key, sigill: null, engine: null, abort.Token).ConfigureAwait(false);
        }
        finally
        {
            foreach (var r in registrations) r.Dispose();
        }
    }

    /// <summary>The command line, with its streams, API key, Sigill transport and engine passed in; tests run it in-process and observe the run.</summary>
    internal static async Task<int> RunAsync(string[] args, Stream stdin, Stream stdout, TextWriter stderr, string? apiKey,
        HttpMessageHandler? sigill, IPolicyEngine? engine, CancellationToken abort, Action<AgentRun>? onRun = null)
    {
        var log = new Log(stderr);
        if (args is ["--version"])
        {
            await stdout.WriteAsync(Encoding.UTF8.GetBytes(Version + "\n")).ConfigureAwait(false);
            await stdout.FlushAsync().ConfigureAwait(false);
            return 0;
        }
        if (args is not [("run" or "pin") and var command, "--config", var path])
        {
            stderr.WriteLine("usage: sigill-mcp-gateway run --config <path> | pin --config <path> | --version");
            return 2;
        }
        GatewayConfig config;
        try { config = GatewayConfig.Load(path, pinOnly: command == "pin"); }
        catch (ConfigException ex)
        {
            log.Write("invalid configuration: " + ex.Message);
            return 2;
        }
        try
        {
            if (command == "pin") return await Gateway.PinAsync(config, stdout, log, Version).ConfigureAwait(false);
            if (string.IsNullOrEmpty(apiKey))
            {
                log.Write("SIGILL_KEY is not set");
                return 2;
            }
            engine ??= new CedarEngine();
            // The control set must pass strict validation too (§9); an engine that cannot run stops the gateway (status 1).
            IReadOnlyList<string> problems;
            try { problems = AgentPolicy.ValidateStrict(config.ControlSet, engine); }
            catch (Exception ex)
            {
                log.Write($"the policy engine (Sigill.Sdk.Policy) cannot run here ({ex.GetType().Name}: {ex.Message})");
                return 1;
            }
            if (problems.Count > 0)
            {
                log.Write("invalid configuration: controlSet: " + string.Join("; ", problems));
                return 2;
            }
            return await Gateway.RunAsync(config, apiKey, stdin, stdout, log, Version, sigill, engine, abort, onRun).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            log.Write($"stopped ({ex.GetType().Name})");
            return 1;
        }
    }
}
