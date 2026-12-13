// Licensed to Sigill under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using FluentAssertions;
using Xunit;

namespace Sigill.Sdk.Tests;

/// <summary>Agent Local Verification v1 (spec/agent-local-verification-v1.md): the verifier that needs no service.</summary>
[Collection("console")]
public class LocalVerifierTests
{
    private static readonly string Vectors = Path.Combine(SpecRoot.TestVectorsDir, "17-local-verification");
    private static readonly string Real = Path.Combine(SpecRoot.TestVectorsDir, "10-agent-controlled-run", "artifacts");
    private static readonly JsonArray Signatures = (JsonArray)JsonNode.Parse(File.ReadAllText(Path.Combine(Vectors, "signatures.json")))!;
    private static readonly JsonArray Runs = (JsonArray)JsonNode.Parse(File.ReadAllText(Path.Combine(Vectors, "runs.json")))!;

    public static IEnumerable<object[]> SignatureCases() => Signatures.Select(c => new object[] { (string)c!["name"]! });
    public static IEnumerable<object[]> RunCases() => Runs.Select(c => new object[] { (string)c!["name"]! });
    public static IEnumerable<object[]> RealArtifacts() => Directory.GetFiles(Real, "*.json").OrderBy(f => f).Select(f => new object[] { Path.GetFileName(f) });

    private static TrustStore Store(JsonNode trust)
    {
        string? Pem(string key) => trust[key] is { } f ? File.ReadAllText(Path.Combine(Vectors, (string)f!)) : null;
        return TrustStore.FromPem(Pem("signer") ?? "", Pem("tsa"), Pem("qualifiedTsa"));
    }

    private static DateTimeOffset At(JsonNode c) => DateTimeOffset.Parse((string)c["at"]!, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);

    private static JsonObject Shape(BlindObjectsVerdict v) => new()
    {
        ["signatureValid"] = v.SignatureValid,
        ["complete"] = v.Complete,
        ["objects"] = new JsonArray(v.Objects.Select(o => (JsonNode)new JsonArray(o.Uri, o.HashMatch)).ToArray()),
        ["missing"] = new JsonArray(v.Missing.Select(m => (JsonNode)m).ToArray()),
        ["unreferenced"] = new JsonArray(v.Unreferenced.Select(m => (JsonNode)m).ToArray()),
        ["pqc"] = v.Pqc,
        ["certificate"] = v.Certificate is null ? null : new JsonObject
        {
            ["subject"] = v.Certificate.Subject, ["issuer"] = v.Certificate.Issuer, ["notAfter"] = v.Certificate.NotAfter, ["trust"] = v.Certificate.Trust,
        },
        ["timestamp"] = v.Timestamp is null ? null : new JsonObject
        {
            ["genTime"] = v.Timestamp.GenTime, ["tsaName"] = v.Timestamp.TsaName, ["signatureValid"] = v.Timestamp.SignatureValid, ["trust"] = v.Timestamp.Trust,
        },
    };

    [Fact]
    public void Vectors_are_all_present() => (Signatures.Count, Runs.Count).Should().Be((60, 12));

    [Theory]
    [MemberData(nameof(SignatureCases))]
    public async Task Signature_vector(string name)
    {
        var c = Signatures.First(x => (string)x!["name"]! == name)!;
        var digests = c["digests"]!.AsObject().ToDictionary(d => d.Key, d => (string)d.Value!);
        var verdict = await LocalVerifier.Create(Store(c["trust"]!), At(c))((JsonObject)c["signature"]!.DeepClone(), digests, default);

        JsonNode.DeepEquals(Shape(verdict), c["expected"]).Should().BeTrue(
            $"got {Shape(verdict).ToJsonString()} want {c["expected"]!.ToJsonString()} ({verdict.Error})");
        (verdict.Error is null).Should().Be(verdict.SignatureValid, "an invalid signature always says why");
    }

    [Theory]
    [MemberData(nameof(RunCases))]
    public async Task Run_vector(string name)
    {
        var c = Runs.First(x => (string)x!["name"]! == name)!;
        var result = await AgentRunVerifier.VerifyAsync(AgentRunBundle.Parse(c["bundle"]!.DeepClone()), LocalVerifier.Create(Store(c["trust"]!), At(c)));
        var expected = c["expected"]!;

        result.Verdict.Should().Be((string)expected["verdict"]!, string.Join(" | ", result.Findings));
        foreach (var check in expected["checks"]!.AsObject()) result.Checks[check.Key].Should().Be((string)check.Value!, check.Key);
        foreach (var f in expected["findingsContain"]!.AsArray()) result.Findings.Should().Contain(x => x.Contains((string)f!));
        if (result.Verdict != "run_invalid") result.Findings.Should().BeEmpty();
        foreach (var w in expected["warningsContain"]?.AsArray() ?? new JsonArray()) result.Warnings.Should().Contain(x => x.Contains((string)w!));
    }

    // ── Seals the Sigill service issued (vector 10), with tokens from three public TSAs ──

    /// <summary>
    /// An artifact of vector 10, its digests, and a trust store made of the certificates the evidence itself carries.
    /// That store proves nothing about who signed; these tests are about the cryptography.
    /// </summary>
    private static (JsonObject Signature, Dictionary<string, string> Digests, TrustStore Trust) RealArtifact(string file)
    {
        var artifact = JsonNode.Parse(File.ReadAllText(Path.Combine(Real, file)))!;
        var entry = (JsonObject)artifact["signature"]!["signatures"]![0]!;
        var header = JsonNode.Parse(AgentProfiles.Base64UrlDecode((string)entry["protected"]!))!;
        var pars = header["sigD"]!["pars"]!.AsArray();
        var hashV = header["sigD"]!["hashV"]!.AsArray();
        var digests = new Dictionary<string, string>();
        for (var i = 0; i < pars.Count; i++)
            digests[(string)pars[i]!] = Convert.ToHexString(AgentProfiles.Base64UrlDecode((string)hashV[i]!)).ToLowerInvariant();
        digests[(string)pars[0]!] = Convert.ToHexString(SHA256.HashData(AgentProfiles.Canonical(artifact["envelope"]!))).ToLowerInvariant();

        var tsa = new List<X509Certificate2>();
        foreach (var component in entry["header"]?["etsiU"]?.AsArray() ?? new JsonArray())
        {
            if (JsonNode.Parse(AgentProfiles.Base64UrlDecode((string)component!))!["sigTst"] is not { } tst) continue;
            var cms = new SignedCms();
            cms.Decode(Convert.FromBase64String((string)tst["tstTokens"]![0]!["val"]!));
            tsa.AddRange(cms.Certificates);
        }
        var x5c = header["x5c"]!.AsArray();
        var anchor = X509CertificateLoader.LoadCertificate(Convert.FromBase64String((string)x5c[^1]!));
        return ((JsonObject)artifact["signature"]!, digests, new TrustStore(new[] { anchor }, tsa));
    }

    private static readonly DateTimeOffset Dec13 = new(2026, 12, 13, 0, 0, 0, TimeSpan.Zero);

    [Theory]
    [MemberData(nameof(RealArtifacts))]
    public async Task Seal_issued_by_the_service_verifies_locally(string file)
    {
        var (signature, digests, trust) = RealArtifact(file);
        var v = await LocalVerifier.Create(trust, Dec13)(signature, digests, default);

        (v.SignatureValid && v.Complete).Should().BeTrue(v.Error);
        v.Certificate!.Trust.Should().Be("trusted_chain");
        v.Timestamp.Should().NotBeNull();
        (v.Timestamp!.SignatureValid, v.Timestamp.Trust).Should().Be((true, "trusted_chain"));
    }

    [Fact]
    public async Task Seal_issued_by_the_service_fails_when_anything_changes()
    {
        var (signature, digests, trust) = RealArtifact(RealArtifacts().First()[0].ToString()!);
        var verify = LocalVerifier.Create(trust, Dec13);

        var wrong = new Dictionary<string, string>(digests) { [digests.Keys.First()] = new string('0', 64) };
        (await verify(signature, wrong, default)).Complete.Should().BeFalse();

        var entry = (JsonObject)signature["signatures"]![0]!;
        var value = (string)entry["signature"]!;
        entry["signature"] = (value[0] == 'A' ? "B" : "A") + value[1..];
        var changed = await verify(signature, digests, default);
        changed.SignatureValid.Should().BeFalse();
        changed.Timestamp!.SignatureValid.Should().BeFalse("the token stamped the original signature value");
    }

    [Fact]
    public async Task Nothing_is_trusted_that_the_caller_did_not_list()
    {
        var (signature, digests, _) = RealArtifact(RealArtifacts().First()[0].ToString()!);
        var v = await LocalVerifier.Create(new TrustStore(Array.Empty<X509Certificate2>()), Dec13)(signature, digests, default);

        v.SignatureValid.Should().BeTrue();
        v.Certificate!.Trust.Should().NotBe("trusted_chain");
        v.Timestamp!.Trust.Should().Be("untrusted");
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("{\"signatures\":\"x\"}")]
    [InlineData("{\"signatures\":[{\"protected\":\"!!\",\"signature\":5}]}")]
    [InlineData("{\"protected\":1}")]
    public async Task Malformed_input_is_a_verdict_not_an_exception(string junk)
    {
        var v = await LocalVerifier.Create(new TrustStore(Array.Empty<X509Certificate2>()))((JsonObject)JsonNode.Parse(junk)!, new Dictionary<string, string>(), default);
        (v.SignatureValid, v.Complete).Should().Be((false, false));
        v.Error.Should().NotBeNullOrEmpty();
    }

    // ── sigill-verify-run ───────────────────────────────────────────────────

    private static async Task<(int Exit, string Out, string Err)> Cli(JsonNode run, JsonNode? bundle, params string[] extra)
    {
        var dir = Directory.CreateTempSubdirectory("sigill-verify-run").FullName;
        var path = Path.Combine(dir, "run.json");
        File.WriteAllText(path, (bundle ?? run["bundle"]!).ToJsonString());
        var args = new List<string>
        {
            path, "--trust", Path.Combine(Vectors, (string)run["trust"]!["signer"]!), "--tsa-trust", Path.Combine(Vectors, (string)run["trust"]!["tsa"]!),
            "--at", (string)run["at"]!,
        };
        args.AddRange(extra);
        return await Run(args.ToArray());
    }

    private static async Task<(int, string, string)> Run(string[] args)
    {
        var (o, e) = (Console.Out, Console.Error);
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        Console.SetOut(stdout);
        Console.SetError(stderr);
        try { return (await Sigill.Sdk.VerifyRun.Program.Main(args), stdout.ToString(), stderr.ToString()); }
        finally
        {
            Console.SetOut(o);
            Console.SetError(e);
        }
    }

    private static JsonNode RunNamed(string name) => Runs.First(x => (string)x!["name"]! == name)!;

    [Theory]
    [MemberData(nameof(RunCases))]
    public async Task Cli_exit_code_of_run_vector(string name)
    {
        var c = RunNamed(name);
        var path = Path.Combine(Directory.CreateTempSubdirectory("sigill-verify-run").FullName, "run.json");
        File.WriteAllText(path, c["bundle"]!.ToJsonString());
        var args = new List<string> { path, "--at", (string)c["at"]!, "--json" };
        args.AddRange((c["cliArgs"]?.AsArray() ?? new JsonArray()).Select(a => (string)a!));
        foreach (var (flag, key) in new[] { ("--trust", "signer"), ("--tsa-trust", "tsa"), ("--qualified-tsa-trust", "qualifiedTsa") })
            if (c["trust"]![key] is { } f) args.AddRange(new[] { flag, Path.Combine(Vectors, (string)f!) });

        var (exit, output, _) = await Run(args.ToArray());
        exit.Should().Be((int)c["cliExit"]!);
        var report = JsonNode.Parse(output)!;
        ((string)report["result"]!).Should().Be(exit == 0 ? "ok" : "failed");
        ((string)report["verdict"]!, (string)report["revocation"]!).Should().Be(((string)c["expected"]!["verdict"]!, "not_checked"));
    }

    [Fact]
    public async Task Cli_does_not_pass_a_run_anyone_could_have_made()
    {
        // Consistent, finalized, and sealed by nobody the caller listed: exit 1, and the report says why.
        var (exit, output, _) = await Cli(RunNamed("04-run-anyone-could-have-made"), null);
        exit.Should().Be(1);
        output.Should().StartWith("Result:  FAILED").And.Contain("Verdict: run_finalized")
            .And.Contain("does not chain to a certificate in --trust").And.Contain("neither --tsa-trust nor");
    }

    [Fact]
    public async Task Cli_fails_a_changed_run()
    {
        var (exit, output, _) = await Cli(RunNamed("02-run-one-character-changed"), null);
        exit.Should().Be(1);
        output.Should().StartWith("Result:  FAILED").And.Contain("Verdict: run_invalid");
    }

    [Fact]
    public void Cli_prints_certificate_text_as_text() =>
        Sigill.Sdk.VerifyRun.Program.Plain("CN=Seal\r\u001b[8m\u202e").Should().Be("CN=Seal\\u000d\\u001b[8m\\u202e");

    [Fact]
    public async Task Cli_needs_a_certificate_in_trust_and_an_instant()
    {
        var run = RunNamed("01-run-verifies-offline");
        var dir = Directory.CreateTempSubdirectory("trust").FullName;
        var bundle = Path.Combine(dir, "run.json");
        File.WriteAllText(bundle, run["bundle"]!.ToJsonString());
        File.WriteAllText(Path.Combine(dir, "empty.pem"), "");
        File.WriteAllText(Path.Combine(dir, "readme.md"), "# not a certificate");
        (await Run(new[] { bundle, "--trust", Path.Combine(dir, "empty.pem") })).Item1.Should().Be(2);
        (await Run(new[] { bundle, "--trust", Path.Combine(dir, "readme.md") })).Item1.Should().Be(2);
        var trust = Path.Combine(Vectors, "trust", "signer-anchors.pem");
        (await Run(new[] { bundle, "--trust", trust, "--payload", "=x" })).Item1.Should().Be(2);
        var tsa = Path.Combine(Vectors, "trust", "tsa-anchors.pem");
        // An option given as "" is given: never read as "omitted", never an unhandled error.
        (await Run(new[] { bundle, "--trust", "", "--tsa-trust", tsa })).Item1.Should().Be(2);
        (await Run(new[] { bundle, "--trust", trust, "--tsa-trust", "" })).Item1.Should().Be(2);
        (await Run(new[] { bundle, "--trust", trust, "--tsa-trust", tsa, "--qualified-tsa-trust", "" })).Item1.Should().Be(2);
        (await Run(new[] { bundle, "--trust", trust, "--tsa-trust", tsa, "--at", "" })).Item1.Should().Be(2);
        // An option that is given must hold a certificate; a time must be RFC 3339 with Z or an offset (§8).
        (await Run(new[] { bundle, "--trust", trust, "--tsa-trust", tsa, "--qualified-tsa-trust", Path.Combine(dir, "empty.pem") })).Item1.Should().Be(2);
        foreach (var at in new[] { "2026-12-13T12:00:00", "2026-12-13T12:00:00+0000", "December 13, 2026 12:00:00Z", "2026-12-13Z",
                     "2026-12-13T12:00:00z", "2026-12-13T12:00:00Z\n", "2026-12-13T12:00:00+00:60", "2026-12-13T12:00:00+15:00",
                     "2026-12-13T12:00:00-14:01", "2026-12-13T24:00:00Z", "0001-01-01T00:00:00+14:00", "2026-12-13T12:60:00Z",
                     "2026-02-30T12:00:00Z" })
            (await Run(new[] { bundle, "--trust", trust, "--tsa-trust", tsa, "--at", at })).Item1.Should().Be(2, at);
        (await Run(new[] { bundle, "--trust", trust, "--tsa-trust", tsa, "--at", "2026-12-13T13:00:00.5+01:00" })).Item1.Should().Be(0);
    }

    [Fact]
    public async Task Cli_error_text_is_escaped()
    {
        var bad = Path.Combine(Directory.CreateTempSubdirectory("bad").FullName, "bad.json");
        File.WriteAllText(bad, new JsonObject { ["format"] = "x\u001b[2J\u202e\nResult:  OK" }.ToJsonString());
        var (exit, _, err) = await Run(new[] { bad, "--trust", Path.Combine(Vectors, "trust", "signer-anchors.pem") });
        exit.Should().Be(2);
        err.Should().NotContain("\u001b").And.NotContain("\u202e");
        err.TrimEnd('\n').Should().NotContain("\n");
    }

    [Fact]
    public async Task Cli_checks_a_supplied_file_by_its_digest()
    {
        // The auditor holds the voucher, not its URI: the file is matched by digest, and one changed character fails.
        var first = RunNamed("01-run-verifies-offline");
        var digestsOnly = first["bundle"]!.DeepClone().AsObject();
        digestsOnly.Remove("payloads");
        var voucher = Path.Combine(Directory.CreateTempSubdirectory("voucher").FullName, "voucher.json");

        File.WriteAllBytes(voucher, Encoding.UTF8.GetBytes("{\"voucher\":4471,\"amount\":\"1250.00\"}"));
        (await Cli(first, digestsOnly, "--payload", voucher)).Exit.Should().Be(0);

        File.WriteAllBytes(voucher, Encoding.UTF8.GetBytes("{\"voucher\":4471,\"amount\":\"1250.01\"}"));
        var (exit, output, _) = await Cli(first, digestsOnly, "--payload", voucher);
        exit.Should().Be(1);
        output.Should().Contain("matches no object the run signed");
    }

    [Fact]
    public async Task Cli_unreadable_input_is_exit_2()
    {
        var trust = Path.Combine(Vectors, "trust", "signer-anchors.pem");
        var dir = Directory.CreateTempSubdirectory("bad").FullName;
        (await Run(new[] { Path.Combine(dir, "missing.json"), "--trust", trust })).Item1.Should().Be(2);
        File.WriteAllText(Path.Combine(dir, "bad.json"), "{");
        var (exit, _, err) = await Run(new[] { Path.Combine(dir, "bad.json"), "--trust", trust });
        exit.Should().Be(2);
        err.Should().Contain("sigill-verify-run:");
    }
}
