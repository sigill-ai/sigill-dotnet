// Licensed to Sigill under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Sigill.Sdk.VerifyRun;

/// <summary>
/// <c>sigill-verify-run</c>: verify an agent run bundle on this machine (<c>spec/agent-local-verification-v1.md</c> §8).
/// No network access, no API key. Exit: 0 finalized, intact and from signers and timestamp authorities the caller
/// trusts · 1 invalid, not trusted, or a supplied file matches nothing · 2 unreadable input or usage · 3 valid and
/// trusted so far, but the run was never closed.
/// </summary>
internal static class Program
{
    private const string Name = "sigill-verify-run";
    private const string NoSignerTrust =
        "A signing certificate does not chain to a certificate in --trust (and is not a valid pinned one): the run does not establish who produced it.";
    private const string BadEvaluation =
        "A Control Evaluation in the bundle does not verify, so its signer is not established: remove it or supply an intact one.";
    private static readonly System.Text.RegularExpressions.Regex At =
        new(@"^\d{4}-\d{2}-\d{2}T([01]\d|2[0-3]):[0-5]\d:[0-5]\d(\.\d{1,6})?(Z|[+-]\d{2}:\d{2})\z", System.Text.RegularExpressions.RegexOptions.CultureInvariant);
    private const string NoTsaTrust =
        "A timestamp is from an authority in neither --tsa-trust nor --qualified-tsa-trust: it does not establish when the run was sealed.";

    /// <summary>
    /// Text from certificates and bundles is printed, never interpreted: control and format characters (line breaks,
    /// escape sequences, direction overrides) are shown as escapes.
    /// </summary>
    internal static string Plain(string text)
    {
        var sb = new System.Text.StringBuilder();
        foreach (var rune in text.EnumerateRunes())
        {
            var printable = rune.Value == ' ' || System.Text.Rune.GetUnicodeCategory(rune) is not (UnicodeCategory.Control
                or UnicodeCategory.Format or UnicodeCategory.Surrogate or UnicodeCategory.PrivateUse or UnicodeCategory.OtherNotAssigned
                or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator or UnicodeCategory.SpaceSeparator);
            sb.Append(printable ? rune.ToString() : "\\u" + rune.Value.ToString("x4", CultureInfo.InvariantCulture));
        }
        return sb.ToString();
    }

    private const string Usage =
        "usage: sigill-verify-run <bundle.json> --trust <pem> [--tsa-trust <pem>] [--qualified-tsa-trust <pem>]\n" +
        "                         [--payload [<uri>=]<file>]... [--expected-signer <x5t#S256>]... [--at <time>] [--json]";

    public static async Task<int> Main(string[] args)
    {
        string? bundlePath = null, trustPath = null, tsaPath = null, qualifiedPath = null, atText = null;
        var payloadSpecs = new List<string>();
        var signers = new List<string>();
        var json = false;
        for (var i = 0; i < args.Length; i++)
        {
            string Value() => ++i < args.Length ? args[i] : throw new ArgumentException($"{args[i - 1]} needs a value");
            try
            {
                switch (args[i])
                {
                    case "--trust": trustPath = Value(); break;
                    case "--tsa-trust": tsaPath = Value(); break;
                    case "--qualified-tsa-trust": qualifiedPath = Value(); break;
                    case "--payload": payloadSpecs.Add(Value()); break;
                    case "--expected-signer": signers.Add(Value()); break;
                    case "--at": atText = Value(); break;
                    case "--json": json = true; break;
                    case "-h" or "--help": Console.Out.WriteLine(Usage); return 0;
                    default:
                        if (args[i].StartsWith('-') || bundlePath is not null) throw new ArgumentException($"unexpected argument {args[i]}");
                        bundlePath = args[i];
                        break;
                }
            }
            catch (ArgumentException ex) { return Fail(ex.Message, usage: true); }
        }
        if (bundlePath is null || trustPath is null) return Fail("a bundle and --trust are required", usage: true);

        AgentRunBundle bundle;
        TrustStore trust;
        DateTimeOffset at;
        var payloads = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        var unmatched = new List<string>();
        try
        {
            string? Pem(string? path) => path is null ? null : File.ReadAllText(path);
            trust = TrustStore.FromPem(Pem(trustPath)!, Pem(tsaPath), Pem(qualifiedPath));
            foreach (var (path, anchors) in new[] { (trustPath, trust.SignerAnchors), (tsaPath, trust.TsaAnchors), (qualifiedPath, trust.QualifiedTsaAnchors) })
                if (path is not null && (anchors?.Count ?? 0) == 0) throw new FormatException($"{path} holds no certificate");
            // An RFC 3339 time with Z or an offset (§8): an instant, never a reading of this machine's clock zone.
            if (atText is not null && !At.IsMatch(atText))
                throw new FormatException("--at needs an RFC 3339 time with Z or an offset, e.g. 2026-12-13T12:00:00Z");
            if (atText is not null && int.Parse(atText.AsSpan(0, 4), CultureInfo.InvariantCulture) is < 1970 or > 9998)
                throw new FormatException("--at: the year must be between 1970 and 9998");
            if (atText is not null && !atText.EndsWith('Z'))
            {
                int hours = int.Parse(atText.AsSpan(atText.Length - 5, 2), CultureInfo.InvariantCulture), minutes = int.Parse(atText.AsSpan(atText.Length - 2, 2), CultureInfo.InvariantCulture);
                if (minutes > 59 || hours * 60 + minutes > 14 * 60) throw new FormatException("--at: the offset must be between -14:00 and +14:00");
            }
            at = atText is null ? DateTimeOffset.UtcNow
                : DateTimeOffset.Parse(atText, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);
            bundle = AgentRunBundle.Parse(File.ReadAllText(bundlePath));
            // A pin lists the certificate itself (§8): it is then trusted like any anchor, within its validity.
            if (signers.Count > 0) trust = trust with { SignerAnchors = trust.SignerAnchors.Concat(Pinned(bundle, signers)).ToList() };
            foreach (var p in bundle.Payloads) payloads[p.Key] = p.Value;
            var byDigest = SignedDigests(bundle);
            foreach (var spec in payloadSpecs)
            {
                var eq = spec.IndexOf('=');
                if (eq > 0 && !File.Exists(spec))
                {
                    payloads[spec[..eq]] = File.ReadAllBytes(spec[(eq + 1)..]);
                    continue;
                }
                var data = File.ReadAllBytes(spec);
                if (!byDigest.TryGetValue(Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant(), out var uris)) unmatched.Add(spec);
                else foreach (var u in uris) payloads[u] = data;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FormatException or CryptographicException
                                       or AgentRunBundleFormatException or JsonException or ArgumentException or NotSupportedException)
        {
            return Fail(ex.Message);
        }

        var verdicts = new List<BlindObjectsVerdict>();
        var evaluations = new List<BlindObjectsVerdict>();
        var evaluationIds = bundle.Evaluations.Select(e => AgentProfiles.SignatureSha256(e.Signature)).ToHashSet();
        var local = LocalVerifier.Create(trust, at);
        BlindObjectsVerifier recording = async (signature, digests, ct) =>
        {
            var v = await local(signature, digests, ct);
            lock (verdicts) (evaluationIds.Contains(AgentProfiles.SignatureSha256(signature)) ? evaluations : verdicts).Add(v);
            return v;
        };
        var result = await AgentRunVerifier.VerifyAsync(bundle.WithPayloads(payloads), recording, signers.Count > 0 ? signers : null);
        // Exit 0 is a statement about trust as well as integrity (§8): a run anyone could have made must not pass.
        var untrusted = new List<string>();
        var stamped = verdicts.Where(v => v.Timestamp is { SignatureValid: true, Trust: "trusted_chain" or "qualified" }).ToList();
        // In a finalized run the run's signer is judged where a trusted clock saw it sign. The Control Artifact and the
        // events without a timestamp of their own are sealed by the same certificate (common rules §3) and bound by the
        // chain between the Control Artifact's timestamp and run_end's, so a run stays verifiable after its certificate
        // has expired. An evaluation may have a signer of its own and is outside that chain: each is judged.
        var judged = (result.Verdict == "run_finalized" && stamped.Count > 0 ? stamped : verdicts).Concat(evaluations);
        if (judged.Any(v => v.Certificate?.Trust != "trusted_chain")) untrusted.Add(NoSignerTrust);
        if (verdicts.Concat(evaluations).Any(v => v.Timestamp is { SignatureValid: true, Trust: not ("trusted_chain" or "qualified") })) untrusted.Add(NoTsaTrust);
        // Every evaluation is accounted for: one the run verifier refuses before its signature is looked at never reaches
        // the signature verifier, and must not pass for want of a verdict.
        if (evaluations.Count != bundle.Evaluations.Count || result.Evaluations.Any(e => !e.Valid)) untrusted.Add(BadEvaluation);
        var failed = result.Verdict == "run_invalid" || unmatched.Count > 0 || untrusted.Count > 0;
        var outcome = failed ? "failed" : result.Verdict == "run_open" ? "open" : "ok";
        var report = new JsonObject
        {
            ["result"] = outcome,
            ["verdict"] = result.Verdict,
            ["checks"] = new JsonObject(result.Checks.Select(c => KeyValuePair.Create(c.Key, (JsonNode?)c.Value))),
            ["binding"] = result.Binding,
            ["findings"] = Array(result.Findings),
            ["warnings"] = Array(result.Warnings),
            ["notes"] = Array(result.Notes),
            ["agentId"] = result.AgentId,
            ["agentVersion"] = result.AgentVersion,
            ["correlationId"] = result.CorrelationId,
            ["disposition"] = result.Disposition,
            ["signer"] = result.Signer,
            ["organisationMark"] = result.OrganisationMark,
            ["fingerprint"] = result.Fingerprint,
            ["certificates"] = new JsonArray(result.Certificates.Select(c => (JsonNode)new JsonObject
            {
                ["subject"] = c.Subject, ["issuer"] = c.Issuer, ["notAfter"] = c.NotAfter, ["trust"] = c.Trust,
            }).ToArray()),
            ["events"] = result.Artifacts.Count,
            ["missingSeqs"] = new JsonArray(result.MissingSeqs.Select(s => (JsonNode)s).ToArray()),
            ["payloadsMatchingNothing"] = Array(unmatched),
            ["trustFindings"] = Array(untrusted),
            ["revocation"] = "not_checked",
            ["scope"] = result.Scope,
        };
        Console.Out.WriteLine(json ? report.ToJsonString(new JsonSerializerOptions { WriteIndented = true }) : Text(result, unmatched, untrusted, outcome));
        return outcome switch { "ok" => 0, "open" => 3, _ => 1 };
    }

    private static JsonArray Array(IEnumerable<string> values) => new(values.Select(v => (JsonNode)v).ToArray());

    /// <summary>An input or usage error. The message may quote the input, so it is printed as text, on one line.</summary>
    private static int Fail(string message, bool usage = false)
    {
        Console.Error.WriteLine(Plain($"{Name}: {message}"));
        if (usage) Console.Error.WriteLine(Usage);
        return 2;
    }

    /// <summary>The certificates of the bundle that <c>--expected-signer</c> names.</summary>
    private static List<System.Security.Cryptography.X509Certificates.X509Certificate2> Pinned(AgentRunBundle bundle, List<string> pins)
    {
        var found = new Dictionary<string, System.Security.Cryptography.X509Certificates.X509Certificate2>();
        foreach (var e in Entries(bundle))
            {
                if (LocalVerifier.SignerCertificate(e) is not { } der) continue;
                var thumb = Convert.ToBase64String(SHA256.HashData(der)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
                if (!pins.Any(p => p.Split('.')[0] == thumb) || found.ContainsKey(thumb)) continue;
                try { found[thumb] = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadCertificate(der); }
                catch (CryptographicException) { /* not a certificate: nothing to pin */ }
            }
        return found.Values.ToList();
    }

    /// <summary>Every signature entry of the bundle, in General or Flattened serialization (common rules §2).</summary>
    private static IEnumerable<JsonObject> Entries(AgentRunBundle bundle)
    {
        IEnumerable<AgentRunArtifact?> all = new[] { bundle.ControlArtifact }.Concat(bundle.Artifacts).Concat(bundle.Evaluations);
        foreach (var a in all)
        {
            if (a is null) continue;
            if (a.Signature["signatures"] is JsonArray entries)
                foreach (var e in entries.OfType<JsonObject>()) yield return e;
            else if (a.Signature.ContainsKey("protected")) yield return a.Signature;
        }
    }

    /// <summary>SHA-256 hex → the URIs the bundle's signatures sign with it.</summary>
    private static Dictionary<string, List<string>> SignedDigests(AgentRunBundle bundle)
    {
        var result = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        {
            foreach (var e in Entries(bundle))
            {
                if (LocalVerifier.Header(e)?["sigD"] is not JsonObject { } sd || sd["pars"] is not JsonArray pars || sd["hashV"] is not JsonArray hashV) continue;
                for (var i = 0; i < Math.Min(pars.Count, hashV.Count); i++)
                {
                    if (pars[i] is not JsonValue pv || !pv.TryGetValue<string>(out var uri) || LocalVerifier.Hex(hashV[i]) is not { } hex) continue;
                    if (!result.TryGetValue(hex, out var uris)) result[hex] = uris = new List<string>();
                    if (!uris.Contains(uri)) uris.Add(uri);
                }
            }
        }
        return result;
    }

    private static string Text(AgentRunVerificationResult r, List<string> unmatched, List<string> untrusted, string outcome)
    {
        var lines = new List<string>
        {
            "Result:  " + outcome switch { "ok" => "OK", "open" => "OPEN (the run was never closed)", _ => "FAILED" },
            $"Verdict: {r.Verdict}",
            "Checks:  " + string.Join(", ", r.Checks.Select(c => $"{c.Key} {c.Value}")),
            $"Run:     {r.CorrelationId} · agent {r.AgentId} {r.AgentVersion} · {r.Artifacts.Count} events · ended {r.Disposition ?? "not at all"}",
        };
        lines.AddRange(r.Certificates.Select(c => $"Signer:  {c.Subject} (issued by {c.Issuer}; trust: {c.Trust})"));
        lines.AddRange(r.Findings.Select(f => $"FINDING: {f}"));
        lines.AddRange(unmatched.Select(p => $"FINDING: the supplied file {p} matches no object the run signed."));
        lines.AddRange(untrusted.Select(f => $"FINDING: {f}"));
        lines.AddRange(r.Warnings.Select(w => $"Warning: {w}"));
        lines.Add("Revocation was not checked: no OCSP or CRL is fetched or read.");
        lines.Add("");
        lines.Add(r.Scope);
        return string.Join("\n", lines.Select(Plain));
    }
}
