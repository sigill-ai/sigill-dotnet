// Licensed to Sigill under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

#if NET8_0_OR_GREATER
using System.Formats.Asn1;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Sigill.Sdk;

/// <summary>
/// The certificates the caller trusts (<c>spec/agent-local-verification-v1.md</c> §2). Nothing is trusted that is
/// not listed here: a certificate inside a signature or a token proves nothing by itself.
/// <see cref="QualifiedTsaAnchors"/> is the caller's statement that those certificates come from the EU trusted
/// lists; the SDK does not read the lists.
/// </summary>
public sealed record TrustStore(
    IReadOnlyList<X509Certificate2> SignerAnchors,
    IReadOnlyList<X509Certificate2>? TsaAnchors = null,
    IReadOnlyList<X509Certificate2>? QualifiedTsaAnchors = null)
{
    /// <summary>Each argument is the text of a PEM file with one or more certificates.</summary>
    /// <exception cref="CryptographicException">An argument that is not empty holds no certificate.</exception>
    public static TrustStore FromPem(string signerPem, string? tsaPem = null, string? qualifiedTsaPem = null)
    {
        static IReadOnlyList<X509Certificate2> Load(string? pem)
        {
            var c = new X509Certificate2Collection();
            if (string.IsNullOrWhiteSpace(pem)) return c.ToList();
            c.ImportFromPem(pem);
            if (c.Count == 0) throw new CryptographicException("The PEM text holds no certificate.");
            return c.ToList();
        }
        return new TrustStore(Load(signerPem), Load(tsaPem), Load(qualifiedTsaPem));
    }
}

/// <summary>
/// A <see cref="BlindObjectsVerifier"/> that runs in this process, with no network access and no Sigill service
/// (<c>spec/agent-local-verification-v1.md</c>). It checks what <see cref="AgentRunVerifier.Remote"/> asks the
/// service to check: the JWS signature against <c>x5c[0]</c>, the signed digests, the signer's chain to the
/// caller's trust anchors, and the RFC 3161 signature timestamp. Available on .NET 8 and later.
/// </summary>
public static class LocalVerifier
{
    private const string ByUriHash = "http://uri.etsi.org/19182/ObjectIdByURIHash";
    private const string TimeStamping = "1.3.6.1.5.5.7.3.8";
    private const string TstInfo = "1.2.840.113549.1.9.16.1.4";
    private const string Sha256Oid = "2.16.840.1.101.3.4.2.1", Sha384Oid = "2.16.840.1.101.3.4.2.2", Sha512Oid = "2.16.840.1.101.3.4.2.3";
    private const string ContentTypeAttr = "1.2.840.113549.1.9.3", MessageDigestAttr = "1.2.840.113549.1.9.4";
    private const string EssV1Attr = "1.2.840.113549.1.9.16.2.12", EssV2Attr = "1.2.840.113549.1.9.16.2.47";
    private const int MaxPath = 8;
    private const int MinRsaBits = 2048; // RFC 7518 §3.3, §3.5; applied to every RSA key this verifier relies on
    private const string NoCandidate = "Object-level verification needs a classical signature with sigD ObjectIdByURIHash.";
    private static readonly char[] Space = { ' ', '\t', '\r', '\n' };
    // P-256, P-384, P-521: the curves of RFC 7518 §3.4.
    private static readonly HashSet<string> Curves = new() { "1.2.840.10045.3.1.7", "1.3.132.0.34", "1.3.132.0.35" };
    // Extensions whose constraints this path check does not enforce — nameConstraints, policyMappings,
    // policyConstraints, inhibitAnyPolicy, critical or not: a certificate carrying one is never trusted.
    private static readonly HashSet<string> Unenforced = new() { "2.5.29.30", "2.5.29.33", "2.5.29.36", "2.5.29.54" };
    // Critical extensions it processes. certificatePolicies (2.5.29.32) needs no processing here: with the three
    // policy extensions above refused, RFC 5280 §6.1 cannot fail on a policy.
    private static readonly HashSet<string> KnownCritical = new() { "2.5.29.19", "2.5.29.15", "2.5.29.37", "2.5.29.17", "2.5.29.32" };
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private static readonly UnicodeEncoding StrictUtf16Be = new(bigEndian: true, byteOrderMark: false, throwOnInvalidBytes: true);

    /// <summary>
    /// A verifier that needs no service. <paramref name="at"/> is the time a signer's chain is judged at (default:
    /// now), unless its signature carries a valid timestamp from an authority in the trust store: then it is that
    /// timestamp's time. Revocation is not checked: no OCSP or CRL is fetched or read. A hybrid (ML-DSA) seal
    /// reports <c>pqc: not_checked</c> and is therefore never complete.
    /// </summary>
    public static BlindObjectsVerifier Create(TrustStore trust, DateTimeOffset? at = null)
    {
        if (trust is null) throw new ArgumentNullException(nameof(trust));
        return (signature, digests, _) =>
        {
            try { return Task.FromResult(Verify(signature, digests, trust, at ?? DateTimeOffset.UtcNow)); }
            catch (Exception ex) // malformed evidence is a verdict, never a crash
            {
                return Task.FromResult(Failure($"The signature could not be evaluated: {ex.Message}"));
            }
        };
    }

    private static BlindObjectsVerdict Failure(string error) =>
        new() { SignatureValid = false, Complete = false, Objects = Array.Empty<(string, bool)>(), Error = error };

    // ── The JWS ─────────────────────────────────────────────────────────────

    /// <summary>Strict UTF-8, no repeated member names, no NaN/Infinity, at most 64 levels: what both SDKs read alike.</summary>
    private static JsonNode? StrictJson(byte[] data)
    {
        var text = StrictUtf8.GetString(data);
        using var doc = JsonDocument.Parse(text); // MaxDepth 64 by default; NaN and Infinity are not JSON
        return AgentProfiles.FindDuplicateName(doc.RootElement) is null ? JsonNode.Parse(text) : throw new JsonException("repeated member name");
    }

    internal static JsonObject? Header(JsonObject entry)
    {
        try
        {
            return AgentProfiles.TryString(entry["protected"], out var prot)
                   && StrictJson(AgentProfiles.Base64UrlDecode(prot)) is JsonObject parsed && AgentProfiles.IsIJson(parsed) ? parsed : null;
        }
        catch (Exception ex) when (ex is FormatException or JsonException or ArgumentException) { return null; }
    }

    private static JsonObject? SigD(JsonObject? header) =>
        header?["sigD"] is JsonObject sd && AgentProfiles.Str(sd["mId"]) == ByUriHash
        && sd["pars"] is JsonArray pars && sd["hashV"] is JsonArray hashV && pars.Count > 0 && hashV.Count == pars.Count ? sd : null;

    /// <summary>The signer's certificate of an entry as DER (<c>x5c[0]</c>), or null.</summary>
    internal static byte[]? SignerCertificate(JsonObject entry) => Header(entry) is { } header ? X5c(header)?[0] : null;

    internal static string? Hex(JsonNode? b64u)
    {
        try { return AgentProfiles.Str(b64u) is { } s ? Convert.ToHexString(AgentProfiles.Base64UrlDecode(s)).ToLowerInvariant() : null; }
        catch (FormatException) { return null; }
    }

    private static bool IsBool(JsonNode? n, out bool value)
    {
        value = false;
        return n is JsonValue v && v.GetValueKind() is JsonValueKind.True or JsonValueKind.False && v.TryGetValue(out value);
    }

    /// <summary>RFC 7515 §4.1.11, RFC 7797 §6, TS 119 182-1 §5.1.9.</summary>
    private static bool CritOk(JsonObject header)
    {
        var names = new List<string>();
        if (header["crit"] is { } crit)
        {
            if (crit is not JsonArray arr) return false;
            foreach (var n in arr)
            {
                if (AgentProfiles.Str(n) is not { } name || name is not ("sigD" or "b64") || !header.ContainsKey(name)) return false;
                names.Add(name);
            }
        }
        if (header.ContainsKey("sigD") && !names.Contains("sigD")) return false;
        if (header.ContainsKey("b64") && (!IsBool(header["b64"], out var b64) || (!b64 && !names.Contains("b64")))) return false;
        return true;
    }

    private static bool CertRefOk(JsonObject header, byte[] leaf)
    {
        if (header.ContainsKey("x5t#S256"))
            return AgentProfiles.Str(header["x5t#S256"]) == Convert.ToBase64String(SHA256.HashData(leaf)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        if (header["x5t#o"] is JsonObject r)
        {
            byte[]? hash = AgentProfiles.Str(r["digAlg"]) switch
            {
                "sha-384" or "S384" => SHA384.HashData(leaf),
                "sha-512" or "S512" => SHA512.HashData(leaf),
                _ => null,
            };
            return hash is null || AgentProfiles.Str(r["digVal"]) == Convert.ToBase64String(hash);
        }
        return true;
    }

    /// <summary>Base64 with nothing but its alphabet: no line breaks, no spaces.</summary>
    private static byte[]? StrictBase64(string? s)
    {
        if (s is null || s.Any(char.IsWhiteSpace)) return null;
        try { return Convert.FromBase64String(s); } catch (FormatException) { return null; }
    }

    /// <summary>
    /// <c>x5c</c> as DER. Null when <c>x5c[0]</c> — the signer's certificate (RFC 7515 §4.1.6) — is not there or
    /// is not base64: a later entry never takes its place. Other entries are path material; an unreadable one is
    /// left out.
    /// </summary>
    private static List<byte[]>? X5c(JsonObject header)
    {
        if (header["x5c"] is not JsonArray { Count: > 0 } x5c) return null;
        var result = new List<byte[]>();
        for (var i = 0; i < x5c.Count; i++)
        {
            if (StrictBase64(AgentProfiles.Str(x5c[i])) is { } der) result.Add(der);
            else if (i == 0) return null;
        }
        return result;
    }

    /// <summary>RFC 7518 §3.3–§3.5. The algorithm must fit the key (an ES256 signature needs a P-256 key; RSA from 2048 bits).</summary>
    private static bool JwsValid(string? alg, X509Certificate2 leaf, byte[] input, byte[] sig)
    {
        if (alg is null || alg.Length != 5 || alg[..2] is not ("RS" or "PS" or "ES")) return false;
        HashAlgorithmName? h = alg[2..] switch { "256" => HashAlgorithmName.SHA256, "384" => HashAlgorithmName.SHA384, "512" => HashAlgorithmName.SHA512, _ => null };
        if (h is null) return false;
        try
        {
            if (alg[..2] == "ES")
            {
                var (curve, n) = alg[2..] switch { "256" => ("1.2.840.10045.3.1.7", 32), "384" => ("1.3.132.0.34", 48), _ => ("1.3.132.0.35", 66) };
                using var ec = leaf.GetECDsaPublicKey();
                return ec is not null && CurveOid(ec) == curve && sig.Length == 2 * n
                       && ec.VerifyData(input, sig, h.Value, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            }
            using var rsa = leaf.GetRSAPublicKey();
            return rsa is not null && RsaOk(rsa)
                   && rsa.VerifyData(input, sig, h.Value, alg[..2] == "RS" ? RSASignaturePadding.Pkcs1 : RSASignaturePadding.Pss);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException) { return false; }
    }

    /// <summary>At least 2048 bits, counted on the modulus: a platform may round <see cref="AsymmetricAlgorithm.KeySize"/> up.</summary>
    private static bool RsaOk(RSA rsa)
    {
        var modulus = rsa.ExportParameters(false).Modulus ?? Array.Empty<byte>();
        var i = 0;
        while (i < modulus.Length && modulus[i] == 0) i++;
        if (i == modulus.Length) return false;
        return (modulus.Length - i) * 8 - System.Numerics.BitOperations.LeadingZeroCount((uint)modulus[i] << 24) >= MinRsaBits;
    }

    private static string? CurveOid(ECDsa ec)
    {
        var oid = ec.ExportParameters(false).Curve.Oid;
        return oid?.Value ?? oid?.FriendlyName switch
        {
            "nistP256" or "ECDSA_P256" or "secp256r1" => "1.2.840.10045.3.1.7",
            "nistP384" or "ECDSA_P384" or "secp384r1" => "1.3.132.0.34",
            "nistP521" or "ECDSA_P521" or "secp521r1" => "1.3.132.0.35",
            _ => null,
        };
    }

    /// <summary>
    /// The signing input of a sigD ObjectIdByURIHash signature is <c>ASCII(protected) "."</c>: the payload is
    /// detached and its digests are in the protected header (TS 119 182-1 §5.2.8).
    /// </summary>
    private static (bool Valid, List<byte[]> X5c, string? Why) EntryValid(JsonObject entry, JsonObject header, JsonObject sd)
    {
        var none = new List<byte[]>();
        if (X5c(header) is not { } x5c || AgentProfiles.Str(entry["signature"]) is not { } sig)
            return (false, none, "no signing certificate (x5c[0]) or no signature value");
        X509Certificate2 leaf;
        byte[] sigBytes;
        try
        {
            leaf = LoadOrThrow(x5c[0]);
            sigBytes = AgentProfiles.Base64UrlDecode(sig);
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException or AsnContentException)
        {
            return (false, none, "x5c[0] is not a certificate or the signature value is not base64url");
        }
        using (leaf)
        {
            if (!CritOk(header)) return (false, x5c, "the protected header's crit, sigD or b64 parameters are not well-formed");
            if (!CertRefOk(header, x5c[0])) return (false, x5c, "the certificate reference does not match x5c[0]");
            if (!IsBool(header["b64"], out var b64) || b64)
                return (false, x5c, "the signature digests base64url-encoded objects (b64 is not false): digests cannot verify it");
            if (AgentProfiles.Str(sd["hashM"]) is not ("S256" or "sha-256") || ((JsonArray)sd["hashV"]!).Any(h => Hex(h)?.Length != 64))
                return (false, x5c, "sigD does not carry SHA-256 digests (hashM, hashV)");
            var alg = AgentProfiles.Str(header["alg"]);
            var input = Encoding.ASCII.GetBytes(AgentProfiles.Str(entry["protected"]) + ".");
            return JwsValid(alg, leaf, input, sigBytes)
                ? (true, x5c, null)
                : (false, x5c, $"the JWS signature ({alg}) does not verify against x5c[0]");
        }
    }

    /// <summary>Unicode code-point order (§3 rule 4): not the UTF-16 code-unit order of <see cref="StringComparer.Ordinal"/>.</summary>
    private static int CodePointOrder(string a, string b)
    {
        using var x = a.EnumerateRunes().GetEnumerator();
        using var y = b.EnumerateRunes().GetEnumerator();
        while (true)
        {
            bool hasX = x.MoveNext(), hasY = y.MoveNext();
            if (!hasX || !hasY) return hasX.CompareTo(hasY);
            if (x.Current.Value != y.Current.Value) return x.Current.Value.CompareTo(y.Current.Value);
        }
    }

    private static BlindObjectsVerdict Verify(JsonObject signature, IReadOnlyDictionary<string, string> digests, TrustStore trust, DateTimeOffset now)
    {
        IEnumerable<JsonNode?> entries = signature["signatures"] is JsonArray arr ? arr
            : signature["protected"] is not null ? new JsonNode?[] { signature } : Array.Empty<JsonNode?>();
        var candidates = new List<(JsonObject Entry, JsonObject Header, JsonObject SigD)>();
        var hybrid = false;
        foreach (var e in entries)
        {
            if (e is not JsonObject entry) continue;
            var header = Header(entry);
            var sd = SigD(header);
            if (header is null || sd is null || AgentProfiles.Str(header["alg"]) is not { } alg) continue;
            if (alg.StartsWith("ML-DSA", StringComparison.Ordinal)) hybrid = true;
            else candidates.Add((entry, header, sd));
        }
        if (candidates.Count == 0) return Failure(NoCandidate);

        // Claims and validity come from ONE entry: the first valid one, else the first (Envelope v2 §7).
        (JsonObject Entry, JsonObject SigD, bool Valid, List<byte[]> X5c, string? Why)? chosen = null;
        foreach (var (entry, header, sd) in candidates)
        {
            var (ok, x5c, why) = EntryValid(entry, header, sd);
            if (chosen is null || ok) chosen = (entry, sd, ok, x5c, why);
            if (ok) break;
        }
        var c = chosen!.Value;

        var pars = (JsonArray)c.SigD["pars"]!;
        var hashV = (JsonArray)c.SigD["hashV"]!;
        var objects = new List<(string, bool)>();
        var missing = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < pars.Count; i++)
        {
            var par = AgentProfiles.Str(pars[i]) ?? $"#{i}";
            seen.Add(par);
            var declared = Hex(hashV[i]);
            if (declared is null || !digests.TryGetValue(par, out var supplied) || supplied is null || supplied.Trim(Space).Length == 0)
            {
                objects.Add((par, false));
                missing.Add(par);
            }
            else objects.Add((par, supplied.Trim(Space).ToLowerInvariant() == declared));
        }
        var pqc = hybrid ? "not_checked" : "absent";
        var (stamp, stampTime) = SigTst(c.Entry, trust);
        var unreferenced = digests.Keys.Where(u => !seen.Contains(u)).ToList();
        unreferenced.Sort(CodePointOrder);
        return new BlindObjectsVerdict
        {
            SignatureValid = c.Valid,
            Complete = c.Valid && objects.All(o => o.Item2) && pqc == "absent",
            Objects = objects,
            Missing = missing,
            Unreferenced = unreferenced,
            Timestamp = stamp,
            Certificate = Certificate(c.X5c, trust, stampTime ?? now),
            Error = c.Why,
            Pqc = pqc,
        };
    }

    // ── Certificates ────────────────────────────────────────────────────────

    private static string Time(DateTimeOffset t)
    {
        var u = t.UtcDateTime;
        return u.ToString(u.Ticks % TimeSpan.TicksPerSecond != 0 ? "yyyy-MM-dd'T'HH:mm:ss.fff'Z'" : "yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
    }

    private static X509Certificate2? Load(byte[] der)
    {
        try { return LoadOrThrow(der); }
        catch (Exception ex) when (ex is CryptographicException or AsnContentException) { return null; }
    }

    /// <summary>A certificate from exactly one DER value: no PEM, no container, nothing after it (§2).</summary>
    private static X509Certificate2 LoadOrThrow(byte[] der)
    {
        var tag = AsnDecoder.ReadEncodedValue(der, AsnEncodingRules.DER, out _, out _, out var consumed);
        if (!tag.HasSameClassAndValue(Asn1Tag.Sequence) || consumed != der.Length) throw new CryptographicException("not one DER certificate");
#if NET9_0_OR_GREATER
        return X509CertificateLoader.LoadCertificate(der);
#else
        return new X509Certificate2(der);
#endif
    }

    private static SignerCertificateInfo? Certificate(List<byte[]> x5c, TrustStore trust, DateTimeOffset at)
    {
        if (x5c.Count == 0 || Load(x5c[0]) is not { } leaf) return null;
        using (leaf)
            return new SignerCertificateInfo(Rfc4514(leaf.SubjectName), Rfc4514(leaf.IssuerName),
                new DateTimeOffset(leaf.NotAfter.ToUniversalTime()).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture),
                ChainTrust(x5c, trust.SignerAnchors, at, signer: true));
    }

    /// <summary>
    /// A Name as RDNs of (type OID, text or null, <c>#hex</c> of the value's DER). The text is the octets of a UTF8,
    /// Printable, IA5, Numeric or Visible string read as UTF-8, of a BMPString as UTF-16BE, of a T61String as
    /// ISO 8859-1 (§4); null for any other type or octets that do not decode.
    /// </summary>
    private static List<List<(string Oid, string? Text, string Hex)>> Atvs(X500DistinguishedName name)
    {
        var rdns = new List<List<(string, string?, string)>>();
        var seq = new AsnReader(name.RawData, AsnEncodingRules.BER).ReadSequence();
        while (seq.HasData)
        {
            var set = seq.ReadSetOf(skipSortOrderValidation: true);
            var parts = new List<(string, string?, string)>();
            while (set.HasData)
            {
                var atv = set.ReadSequence();
                var oid = atv.ReadObjectIdentifier();
                var encoded = atv.ReadEncodedValue().Span;
                var tag = AsnDecoder.ReadEncodedValue(encoded, AsnEncodingRules.BER, out var offset, out var length, out _);
                var raw = encoded.Slice(offset, length);
                string? text = null;
                try
                {
                    if (tag.TagClass == TagClass.Universal && !tag.IsConstructed)
                        text = (UniversalTagNumber)tag.TagValue switch
                        {
                            UniversalTagNumber.UTF8String or UniversalTagNumber.PrintableString or UniversalTagNumber.IA5String
                                or UniversalTagNumber.NumericString or UniversalTagNumber.VisibleString => StrictUtf8.GetString(raw),
                            UniversalTagNumber.BMPString => StrictUtf16Be.GetString(raw),
                            UniversalTagNumber.T61String => Encoding.Latin1.GetString(raw),
                            _ => null,
                        };
                }
                catch (ArgumentException) { /* octets that do not decode: the hex form */ }
                parts.Add((oid, text, "#" + Convert.ToHexString(encoded).ToLowerInvariant()));
            }
            rdns.Add(parts);
        }
        return rdns;
    }

    /// <summary>
    /// RFC 4514 as §4 defines it: the RDNs in reverse order, the nine short names, and a value this cannot read as
    /// text in its <c>#hex</c> form — a display string never fails a verdict.
    /// </summary>
    internal static string Rfc4514(X500DistinguishedName name)
    {
        static string Type(string oid) => oid switch
        {
            "2.5.4.3" => "CN", "2.5.4.7" => "L", "2.5.4.8" => "ST", "2.5.4.10" => "O", "2.5.4.11" => "OU",
            "2.5.4.6" => "C", "2.5.4.9" => "STREET", "0.9.2342.19200300.100.1.25" => "DC",
            "0.9.2342.19200300.100.1.1" => "UID", _ => oid,
        };
        var rdns = Atvs(name);
        rdns.Reverse();
        return string.Join(",", rdns.Select(rdn => string.Join("+", rdn.Select(a => Type(a.Oid) + "=" + (a.Text is null ? a.Hex : Escape(a.Text))))));
    }

    /// <summary>The last common name of the Name that reads as text.</summary>
    private static string? CommonName(X500DistinguishedName name)
    {
        var rdns = Atvs(name);
        for (var r = rdns.Count - 1; r >= 0; r--)
            for (var a = rdns[r].Count - 1; a >= 0; a--)
                if (rdns[r][a].Oid == "2.5.4.3" && rdns[r][a].Text is { } text) return text;
        return null;
    }

    private static string Escape(string v)
    {
        if (v.Length == 0) return "";
        var sb = new StringBuilder();
        foreach (var ch in v)
        {
            if (ch is '\\' or '"' or '+' or ',' or ';' or '<' or '>') sb.Append('\\').Append(ch);
            else if (ch == '\0') sb.Append("\\00");
            else sb.Append(ch);
        }
        if (sb[0] is '#' or ' ') sb.Insert(0, '\\');
        if (sb[^1] == ' ' && (sb.Length < 2 || sb[^2] != '\\')) sb.Insert(sb.Length - 1, '\\');
        return sb.ToString();
    }

    /// <summary>
    /// trusted_chain | valid_untrusted_chain | self_signed | issuer_distinct (§4).
    /// shortcut: checks signatures, validity, basicConstraints and key usage, and refuses to trust what it cannot
    /// enforce (name and policy constraints, unknown critical extensions); it is not all of RFC 5280 §6. Replace
    /// with a full path validator when chains with such constraints must be accepted.
    /// </summary>
    private static string ChainTrust(IReadOnlyList<byte[]> chain, IReadOnlyList<X509Certificate2>? anchors, DateTimeOffset at, bool signer)
    {
        anchors ??= Array.Empty<X509Certificate2>();
        var pool = chain.Skip(1).Select(Load).Where(c => c is not null).Select(c => c!).Concat(anchors).ToList();
        bool IsAnchor(X509Certificate2 c) => anchors.Any(a => a.RawData.AsSpan().SequenceEqual(c.RawData));
        bool InTime(X509Certificate2 c) => c.NotBefore.ToUniversalTime() <= at.UtcDateTime && at.UtcDateTime <= c.NotAfter.ToUniversalTime();

        if (chain.Count == 0 || Load(chain[0]) is not { } cur) return "issuer_distinct";
        var sound = InTime(cur) && Enforceable(cur, leaf: true, signer);
        if (sound && IsAnchor(cur)) return "trusted_chain";
        if (SelfSigned(cur)) return "self_signed";
        if (!sound) return "issuer_distinct";
        for (var depth = 0; depth < MaxPath; depth++)
        {
            if (SelfSigned(cur)) return "valid_untrusted_chain"; // a root the caller did not list
            // An anchor first: the shortest trusted path wins.
            var next = pool.Where(c => IssuedBy(cur, c)).OrderBy(c => IsAnchor(c) ? 0 : 1)
                .FirstOrDefault(c => InTime(c) && Enforceable(c, leaf: false, signer) && PathLenOk(c, depth));
            if (next is null) return "issuer_distinct";
            if (IsAnchor(next)) return "trusted_chain";
            cur = next;
        }
        return "issuer_distinct";
    }

    private static bool SelfSigned(X509Certificate2 c) =>
        c.SubjectName.RawData.AsSpan().SequenceEqual(c.IssuerName.RawData) && IssuedBy(c, c);

    private static bool Enforceable(X509Certificate2 c, bool leaf, bool signer)
    {
        try
        {
            if (c.Extensions.GroupBy(e => e.Oid?.Value).Any(g => g.Count() > 1)) return false; // RFC 5280 §4.2: each extension once
            foreach (var ext in c.Extensions)
                if (Unenforced.Contains(ext.Oid?.Value ?? "") || (ext.Critical && !KnownCritical.Contains(ext.Oid?.Value ?? ""))) return false;
            var ku = c.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
            if (leaf)
            {
                // A key not meant for signatures does not sign evidence or tokens (RFC 5280 §4.2.1.3); a TSA's
                // certificate (RFC 3161 §2.3) is not a signer's.
                if (ku is not null && (ku.KeyUsages & (X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation)) == 0) return false;
                var eku = c.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault();
                return !(signer && eku is not null && eku.EnhancedKeyUsages.Cast<Oid>().Any(o => o.Value == TimeStamping));
            }
            return c.Extensions.OfType<X509BasicConstraintsExtension>().FirstOrDefault() is { CertificateAuthority: true }
                   && (ku is null || ku.KeyUsages.HasFlag(X509KeyUsageFlags.KeyCertSign));
        }
        catch (CryptographicException) { return false; }
    }

    private static bool PathLenOk(X509Certificate2 issuer, int casBelow) =>
        issuer.Extensions.OfType<X509BasicConstraintsExtension>().FirstOrDefault() is { } bc
        && (!bc.HasPathLengthConstraint || casBelow <= bc.PathLengthConstraint);

    /// <summary>
    /// RSASSA-PSS as this verifier checks it: the hash, MGF1 with the same hash, a salt of the hash's length and the
    /// default trailer — whatever else the parameters declare is not verified, so it is refused. The reader stands
    /// at the algorithm's parameters.
    /// </summary>
    private static HashAlgorithmName? PssHash(AsnReader algorithm)
    {
        if (!algorithm.HasData) return null;
        static Asn1Tag Tag(int n) => new(TagClass.ContextSpecific, n, isConstructed: true);
        var p = algorithm.ReadSequence();
        string? hash = null, mgfHash = null;
        int salt = 20, trailer = 1; // the DEFAULTs of RFC 4055 §3.1; SHA-1 is the default hash, never accepted here
        if (p.HasData && p.PeekTag().HasSameClassAndValue(Tag(0))) hash = p.ReadSequence(Tag(0)).ReadSequence().ReadObjectIdentifier();
        if (p.HasData && p.PeekTag().HasSameClassAndValue(Tag(1)))
        {
            var mgf = p.ReadSequence(Tag(1)).ReadSequence();
            if (mgf.ReadObjectIdentifier() != "1.2.840.113549.1.1.8") return null; // id-mgf1
            mgfHash = mgf.ReadSequence().ReadObjectIdentifier();
        }
        if (p.HasData && p.PeekTag().HasSameClassAndValue(Tag(2)) && !p.ReadSequence(Tag(2)).TryReadInt32(out salt)) return null;
        if (p.HasData && p.PeekTag().HasSameClassAndValue(Tag(3)) && !p.ReadSequence(Tag(3)).TryReadInt32(out trailer)) return null;
        var (h, length) = hash switch
        {
            Sha256Oid => (HashAlgorithmName.SHA256, 32), Sha384Oid => (HashAlgorithmName.SHA384, 48), Sha512Oid => (HashAlgorithmName.SHA512, 64),
            _ => (default(HashAlgorithmName), 0),
        };
        return length != 0 && mgfHash == hash && salt == length && trailer == 1 && !p.HasData ? h : null;
    }

    /// <summary>
    /// The child names the issuer (encoded names equal), and the issuer's key verifies the child's signature with an
    /// algorithm of §4, stated identically inside and outside the signed part (RFC 5280 §4.1.1.2): RSA PKCS#1 v1.5,
    /// RSASSA-PSS or ECDSA on P-256, P-384 or P-521, each with SHA-256, SHA-384 or SHA-512.
    /// </summary>
    private static bool IssuedBy(X509Certificate2 child, X509Certificate2 issuer)
    {
        if (!child.IssuerName.RawData.AsSpan().SequenceEqual(issuer.SubjectName.RawData)) return false;
        try
        {
            var cert = new AsnReader(child.RawData, AsnEncodingRules.DER).ReadSequence();
            var tbs = cert.ReadEncodedValue();
            var outer = cert.PeekEncodedValue();
            var algId = cert.ReadSequence();
            var oid = algId.ReadObjectIdentifier();
            var sig = cert.ReadBitString(out _);

            var inner = new AsnReader(tbs, AsnEncodingRules.DER).ReadSequence();
            if (inner.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0))) inner.ReadEncodedValue(); // version
            inner.ReadIntegerBytes(); // serialNumber
            if (!inner.ReadEncodedValue().Span.SequenceEqual(outer.Span)) return false;

            var data = tbs.ToArray();
            switch (oid)
            {
                case "1.2.840.113549.1.1.11" or "1.2.840.113549.1.1.12" or "1.2.840.113549.1.1.13":
                {
                    using var rsa = issuer.GetRSAPublicKey();
                    return rsa is not null && RsaOk(rsa) && rsa.VerifyData(data, sig, HashOf(oid[^2..]), RSASignaturePadding.Pkcs1);
                }
                case "1.2.840.113549.1.1.10":
                {
                    using var rsa = issuer.GetRSAPublicKey();
                    return PssHash(algId) is { } h && rsa is not null && RsaOk(rsa) && rsa.VerifyData(data, sig, h, RSASignaturePadding.Pss);
                }
                case "1.2.840.10045.4.3.2" or "1.2.840.10045.4.3.3" or "1.2.840.10045.4.3.4":
                {
                    using var ec = issuer.GetECDsaPublicKey();
                    var h = oid[^1] switch { '2' => HashAlgorithmName.SHA256, '3' => HashAlgorithmName.SHA384, _ => HashAlgorithmName.SHA512 };
                    return ec is not null && Curves.Contains(CurveOid(ec) ?? "") && ec.VerifyData(data, sig, h, DSASignatureFormat.Rfc3279DerSequence);
                }
                default:
                    return false;
            }
        }
        catch (Exception ex) when (ex is AsnContentException or CryptographicException or ArgumentException) { return false; } // also: a key that cannot be read
    }

    private static HashAlgorithmName HashOf(string rsaSuffix) =>
        rsaSuffix switch { "11" => HashAlgorithmName.SHA256, "12" => HashAlgorithmName.SHA384, _ => HashAlgorithmName.SHA512 };

    // ── The signature timestamp ─────────────────────────────────────────────

    /// <summary>
    /// The first <c>sigTst</c> of <c>etsiU</c> and its first token. Its message imprint must cover the
    /// base64url-encoded JWS Signature Value (TS 119 182-1 §5.3.4). Returns the info and, when the token
    /// establishes time, that time.
    /// </summary>
    private static (SignatureTimestampInfo? Info, DateTimeOffset? Time) SigTst(JsonObject entry, TrustStore trust)
    {
        if ((entry["header"] as JsonObject)?["etsiU"] is not JsonArray etsiU || AgentProfiles.Str(entry["signature"]) is not { } sig)
            return (null, null);
        foreach (var element in etsiU)
        {
            var component = element as JsonObject;
            if (AgentProfiles.Str(element) is { } b64) // base64url incorporation (§5.3.1)
                try { component = StrictJson(AgentProfiles.Base64UrlDecode(b64)) as JsonObject; }
                catch (Exception ex) when (ex is FormatException or JsonException or ArgumentException) { continue; }
            if ((component?["sigTst"] as JsonObject)?["tstTokens"] is not JsonArray { Count: > 0 } tokens
                || AgentProfiles.Str((tokens[0] as JsonObject)?["val"]) is not { } val) continue;
            try
            {
                return StrictBase64(val) is { } der ? Token(der, Encoding.ASCII.GetBytes(sig), trust) : (null, null);
            }
            catch (Exception) // an unparseable token is not a timestamp, as the service treats it; never a failed verdict
            {
                return (null, null);
            }
        }
        return (null, null);
    }

    private static (SignatureTimestampInfo, DateTimeOffset?) Token(byte[] der, byte[] target, TrustStore trust)
    {
        var cms = new SignedCms();
        cms.Decode(der);
        if (cms.ContentInfo.ContentType.Value != TstInfo || cms.SignerInfos.Count != 1 // RFC 3161 §2.4.2: one signer
            || !Rfc3161TimestampTokenInfo.TryDecode(cms.ContentInfo.Content, out var info, out _) || info is null)
            throw new CryptographicException("not a timestamp token");
        var genTime = info.Timestamp;
        var si = cms.SignerInfos[0];
        var tsa = si.Certificate;

        byte[]? digest = info.HashAlgorithmId.Value switch
        {
            Sha256Oid => SHA256.HashData(target), Sha384Oid => SHA384.HashData(target), Sha512Oid => SHA512.HashData(target), _ => null,
        };
        var covers = digest is not null && digest.AsSpan().SequenceEqual(info.GetMessageHash().Span);
        var tokenOk = tsa is not null && OnlyTimestamping(tsa) && CmsValid(si, tsa)
                      && tsa.NotBefore.ToUniversalTime() <= genTime.UtcDateTime && genTime.UtcDateTime <= tsa.NotAfter.ToUniversalTime();

        var level = "untrusted";
        if (tokenOk)
        {
            var chain = new List<byte[]> { tsa!.RawData };
            chain.AddRange(cms.Certificates.Where(c => !c.RawData.AsSpan().SequenceEqual(tsa.RawData)).Select(c => c.RawData));
            if (ChainTrust(chain, trust.QualifiedTsaAnchors, genTime, signer: false) == "trusted_chain") level = "qualified";
            else if (ChainTrust(chain, trust.TsaAnchors, genTime, signer: false) == "trusted_chain") level = "trusted_chain";
        }
        var name = tsa is null ? null : CommonName(tsa.SubjectName) ?? Rfc4514(tsa.SubjectName);
        var valid = tokenOk && covers;
        // Only a clock the caller trusts says when a signature existed (§4): anyone can mint a token and date it.
        return (new SignatureTimestampInfo(Time(genTime), name, valid, level), valid && level is "trusted_chain" or "qualified" ? genTime : (DateTimeOffset?)null);
    }

    /// <summary>RFC 3161 §2.3: a critical extended key usage with id-kp-timeStamping and no other purpose.</summary>
    private static bool OnlyTimestamping(X509Certificate2 cert) =>
        cert.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault() is { Critical: true } eku
        && eku.EnhancedKeyUsages.Count == 1 && eku.EnhancedKeyUsages[0].Value == TimeStamping;

    /// <summary>
    /// RFC 5652 §5.4–§5.6 and §11 for a token: content-type, message-digest and the signing certificate (RFC 3161
    /// §2.4.2: ESSCertID, or ESSCertIDv2 of RFC 5816) each once with one value, one hash for the digest and the
    /// signature, and the signature over the attributes' DER SET.
    /// </summary>
    private static bool CmsValid(SignerInfo si, X509Certificate2 tsa)
    {
        if (si.DigestAlgorithm.Value is not (Sha256Oid or Sha384Oid or Sha512Oid)) return false;
        // rsaEncryption, sha256/384/512WithRSA, RSASSA-PSS, ecdsa-with-SHA256/384/512: nothing with SHA-1.
        if (si.SignatureAlgorithm.Value is not ("1.2.840.113549.1.1.1" or "1.2.840.113549.1.1.11" or "1.2.840.113549.1.1.12"
            or "1.2.840.113549.1.1.13" or "1.2.840.113549.1.1.10" or "1.2.840.10045.4.3.2" or "1.2.840.10045.4.3.3" or "1.2.840.10045.4.3.4"))
            return false;
        try
        {
            using (var rsa = tsa.GetRSAPublicKey())
                if (rsa is not null && !RsaOk(rsa)) return false;
            using (var ec = tsa.GetECDsaPublicKey())
                if (ec is not null && !Curves.Contains(CurveOid(ec) ?? "")) return false;
            var attrs = si.SignedAttributes.Cast<CryptographicAttributeObject>().ToList();
            byte[]? Attr(string oid) => attrs.FirstOrDefault(a => a.Oid?.Value == oid)?.Values.Cast<AsnEncodedData>().First().RawData;
            foreach (var oid in new[] { ContentTypeAttr, MessageDigestAttr, EssV1Attr, EssV2Attr })
            {
                var same = attrs.Where(a => a.Oid?.Value == oid).ToList();
                if (same.Count > 1 || same.Any(a => a.Values.Count != 1)) return false; // RFC 5652 §11: once, one value
            }
            if (Attr(ContentTypeAttr) is not { } contentType
                || new AsnReader(contentType, AsnEncodingRules.BER).ReadObjectIdentifier() != TstInfo) return false;
            if (Attr(MessageDigestAttr) is null || !EssMatches(Attr(EssV2Attr), Attr(EssV1Attr), tsa.RawData)) return false;
            si.CheckSignature(verifySignatureOnly: true); // the message-digest attribute and the signature
            return true;
        }
        catch (Exception ex) when (ex is CryptographicException or AsnContentException or ArgumentException or InvalidOperationException) { return false; }
    }

    private static bool EssMatches(byte[]? v2, byte[]? v1, byte[] tsaDer)
    {
        if (v2 is not null)
        {
            var id = new AsnReader(v2, AsnEncodingRules.BER).ReadSequence().ReadSequence().ReadSequence();
            var alg = Sha256Oid; // the DEFAULT of ESSCertIDv2.hashAlgorithm
            if (id.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence)) alg = id.ReadSequence().ReadObjectIdentifier();
            byte[]? hash = alg switch { Sha256Oid => SHA256.HashData(tsaDer), Sha384Oid => SHA384.HashData(tsaDer), Sha512Oid => SHA512.HashData(tsaDer), _ => null };
            return hash is not null && hash.AsSpan().SequenceEqual(id.ReadOctetString());
        }
        if (v1 is not null)
        {
            var id = new AsnReader(v1, AsnEncodingRules.BER).ReadSequence().ReadSequence().ReadSequence();
            return SHA1.HashData(tsaDer).AsSpan().SequenceEqual(id.ReadOctetString());
        }
        return false;
    }
}
#endif
