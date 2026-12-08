// Licensed to Sigill under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

using System.Globalization;
using System.Numerics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Sigill.Sdk.McpGateway;

/// <summary>How a line parsed (spec/agent-mcp-gateway-v1.md §3.2).</summary>
internal enum LineKind { Strict, NotStrict, NotJson }

/// <summary>
/// A parsed line: <see cref="Root"/> for <see cref="LineKind.Strict"/>; for <see cref="LineKind.NotStrict"/>, <see cref="LooseId"/> is its
/// top-level object's one <c>id</c> member when that is a valid id (§3.2).
/// </summary>
internal readonly record struct ParsedLine(LineKind Kind, JsonElement Root, RpcId? LooseId = null);

/// <summary>A valid JSON-RPC id (§3.3): <see cref="Key"/> compares ids as JSON values; <see cref="Value"/> is the id as written back.</summary>
internal sealed record RpcId(string Key, JsonNode Value);

/// <summary>Strict parsing (§3.2), ids (§3.3) and JCS output (§3.1).</summary>
internal static class Json
{
    public const int MaxDepth = 64;
    private static readonly BigInteger MaxSafe = 9007199254740991;
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>
    /// UTF-8 without a byte-order mark; I-JSON (no repeated names, no lone surrogates, no integer beyond ±(2^53 − 1) by its
    /// exact value, nothing that is not finite as a double); at most 64 levels. Anything RFC 8259 rejects (a BOM, NaN, invalid
    /// UTF-8) is <see cref="LineKind.NotJson"/>.
    /// </summary>
    public static ParsedLine Parse(byte[] line)
    {
        if (line.Length >= 3 && line[0] == 0xEF && line[1] == 0xBB && line[2] == 0xBF) return new ParsedLine(LineKind.NotJson, default);
        try { StrictUtf8.GetString(line); }
        catch (ArgumentException) { return new ParsedLine(LineKind.NotJson, default); }
        var depth = NestingDepth(line);
        if (depth > MaxDepth)
        {
            // Never a document for a deep line: building one is quadratic in its depth. The reader checks the syntax in one pass.
            var (json, id) = ScanTopLevel(line, depth + 1);
            return new ParsedLine(json ? LineKind.NotStrict : LineKind.NotJson, default, id);
        }
        JsonElement root;
        try
        {
            using var doc = JsonDocument.Parse(line, new JsonDocumentOptions { MaxDepth = MaxDepth });
            root = doc.RootElement.Clone();
        }
        catch (JsonException) { return new ParsedLine(LineKind.NotJson, default); }
        return IsStrict(root) ? new ParsedLine(LineKind.Strict, root) : new ParsedLine(LineKind.NotStrict, default, ScanTopLevel(line, MaxDepth).Id);
    }

    /// <summary>
    /// One pass of the reader over a line: whether it is JSON at all, and the id of a line that is not strict — its top-level
    /// object's one <c>id</c> member when that is a valid id (§3.2), else null.
    /// </summary>
    private static (bool Json, RpcId? Id) ScanTopLevel(byte[] line, int maxDepth)
    {
        var reader = new Utf8JsonReader(line, new JsonReaderOptions { MaxDepth = maxDepth });
        RpcId? id = null;
        var ids = 0;
        var objectRoot = false;
        var any = false;
        try
        {
            while (reader.Read())
            {
                any = true;
                if (reader.TokenType == JsonTokenType.StartObject && reader.CurrentDepth == 0) objectRoot = true;
                if (!objectRoot || reader.TokenType != JsonTokenType.PropertyName || reader.CurrentDepth != 1) continue;
                string? name;
                try { name = reader.GetString(); }
                catch (InvalidOperationException) { name = null; } // a lone surrogate: not "id"
                if (name != "id") continue;
                ids++;
                reader.Read();
                id = reader.TokenType switch
                {
                    JsonTokenType.String => TryReaderString(ref reader) is { } str ? new RpcId("s" + str, JsonValue.Create(str)) : null,
                    JsonTokenType.Number => NumberId(Encoding.UTF8.GetString(reader.ValueSpan)),
                    _ => null,
                };
            }
            return (any, ids == 1 ? id : null);
        }
        catch (JsonException) { return (false, null); }
    }

    private static string? TryReaderString(ref Utf8JsonReader reader)
    {
        try { return reader.GetString(); }
        catch (InvalidOperationException) { return null; }
    }

    /// <summary>The deepest nesting of objects and arrays, the outermost being level 1 (strings skipped, escapes honoured).</summary>
    private static int NestingDepth(byte[] json)
    {
        int depth = 0, deepest = 0;
        bool inString = false, escaped = false;
        foreach (var b in json)
        {
            if (inString)
            {
                if (escaped) escaped = false;
                else if (b == '\\') escaped = true;
                else if (b == '"') inString = false;
            }
            else if (b == '"') inString = true;
            else if (b is (byte)'{' or (byte)'[') deepest = Math.Max(deepest, ++depth);
            else if (b is (byte)'}' or (byte)']') depth--;
        }
        return deepest;
    }

    private static bool IsStrict(JsonElement e)
    {
        switch (e.ValueKind)
        {
            case JsonValueKind.Object:
                var names = new HashSet<string>(StringComparer.Ordinal);
                foreach (var p in e.EnumerateObject())
                {
                    if (TryName(p) is not { } name || !names.Add(name) || !IsStrict(p.Value)) return false;
                }
                return true;
            case JsonValueKind.Array:
                foreach (var item in e.EnumerateArray()) if (!IsStrict(item)) return false;
                return true;
            case JsonValueKind.String:
                return TryString(e) is not null;
            case JsonValueKind.Number:
                return NumberIsStrict(e.GetRawText());
            default:
                return true;
        }
    }

    /// <summary>The member's name, or null when it holds a lone surrogate.</summary>
    public static string? TryName(JsonProperty p)
    {
        try { return p.Name; }
        catch (InvalidOperationException) { return null; }
    }

    /// <summary>The string, or null when it holds a lone surrogate.</summary>
    public static string? TryString(JsonElement e)
    {
        try { return e.GetString(); }
        catch (InvalidOperationException) { return null; }
    }

    private static bool NumberIsStrict(string raw) =>
        double.TryParse(raw, NumberStyles.Float, CultureInfo.InvariantCulture, out var d) && !double.IsInfinity(d)
        && (ExactInteger(raw) is not { } v || BigInteger.Abs(v) <= MaxSafe);

    /// <summary>The exact value of a JSON number as written when it is an integer (<c>7</c>, <c>7.0</c>, <c>0.7e1</c>); null otherwise.</summary>
    private static BigInteger? ExactInteger(string raw)
    {
        var s = raw.TrimStart('-');
        var e = s.IndexOfAny(new[] { 'e', 'E' });
        var mantissa = e < 0 ? s : s.Substring(0, e);
        var exponent = e < 0 ? BigInteger.Zero : BigInteger.Parse(s.Substring(e + 1).TrimStart('+'), CultureInfo.InvariantCulture);
        var dot = mantissa.IndexOf('.');
        var digits = dot < 0 ? mantissa : mantissa.Remove(dot, 1);
        var scale = exponent - (dot < 0 ? 0 : mantissa.Length - dot - 1);
        digits = digits.TrimStart('0');
        if (digits.Length == 0) return BigInteger.Zero;
        var trimmed = digits.TrimEnd('0');
        scale += digits.Length - trimmed.Length;
        if (scale < 0) return null;
        // Only reached for finite doubles (checked first), so the value has at most 309 digits.
        if (trimmed.Length + scale > 400) return BigInteger.Pow(10, 400);
        var sign = raw.StartsWith("-", StringComparison.Ordinal) ? -1 : 1;
        return sign * BigInteger.Parse(trimmed, CultureInfo.InvariantCulture) * BigInteger.Pow(10, (int)scale);
    }

    /// <summary>A valid id (§3.3): a string without lone surrogates, or a number whose value is an integer within ±(2^53 − 1).</summary>
    public static RpcId? ValidId(JsonElement e)
    {
        switch (e.ValueKind)
        {
            case JsonValueKind.String:
                return TryString(e) is { } s ? new RpcId("s" + s, JsonValue.Create(s)) : null;
            case JsonValueKind.Number:
                return NumberId(e.GetRawText());
            default:
                return null;
        }
    }

    private static RpcId? NumberId(string raw) =>
        NumberIsStrict(raw) && ExactInteger(raw) is { } v ? new RpcId("n" + v.ToString(CultureInfo.InvariantCulture), JsonValue.Create((long)v)) : null;

    public static bool Has(JsonElement obj, string name, out JsonElement value)
    {
        value = default;
        return obj.ValueKind == JsonValueKind.Object && obj.TryGetProperty(name, out value);
    }

    /// <summary>A strict value as a node (to embed in a message the gateway writes).</summary>
    public static JsonNode? Node(JsonElement e) => JsonNode.Parse(e.GetRawText());

    /// <summary>RFC 8785 (JCS) bytes of an object.</summary>
    public static byte[] Jcs(JsonObject o) => EnvelopeHashing.Canonicalize(o);

    /// <summary>RFC 8785 (JCS) bytes of a strict object.</summary>
    public static byte[] Jcs(JsonElement o) => Jcs((JsonObject)Node(o)!);

    /// <summary>One line as the gateway writes it (§3.1): the message's JCS form and <c>\n</c>.</summary>
    public static byte[] Line(JsonObject message)
    {
        var jcs = Jcs(message);
        var line = new byte[jcs.Length + 1];
        jcs.CopyTo(line, 0);
        line[^1] = (byte)'\n';
        return line;
    }

    public static string Sha256Hex(byte[] bytes) => EnvelopeHashing.HashHex(bytes);
}
