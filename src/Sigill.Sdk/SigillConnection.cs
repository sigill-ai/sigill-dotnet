// Licensed to Sigill under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;

namespace Sigill.Sdk;

/// <summary>What <see cref="SigillClient.CheckConnectionAsync"/> found.</summary>
/// <param name="Ok">Sigill answered and took the key.</param>
/// <param name="Problem">Why not, in words; null when <paramref name="Ok"/>.</param>
/// <param name="TryLater">True when waiting may help (Sigill was not reached), false when a person has to do something.</param>
/// <param name="May">What the system may do: stamp, seal, read, record. Empty for an API key.</param>
public sealed record ConnectionCheck(bool Ok, string? Problem, bool TryLater, IReadOnlyList<string> May);

/// <summary>
/// The key made under Connections at sigill.ai: the system's id and the private half of its key. It signs short requests for
/// access (RFC 7523) and is itself never sent.
/// </summary>
internal sealed class SystemKey : IDisposable
{
    public const string Variable = "SIGILL_KEY";
    public const string Prefix = "sgk_";

    /// <summary>Also when something was pasted along with it (a quote mark, the variable's name): that is told as not a whole key,
    /// and never sent as if it were an API key. "eyJ" starts a login token, which may have those letters by chance.</summary>
    public static bool Is(string text) => text.Contains(Prefix, StringComparison.Ordinal) && !text.StartsWith("eyJ", StringComparison.Ordinal);

    private readonly string _id;
    private readonly ECDsa _private;

    public SystemKey(string text)
    {
        try
        {
            if (!text.StartsWith(Prefix, StringComparison.Ordinal) || text.Length != 68) throw new FormatException();
            var raw = Convert.FromBase64String(text.Substring(Prefix.Length).Replace('-', '+').Replace('_', '/'));
            var d = raw.Skip(16).ToArray();
            if (raw.Length != 48 || d.All(b => b == 0)) throw new FormatException();
            var hex = BitConverter.ToString(raw, 0, 16).Replace("-", "");
            _id = Guid.ParseExact(hex, "N").ToString("D");
            _private = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, D = d });
        }
        catch (Exception e) when (e is FormatException or CryptographicException or ArgumentException)
        {
            // Never the value itself: this ends up in logs.
            throw new ArgumentException($"{Variable} is not a whole key from Sigill. It starts with {Prefix} and has 68 characters.");
        }
    }

    public string SignedRequest(string audience)
    {
        static string B64(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        // Sigill takes at most five minutes: the middle of that leaves room for a clock that is off either way.
        var claims = new JsonObject
        {
            ["iss"] = _id, ["sub"] = _id, ["aud"] = audience, ["jti"] = Guid.NewGuid().ToString("N"),
            ["exp"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 150,
        };
        var text = B64(Encoding.UTF8.GetBytes("{\"alg\":\"ES256\",\"typ\":\"JWT\"}")) + "." + B64(Encoding.UTF8.GetBytes(claims.ToJsonString()));
        return text + "." + B64(_private.SignData(Encoding.ASCII.GetBytes(text), HashAlgorithmName.SHA256));
    }

    public void Dispose() => _private.Dispose();
}

/// <summary>
/// The calls the client makes, with access and patience added, used like the <see cref="HttpClient"/> inside it. Three promises
/// (README, "When Sigill cannot be reached"): making the client calls nobody; a call takes at most the HttpClient's timeout, all
/// attempts together, and then throws; <see cref="SigillUnreachableException"/> means try later and
/// <see cref="SigillKeyRefusedException"/> that a person has to do something.
/// </summary>
internal sealed class SigillConnection : IDisposable
{
    // Growing pauses between attempts, spread out so that many containers do not come back at the same moment.
    private static readonly double[] Pauses = [0.5, 1, 2, 4];
    private static readonly TimeSpan Budget = TimeSpan.FromSeconds(10);

    private readonly HttpClient _http;
    private readonly SystemKey? _key;
    private readonly SemaphoreSlim _one = new(1, 1);
    private Access? _access;

    private sealed record Access(string Token, TimeSpan RenewAt, TimeSpan EndsAt, string[] May);

    private readonly bool _checksOnly;

    internal const string NoKey = $"No key. Connect your system under Connections at sigill.ai and set {SystemKey.Variable}.";
    // What Sigill answers without a key: checking, and the public lookup. Digests and signatures only.
    private static readonly string[] Checks = ["/seal/verify-objects", "/seal/verify-hash", "/api/lookup/"];

    public SigillConnection(HttpClient http, SystemKey? key, bool checksOnly = false) => (_http, _key, _checksOnly) = (http, key, checksOnly);

    /// <summary>Throws for a client without a key, unless the path is one that needs none.</summary>
    public void MaySend(string? path)
    {
        if (_checksOnly && !Checks.Any(c => path?.StartsWith(c, StringComparison.Ordinal) == true)) throw new SigillKeyRefusedException(NoKey);
    }

    public Uri? BaseAddress => _http.BaseAddress;

    /// <summary>The wait between attempts, and the clock; tests replace them.</summary>
    internal Func<TimeSpan, CancellationToken, Task> Delay { get; set; } = Task.Delay;
    internal Func<TimeSpan> Clock { get; set; } = () => TimeSpan.FromSeconds((double)Stopwatch.GetTimestamp() / Stopwatch.Frequency);

    public void Dispose()
    {
        _http.Dispose();
        _key?.Dispose();
    }

    public Task<HttpResponseMessage> GetAsync(string path, CancellationToken ct) => SendAsync(HttpMethod.Get, path, null, null, ct);

    public Task<HttpResponseMessage> PostAsJsonAsync(string path, JsonObject body, CancellationToken ct, string? idempotencyKey = null) =>
        SendAsync(HttpMethod.Post, path, JsonContent.Create(body), idempotencyKey, ct);

    public Task<HttpResponseMessage> PostAsync(string path, HttpContent content, CancellationToken ct) =>
        SendAsync(HttpMethod.Post, path, content, null, ct);

    /// <summary>One attempt, headers first: the uploads to the index have a deadline and a way of trying again of their own.</summary>
    public async Task<HttpResponseMessage> SendOnceAsync(Func<HttpRequestMessage> request, CancellationToken ct)
    {
        for (var renewed = false; ; renewed = true)
        {
            using var msg = request();
            MaySend(msg.RequestUri?.OriginalString);
            var token = await AuthorizeAsync(msg, null, ct).ConfigureAwait(false);
            var resp = await _http.SendAsync(msg, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if (token is null || resp.StatusCode != HttpStatusCode.Unauthorized || renewed) return resp;
            resp.Dispose();
            Forget(token);
        }
    }

    private async Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, HttpContent? content, string? idempotencyKey, CancellationToken ct)
    {
        MaySend(path);
        // Read once, so that every attempt is the same request, byte for byte. A request that makes something carries a key of
        // its own: however often it is sent, Sigill makes one timestamp or seal, and counts one.
        byte[]? body = null;
        var headers = new List<KeyValuePair<string, IEnumerable<string>>>();
        if (content is not null)
        {
            using (content)
            {
                body = await content.ReadAsByteArrayAsync().ConfigureAwait(false);
                headers.AddRange(content.Headers.Where(h => !h.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)));
            }
        }
        if (method == HttpMethod.Post) idempotencyKey ??= Guid.NewGuid().ToString("N");

        var started = Clock();
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(_http.Timeout);
        TimeSpan? Left() => _http.Timeout == Timeout.InfiniteTimeSpan ? null : _http.Timeout - (Clock() - started);

        var waited = TimeSpan.Zero;
        var renewed = false;
        for (var attempt = 0; ;)
        {
            HttpResponseMessage? resp = null;
            SigillUnreachableException? error = null;
            string? token = null;
            try
            {
                using var msg = new HttpRequestMessage(method, path);
                if (body is not null)
                {
                    msg.Content = new ByteArrayContent(body);
                    foreach (var h in headers) msg.Content.Headers.TryAddWithoutValidation(h.Key, h.Value);
                }
                if (idempotencyKey is not null) msg.Headers.Add("Idempotency-Key", idempotencyKey);
                token = await AuthorizeAsync(msg, Left(), limit.Token).ConfigureAwait(false);
                resp = await _http.SendAsync(msg, limit.Token).ConfigureAwait(false);
            }
            catch (SigillUnreachableException e) { error = e; }
            catch (HttpRequestException e) { error = new SigillUnreachableException($"Sigill could not be reached ({e.Message}).", e); }
            catch (OperationCanceledException e) when (!ct.IsCancellationRequested) { error = new SigillUnreachableException("Sigill did not answer in time.", e); }

            if (resp is not null)
            {
                if (resp.StatusCode == HttpStatusCode.Unauthorized)
                {
                    resp.Dispose();
                    if (token is null) throw new SigillKeyRefusedException(_checksOnly ? NoKey : "Sigill does not take this API key (401).");
                    if (renewed) throw new SigillKeyRefusedException("Sigill does not take this key any more. Was the system disconnected?");
                    // Not done, since nobody was let in: ask for new access, once. A key that was disconnected is told so there.
                    if (attempt == Pauses.Length)
                        throw new SigillUnreachableException("Sigill did not let the call in, and it was the last try.", HttpStatusCode.Unauthorized);
                    renewed = true;
                    attempt++;
                    Forget(token);
                    continue;
                }
                if (token is not null && resp.StatusCode == HttpStatusCode.Forbidden && await CodeAsync(resp).ConfigureAwait(false) == "system_may_not")
                {
                    resp.Dispose();
                    throw new SigillKeyRefusedException("This system may not do that. An owner chooses what it may do when connecting it.");
                }
                if (!await RetryableAsync(resp).ConfigureAwait(false)) return resp;
            }

            var pause = resp is not null ? RetryAfter(resp) : error!.RetryAfter;
            pause ??= attempt < Pauses.Length ? TimeSpan.FromSeconds(Pauses[attempt] * RandomNumberGenerator.GetInt32(50, 101) / 100) : TimeSpan.Zero;
            if (attempt == Pauses.Length || waited >= Budget || Left() is { } left && left <= pause)
            {
                if (error is not null) throw error;
                // A 502 with a list of failures is an answer: every timestamp service failed. The caller tells.
                var status = (int)resp!.StatusCode;
                if (status == 409 || status == 502 && (await JsonAsync(resp).ConfigureAwait(false))?["failures"] is not null) return resp;
                resp.Dispose();
                throw new SigillUnreachableException($"Sigill is busy or away ({status}).", (HttpStatusCode)status);
            }
            resp?.Dispose();
            var wait = pause.Value < Budget - waited ? pause.Value : Budget - waited;
            await Delay(wait, ct).ConfigureAwait(false);
            waited += wait;
            attempt++;
        }
    }

    public async Task<string> AccessTokenAsync(CancellationToken ct)
    {
        if (_checksOnly) throw new SigillKeyRefusedException(NoKey);
        if (_key is null) throw new InvalidOperationException("Only a system's own key (sgk_…) gives access tokens.");
        var started = Clock();
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(_http.Timeout);
        TimeSpan? Left() => _http.Timeout == Timeout.InfiniteTimeSpan ? null : _http.Timeout - (Clock() - started);
        try
        {
            for (var attempt = 0; ; attempt++)
            {
                TimeSpan pause;
                try { return await TokenAsync(Left(), limit.Token).ConfigureAwait(false); }
                catch (SigillUnreachableException e) when (attempt < Pauses.Length)
                {
                    pause = e.RetryAfter ?? TimeSpan.FromSeconds(Pauses[attempt] * RandomNumberGenerator.GetInt32(50, 101) / 100);
                    if (Left() is { } left && left <= pause) throw;
                }
                await Delay(pause, limit.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException e) when (!ct.IsCancellationRequested)
        {
            throw new SigillUnreachableException("Sigill did not answer in time.", e);
        }
    }

    public async Task<ConnectionCheck> CheckAsync(CancellationToken ct)
    {
        ConnectionCheck found;
        if (_checksOnly)
        {
            Trace.TraceWarning("Sigill is not ready: " + NoKey);
            return new ConnectionCheck(false, NoKey, false, []);
        }
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(10));
        try
        {
            if (_key is not null)
            {
                await TokenAsync(null, limit.Token).ConfigureAwait(false);
                return new ConnectionCheck(true, null, false, _access?.May ?? []);
            }
            using var resp = await _http.GetAsync("/seal/certificates", limit.Token).ConfigureAwait(false);
            if (resp.IsSuccessStatusCode) return new ConnectionCheck(true, null, false, []);
            found = resp.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden
                ? new ConnectionCheck(false, "Sigill does not take this API key.", false, [])
                : new ConnectionCheck(false, $"Sigill is busy or away ({(int)resp.StatusCode}).", true, []);
        }
        catch (SigillKeyRefusedException e) { found = new ConnectionCheck(false, e.Message, false, []); }
        catch (Exception e) when (!ct.IsCancellationRequested) // a check at startup never stops the program
        {
            found = new ConnectionCheck(false, e is SigillUnreachableException ? e.Message
                : e is OperationCanceledException ? "Sigill did not answer in time." : $"Sigill could not be reached ({e.GetType().Name}).", true, []);
        }
        Trace.TraceWarning("Sigill is not ready: " + found.Problem);
        return found;
    }

    // ---------------------------------------------------------- access

    /// <summary>Puts access on the request; the token used, or null for a client that signs in with an API key of its own.</summary>
    private async Task<string?> AuthorizeAsync(HttpRequestMessage msg, TimeSpan? left, CancellationToken ct)
    {
        if (_key is null) return null;
        var token = await TokenAsync(left, ct).ConfigureAwait(false);
        msg.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return token;
    }

    private void Forget(string token)
    {
        var held = Volatile.Read(ref _access);
        if (held?.Token == token) Interlocked.CompareExchange(ref _access, null, held);
    }

    /// <summary>Fifteen minutes of access at a time, shared by all callers. Renewed after ten, so a short outage is never noticed.</summary>
    private async Task<string> TokenAsync(TimeSpan? left, CancellationToken ct)
    {
        var held = Volatile.Read(ref _access);
        var now = Clock();
        if (held is not null && now < held.RenewAt) return held.Token;
        if (held is not null && now < held.EndsAt)
        {
            // Still good. One caller renews it; when that fails the work goes on, and it is tried again in a while. It gets a part
            // of the time only, so that the call it is for can still be made.
            if (!_one.Wait(0)) return held.Token;
            try
            {
                using var soon = CancellationTokenSource.CreateLinkedTokenSource(ct);
                var part = (left ?? TimeSpan.FromSeconds(15)) / 3;
                soon.CancelAfter(part <= TimeSpan.Zero ? TimeSpan.Zero : part < TimeSpan.FromSeconds(5) ? part : TimeSpan.FromSeconds(5));
                return await FetchAsync(soon.Token).ConfigureAwait(false);
            }
            catch (Exception e) when (e is SigillUnreachableException or OperationCanceledException && !ct.IsCancellationRequested)
            {
                var again = now + TimeSpan.FromSeconds(30);
                Interlocked.CompareExchange(ref _access, held with { RenewAt = again < held.EndsAt ? again : held.EndsAt }, held);
                Trace.TraceWarning($"Sigill: access was not renewed, and is good for {(int)(held.EndsAt - now).TotalSeconds} more seconds: {e.Message}");
                return held.Token;
            }
            finally { _one.Release(); }
        }
        await _one.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            // Another caller may have got it while this one waited.
            held = Volatile.Read(ref _access);
            return held is not null && Clock() < held.RenewAt ? held.Token : await FetchAsync(ct).ConfigureAwait(false);
        }
        finally { _one.Release(); }
    }

    private async Task<string> FetchAsync(CancellationToken ct)
    {
        var asked = Clock();
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            // Signed for this address and no other: what one server is sent cannot be used at another.
            ["client_assertion"] = _key!.SignedRequest(_http.BaseAddress!.GetLeftPart(UriPartial.Path).TrimEnd('/')),
        });
        HttpResponseMessage resp;
        try { resp = await _http.PostAsync("/oauth/token", form, ct).ConfigureAwait(false); }
        catch (HttpRequestException e) { throw new SigillUnreachableException($"Sigill could not be reached ({e.Message}).", e); }
        using (resp)
        {
            var answer = await JsonAsync(resp).ConfigureAwait(false);
            string? Text(string name) => answer?[name] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
            if (resp.StatusCode == HttpStatusCode.OK && Text("access_token") is { } token)
            {
                var seconds = answer!["expires_in"] is JsonValue v && v.TryGetValue<double>(out var n) ? n : 900;
                Volatile.Write(ref _access, new Access(token, asked + TimeSpan.FromSeconds(seconds * 2 / 3), asked + TimeSpan.FromSeconds(seconds - 15),
                    (Text("scope") ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries)));
                return token;
            }
            // Only Sigill's own "no" is a no. Anything else is on our side, or on the way: try later.
            if (resp.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.Unauthorized && Text("error") is { } error)
            {
                Volatile.Write(ref _access, null);
                throw new SigillKeyRefusedException(Text("error_description") ?? error);
            }
            throw new SigillUnreachableException($"Sigill gave no access just now ({(int)resp.StatusCode}).", resp.StatusCode) { RetryAfter = RetryAfter(resp) };
        }
    }

    // ---------------------------------------------------------- answers

    private static TimeSpan? RetryAfter(HttpResponseMessage resp) =>
        resp.Headers.RetryAfter?.Delta is { } d ? (d > TimeSpan.FromSeconds(5) ? TimeSpan.FromSeconds(5) : d) : null;

    private static async Task<JsonObject?> JsonAsync(HttpResponseMessage resp)
    {
        try { return JsonNode.Parse(await resp.Content.ReadAsStringAsync().ConfigureAwait(false)) as JsonObject; }
        catch (JsonException) { return null; }
    }

    private static async Task<string?> CodeAsync(HttpResponseMessage resp) =>
        (await JsonAsync(resp).ConfigureAwait(false))?["code"] is JsonValue code && code.TryGetValue<string>(out var c) ? c : null;

    private static async Task<bool> RetryableAsync(HttpResponseMessage resp) =>
        (int)resp.StatusCode is 408 or 429 or 500 or 502 or 503 or 504
        || resp.StatusCode == HttpStatusCode.Conflict && await CodeAsync(resp).ConfigureAwait(false) == "idempotency_in_progress";
}
