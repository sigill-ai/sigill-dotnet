// Licensed to Sigill under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using FluentAssertions;
using Xunit;

namespace Sigill.Sdk.Tests;

/// <summary>The system's own key, and what happens when Sigill does not answer (the Python SDK's test_connection.py).</summary>
public class ConnectionTests
{
    private const string System_ = "0f8b7c1e-5a34-4d0e-9a57-3f0b1c2d4e5f";
    private static readonly byte[] D = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
    private static readonly string Key = "sgk_" + Convert.ToBase64String(Convert.FromHexString(System_.Replace("-", "")).Concat(D).ToArray())
        .Replace('+', '-').Replace('/', '_');
    private static readonly Guid Cert = Guid.NewGuid();

    /// <summary>Stands in for the service. The scripts hold what the next calls get: a status, a response or an exception.</summary>
    private sealed class Sigill : HttpMessageHandler
    {
        public List<Dictionary<string, string>> Asked { get; } = new();
        public List<(string? Token, string? IdempotencyKey, string Body)> Calls { get; } = new();
        public Queue<object> TokenScript { get; } = new();
        public Queue<object> Script { get; } = new();
        public HashSet<string> Live { get; } = new();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage r, CancellationToken ct)
        {
            var body = r.Content is null ? "" : await r.Content.ReadAsStringAsync(ct);
            await Task.Yield();
            lock (this)
            {
                if (r.RequestUri!.AbsolutePath == "/oauth/token")
                {
                    r.Headers.Authorization.Should().BeNull();
                    Asked.Add(body.Split('&').Select(p => p.Split('=')).ToDictionary(p => p[0], p => Uri.UnescapeDataString(p[1])));
                    if (TokenScript.Count > 0) return Next(TokenScript);
                    var token = $"access-{Asked.Count}";
                    Live.Add(token);
                    return Json(HttpStatusCode.OK, $$"""{"access_token":"{{token}}","expires_in":900,"scope":"stamp seal"}""");
                }
                Calls.Add((r.Headers.Authorization?.Parameter, r.Headers.TryGetValues("Idempotency-Key", out var k) ? k.Single() : null, body));
                if (Script.Count > 0) return Next(Script);
                return Live.Contains(r.Headers.Authorization?.Parameter ?? "")
                    ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(Encoding.ASCII.GetBytes("proof")) }
                    : new HttpResponseMessage(HttpStatusCode.Unauthorized);
            }
        }

        private static HttpResponseMessage Next(Queue<object> script) => script.Dequeue() switch
        {
            Exception e => throw e,
            HttpResponseMessage m => m,
            var status => new HttpResponseMessage((HttpStatusCode)(int)status),
        };
    }

    private static HttpResponseMessage Json(HttpStatusCode status, string json) =>
        new(status) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    private TimeSpan _now = TimeSpan.FromSeconds(1000); // moves only when the SDK waits, or a test moves it

    private SigillClient Client(Sigill sigill, int timeout = 30)
    {
        var client = SigillClient.WithKey(new HttpClient(sigill) { BaseAddress = new Uri("https://api.sigill.test"), Timeout = TimeSpan.FromSeconds(timeout) }, Key);
        client.Clock = () => _now;
        client.RetryDelay = (d, _) => { _now += d; return Task.CompletedTask; };
        return client;
    }

    private static async Task<string> Seal(SigillClient c) => Encoding.ASCII.GetString(await c.SealCadesAsync("a document"u8.ToArray(), Cert));

    private static void Fill(Queue<object> q, params object[] what) { foreach (var w in what) q.Enqueue(w); }

    // ------------------------------------------------------------ the key

    [Fact]
    public async Task The_key_signs_a_short_request_and_is_never_sent()
    {
        var sigill = new Sigill();
        (await Seal(Client(sigill))).Should().Be("proof");

        static byte[] Unb64(string s) => Convert.FromBase64String(s.Replace('-', '+').Replace('_', '/') + new string('=', (4 - s.Length % 4) % 4));
        var form = sigill.Asked.Single();
        form["grant_type"].Should().Be("client_credentials");
        var parts = form["client_assertion"].Split('.');
        var claims = JsonNode.Parse(Unb64(parts[1]))!;
        new[] { "iss", "sub", "aud" }.Select(n => claims[n]!.GetValue<string>()).Should().Equal(System_, System_, "https://api.sigill.test");
        using var key = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, D = D });
        key.VerifyData(Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]), Unb64(parts[2]), HashAlgorithmName.SHA256).Should().BeTrue();
        string.Join(" ", form.Values.Concat(sigill.Calls.Select(c => c.ToString()))).Should().NotContain(Key[4..]);
    }

    [Fact]
    public async Task Checking_needs_no_key_and_nothing_else_is_sent_without_one()
    {
        var sigill = new Sigill();
        using var client = SigillClient.ForChecking(sigill, "https://api.sigill.test", null);
        client.RetryDelay = (_, _) => Task.CompletedTask;
        Fill(sigill.Script, 404);
        (await client.LookupAsync("a document"u8.ToArray())).Should().BeNull();
        Fill(sigill.Script, Json(HttpStatusCode.OK, """{"cades":{"isValid":true}}"""));
        await client.VerifyCadesAsync("a document"u8.ToArray(), "proof"u8.ToArray());
        sigill.Calls.Should().HaveCount(2).And.OnlyContain(c => c.Token == null);

        await FluentActions.Awaiting(() => Seal(client)).Should().ThrowAsync<SigillKeyRefusedException>().WithMessage("No key.*");
        await FluentActions.Awaiting(() => client.GetEvidenceRecordAsync("a document"u8.ToArray())).Should().ThrowAsync<SigillKeyRefusedException>();
        await FluentActions.Awaiting(() => client.GetAccessTokenAsync()).Should().ThrowAsync<SigillKeyRefusedException>();
        await FluentActions.Awaiting(() => client.DeliverAgentRunAsync(new AgentRunBundle(null, null, []))).Should().ThrowAsync<SigillKeyRefusedException>();
        (await client.CheckConnectionAsync()).Problem.Should().StartWith("No key.");
        sigill.Calls.Should().HaveCount(2);
        sigill.Asked.Should().BeEmpty();
    }

    [Fact]
    public void Half_a_key_is_told_at_once_and_not_repeated_in_the_message()
    {
        foreach (var bad in new[] { Key[..^3], Key + "AAAA", "sgk_", Key[..^1] + "!", "sgk_" + new string('A', 64), $"\"{Key}\"", "SIGILL_KEY=" + Key })
            FluentActions.Invoking(() => new SigillClient(bad)).Should().Throw<ArgumentException>()
                .Where(e => e.Message.Contains("whole key") && (bad.Length < 8 || !e.Message.Contains(bad)));
    }

    [Fact]
    public void An_authorization_header_beside_the_key_is_refused()
    {
        var http = new HttpClient { BaseAddress = new Uri("https://api.sigill.test") };
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", "old");
        FluentActions.Invoking(() => SigillClient.WithKey(http, Key)).Should().Throw<ArgumentException>();
    }

    [Fact]
    public void Only_one_constructor_takes_an_HttpClient() =>
        // IHttpClientFactory's typed clients throw on two, so a second one breaks programs that register this class.
        typeof(SigillClient).GetConstructors().Count(c => c.GetParameters().Any(p => p.ParameterType == typeof(HttpClient))).Should().Be(1);

    [Fact]
    public async Task Callers_share_one_access()
    {
        var sigill = new Sigill();
        var client = Client(sigill);
        await Task.WhenAll(Enumerable.Range(0, 12).Select(_ => Seal(client)));
        sigill.Calls.Should().HaveCount(12);
        sigill.Asked.Should().ContainSingle();
    }

    // ------------------------------------------- when Sigill does not answer

    [Fact]
    public async Task Access_is_renewed_early_and_an_outage_meanwhile_is_not_noticed()
    {
        var sigill = new Sigill();
        var client = Client(sigill);
        await Seal(client);
        _now += TimeSpan.FromSeconds(590);
        await Seal(client);
        sigill.Asked.Should().HaveCount(1);
        _now += TimeSpan.FromSeconds(20); // past ten minutes: renewed, but Sigill gives none just now
        Fill(sigill.TokenScript, 503);
        (await Seal(client)).Should().Be("proof");
        (await Seal(client)).Should().Be("proof");
        sigill.Asked.Should().HaveCount(2);
        _now += TimeSpan.FromSeconds(31);
        await Seal(client);
        sigill.Asked.Should().HaveCount(3);
        sigill.Calls.Last().Token.Should().Be("access-3");
    }

    [Fact]
    public async Task A_call_is_repeated_as_the_same_request_and_every_try_for_access_is_signed_anew()
    {
        var sigill = new Sigill();
        Fill(sigill.TokenScript, 503, new HttpRequestException("slow"));
        Fill(sigill.Script, new HttpRequestException("down"), 502);
        (await Seal(Client(sigill))).Should().Be("proof");
        sigill.Asked.Select(a => a["client_assertion"]).Distinct().Should().HaveCount(3);
        sigill.Calls.Should().HaveCount(3);
        sigill.Calls.Select(c => c.IdempotencyKey).Distinct().Should().ContainSingle().Which.Should().NotBeNullOrEmpty();
        sigill.Calls.Select(c => c.Body).Distinct().Should().ContainSingle();
    }

    [Fact]
    public async Task Two_calls_never_share_an_idempotency_key()
    {
        var sigill = new Sigill();
        var client = Client(sigill);
        await Seal(client);
        await Seal(client);
        sigill.Calls.Select(c => c.IdempotencyKey).Distinct().Should().HaveCount(2);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(408)]
    [InlineData(500)]
    [InlineData(429)]
    [InlineData(502)]
    [InlineData(503)]
    [InlineData(504)]
    public async Task It_gives_up_in_time_with_one_error(int status)
    {
        var sigill = new Sigill();
        for (var i = 0; i < 20; i++) Fill(sigill.Script, status == 0 ? new HttpRequestException("down") : status);
        var began = _now;
        var e = await FluentActions.Awaiting(() => Seal(Client(sigill))).Should().ThrowAsync<SigillUnreachableException>();
        e.Which.StatusCode.Should().Be(status == 0 ? null : (HttpStatusCode)status);
        (_now - began).Should().BeLessThanOrEqualTo(TimeSpan.FromSeconds(10));
        sigill.Calls.Should().HaveCount(5);
    }

    [Fact]
    public async Task The_callers_own_limit_holds_for_all_attempts_together()
    {
        var sigill = new Sigill();
        for (var i = 0; i < 20; i++) Fill(sigill.Script, 503);
        var began = _now;
        await FluentActions.Awaiting(() => Seal(Client(sigill, timeout: 2))).Should().ThrowAsync<SigillUnreachableException>();
        (_now - began).Should().BeLessThanOrEqualTo(TimeSpan.FromSeconds(2));
    }

    [Fact]
    public async Task Renewed_access_counts_as_one_of_the_five_tries()
    {
        var sigill = new Sigill();
        Fill(sigill.Script, 503, 503, 503, 503, 401);
        await FluentActions.Awaiting(() => Seal(Client(sigill))).Should().ThrowAsync<SigillUnreachableException>();
        sigill.Calls.Should().HaveCount(5);
    }

    [Fact]
    public async Task A_key_with_a_space_around_it_is_still_the_key()
    {
        var sigill = new Sigill();
        var client = SigillClient.WithKey(new HttpClient(sigill) { BaseAddress = new Uri("https://api.sigill.test") }, $" {Key}\n");
        (await Seal(client)).Should().Be("proof");
        // The other way in builds its own HttpClient: what matters is that it is taken for a system's key, and so never sent.
        SystemKey.Is(Key).Should().BeTrue();
        FluentActions.Invoking(() => new SigillClient(" " + Key).Dispose()).Should().NotThrow();
        FluentActions.Invoking(() => new SigillClient(" x" + Key)).Should().Throw<ArgumentException>();
        // In SIGILL_KEY, what is not a whole key is an error and never sent as if it were an API key.
        var before = Environment.GetEnvironmentVariable("SIGILL_KEY");
        try
        {
            Environment.SetEnvironmentVariable("SIGILL_KEY", Key[4..]);
            FluentActions.Invoking(() => new SigillClient()).Should().Throw<ArgumentException>();
            Environment.SetEnvironmentVariable("SIGILL_KEY", Key);
            FluentActions.Invoking(() => new SigillClient().Dispose()).Should().NotThrow();
        }
        finally { Environment.SetEnvironmentVariable("SIGILL_KEY", before); }
    }

    [Fact]
    public async Task A_wrong_api_key_is_refused()
    {
        var sigill = new Sigill();
        var http = new HttpClient(sigill) { BaseAddress = new Uri("https://api.sigill.test") };
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", "old");
        await FluentActions.Awaiting(() => Seal(new SigillClient(http))).Should().ThrowAsync<SigillKeyRefusedException>();
        sigill.Calls.Should().ContainSingle();
    }

    /// <summary>Takes everything but a renewal, which hangs.</summary>
    private sealed class RenewalHangs(Sigill inner) : DelegatingHandler(inner)
    {
        public bool Hang;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage r, CancellationToken ct)
        {
            if (Hang && r.RequestUri!.AbsolutePath == "/oauth/token") await Task.Delay(Timeout.Infinite, ct);
            return await base.SendAsync(r, ct);
        }
    }

    [Fact]
    public async Task A_renewal_that_hangs_leaves_time_for_the_call()
    {
        var handler = new RenewalHangs(new Sigill());
        using var client = SigillClient.WithKey(new HttpClient(handler) { BaseAddress = new Uri("https://api.sigill.test"), Timeout = TimeSpan.FromSeconds(3) }, Key);
        client.Clock = () => _now;
        await Seal(client);
        _now += TimeSpan.FromSeconds(660);
        handler.Hang = true;
        (await Seal(client)).Should().Be("proof");
    }

    private sealed class Silent : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage r, CancellationToken ct)
        {
            await Task.Delay(Timeout.Infinite, ct);
            throw new InvalidOperationException();
        }
    }

    [Fact]
    public async Task No_answer_at_all_ends_in_time_and_a_cancelled_call_is_cancelled()
    {
        using var client = SigillClient.WithKey(new HttpClient(new Silent()) { BaseAddress = new Uri("https://api.sigill.test"), Timeout = TimeSpan.FromMilliseconds(300) }, Key);
        await FluentActions.Awaiting(() => Seal(client)).Should().ThrowAsync<SigillUnreachableException>().WaitAsync(TimeSpan.FromSeconds(20));
        using var patient = SigillClient.WithKey(new HttpClient(new Silent()) { BaseAddress = new Uri("https://api.sigill.test"), Timeout = TimeSpan.FromMinutes(5) }, Key);
        using var cancel = new CancellationTokenSource(50);
        await FluentActions.Awaiting(() => patient.SealCadesAsync([1], Cert, cancellationToken: cancel.Token)).Should().ThrowAsync<OperationCanceledException>();
    }

    [Fact]
    public async Task Retry_after_is_followed()
    {
        var sigill = new Sigill();
        var busy = new HttpResponseMessage((HttpStatusCode)429);
        busy.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromSeconds(3));
        Fill(sigill.Script, busy);
        var began = _now;
        await Seal(Client(sigill));
        (_now - began).Should().Be(TimeSpan.FromSeconds(3));
    }

    [Fact]
    public async Task A_refused_key_is_told_apart_and_never_tried_again()
    {
        var sigill = new Sigill();
        Fill(sigill.TokenScript, Json(HttpStatusCode.Unauthorized, """{"error":"invalid_client","error_description":"It was disconnected."}"""));
        await FluentActions.Awaiting(() => Seal(Client(sigill))).Should().ThrowAsync<SigillKeyRefusedException>().WithMessage("It was disconnected.");
        sigill.Asked.Should().ContainSingle();
        sigill.Calls.Should().BeEmpty();
    }

    [Fact]
    public async Task A_no_from_something_on_the_way_is_not_a_refused_key()
    {
        var sigill = new Sigill();
        for (var i = 0; i < 20; i++) Fill(sigill.TokenScript, new HttpResponseMessage(HttpStatusCode.Forbidden) { Content = new StringContent("<html>proxy</html>") });
        await FluentActions.Awaiting(() => Seal(Client(sigill))).Should().ThrowAsync<SigillUnreachableException>();
    }

    [Fact]
    public async Task Lost_access_is_asked_for_again_once()
    {
        var sigill = new Sigill();
        var client = Client(sigill);
        await Seal(client);
        sigill.Live.Clear();
        (await Seal(client)).Should().Be("proof");
        sigill.Asked.Should().HaveCount(2);
        for (var i = 0; i < 20; i++) Fill(sigill.Script, 401);
        await FluentActions.Awaiting(() => Seal(client)).Should().ThrowAsync<SigillKeyRefusedException>();
        sigill.Asked.Should().HaveCount(3);
    }

    [Fact]
    public async Task What_a_system_may_not_do_is_said()
    {
        var sigill = new Sigill();
        Fill(sigill.Script, Json(HttpStatusCode.Forbidden, """{"code":"system_may_not","may":"stamp"}"""));
        await FluentActions.Awaiting(() => Seal(Client(sigill))).Should().ThrowAsync<SigillKeyRefusedException>().WithMessage("*may not*");
        sigill.Calls.Should().ContainSingle();
    }

    [Fact]
    public async Task Access_for_other_tools_is_given_and_tried_again()
    {
        var sigill = new Sigill();
        Fill(sigill.TokenScript, 503, new HttpRequestException("away"));
        var client = Client(sigill);
        (await client.GetAccessTokenAsync()).Should().Be("access-3").And.Be(await client.GetAccessTokenAsync());

        Fill(sigill.TokenScript, Json(HttpStatusCode.Unauthorized, """{"error":"invalid_client"}"""));
        await FluentActions.Awaiting(() => Client(sigill).GetAccessTokenAsync()).Should().ThrowAsync<SigillKeyRefusedException>();

        Fill(sigill.TokenScript, 503, 503, 503, 503, 503, 503);
        await FluentActions.Awaiting(() => Client(sigill).GetAccessTokenAsync()).Should().ThrowAsync<SigillUnreachableException>();
        sigill.TokenScript.Should().ContainSingle("it is told after five tries");
        await FluentActions.Awaiting(() => new SigillClient("old-key").GetAccessTokenAsync()).Should().ThrowAsync<InvalidOperationException>();
    }

    [Fact]
    public async Task Access_for_other_tools_keeps_to_the_time_given_and_the_wait_asked_for()
    {
        var sigill = new Sigill();
        var busy = new HttpResponseMessage((HttpStatusCode)429);
        busy.Headers.Add("Retry-After", "3");
        Fill(sigill.TokenScript, busy);
        var start = _now;
        (await Client(sigill).GetAccessTokenAsync()).Should().Be("access-2");
        (_now - start).Should().Be(TimeSpan.FromSeconds(3));

        Fill(sigill.TokenScript, 503, 503, 503, 503, 503);
        start = _now;
        await FluentActions.Awaiting(() => Client(sigill, timeout: 1).GetAccessTokenAsync()).Should().ThrowAsync<SigillUnreachableException>();
        (_now - start).Should().BeLessThanOrEqualTo(TimeSpan.FromSeconds(1));
    }

    [Fact]
    public async Task The_check_at_startup_never_throws()
    {
        var sigill = new Sigill();
        var found = await Client(sigill).CheckConnectionAsync();
        found.Ok.Should().BeTrue();
        found.May.Should().Equal("stamp", "seal");
        foreach (var (answer, later) in new (object, bool)[] { (new HttpRequestException("down"), true), (503, true), (new InvalidOperationException("odd"), true),
                     (Json(HttpStatusCode.Unauthorized, """{"error":"invalid_client"}"""), false) })
        {
            Fill(sigill.TokenScript, answer);
            found = await Client(sigill).CheckConnectionAsync();
            found.Ok.Should().BeFalse();
            found.TryLater.Should().Be(later);
            found.Problem.Should().NotBeNullOrEmpty();
        }
    }

    [Fact]
    public void An_api_key_still_works_and_says_when_it_stops()
    {
        using var told = new StringWriter();
        using var listener = new System.Diagnostics.TextWriterTraceListener(told);
        System.Diagnostics.Trace.Listeners.Add(listener);
        try
        {
            new SigillClient("eyJ.login.token").Dispose();
            new SigillClient(Key).Dispose();
            told.ToString().Should().NotContain("API keys stop");
            new SigillClient("old-key").Dispose();
            told.ToString().Should().Contain("31 January 2027").And.NotContain("old-key");
        }
        finally { System.Diagnostics.Trace.Listeners.Remove(listener); }
    }
}
