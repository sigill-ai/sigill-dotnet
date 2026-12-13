// Licensed to Sigill under the Apache License, Version 2.0.
// SPDX-License-Identifier: Apache-2.0

// The enforcement examples (examples/Sigill.Sdk.Examples) against the stub signer and the Cedar core.

using System;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using FluentAssertions;
using Sigill.Sdk.Examples;
using Xunit;

namespace Sigill.Sdk.Tests;

public partial class AgentRunTests
{
    [Fact]
    public void ExamplesControlSet_IsStrictlyValid_AndEnforces()
    {
        AgentPolicy.ValidateStrict(EnforcementScenarios.ControlSet(), TestEngine.Shared).Should().BeEmpty();
        AgentPolicy.Enforcement(EnforcementScenarios.ControlSet()).Mode.Should().Be("enforce");
    }

    [Fact]
    public async Task McpServerExample_RunsAgainstTheStubSigner_AndVerifies()
    {
        var sealer = new StubSealer { GenTime = () => DateTime.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture) };
        using var client = Client(sealer);
        var output = new StringWriter();
        var results = await McpLedgerServer.RunAsync(client, Cert, TestEngine.Shared, StubVerify, output);
        var text = output.ToString();
        results.Should().HaveCount(3).And.OnlyContain(r => r.Verdict == "run_finalized" && r.Checks["enforcement"] == "ok", text);
        text.Should().Contain("post_voucher(bakery): ok — voucher 4471 posted for bakery")
            .And.Contain("send_invoice(plumber): REFUSED — Sigill guard refused this tool call (rule). Denied by policy rule read-only.")
            .And.Contain("read_ledger(florist): REFUSED — Sigill guard refused this tool call (rule). Denied by policy rule no-mandate.")
            .And.Contain("under mandate-read-only:").And.Contain("under mandate-full:").And.Contain("under sigill-no-mandate:");
        string.Concat(sealer.Requests.Select(r => r.ToJsonString())).Should().NotContain("1250.00").And.NotContain("accountant-7").And.NotContain("vouchers this month")
            .And.NotContain("bakery").And.NotContain("plumber").And.NotContain("florist").And.NotContain("acme"); // no client leaves the process
    }

    [Theory]
    [InlineData("loop", 1, "run halted")]
    [InlineData("graph", 2, "branch research: done")]
    [InlineData("approval", 1, "retry allowed: {\"refunded\":true}")]
    public async Task Examples_RunAgainstTheStubSigner_AndVerify(string name, int runs, string says)
    {
        var sealer = new StubSealer { GenTime = () => DateTime.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture) };
        using var client = Client(sealer);
        var output = new StringWriter();
        var results = await EnforcementScenarios.RunAsync(name, client, Cert, TestEngine.Shared, StubVerify, output);
        var text = output.ToString();
        results.Should().HaveCount(runs);
        results.Should().OnlyContain(r => r.Verdict == "run_finalized" && r.Checks["enforcement"] == "ok", text);
        text.Should().Contain(says).And.NotContain("finding:");
        switch (name)
        {
            case "loop":
                text.Should().Contain("attempt 3: denied (rule: no-file-deletion), run halted").And.Contain("the agent's next step is refused");
                break;
            case "graph":
                text.Should().Contain("branch cleanup: denied (rule: no-file-deletion), branch stopped");
                text.Split('\n').Count(l => l.Contains("guard: denied")).Should().Be(1);
                break;
            case "approval":
                text.Should().Contain("refund denied (rule: refund-needs-approval)");
                break;
        }
    }
}
