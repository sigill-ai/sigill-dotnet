// What the README's examples take for granted: the reader's own things.
global using System.Diagnostics;
global using System.Text;
global using System.Text.Json.Nodes;
global using Microsoft.Extensions.DependencyInjection;
global using Microsoft.Extensions.Logging;
global using Sigill.Sdk;

namespace Readme;

interface IEvidenceStore { Task WriteAsync(string id, JsonObject json); }
record AiCallContext(string PurposeCategory, string ServiceId, string TenantId, string ActivityName, string TraceId);
record ModelInvocation(string Provider, string ModelName, JsonObject ParametersAsJson, string PromptText);
record ModelResponse(string OutputText);
class LedgerTools;
record Caller(string SessionId, string Firm, string Client, string User);
class Mandates { public ValueTask<AgentControlSet?> FindAsync(string? tenant, string? client, CancellationToken ct) => throw new NotImplementedException(); }
class Builder { public IServiceCollection Services = null!; }

#pragma warning disable CS8618, CS0649
partial class Blocks
{
    SigillClient client, verifierClient, sigill;
    ILogger logger, log;
    IServiceCollection services;
    Dictionary<string, string> configuration;
    Builder builder;
    Mandates mandates;
    HashSet<string> writes;
    IPolicyEngine engine;

    Guid certId, verifierCertId, evaluatorCert, certificateId, operationId;
    byte[] document, p7s, tsrBytes, pdf, artifact, promptBytes, responseBytes, answerBytes, taskBytes, systemPromptBytes, toolSchemasJson,
        allowlistAndLimitsJson, modelAndSamplingJson, controlSetJson, controlSetBytes, ticketBeforeJson, argsJson, resultJson,
        refundArgs, toolManifestEntry, approvalReceiptJson, approverIdToken, someBytes;
    JsonObject ticketAfter, jsonObj, envelopeJson;
    AiEvidenceEnvelopeInput envelope, input;
    SealedAiEvidenceEnvelope sealed_;
    Dictionary<string, byte[]> payloads;

    AgentRun run;
    AgentRunBundle bundle;
    AgentDefinition agent, reviewerAgent;
    AgentRunOptions options, reviewerOptions;
    IReadOnlyList<JsonObject> events;
    string agentId, correlationId, signedPars0;

    void Save(byte[] bytes) { }
    byte[] Load() => [];
    void Store(string session, AgentRunBundle b) { }
    Task SaveForLaterAsync(AiEvidenceEnvelopeInput e, Dictionary<string, byte[]> p) => Task.CompletedTask;
    Task PersistForAsyncSealing(AiEvidenceEnvelopeInput e, Dictionary<string, byte[]> p) => Task.CompletedTask;
    Task Persist(SealedAiEvidenceEnvelope e) => Task.CompletedTask;
    Task<byte[]> ReadCustomerAsync(byte[] args) => Task.FromResult(args);
    Task<byte[]> RefundAsync(byte[] args, CancellationToken ct) => Task.FromResult(args);
    Caller Authenticate(object context) => throw new NotImplementedException();
}
