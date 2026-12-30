using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.SignalR;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using OllamaManagementStudio.Shared;

namespace AgentService.Tests;

/// <summary>A management server and a CA, reduced to what an agent sees of them.</summary>
public sealed class FakeServer : IAsyncDisposable
{
    public const string JoinToken = "join-token";
    public static readonly string ApiKey = WrongKey();
    public const string Issuer = "oms:test";

    private readonly X509Certificate2 _certificate = CreateSelfSigned();
    private WebApplication _app = null!;

    public Guid AgentId { get; } = Guid.NewGuid();
    public Guid UserId { get; } = Guid.NewGuid();
    public Guid KeyId { get; } = Guid.NewGuid();
    public ECDsa SigningKey { get; } = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    public string AcceptedJoinToken { get; set; } = JoinToken;
    public TimeSpan IssuedAgo { get; set; } = TimeSpan.FromMinutes(5);
    /// <summary>The CA's answer instead of a certificate.</summary>
    public int? CaStatus { get; set; }
    public string[] CertificateNames { get; set; } = ["Agent.Test", "127.0.0.1"];
    public string[] KeyModels { get; set; } = ["allowed"];

    public X509Certificate2 Root { get; } = CreateRoot();
    public string AnchorPem => _certificate.ExportCertificatePem();
    public string Fingerprint => CertificateTrust.Fingerprint(_certificate);
    public string Url { get; private set; } = "";
    public IAgentClient Agent => _app.Services.GetRequiredService<IHubContext<FakeHub, IAgentClient>>().Clients.All;

    public ConcurrentQueue<string> Paths { get; } = new();
    public ConcurrentQueue<byte[]> SigningRequests { get; } = new();
    public ConcurrentQueue<CommandUpdate> Updates { get; } = new();
    public ConcurrentQueue<string> Violations { get; } = new();
    public byte[]? AgentKey { get; private set; }
    public AgentStatus? Status { get; set; }
    public string? ConnectionId { get; set; }

    public int Count(string path) => Paths.Count(p => p == path);

    public static async Task<FakeServer> StartAsync()
    {
        var fake = new FakeServer();
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseKestrelHttpsConfiguration();
        builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0, l => l.UseHttps(fake._certificate)));
        builder.Services.AddSignalR();
        builder.Services.AddSingleton(fake);

        var app = fake._app = builder.Build();
        app.Use((context, next) =>
        {
            fake.Paths.Enqueue(context.Request.Path.Value!);
            return next();
        });
        app.MapGet(ServerRoutes.TrustAnchor, () => fake.AnchorPem);
        app.MapGet(ServerRoutes.Jwks, fake.Jwks);
        app.MapPost(ServerRoutes.AgentEnroll, (EnrollRequest request) =>
        {
            if (request.Token != fake.AcceptedJoinToken) return Results.Unauthorized();
            fake.AgentKey = Convert.FromBase64String(request.PublicKey);
            return Results.Ok(new EnrollResponse(fake.AgentId, "test-agent", Issuer, fake.CertificateNames));
        });
        app.MapPost(ServerRoutes.AgentToken, async (AgentTokenRequest request) =>
        {
            using var key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(fake.AgentKey, out _);
            var result = await new JsonWebTokenHandler().ValidateTokenAsync(request.Assertion, new TokenValidationParameters
            {
                ValidIssuer = fake.AgentId.ToString(),
                ValidAudience = TokenConstants.ServerAudience,
                IssuerSigningKey = new ECDsaSecurityKey(key),
                CryptoProviderFactory = new CryptoProviderFactory { CacheSignatureProviders = false },
            });
            return result.IsValid ? Results.Ok(new TokenResponse("hub-token", "Bearer", 900)) : Results.Unauthorized();
        });
        app.MapPost(ServerRoutes.Token, (HttpContext context, TokenRequest request) =>
            context.Request.Headers.Authorization == $"Bearer {ApiKey}" && request.Agent == fake.AgentId.ToString()
                ? Results.Ok(new TokenResponse(fake.CreateToken(models: fake.KeyModels), "Bearer", 900))
                : Results.Unauthorized());
        app.MapHub<FakeHub>(ServerRoutes.AgentHub);

        await app.StartAsync();
        fake.Url = app.Urls.Single();
        return fake;
    }

    public Task StopAsync() => _app.StopAsync();

    private object Jwks()
    {
        var p = SigningKey.ExportParameters(false);
        return new { keys = new[] { new { kty = "EC", crv = "P-256", use = "sig", alg = "ES256", kid = "k1", x = Base64UrlEncoder.Encode(p.Q.X), y = Base64UrlEncoder.Encode(p.Q.Y) } } };
    }

    public string CreateToken(string scope = Scopes.Infer, string[]? models = null, string issuer = Issuer, string? audience = null,
        DateTime? expires = null, DateTime? issued = null, SigningCredentials? credentials = null) =>
        new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = issuer,
            Audience = audience ?? TokenConstants.AgentAudience(AgentId),
            IssuedAt = issued ?? DateTime.UtcNow,
            Expires = expires ?? DateTime.UtcNow.AddMinutes(15),
            Claims = new Dictionary<string, object>
            {
                ["sub"] = UserId.ToString(),
                [TokenConstants.KeyIdClaim] = KeyId.ToString(),
                [TokenConstants.ScopeClaim] = scope,
                [TokenConstants.ModelsClaim] = models ?? ["allowed"],
            },
            SigningCredentials = credentials ?? new SigningCredentials(new ECDsaSecurityKey(SigningKey) { KeyId = "k1" }, SecurityAlgorithms.EcdsaSha256),
        });

    /// <summary>Well formed, and unknown to the server.</summary>
    public static string WrongKey() => $"oms_{Guid.NewGuid():N}_{Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32))}";

    public X509Certificate2 Issue(byte[] csr)
    {
        SigningRequests.Enqueue(csr);
        var request = CertificateRequest.LoadSigningRequest(csr, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
        return request.Create(Root, DateTimeOffset.UtcNow - IssuedAgo, DateTimeOffset.UtcNow.AddDays(10), RandomNumberGenerator.GetBytes(8));
    }

    private static X509Certificate2 CreateSelfSigned()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=fake server", key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        san.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(san.Build());
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
        return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pkcs12), null);
    }

    private static X509Certificate2 CreateRoot()
    {
        var request = new CertificateRequest("CN=fake root", ECDsa.Create(ECCurve.NamedCurves.nistP256), HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-60), DateTimeOffset.UtcNow.AddDays(60));
    }

    public ValueTask DisposeAsync() => _app.DisposeAsync();
}

public class FakeHub(FakeServer server) : Hub<IAgentClient>, IAgentHub
{
    public Task<AgentWelcome> Hello(AgentStatus status)
    {
        if (Context.GetHttpContext()!.Request.Headers.Authorization != "Bearer hub-token") throw new HubException("Not signed in.");
        server.Status = status;
        server.ConnectionId = Context.ConnectionId;
        return Task.FromResult(new AgentWelcome(server.CertificateNames, []));
    }

    public Task ReportStatus(AgentStatus status)
    {
        RequireHello();
        server.Status = status;
        return Task.CompletedTask;
    }

    public Task ReportCommand(CommandUpdate update)
    {
        RequireHello();
        server.Updates.Enqueue(update);
        return Task.CompletedTask;
    }

    public Task<CertificateIssueResponse> RequestCertificate(CertificateIssueRequest request)
    {
        RequireHello();
        var csr = Convert.FromBase64String(request.Csr);
        if (server.CaStatus is not { } status) return Task.FromResult(new CertificateIssueResponse(server.Issue(csr).ExportCertificatePem(), null));
        server.SigningRequests.Enqueue(csr);
        // The messages of Shared's EstException, as the real server passes them on
        return Task.FromResult(new CertificateIssueResponse(null, status == 202 ? "The CA is holding the request for approval." : $"The CA answered {status}: refused"));
    }

    private void RequireHello()
    {
        if (server.ConnectionId == Context.ConnectionId) return;
        server.Violations.Enqueue("A call came before Hello.");
        throw new HubException("Call Hello first.");
    }
}
