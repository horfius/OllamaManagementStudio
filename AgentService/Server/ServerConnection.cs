using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AgentService.State;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using OllamaManagementStudio.Shared;

namespace AgentService.Server;

/// <summary>Trust, identity and HTTP access to the management server.</summary>
public sealed class ServerConnection : IDisposable
{
    private static readonly JsonWebTokenHandler TokenHandler = new() { SetDefaultTimesOnTokenCreation = false };
    private readonly AgentStore _store;
    private readonly ECDsa _identity = ECDsa.Create();
    private volatile X509Certificate2[] _anchors;

    public ServerConnection(AgentStore store, string? serverUrl = null)
    {
        _store = store;
        _anchors = [.. CertificateTrust.LoadPem(store.State.AnchorsPem)];
        _identity.ImportFromPem(store.State.IdentityKeyPem);
        BaseAddress = ParseAddress(string.IsNullOrWhiteSpace(serverUrl) ? store.State.ServerUrl : serverUrl);
        Http = CreateClient(BaseAddress, Validate);
    }

    public Uri BaseAddress { get; }

    public HttpClient Http { get; }

    public bool Validate(object sender, X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors) =>
        CertificateTrust.Validate(certificate, chain, errors, _anchors) ||
        (_store.State.SystemTrust && CertificateTrust.Validate(certificate, chain, errors, []));

    /// <summary>Keeps the previous anchor, because the server announces the new one before it switches.</summary>
    public void AddAnchor(string pem)
    {
        var added = CertificateTrust.LoadPem(pem);
        if (added.Count != 1) throw new CryptographicException("Expected exactly one trust anchor.");
        X509Certificate2[] anchors = [.. added.Concat(_anchors).DistinctBy(CertificateTrust.Fingerprint).Take(2)];
        _store.UpdateState(s => s with { AnchorsPem = string.Join('\n', anchors.Select(a => a.ExportCertificatePem())) });
        _anchors = anchors;
    }

    /// <summary>Signs in with the identity key. The certificate plays no part, so its expiry cannot lock the agent out.</summary>
    public async Task<string?> GetHubTokenAsync()
    {
        using var response = await Http.PostAsJsonAsync(ServerRoutes.AgentToken, new AgentTokenRequest(CreateAssertion()));
        if (!response.IsSuccessStatusCode)
            throw new HttpRequestException($"The server refused this agent's identity ({(int)response.StatusCode}). Check that the agent still exists and that both clocks are right.");
        return (await response.Content.ReadFromJsonAsync<TokenResponse>())!.AccessToken;
    }

    private string CreateAssertion()
    {
        var now = DateTime.UtcNow;
        var id = _store.State.AgentId.ToString("D");
        return TokenHandler.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = id,
            Audience = TokenConstants.ServerAudience,
            IssuedAt = now,
            Expires = now.AddSeconds(60),
            Claims = new Dictionary<string, object> { ["sub"] = id, ["jti"] = Guid.NewGuid().ToString("N") },
            SigningCredentials = new SigningCredentials(new ECDsaSecurityKey(_identity), SecurityAlgorithms.EcdsaSha256)
            {
                CryptoProviderFactory = new CryptoProviderFactory { CacheSignatureProviders = false },
            },
        });
    }

    public static Uri ParseAddress(string? url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
            throw new EnrollmentException("The management server address must be an https:// URL.");
        return new Uri(uri.GetLeftPart(UriPartial.Authority));
    }

    public static HttpClient CreateClient(Uri address, RemoteCertificateValidationCallback validate) =>
        new(new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            ConnectTimeout = TimeSpan.FromSeconds(10),
            SslOptions = new SslClientAuthenticationOptions { RemoteCertificateValidationCallback = validate },
        })
        {
            BaseAddress = address,
            Timeout = TimeSpan.FromSeconds(15),
        };

    public void Dispose()
    {
        Http.Dispose();
        _identity.Dispose();
    }
}
