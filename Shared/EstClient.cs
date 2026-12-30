using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace OllamaManagementStudio.Shared;

/// <param name="BaseUrl">For example https://ucm.example.lan:8443</param>
/// <param name="Label">UCM maps each EST label to one issuing CA. Empty uses the default EST CA.</param>
/// <param name="TrustPem">Anchors for the CA's own HTTPS certificate. Empty uses the OS trust store.</param>
public record EstOptions(string BaseUrl, string? Label, string? Username, string? Password, string? TrustPem);

// The agent recognizes "holding the request for approval" and "The CA answered NNN:" in these messages; keep that wording
public class EstException(string message, HttpStatusCode? status = null) : Exception(message)
{
    public HttpStatusCode? Status { get; } = status;
}

/// <summary>Minimal RFC 7030 client: cacerts, simpleenroll and simplereenroll.</summary>
public sealed class EstClient : IDisposable
{
    private const int MaxPendingAttempts = 5;
    private readonly HttpClient _http;
    private readonly EstOptions _options;
    private readonly string _root;

    public EstClient(EstOptions options, X509Certificate2? clientCertificate = null)
    {
        if (!Uri.TryCreate(options.BaseUrl, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
            throw new EstException("The CA address must be an https:// URL.");
        _options = options;
        _root = uri.GetLeftPart(UriPartial.Authority) + "/.well-known/est/" +
                (string.IsNullOrWhiteSpace(options.Label) ? "" : Uri.EscapeDataString(options.Label.Trim()) + "/");

        X509Certificate2[] anchors = string.IsNullOrWhiteSpace(options.TrustPem) ? [] : [.. CertificateTrust.LoadPem(options.TrustPem)];
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            SslOptions = new SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = (_, cert, chain, errors) => CertificateTrust.Validate(cert, chain, errors, anchors),
            },
        };
        if (clientCertificate is not null) handler.SslOptions.ClientCertificates = [clientCertificate];
        _http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(60) };
    }

    public async Task<X509Certificate2Collection> GetCaCertificatesAsync(CancellationToken ct = default)
    {
        using var response = await SendAsync(() => new HttpRequestMessage(HttpMethod.Get, _root + "cacerts"), ct);
        return ParseCertificates(await response.Content.ReadAsStringAsync(ct));
    }

    /// <summary>First issuance, authenticated with the configured username and password.</summary>
    public Task<X509Certificate2Collection> EnrollAsync(byte[] csr, CancellationToken ct = default) => EnrollAsync("simpleenroll", csr, true, ct);

    /// <summary>Renewal, authenticated by the client certificate passed to the constructor.</summary>
    public Task<X509Certificate2Collection> ReenrollAsync(byte[] csr, CancellationToken ct = default) => EnrollAsync("simplereenroll", csr, false, ct);

    /// <summary>
    /// Enrolls and returns the usable chain: the leaf for <paramref name="publicKey"/> first, then intermediates, no root.
    /// UCM returns only the leaf by default, so the rest comes from cacerts.
    /// </summary>
    public async Task<X509Certificate2Collection> IssueChainAsync(byte[] csr, byte[] publicKey, bool renew, CancellationToken ct = default)
    {
        var issued = renew ? await ReenrollAsync(csr, ct) : await EnrollAsync(csr, ct);
        var leaf = issued.FirstOrDefault(c => c.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(publicKey))
                   ?? throw new EstException("The CA returned a certificate for a different key.");

        var chain = new X509Certificate2Collection(leaf);
        var candidates = issued.Concat(await GetCaCertificatesAsync(ct)).ToList();
        while (candidates.FirstOrDefault(c => c.SubjectName.RawData.AsSpan().SequenceEqual(chain[^1].IssuerName.RawData)
                                              && !c.SubjectName.RawData.AsSpan().SequenceEqual(c.IssuerName.RawData)
                                              && !chain.Contains(c)) is { } next)
            chain.Add(next);
        return chain;
    }

    private async Task<X509Certificate2Collection> EnrollAsync(string operation, byte[] csr, bool useBasic, CancellationToken ct)
    {
        for (var attempt = 1; ; attempt++)
        {
            using var response = await SendAsync(() =>
            {
                var request = new HttpRequestMessage(HttpMethod.Post, _root + operation)
                {
                    Content = new StringContent(Convert.ToBase64String(csr), Encoding.ASCII),
                };
                request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/pkcs10");
                request.Content.Headers.Add("Content-Transfer-Encoding", "base64");
                if (useBasic && !string.IsNullOrEmpty(_options.Username))
                    request.Headers.Authorization = new AuthenticationHeaderValue("Basic",
                        Convert.ToBase64String(Encoding.UTF8.GetBytes($"{_options.Username}:{_options.Password}")));
                return request;
            }, ct);

            if (response.StatusCode != HttpStatusCode.Accepted)
                return ParseCertificates(await response.Content.ReadAsStringAsync(ct));

            // 202 means an operator must approve the request; the same CSR is sent again later
            if (attempt == MaxPendingAttempts)
                throw new EstException("The CA is holding the request for approval.", HttpStatusCode.Accepted);
            var wait = response.Headers.RetryAfter?.Delta ?? TimeSpan.FromSeconds(5);
            await Task.Delay(wait > TimeSpan.FromSeconds(10) ? TimeSpan.FromSeconds(10) : wait, ct);
        }
    }

    private async Task<HttpResponseMessage> SendAsync(Func<HttpRequestMessage> create, CancellationToken ct)
    {
        HttpResponseMessage response;
        try
        {
            using var request = create();
            response = await _http.SendAsync(request, ct);
        }
        catch (HttpRequestException e)
        {
            throw new EstException($"Could not reach the CA: {e.InnerException?.Message ?? e.Message}");
        }
        if (response.StatusCode is HttpStatusCode.OK or HttpStatusCode.Accepted) return response;

        using (response)
        {
            var body = await response.Content.ReadAsStringAsync(ct);
            var reason = response.StatusCode switch
            {
                HttpStatusCode.Unauthorized => "the EST username or password was rejected",
                HttpStatusCode.NotFound => "the EST label does not exist",
                HttpStatusCode.ServiceUnavailable => "EST is not enabled on the CA",
                _ => body.Length is > 0 and < 300 ? body.Trim() : response.ReasonPhrase,
            };
            throw new EstException($"The CA answered {(int)response.StatusCode}: {reason}", response.StatusCode);
        }
    }

    private static X509Certificate2Collection ParseCertificates(string base64)
    {
        try
        {
            var cms = new SignedCms();
            cms.Decode(Convert.FromBase64String(base64)); // ignores line breaks
            return cms.Certificates;
        }
        catch (Exception e) when (e is FormatException or System.Security.Cryptography.CryptographicException)
        {
            throw new EstException("The CA returned a response that is not a PKCS#7 certificate list.");
        }
    }

    public void Dispose() => _http.Dispose();
}
