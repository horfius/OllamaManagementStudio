using ManagementServer.Services;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using OllamaManagementStudio.Shared;

namespace ManagementServer.Tests;

/// <summary>Root, issuing CA and an EST endpoint that behaves like UCM: one label, one password, leaf-only replies.</summary>
public sealed class FakeCa : IAsyncDisposable
{
    private readonly WebApplication _app;
    private readonly X509Certificate2 _issuing;
    public X509Certificate2 Root { get; }
    public string Url { get; }
    public int Requests { get; private set; }
    public EstOptions Options => new(Url, "agents", "est", "est-password", Root.ExportCertificatePem());

    private FakeCa(string host, int port)
    {
        var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var root = new CertificateRequest("CN=Test Root", rootKey, HashAlgorithmName.SHA256);
        root.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        root.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(root.PublicKey, false));
        Root = root.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));

        var issuingKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var issuing = new CertificateRequest("CN=Test Issuing CA", issuingKey, HashAlgorithmName.SHA256);
        issuing.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        issuing.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(issuing.PublicKey, false));
        issuing.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(Root, true, false));
        _issuing = issuing.Create(Root, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(300), RandomNumberGenerator.GetBytes(8)).CopyWithPrivateKey(issuingKey);

        Url = $"https://{host}:{port}";
        var tls = X509CertificateLoader.LoadPkcs12Collection(IssueServerPfx(host), null).First(c => c.HasPrivateKey);
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseKestrelHttpsConfiguration();
        builder.WebHost.ConfigureKestrel(k => k.Listen(host == "localhost" ? System.Net.IPAddress.Loopback : System.Net.IPAddress.Any, port, l => l.UseHttps(o => { o.ServerCertificate = tls; o.ServerCertificateChain = [X509CertificateLoader.LoadCertificate(_issuing.RawData)]; })));
        _app = builder.Build();
        _app.MapGet("/.well-known/est/agents/cacerts", () => Pkcs7(_issuing, Root));
        _app.MapPost("/.well-known/est/agents/simpleenroll", async (HttpContext http) =>
        {
            Requests++;
            if (http.Request.Headers.Authorization != "Basic " + Convert.ToBase64String("est:est-password"u8)) return Results.Unauthorized();
            using var reader = new StreamReader(http.Request.Body);
            var csr = CertificateRequest.LoadSigningRequest(Convert.FromBase64String(await reader.ReadToEndAsync()), HashAlgorithmName.SHA256, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
            return Pkcs7(Sign(csr));
        });
    }

    public static async Task<FakeCa> StartAsync(string host = "localhost", int? port = null)
    {
        var ca = new FakeCa(host, port ?? ServerFixture.FreePort());
        await ca._app.StartAsync();
        return ca;
    }

    /// <summary>A server PFX with the issuing CA and root included.</summary>
    public byte[] IssueServerPfx(params string[] names)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={names[0]}", key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        foreach (var name in names) san.AddDnsName(name);
        request.CertificateExtensions.Add(san.Build());
        using var certificate = Sign(request).CopyWithPrivateKey(key);
        return new X509Certificate2Collection(new[] { certificate, X509CertificateLoader.LoadCertificate(_issuing.RawData), Root }).Export(X509ContentType.Pkcs12)!;
    }

    private X509Certificate2 Sign(CertificateRequest request)
    {
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1"), new Oid("1.3.6.1.5.5.7.3.2")], false));
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(_issuing, true, false));
        return request.Create(_issuing.SubjectName, X509SignatureGenerator.CreateForECDsa(_issuing.GetECDsaPrivateKey()!), DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(90), RandomNumberGenerator.GetBytes(8));
    }

    private static IResult Pkcs7(params X509Certificate2[] certificates)
    {
        var bytes = new X509Certificate2Collection(certificates.Select(c => X509CertificateLoader.LoadCertificate(c.RawData)).ToArray()).Export(X509ContentType.Pkcs7)!;
        return Results.Text(Convert.ToBase64String(bytes, Base64FormattingOptions.InsertLineBreaks), "application/pkcs7-mime", Encoding.ASCII);
    }

    public async ValueTask DisposeAsync()
    {
        await _app.DisposeAsync();
        if (!OperatingSystem.IsWindows()) return;
        // On Windows, .NET puts the intermediates a TLS server sends into the machine's certificate store,
        // or into the user's if it may not write there. The user's store also lists the machine's certificates
        // but can't remove them, so look in the same order.
        using var store = OpenIntermediates();
        foreach (var certificate in new[] { _issuing, Root })
            store.RemoveRange(store.Certificates.Find(X509FindType.FindByThumbprint, certificate.Thumbprint, validOnly: false));
    }

    private static X509Store OpenIntermediates()
    {
        try { return new X509Store(StoreName.CertificateAuthority, StoreLocation.LocalMachine, OpenFlags.ReadWrite); }
        catch (CryptographicException) { return new X509Store(StoreName.CertificateAuthority, StoreLocation.CurrentUser, OpenFlags.ReadWrite); }
    }
}
