using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ManagementServer.Data;
using ManagementServer.Hubs;
using ManagementServer.Security;
using Microsoft.AspNetCore.SignalR;
using Microsoft.EntityFrameworkCore;
using OllamaManagementStudio.Shared;

namespace ManagementServer.Services;

public record CertificateInfo(string Subject, string Issuer, string[] Names, DateTime NotBefore, DateTime NotAfter, string AnchorFingerprint, bool IsTemporary, bool IsFromDirectory);

/// <summary>Holds the certificate Kestrel serves. Replacing it affects new connections without a restart.</summary>
public class ServerCertificateService(
    SettingsService settings, IDbContextFactory<AppDbContext> factory, IHubContext<AgentHub, IAgentClient> hub, ILogger<ServerCertificateService> logger)
{
    private const string SettingKey = "tls.pfx";
    private volatile Current? _current;
    private string? _directory;
    private string? _directoryHash;

    private sealed record Current(SslStreamCertificateContext Context, X509Certificate2 Anchor, CertificateInfo Info);

    public SslStreamCertificateContext Context => _current!.Context;
    public CertificateInfo Info => _current!.Info;
    /// <summary>Why the files in the certificate folder are not in use.</summary>
    public string? FolderError { get; private set; }

    public string AnchorPem => _current!.Anchor.ExportCertificatePem();

    public async Task InitializeAsync(ServerOptions options)
    {
        _directory = options.CertificateDirectory;
        try
        {
            if (ReadDirectory() is { } files)
            {
                _current = Create(Parse(files.Certificate, files.Key, files.Password), temporary: false, fromDirectory: true);
                _directoryHash = files.Hash;
                return;
            }
        }
        catch (Exception e) when (e is UserErrorException or IOException or UnauthorizedAccessException)
        {
            // Without a running server nobody can sign in and no application gets a token
            FolderError = e.Message;
            logger.LogError("The certificate folder can't be used, so another certificate is served until it is fixed: {Reason}", e.Message);
        }

        if (await settings.GetSecretAsync(SettingKey) is { } stored)
        {
            var isTemporary = await settings.GetAsync("tls.temporary") == "true";
            _current = Create(LoadPfx(Convert.FromBase64String(stored), null), isTemporary);
            if (!isTemporary || Info.NotAfter > DateTime.UtcNow.AddDays(7)) return;
        }

        var temporary = CreateTemporary();
        await using var db = await factory.CreateDbContextAsync();
        await StageAsync(db, temporary, isTemporary: true);
        await db.SaveChangesAsync();
        _current = Create(temporary, temporary: true);
        logger.LogWarning("No server certificate is configured. Using a temporary self-signed certificate with SHA-256 fingerprint {Fingerprint}", Info.AnchorFingerprint);
    }

    /// <summary>Checks an upload without applying it.</summary>
    public CertificateInfo Inspect(byte[] certificate, byte[]? key, string? password) => Create(Parse(certificate, key, password), false).Info;

    public async Task ReplaceAsync(Guid actorId, byte[] certificate, byte[]? key, string? password)
    {
        await using var db = await factory.CreateDbContextAsync();
        var actor = await db.RequireAdminAsync(actorId);
        if (Info.IsFromDirectory) throw new UserErrorException("The certificate comes from the certificate folder. Replace the files there instead.");

        var collection = Parse(certificate, key, password);
        var next = Create(collection, temporary: false);
        // Connected agents must trust the new issuer before they next reconnect
        await hub.Clients.Group(AgentHub.Accepted).UpdateTrustAnchor(next.Anchor.ExportCertificatePem());
        await StageAsync(db, collection, isTemporary: false);
        db.Audit(actor.UserName, "server-certificate.replace", next.Info.Subject);
        await db.SaveChangesAsync();
        _current = next;
    }

    /// <summary>Called periodically, so certificates renewed by another tool take effect by themselves.</summary>
    public async Task ReloadFromDirectoryAsync()
    {
        try
        {
            if (ReadDirectory() is not { } files || files.Hash == _directoryHash)
            {
                FolderError = null;
                return;
            }
            var next = Create(Parse(files.Certificate, files.Key, files.Password), temporary: false, fromDirectory: true);
            await hub.Clients.Group(AgentHub.Accepted).UpdateTrustAnchor(next.Anchor.ExportCertificatePem());
            _current = next;
            _directoryHash = files.Hash;
            FolderError = null;
            logger.LogInformation("Now serving {Subject} from the certificate folder, valid until {Expiry:u}", next.Info.Subject, next.Info.NotAfter);
        }
        catch (Exception e) when (e is UserErrorException or IOException or UnauthorizedAccessException)
        {
            // Often a renewal tool that has written only one of the two files so far
            if (FolderError != e.Message) logger.LogWarning("The certificate folder was not applied, keeping the current certificate: {Reason}", e.Message);
            FolderError = e.Message;
        }
    }

    private (byte[] Certificate, byte[]? Key, string? Password, string Hash)? ReadDirectory()
    {
        if (string.IsNullOrWhiteSpace(_directory)) return null;
        string PathOf(string name) => Path.Combine(_directory, name);
        byte[] certificate;
        byte[]? key = null;
        string? password = null;
        if (File.Exists(PathOf("tls.crt")))
        {
            certificate = File.ReadAllBytes(PathOf("tls.crt"));
            key = File.ReadAllBytes(PathOf("tls.key"));
        }
        else if (File.Exists(PathOf("server.pfx")))
        {
            certificate = File.ReadAllBytes(PathOf("server.pfx"));
            if (File.Exists(PathOf("server.pfx.password"))) password = File.ReadAllText(PathOf("server.pfx.password")).Trim();
        }
        else return null;
        return (certificate, key, password, Convert.ToHexString(SHA256.HashData([.. certificate, .. key ?? []])));
    }

    private async Task StageAsync(AppDbContext db, X509Certificate2Collection collection, bool isTemporary)
    {
        await settings.StageSecretAsync(db, SettingKey, Convert.ToBase64String(collection.Export(X509ContentType.Pkcs12)!));
        await settings.StageAsync(db, "tls.temporary", isTemporary ? "true" : null);
    }

    private static Current Create(X509Certificate2Collection collection, bool temporary, bool fromDirectory = false)
    {
        var leaf = collection.First(c => c.HasPrivateKey);
        var others = new X509Certificate2Collection(collection.Where(c => c != leaf).ToArray());

        // The anchor is the highest certificate we were given: the root if included, else an intermediate, else the leaf
        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllFlags;
        chain.ChainPolicy.ExtraStore.AddRange(others);
        chain.Build(leaf);
        var anchor = X509CertificateLoader.LoadCertificate(chain.ChainElements[^1].Certificate.RawData);

        var names = leaf.Extensions.OfType<X509SubjectAlternativeNameExtension>()
            .SelectMany(e => e.EnumerateDnsNames().Concat(e.EnumerateIPAddresses().Select(ip => ip.ToString()))).ToArray();
        var info = new CertificateInfo(leaf.Subject, leaf.Issuer, names, leaf.NotBefore.ToUniversalTime(), leaf.NotAfter.ToUniversalTime(),
            CertificateTrust.Fingerprint(anchor), temporary, fromDirectory);
        return new Current(SslStreamCertificateContext.Create(leaf, others, offline: true), anchor, info);
    }

    private static X509Certificate2Collection Parse(byte[] certificate, byte[]? key, string? password)
    {
        X509Certificate2Collection result;
        try
        {
            var text = System.Text.Encoding.UTF8.GetString(certificate);
            if (!text.Contains("-----BEGIN CERTIFICATE-----")) result = LoadPfx(certificate, password);
            else
            {
                var keyPem = key is null ? text : System.Text.Encoding.UTF8.GetString(key);
                using var leaf = keyPem.Contains("ENCRYPTED")
                    ? X509Certificate2.CreateFromEncryptedPem(text, keyPem, password)
                    : X509Certificate2.CreateFromPem(text, keyPem);
                var all = new X509Certificate2Collection(leaf);
                var pem = new X509Certificate2Collection();
                pem.ImportFromPem(text);
                all.AddRange(pem.Where(c => c.Thumbprint != leaf.Thumbprint).ToArray());
                // Windows TLS cannot use the in-memory key a PEM produces; a PFX round trip fixes that
                result = LoadPfx(all.Export(X509ContentType.Pkcs12)!, null);
            }
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException)
        {
            throw new UserErrorException("The certificate could not be read. Check that the key matches and the password is correct.");
        }

        var server = result.FirstOrDefault(c => c.HasPrivateKey) ?? throw new UserErrorException("The file contains no private key.");
        if (server.NotAfter.ToUniversalTime() <= DateTime.UtcNow) throw new UserErrorException("This certificate has expired.");
        if (server.NotBefore.ToUniversalTime() > DateTime.UtcNow.AddMinutes(5)) throw new UserErrorException("This certificate is not valid yet.");
        if (!server.Extensions.OfType<X509SubjectAlternativeNameExtension>().Any())
            throw new UserErrorException("This certificate has no subject alternative names, so browsers and agents would reject it.");
        var usage = server.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault();
        if (usage is not null && usage.EnhancedKeyUsages.Cast<Oid>().All(o => o.Value != "1.3.6.1.5.5.7.3.1"))
            throw new UserErrorException("This certificate is not meant for servers (no server authentication usage).");
        return result;
    }

    private static X509Certificate2Collection LoadPfx(byte[] pfx, string? password) =>
        X509CertificateLoader.LoadPkcs12Collection(pfx, password, X509KeyStorageFlags.Exportable);

    private static X509Certificate2Collection CreateTemporary()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Ollama Management Studio (temporary)", key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");
        san.AddDnsName(Dns.GetHostName());
        san.AddIpAddress(IPAddress.Loopback);
        san.AddIpAddress(IPAddress.IPv6Loopback);
        request.CertificateExtensions.Add(san.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(90));
        return LoadPfx(certificate.Export(X509ContentType.Pkcs12), null);
    }
}
