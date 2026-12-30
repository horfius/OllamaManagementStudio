using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ManagementServer.Data;
using ManagementServer.Security;
using Microsoft.EntityFrameworkCore;
using OllamaManagementStudio.Shared;

namespace ManagementServer.Services;

/// <summary>
/// Registration authority for agents. The CA has a single EST password for everyone, so agents never see it:
/// they send a CSR here, and only names assigned to that agent are passed on.
/// </summary>
public class CertificateIssuer(SettingsService settings, IDbContextFactory<AppDbContext> factory, ILogger<CertificateIssuer> logger)
{
    public async Task<EstOptions?> GetOptionsAsync(Guid actorId)
    {
        await using var db = await factory.CreateDbContextAsync();
        await db.RequireAdminAsync(actorId);
        return await LoadOptionsAsync();
    }

    private async Task<EstOptions?> LoadOptionsAsync() => await settings.GetAsync("est.url") is { } url
        ? new EstOptions(url, await settings.GetAsync("est.label"), await settings.GetAsync("est.username"),
            await settings.GetSecretAsync("est.password"), await settings.GetAsync("est.trust"))
        : null;

    /// <summary>Contacts the CA, then saves. An empty password keeps the stored one, but only for the same address.</summary>
    /// <returns>The subjects of the CA certificates the label issues from.</returns>
    public async Task<string[]> TestAndSaveAsync(Guid actorId, EstOptions options)
    {
        await using var db = await factory.CreateDbContextAsync();
        var actor = await db.RequireAdminAsync(actorId);
        var existing = await LoadOptionsAsync();
        if (string.IsNullOrEmpty(options.Password))
        {
            if (existing is not null && existing.BaseUrl != options.BaseUrl) throw new UserErrorException("Enter the password again when changing the CA address.");
            options = options with { Password = existing?.Password };
        }

        string[] subjects;
        try
        {
            using var client = new EstClient(options);
            subjects = [.. (await client.GetCaCertificatesAsync()).Select(c => c.Subject)];
        }
        catch (Exception e) when (e is EstException or CryptographicException or OperationCanceledException)
        {
            throw new UserErrorException(e is EstException ? e.Message : e is OperationCanceledException ? "The CA did not answer in time." : "The trust certificate is not valid PEM.");
        }

        await settings.StageAsync(db, "est.url", options.BaseUrl);
        await settings.StageAsync(db, "est.label", options.Label);
        await settings.StageAsync(db, "est.username", options.Username);
        await settings.StageSecretAsync(db, "est.password", options.Password);
        await settings.StageAsync(db, "est.trust", options.TrustPem);
        db.Audit(actor.UserName, "certificate-authority.update", options.BaseUrl);
        await db.SaveChangesAsync();
        return subjects;
    }

    public async Task<CertificateIssueResponse> IssueAsync(Guid agentId, string csrBase64, CancellationToken ct = default)
    {
        await using var db = await factory.CreateDbContextAsync();
        if (await db.Agents.FindAsync(agentId) is not { } agent) return new(null, "This agent was removed.");
        try
        {
            var csr = Convert.FromBase64String(csrBase64);
            var publicKey = ValidateRequest(csr, agent.CertificateNames);
            var options = await LoadOptionsAsync() ?? throw new UserErrorException("No certificate authority is configured on the management server.");
            using var client = new EstClient(options);
            var chain = await client.IssueChainAsync(csr, publicKey, ct);
            db.Audit(agent.Name, "agent.certificate", chain[0].SerialNumber);
            await db.SaveChangesAsync();
            return new(string.Join('\n', chain.Select(c => c.ExportCertificatePem())), null);
        }
        catch (Exception e) when (e is UserErrorException or EstException or FormatException or CryptographicException or OperationCanceledException)
        {
            logger.LogWarning("Certificate request from agent {Agent} failed: {Reason}", agent.Name, e.Message);
            return new(null, e is UserErrorException or EstException ? e.Message : "The certificate request could not be processed.", (int?)(e as EstException)?.Status);
        }
    }

    /// <summary>Checks signature, key and names. Anything beyond a SAN is refused, since the CA might copy it.</summary>
    internal static byte[] ValidateRequest(byte[] csr, string[] allowedNames)
    {
        // Loading verifies the self-signature, which proves the agent holds the key
        var request = CertificateRequest.LoadSigningRequest(csr, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
        if (request.PublicKey.GetECDsaPublicKey() is not { KeySize: >= 256 }) throw new UserErrorException("The request must use an EC key of at least 256 bits.");

        if (request.CertificateExtensions.Count != 1 || request.CertificateExtensions[0].Oid?.Value != "2.5.29.17" || request.OtherRequestAttributes.Count != 0)
            throw new UserErrorException("The request must contain subject alternative names and nothing else.");
        var raw = request.CertificateExtensions[0].RawData;
        var san = new X509SubjectAlternativeNameExtension(raw);
        var names = san.EnumerateDnsNames().Select(n => n.ToLowerInvariant()).Concat(san.EnumerateIPAddresses().Select(ip => ip.ToString())).ToArray();

        // Rebuilding catches name types the enumerators skip, such as e-mail addresses or URIs
        var rebuilt = new SubjectAlternativeNameBuilder();
        foreach (var dns in san.EnumerateDnsNames()) rebuilt.AddDnsName(dns);
        foreach (var ip in san.EnumerateIPAddresses()) rebuilt.AddIpAddress(ip);
        if (names.Length == 0 || rebuilt.Build().RawData.Length != raw.Length || names.Except(allowedNames).Any())
            throw new UserErrorException("The request contains names that are not assigned to this agent.");

        var subject = request.SubjectName.EnumerateRelativeDistinguishedNames().ToArray();
        if (subject.Length != 1 || subject[0].HasMultipleElements || subject[0].GetSingleElementType().Value != "2.5.4.3" ||
            !allowedNames.Any(n => n == subject[0].GetSingleElementValue() || (n.Length > 64 && n[..64] == subject[0].GetSingleElementValue())))
            throw new UserErrorException("The request subject is not assigned to this agent.");
        return request.PublicKey.ExportSubjectPublicKeyInfo();
    }
}
