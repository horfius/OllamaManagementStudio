using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Channels;
using AgentService.Server;
using AgentService.State;
using OllamaManagementStudio.Shared;

namespace AgentService.Tls;

/// <summary>The certificate Kestrel serves. Replacing it affects new connections only.</summary>
public class CertificateHolder
{
    private volatile SslStreamCertificateContext? _context;
    private volatile string? _error;

    public SslStreamCertificateContext? Context => _context;

    public X509Certificate2? Leaf => _context?.TargetCertificate;

    public DateTime? ExpiresAt => Leaf?.NotAfter.ToUniversalTime();

    public string? Error { get => _error; set => _error = value; }

    /// <param name="chain">Leaf with its private key first, then intermediates.</param>
    public void Set(X509Certificate2Collection chain) =>
        _context = SslStreamCertificateContext.Create(chain[0], new X509Certificate2Collection(chain.Skip(1).ToArray()), offline: true);
}

/// <param name="caStatus">The CA's HTTP status, if it was the CA that refused.</param>
public class CertificateRequestException(string message, HttpStatusCode? caStatus = null) : Exception(message)
{
    public HttpStatusCode? CaStatus { get; } = caStatus;
}

/// <summary>The CA answered with a certificate that does not fit the request.</summary>
public class UnusableCertificateException(string message) : CryptographicException(message);

public static class CertificateFactory
{
    private const int MaxCommonName = 64;

    /// <summary>The server refuses requests with anything beyond one CN and the names.</summary>
    public static byte[] CreateRequest(ECDsa key, IReadOnlyList<string> names)
    {
        var san = new SubjectAlternativeNameBuilder();
        foreach (var name in names)
        {
            if (IsIpAddress(name, out var address)) san.AddIpAddress(address);
            else san.AddDnsName(name.ToLowerInvariant());
        }
        var first = names[0].ToLowerInvariant();
        var subject = new X500DistinguishedNameBuilder();
        subject.AddCommonName(first.Length > MaxCommonName ? first[..MaxCommonName] : first);

        var request = new CertificateRequest(subject.Build(), key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(san.Build());
        return request.CreateSigningRequest();
    }

    // "10" also parses as an address, so IPv4 needs its canonical form
    private static bool IsIpAddress(string name, out IPAddress address) =>
        IPAddress.TryParse(name, out address!) && (address.AddressFamily == AddressFamily.InterNetworkV6 || address.ToString() == name);

    /// <summary>Checks what a CA returned and joins it with the key.</summary>
    public static X509Certificate2Collection Complete(X509Certificate2Collection issued, ECDsa key, IReadOnlyList<string> names)
    {
        var publicKey = key.ExportSubjectPublicKeyInfo();
        var leaf = issued.FirstOrDefault(c => c.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(publicKey))
                   ?? throw new UnusableCertificateException("The CA returned a certificate for a different key.");
        if (leaf.NotAfter.ToUniversalTime() <= DateTime.UtcNow) throw new UnusableCertificateException("The CA returned an expired certificate.");
        if (names.FirstOrDefault(n => !Covers(leaf, n)) is { } missing)
            throw new UnusableCertificateException($"The CA returned a certificate that does not cover {missing}.");

        using var withKey = leaf.CopyWithPrivateKey(key);
        return Usable([withKey, .. issued.Where(c => c != leaf && !IsSelfIssued(c))]);
    }

    public static bool Covers(X509Certificate2 certificate, string name) =>
        name.StartsWith("*.")
            ? certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>().SelectMany(e => e.EnumerateDnsNames()).Contains(name, StringComparer.OrdinalIgnoreCase)
            : certificate.MatchesHostname(name, allowWildcards: true, allowCommonName: false);

    public static string ToPem(X509Certificate2Collection chain)
    {
        using var key = chain[0].GetECDsaPrivateKey()!;
        return string.Join('\n', [key.ExportPkcs8PrivateKeyPem(), .. chain.Select(c => c.ExportCertificatePem())]);
    }

    /// <param name="pem">The output of <see cref="ToPem"/>.</param>
    public static X509Certificate2Collection FromPem(string pem)
    {
        using var leaf = X509Certificate2.CreateFromPem(pem, pem);
        return Usable([leaf, .. CertificateTrust.LoadPem(pem).Where(c => !c.RawDataMemory.Span.SequenceEqual(leaf.RawDataMemory.Span))]);
    }

    // Windows TLS cannot use an in-memory key, which is what PEM and CopyWithPrivateKey produce
    private static X509Certificate2Collection Usable(X509Certificate2Collection chain) =>
        [X509CertificateLoader.LoadPkcs12(chain[0].Export(X509ContentType.Pkcs12), null, X509KeyStorageFlags.Exportable), .. chain.Skip(1)];

    private static bool IsSelfIssued(X509Certificate2 c) => c.SubjectName.RawData.AsSpan().SequenceEqual(c.IssuerName.RawData);
}

/// <summary>Obtains and renews the agent's own certificate through the management server.</summary>
public sealed partial class CertificateManager(
    CertificateHolder holder, AgentStore store, AgentHubConnection hub, StatusSignal signal, ILogger<CertificateManager> logger)
    : BackgroundService
{
    private static readonly TimeSpan CheckEvery = TimeSpan.FromHours(6);
    private static readonly TimeSpan ApprovalCheckEvery = TimeSpan.FromMinutes(3);
    private const int MaxRetrySeconds = 3600;

    private enum Failure { AwaitingApproval, Refused, Other }

    /// <summary>
    /// Kept until it is answered. A CA recognizes a request that waits for approval by its exact bytes,
    /// and signing the same content again would give different ones.
    /// </summary>
    private record PendingRequest(string KeyPem, byte[] Csr, string[] Names);

    private readonly Channel<bool> _trigger = Channel.CreateBounded<bool>(new BoundedChannelOptions(1) { FullMode = BoundedChannelFullMode.DropWrite });
    private volatile bool _force;

    /// <param name="force">Replace the certificate even if it looks fine.</param>
    public void CheckNow(bool force)
    {
        if (force) _force = true;
        _trigger.Writer.TryWrite(true);
    }

    public override Task StartAsync(CancellationToken cancellationToken)
    {
        LoadStored(); // before connections are accepted and the first status is reported
        return base.StartAsync(cancellationToken);
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        var failures = 0;
        while (!ct.IsCancellationRequested)
        {
            TimeSpan wait;
            try
            {
                await CheckAsync();
                holder.Error = null;
                failures = 0;
                wait = CheckEvery * (0.9 + Random.Shared.NextDouble() / 5);
            }
            catch (Exception) when (ct.IsCancellationRequested) { return; }
            catch (Exception e)
            {
                holder.Error = e.Message;
                logger.LogError("Could not obtain a certificate: {Reason}", e.Message);
                wait = Classify(e) switch
                {
                    Failure.AwaitingApproval => ApprovalCheckEvery,
                    // Each new request may need an operator's attention
                    Failure.Refused => TimeSpan.FromSeconds(MaxRetrySeconds),
                    _ => Backoff.Next(4 + failures++, MaxRetrySeconds),
                };
            }
            signal.Notify();

            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(wait);
            try { await _trigger.Reader.ReadAsync(limit.Token); }
            catch (OperationCanceledException) { }
        }
    }

    private void LoadStored()
    {
        if (store.Read(AgentStore.CertificateFile) is not { } pem) return;
        try { holder.Set(CertificateFactory.FromPem(pem)); }
        catch (CryptographicException e) { logger.LogError("The stored certificate cannot be used: {Reason}", e.Message); }
    }

    private async Task CheckAsync()
    {
        var names = store.State.CertificateNames;
        if (names.Length == 0) throw new CryptographicException("No certificate names are assigned to this agent.");
        var pending = ReadPending(names);
        if (!_force && pending is null && holder.Leaf is { } current && !IsDue(current) && names.All(n => CertificateFactory.Covers(current, n))) return;
        // Nothing to report as an error: the link triggers another check once it is up
        if (!hub.IsConnected) return;

        var forced = _force;
        _force = false;
        try { await IssueAsync(names, pending); }
        catch when (forced)
        {
            _force = true;
            throw;
        }
    }

    private static bool IsDue(X509Certificate2 certificate) =>
        DateTime.Now >= certificate.NotAfter - (certificate.NotAfter - certificate.NotBefore) / 3;

    private PendingRequest? ReadPending(string[] names)
    {
        if (store.Read(AgentStore.PendingCertificateFile) is not { } json) return null;
        try
        {
            if (JsonSerializer.Deserialize<PendingRequest>(json) is { } pending && pending.Names.SequenceEqual(names, StringComparer.OrdinalIgnoreCase)) return pending;
        }
        catch (JsonException) { }
        store.Delete(AgentStore.PendingCertificateFile);
        return null;
    }

    private async Task IssueAsync(string[] names, PendingRequest? pending)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        if (pending is null)
        {
            pending = new PendingRequest(key.ExportPkcs8PrivateKeyPem(), CertificateFactory.CreateRequest(key, names), names);
            store.Write(AgentStore.PendingCertificateFile, JsonSerializer.Serialize(pending));
        }
        else key.ImportFromPem(pending.KeyPem);

        X509Certificate2Collection chain;
        try
        {
            chain = CertificateFactory.Complete(await RequestAsync(pending.Csr), key, names);
        }
        catch (Exception e) when (Classify(e) == Failure.Refused)
        {
            store.Delete(AgentStore.PendingCertificateFile);
            throw;
        }

        store.Write(AgentStore.CertificateFile, CertificateFactory.ToPem(chain));
        store.Delete(AgentStore.PendingCertificateFile);
        holder.Set(chain);
        logger.LogInformation("Using a new certificate for {Names}, valid until {Expiry:u}", string.Join(", ", names), holder.ExpiresAt);
    }

    private static Failure Classify(Exception e) => e switch
    {
        CertificateRequestException { CaStatus: HttpStatusCode.Accepted } => Failure.AwaitingApproval,
        // These concern the credentials, the label or the load rather than the request itself
        CertificateRequestException { CaStatus: HttpStatusCode.Unauthorized or HttpStatusCode.NotFound or HttpStatusCode.RequestTimeout or HttpStatusCode.TooManyRequests } => Failure.Other,
        CertificateRequestException { CaStatus: >= HttpStatusCode.BadRequest and < HttpStatusCode.InternalServerError } => Failure.Refused,
        UnusableCertificateException => Failure.Refused, // asking again would return the same certificate
        _ => Failure.Other,
    };

    private async Task<X509Certificate2Collection> RequestAsync(byte[] csr)
    {
        var response = await hub.RequestCertificate(new CertificateIssueRequest(Convert.ToBase64String(csr)));
        if (response.CertificatesPem is { } pem) return CertificateTrust.LoadPem(pem);
        var error = response.Error ?? "The server issued no certificate.";
        throw new CertificateRequestException(error, FindStatus(error));
    }

    // The contract passes on only the message of the server's EstException, so the status is read from that
    private static HttpStatusCode? FindStatus(string error)
    {
        if (error.Contains("holding the request for approval")) return HttpStatusCode.Accepted;
        return CaAnswer().Match(error) is { Success: true } match ? (HttpStatusCode)int.Parse(match.Groups[1].Value) : null;
    }

    [GeneratedRegex(@"\AThe CA answered ([1-5][0-9]{2}):")]
    private static partial Regex CaAnswer();
}
