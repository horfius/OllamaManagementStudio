using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using AgentService.State;
using AgentService.Tls;
using OllamaManagementStudio.Shared;

namespace AgentService.Server;

/// <summary>Enrollment cannot succeed without someone changing the configuration.</summary>
public class EnrollmentException(string message) : Exception(message);

public static class Enrollment
{
    public static string AgentVersion { get; } =
        typeof(Enrollment).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0] ?? "0";

    /// <summary>Retries while the server is unreachable, since both may be starting together.</summary>
    public static async Task EnsureAsync(AgentStore store, AgentOptions options, string? ollamaUrl, ILogger logger, CancellationToken ct = default)
    {
        for (var attempt = 0; !store.IsEnrolled; attempt++)
        {
            try
            {
                await EnrollAsync(store, options, ollamaUrl, ct);
                logger.LogInformation("Enrolled as {Agent}", store.State);
            }
            catch (Exception e) when (e is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested)
            {
                logger.LogWarning("Could not reach the management server: {Reason}", e.InnerException?.Message ?? e.Message);
                await Task.Delay(Backoff.Next(attempt), ct);
            }
        }
    }

    /// <summary>
    /// Enrolls again if a different join token has been configured, as when a container keeps its volume.
    /// Any failure leaves the existing identity in place.
    /// </summary>
    /// <returns>False if a new enrollment was wanted but failed, so the configured address must not be used either.</returns>
    public static async Task<bool> RejoinIfRequestedAsync(AgentStore store, AgentOptions options, string? ollamaUrl, ILogger logger, CancellationToken ct = default)
    {
        try
        {
            // The file is often removed once the agent has joined
            var file = File.Exists(options.JoinTokenFile) ? options.JoinTokenFile : null;
            if (Secret.Read(options.JoinToken, file) is not { } token || HashToken(token) == store.State.JoinTokenHash) return true;

            var previous = store.State;
            await EnrollAsync(store, options, ollamaUrl, ct);
            logger.LogInformation("Enrolled again as {Agent}, replacing {Previous}", store.State, previous);
            return true;
        }
        catch (EnrollmentException e)
        {
            logger.LogError("Enrolling with the new join token failed: {Reason} Continuing as {Agent}.", e.Message, store.State);
        }
        catch (Exception e) when (!ct.IsCancellationRequested)
        {
            logger.LogError("Enrolling with the new join token failed: {Reason} Continuing as {Agent}; the next start tries again.",
                e.InnerException?.Message ?? e.Message, store.State);
        }
        return false;
    }

    private static string HashToken(string token) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));

    public static async Task EnrollAsync(AgentStore store, AgentOptions options, string? ollamaUrl, CancellationToken ct = default)
    {
        var token = Secret.Read(options.JoinToken, options.JoinTokenFile);
        var previous = store.IsEnrolled ? store.State : null;
        var serverUrl = string.IsNullOrWhiteSpace(options.ServerUrl) ? previous?.ServerUrl : options.ServerUrl;
        if (serverUrl is null || token is null)
            throw new EnrollmentException("This agent is not enrolled. Set Agent:ServerUrl, Agent:JoinToken and Agent:ServerFingerprint, or run: AgentService join --server URL --token TOKEN --fingerprint HEX");

        var address = ServerConnection.ParseAddress(serverUrl);
        var expected = ParseFingerprint(options.ServerFingerprint);
        var anchor = await DownloadAnchorAsync(address, expected, ct);

        using var identity = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var http = ServerConnection.CreateClient(address, (_, cert, chain, errors) =>
            CertificateTrust.Validate(cert, chain, errors, expected is null ? [] : [anchor]));
        var request = new EnrollRequest(token, Convert.ToBase64String(identity.ExportSubjectPublicKeyInfo()), AgentVersion);
        using var response = await http.PostAsJsonAsync(ServerRoutes.AgentEnroll, request, ct);
        if (response.StatusCode is >= HttpStatusCode.BadRequest and < HttpStatusCode.InternalServerError and not HttpStatusCode.TooManyRequests)
            throw new EnrollmentException($"The server rejected the enrollment token ({(int)response.StatusCode}). Tokens work once and expire after an hour.");
        response.EnsureSuccessStatusCode();
        var enrolled = (await response.Content.ReadFromJsonAsync<EnrollResponse>(ct))!;

        // Before saving, because a crash in between only costs the old identity its caches
        DiscardIdentityFiles(store, enrolled.CertificateNames);
        store.SaveState(new AgentState
        {
            AgentId = enrolled.AgentId,
            Name = enrolled.Name,
            Issuer = enrolled.Issuer,
            ServerUrl = address.ToString(),
            IdentityKeyPem = identity.ExportPkcs8PrivateKeyPem(),
            AnchorsPem = anchor.ExportCertificatePem(),
            SystemTrust = expected is null,
            CertificateNames = enrolled.CertificateNames,
            OllamaUrl = ollamaUrl ?? previous?.OllamaUrl,
            JoinTokenHash = HashToken(token),
        });
    }

    private static void DiscardIdentityFiles(AgentStore store, string[] names)
    {
        store.Delete(AgentStore.SigningKeysFile);
        store.Delete(AgentStore.RevocationsFile);
        store.Delete(AgentStore.PendingCertificateFile);
        if (store.Read(AgentStore.CertificateFile) is not { } pem) return;

        // Clients can go on using a certificate that still fits until the new server has issued one
        bool fits;
        try
        {
            using var certificate = X509Certificate2.CreateFromPem(pem);
            fits = names.All(n => CertificateFactory.Covers(certificate, n));
        }
        catch (CryptographicException) { fits = false; }
        if (!fits) store.Delete(AgentStore.CertificateFile);
    }

    private static async Task<X509Certificate2> DownloadAnchorAsync(Uri address, byte[]? expected, CancellationToken ct)
    {
        // Nothing secret is sent on this connection, and what it returns is checked before use
        using var http = ServerConnection.CreateClient(address, (_, cert, chain, errors) =>
            expected is not null || CertificateTrust.Validate(cert, chain, errors, []));
        var pem = await http.GetStringAsync(ServerRoutes.TrustAnchor, ct);

        X509Certificate2Collection certificates;
        try { certificates = CertificateTrust.LoadPem(pem); }
        catch (CryptographicException) { certificates = []; }
        if (certificates.Count != 1) throw new EnrollmentException("The server did not return a trust anchor.");

        if (expected is not null && !CryptographicOperations.FixedTimeEquals(SHA256.HashData(certificates[0].RawData), expected))
            throw new EnrollmentException("The server's fingerprint does not match Agent:ServerFingerprint. The token was not sent.");
        return certificates[0];
    }

    private static byte[]? ParseFingerprint(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        try
        {
            var bytes = Convert.FromHexString(value.Replace(":", "").Replace(" ", "").Trim());
            if (bytes.Length == SHA256.HashSizeInBytes) return bytes;
        }
        catch (FormatException) { }
        throw new EnrollmentException("Agent:ServerFingerprint must be a SHA-256 fingerprint of 64 hexadecimal digits.");
    }
}

public static class Backoff
{
    /// <summary>1 s doubling up to <paramref name="maxSeconds"/>, with jitter so that agents do not reconnect in step.</summary>
    public static TimeSpan Next(int attempt, int maxSeconds = 60) =>
        TimeSpan.FromSeconds(Math.Min(maxSeconds, Math.Pow(2, Math.Min(attempt, 20))) * (0.5 + Random.Shared.NextDouble() / 2));
}
