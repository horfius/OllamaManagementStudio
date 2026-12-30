using System.Security.Cryptography;
using System.Text.Json;
using AgentService.Server;
using AgentService.State;
using Microsoft.IdentityModel.Tokens;
using OllamaManagementStudio.Shared;

namespace AgentService.Security;

/// <summary>The server's public token keys, cached on disk so that tokens still work while the server is down.</summary>
public sealed class SigningKeyCache : BackgroundService
{
    private static readonly TimeSpan RefreshEvery = TimeSpan.FromHours(1);
    private static readonly TimeSpan RetryEvery = TimeSpan.FromMinutes(1);
    // Anyone can send tokens with invented key ids, so those must not turn into a stream of requests
    private static readonly TimeSpan UnknownKeyInterval = TimeSpan.FromSeconds(30);

    private readonly ServerConnection _server;
    private readonly AgentStore _store;
    private readonly ILogger<SigningKeyCache> _logger;
    private readonly SemaphoreSlim _refreshing = new(1, 1);
    private volatile Dictionary<string, ECDsaSecurityKey> _keys = [];
    private long _lastAttempt = long.MinValue / 2;

    public SigningKeyCache(ServerConnection server, AgentStore store, ILogger<SigningKeyCache> logger)
    {
        (_server, _store, _logger) = (server, store, logger);
        if (store.Read(AgentStore.SigningKeysFile) is { } json) _keys = Parse(json);
    }

    public bool IsEmpty => _keys.Count == 0;

    public async ValueTask<ECDsaSecurityKey?> FindAsync(string kid)
    {
        if (_keys.TryGetValue(kid, out var key)) return key;
        await RefreshAsync(UnknownKeyInterval);
        return _keys.GetValueOrDefault(kid);
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            var refreshed = await RefreshAsync(TimeSpan.Zero, ct);
            await Task.Delay(refreshed ? RefreshEvery : RetryEvery, ct).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    private async Task<bool> RefreshAsync(TimeSpan minimumInterval, CancellationToken ct = default)
    {
        await _refreshing.WaitAsync(ct);
        try
        {
            if (Environment.TickCount64 - _lastAttempt < minimumInterval.TotalMilliseconds) return false;
            _lastAttempt = Environment.TickCount64;

            var json = await _server.Http.GetStringAsync(ServerRoutes.Jwks, ct);
            var keys = Parse(json);
            if (keys.Count == 0) throw new JsonException("The server published no usable keys.");
            _keys = keys;
            _store.Write(AgentStore.SigningKeysFile, json);
            return true;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { return false; }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException or JsonException or IOException)
        {
            _logger.LogWarning("Could not refresh the token keys: {Reason}", e.InnerException?.Message ?? e.Message);
            return false;
        }
        finally
        {
            _refreshing.Release();
        }
    }

    private static Dictionary<string, ECDsaSecurityKey> Parse(string json)
    {
        var keys = new Dictionary<string, ECDsaSecurityKey>();
        foreach (var jwk in new JsonWebKeySet(json).Keys)
        {
            if (jwk.Kty != "EC" || jwk.Crv != "P-256" || jwk.Alg is not (null or "ES256") || jwk.Use is not (null or "sig") || string.IsNullOrEmpty(jwk.Kid)) continue;
            try
            {
                var ec = ECDsa.Create(new ECParameters
                {
                    Curve = ECCurve.NamedCurves.nistP256,
                    Q = new ECPoint { X = Base64UrlEncoder.DecodeBytes(jwk.X), Y = Base64UrlEncoder.DecodeBytes(jwk.Y) },
                });
                keys[jwk.Kid] = new ECDsaSecurityKey(ec) { KeyId = jwk.Kid };
            }
            catch (Exception e) when (e is CryptographicException or FormatException or ArgumentException) { }
        }
        return keys;
    }
}
