using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using AgentService.Server;
using AgentService.State;
using OllamaManagementStudio.Shared;

namespace AgentService.Security;

public enum ExchangeOutcome { Accepted, Rejected, Unavailable, Limited }

public record ExchangeResult(ExchangeOutcome Outcome, string? Token = null, DateTime Until = default);

/// <summary>Turns an API key into a token for this agent, for clients that can only send a fixed key.</summary>
public partial class ApiKeyExchanger(ServerConnection server, AgentStore store, ILogger<ApiKeyExchanger> logger)
{
    private const int MaxCached = 10_000;
    private static readonly TimeSpan CacheRejectionFor = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan RememberFor = TimeSpan.FromDays(1);

    // Indexed by the key's hash, so that the keys themselves do not stay in memory
    private readonly ConcurrentDictionary<string, ExchangeResult> _cache = new();
    private readonly ConcurrentDictionary<string, Lazy<Task<ExchangeResult>>> _pending = new();
    private readonly RejectionLimiter _limiter = new();

    // Hashes of keys that worked before. Kept over a restart, or someone else's wrong keys could then block them.
    private const int MaxKnown = 1000;
    private readonly HashSet<string> _known = LoadKnown(store);

    [GeneratedRegex(@"\Aoms_[0-9a-f]{32}_[A-Za-z0-9_\-]{43}\z")]
    private static partial Regex WellFormedKey();

    /// <param name="client">Limited after too many wrong keys, since the server counts every attempt against this agent.</param>
    /// <param name="stale">A token from an earlier call that is no longer accepted.</param>
    public async Task<ExchangeResult> ExchangeAsync(string apiKey, IPAddress? client, string? stale = null)
    {
        if (!WellFormedKey().IsMatch(apiKey)) return new ExchangeResult(ExchangeOutcome.Rejected);
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(apiKey)));
        var known = _cache.GetValueOrDefault(hash);
        if (known is not null && known.Until > DateTime.UtcNow && (stale is null || known.Token != stale)) return known;

        // Parallel requests with the same key share one exchange
        var exchange = _pending.GetOrAdd(hash, h => new Lazy<Task<ExchangeResult>>(() =>
            RequestAndCacheAsync(h, apiKey, IsKnown(h) ? null : client ?? IPAddress.None)));
        return await exchange.Value;
    }

    /// <param name="limited">Null for a key that worked before: someone else's wrong keys must not block its renewal.</param>
    private async Task<ExchangeResult> RequestAndCacheAsync(string hash, string apiKey, IPAddress? limited)
    {
        try
        {
            RejectionLimiter.Window? window = null;
            if (limited is not null && !_limiter.TryReserve(limited, out window)) return new ExchangeResult(ExchangeOutcome.Limited);

            var result = await RequestAsync(apiKey);
            if (window is not null && result.Outcome != ExchangeOutcome.Rejected) _limiter.Release(window);
            if (result.Outcome != ExchangeOutcome.Unavailable)
            {
                if (_cache.Count >= MaxCached) Trim();
                _cache[hash] = result;
                Remember(hash, result.Outcome == ExchangeOutcome.Accepted);
            }
            return result;
        }
        finally
        {
            _pending.TryRemove(hash, out _);
        }
    }

    private async Task<ExchangeResult> RequestAsync(string apiKey)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, ServerRoutes.Token)
        {
            Content = JsonContent.Create(new TokenRequest(store.State.AgentId.ToString("D"))),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiKey);
        try
        {
            using var response = await server.Http.SendAsync(request);
            if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden or HttpStatusCode.BadRequest or HttpStatusCode.NotFound)
                return new ExchangeResult(ExchangeOutcome.Rejected, Until: DateTime.UtcNow + CacheRejectionFor);
            response.EnsureSuccessStatusCode();
            var token = (await response.Content.ReadFromJsonAsync<TokenResponse>())!;
            return new ExchangeResult(ExchangeOutcome.Accepted, token.AccessToken, DateTime.UtcNow.AddSeconds(token.ExpiresIn - 60));
        }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException or JsonException)
        {
            logger.LogWarning("Could not exchange an API key: {Reason}", e.InnerException?.Message ?? e.Message);
            return new ExchangeResult(ExchangeOutcome.Unavailable);
        }
    }

    private static HashSet<string> LoadKnown(AgentStore store)
    {
        try { return store.Read(AgentStore.KnownKeysFile) is { } json ? JsonSerializer.Deserialize<HashSet<string>>(json) ?? [] : []; }
        catch (Exception e) when (e is JsonException or IOException) { return []; }
    }

    private bool IsKnown(string hash)
    {
        lock (_known) return _known.Contains(hash);
    }

    private void Remember(string hash, bool accepted)
    {
        lock (_known)
        {
            if (accepted ? _known.Count >= MaxKnown || !_known.Add(hash) : !_known.Remove(hash)) return;
            try { store.Write(AgentStore.KnownKeysFile, JsonSerializer.Serialize(_known)); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { logger.LogWarning("Could not save the list of known keys: {Reason}", e.Message); }
        }
    }

    private void Trim()
    {
        var oldest = DateTime.UtcNow - RememberFor;
        foreach (var (hash, result) in _cache)
            if (result.Until <= oldest || result.Outcome == ExchangeOutcome.Rejected) _cache.TryRemove(hash, out _);
    }
}

/// <summary>Counts rejected keys per client address and minute.</summary>
public class RejectionLimiter
{
    public const int PerMinute = 10;
    private const int MaxClients = 10_000;
    private readonly Dictionary<IPAddress, Window> _windows = [];

    public sealed class Window(long startedAt)
    {
        public long StartedAt { get; } = startedAt;
        public int Count { get; set; }
    }

    /// <summary>Counts an attempt in advance, so that parallel attempts cannot slip past the limit.</summary>
    public bool TryReserve(IPAddress client, [NotNullWhen(true)] out Window? window)
    {
        var address = Normalize(client);
        var now = Environment.TickCount64;
        lock (_windows)
        {
            if (!_windows.TryGetValue(address, out window) || IsOver(window, now))
            {
                if (_windows.Count >= MaxClients) MakeRoom(now);
                _windows[address] = window = new Window(now);
            }
            if (window.Count >= PerMinute)
            {
                window = null;
                return false;
            }
            window.Count++;
            return true;
        }
    }

    /// <summary>Takes an attempt back that did not end in a rejection.</summary>
    public void Release(Window window)
    {
        lock (_windows) window.Count--;
    }

    private void MakeRoom(long now)
    {
        foreach (var (address, window) in _windows)
            if (IsOver(window, now)) _windows.Remove(address);
        if (_windows.Count >= MaxClients) _windows.Remove(_windows.MinBy(w => w.Value.StartedAt).Key);
    }

    private static bool IsOver(Window window, long now) => now - window.StartedAt >= 60_000;

    // One IPv6 client usually has a whole /64 to choose addresses from
    private static IPAddress Normalize(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) return address.MapToIPv4();
        if (address.AddressFamily != AddressFamily.InterNetworkV6) return address;
        var bytes = address.GetAddressBytes();
        bytes.AsSpan(8).Clear();
        return new IPAddress(bytes);
    }
}
