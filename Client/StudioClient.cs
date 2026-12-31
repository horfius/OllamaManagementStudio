using System.Collections.Concurrent;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace OllamaManagementStudio.Client;

/// <inheritdoc cref="IStudioClient"/>
public sealed class StudioClient : IStudioClient
{
    /// <summary>Name of the client requested from <see cref="IHttpClientFactory"/>.</summary>
    public const string HttpClientName = "OllamaManagementStudio";

    // Matches the agents' own limit: loading a large model before the first answer can take minutes
    private static readonly TimeSpan AgentTimeout = TimeSpan.FromMinutes(30);
    private static readonly TimeSpan RenewBeforeExpiry = TimeSpan.FromSeconds(60);

    private readonly Func<HttpClient> _http;
    private readonly Uri _server;
    private readonly string _apiKey;
    private readonly ConcurrentDictionary<Guid, TokenSlot> _tokens = new();

    private sealed class TokenSlot
    {
        public SemaphoreSlim Gate { get; } = new(1, 1);
        public volatile AgentAccessToken? Token;
    }

    /// <summary>Uses clients from a factory, requested under <see cref="HttpClientName"/>.</summary>
    public StudioClient(IHttpClientFactory httpClientFactory, StudioClientOptions options) : this(options)
    {
        ArgumentNullException.ThrowIfNull(httpClientFactory);
        _http = () =>
        {
            var client = httpClientFactory.CreateClient(HttpClientName);
            client.Timeout = Timeout.InfiniteTimeSpan; // limited per request instead
            return client;
        };
    }

    /// <summary>
    /// Uses one HTTP client for the server and all agents. It stays yours to dispose. Its <see cref="HttpClient.Timeout"/>
    /// also applies to agent calls, and the default of 100 seconds can be too short while a model is loading.
    /// </summary>
    public StudioClient(HttpClient httpClient, StudioClientOptions options) : this(options)
    {
        ArgumentNullException.ThrowIfNull(httpClient);
        _http = () => httpClient;
    }

    private StudioClient(StudioClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        _server = new Uri(options.ServerUrl!.GetLeftPart(UriPartial.Path).TrimEnd('/') + "/");
        _apiKey = options.ApiKey!.Trim();
        _http = null!; // set by the public constructors
    }

    /// <inheritdoc/>
    public async Task<IReadOnlyList<StudioAgent>> ListAgentsAsync(CancellationToken cancellationToken = default) =>
        await SendAsync<List<StudioAgent>>(HttpMethod.Get, "api/v1/agents", null, cancellationToken).ConfigureAwait(false);

    /// <inheritdoc/>
    public async Task<StudioAgent?> FindAgentAsync(string nameOrId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(nameOrId);
        var agents = await ListAgentsAsync(cancellationToken).ConfigureAwait(false);
        return Guid.TryParse(nameOrId, out var id)
            ? agents.FirstOrDefault(a => a.Id == id)
            : agents.FirstOrDefault(a => string.Equals(a.Name, nameOrId, StringComparison.OrdinalIgnoreCase));
    }

    /// <inheritdoc/>
    public async Task<IReadOnlyList<StudioAgent>> FindAgentsWithModelAsync(string model, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(model);
        var agents = await ListAgentsAsync(cancellationToken).ConfigureAwait(false);
        return [.. agents
            .Where(a => a.Status == AgentStatus.Online && a.HasModel(model))
            .OrderByDescending(a => a.RunningModel is { } running &&
                string.Equals(StudioAgent.WithTag(running), StudioAgent.WithTag(model), StringComparison.OrdinalIgnoreCase))];
    }

    /// <inheritdoc/>
    public async Task<IReadOnlyList<StudioAgent>> FindAgentsWithTagsAsync(IEnumerable<string> tags, bool matchAll = true, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(tags);
        string[] wanted = [.. tags];
        if (wanted.Length == 0 || wanted.Any(string.IsNullOrWhiteSpace)) throw new ArgumentException("Name at least one tag, and no empty ones.", nameof(tags));
        var agents = await ListAgentsAsync(cancellationToken).ConfigureAwait(false);
        return [.. agents.Where(a => a.Status == AgentStatus.Online && (matchAll ? wanted.All(a.HasTag) : wanted.Any(a.HasTag)))];
    }

    /// <inheritdoc/>
    public async Task<IReadOnlyList<StudioTag>> ListTagsAsync(CancellationToken cancellationToken = default) =>
        await SendAsync<List<StudioTag>>(HttpMethod.Get, "api/v1/tags", null, cancellationToken).ConfigureAwait(false);

    /// <inheritdoc/>
    public Task<AgentAccessToken> GetAccessTokenAsync(Guid agentId, bool forceRefresh = false, CancellationToken cancellationToken = default) =>
        GetTokenAsync(agentId, forceRefresh ? _tokens.GetValueOrDefault(agentId)?.Token : null, cancellationToken);

    // refused: a token that no longer works. A newer one, fetched meanwhile by another caller, is reused.
    internal async Task<AgentAccessToken> GetTokenAsync(Guid agentId, AgentAccessToken? refused, CancellationToken cancellationToken)
    {
        var slot = _tokens.GetOrAdd(agentId, _ => new TokenSlot());
        if (Usable(slot.Token) is { } cached) return cached;

        await slot.Gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (Usable(slot.Token) is { } fetched) return fetched;
            var requestedAt = DateTimeOffset.UtcNow;
            var response = await SendAsync<TokenReply>(HttpMethod.Post, "api/v1/token", new { agent = agentId }, cancellationToken).ConfigureAwait(false);
            return slot.Token = new AgentAccessToken(response.AccessToken, requestedAt.AddSeconds(response.ExpiresIn));
        }
        finally
        {
            slot.Gate.Release();
        }

        AgentAccessToken? Usable(AgentAccessToken? token) =>
            token is not null && !ReferenceEquals(token, refused) && token.ExpiresAt - RenewBeforeExpiry > DateTimeOffset.UtcNow ? token : null;
    }

    /// <inheritdoc/>
    public HttpClient CreateAgentClient(StudioAgent agent)
    {
        ArgumentNullException.ThrowIfNull(agent);
        if (!agent.Url.IsAbsoluteUri || agent.Url.Scheme != Uri.UriSchemeHttps)
            throw new ArgumentException("The agent's address must be https.", nameof(agent));
        return new HttpClient(new AgentHandler(this, agent, _http)) { BaseAddress = agent.Url, Timeout = AgentTimeout };
    }

    private async Task<T> SendAsync<T>(HttpMethod method, string path, object? body, CancellationToken cancellationToken) where T : class
    {
        using var request = new HttpRequestMessage(method, new Uri(_server, path));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _apiKey);
        if (body is not null) request.Content = JsonContent.Create(body);

        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(TimeSpan.FromSeconds(30));
        try
        {
            using var response = await _http().SendAsync(request, limit.Token).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
                throw new StudioException(await ReadErrorAsync(response, limit.Token).ConfigureAwait(false), response.StatusCode);
            return await response.Content.ReadFromJsonAsync<T>(limit.Token).ConfigureAwait(false)
                   ?? throw new StudioException("The management server sent an empty answer.", response.StatusCode);
        }
        catch (JsonException e)
        {
            throw new StudioException("The management server sent an answer that could not be read.", inner: e);
        }
        catch (OperationCanceledException e) when (!cancellationToken.IsCancellationRequested)
        {
            throw new HttpRequestException("The management server did not answer in time.", e);
        }
    }

    private static async Task<string> ReadErrorAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        try
        {
            var body = await response.Content.ReadFromJsonAsync<ErrorReply>(cancellationToken).ConfigureAwait(false);
            if (!string.IsNullOrEmpty(body?.Error)) return body.Error;
        }
        catch (Exception e) when (e is JsonException or NotSupportedException) { } // not JSON, for example from a proxy
        return $"The management server answered {(int)response.StatusCode} ({response.ReasonPhrase}).";
    }

    private sealed record TokenReply(
        [property: JsonPropertyName("access_token"), JsonRequired] string AccessToken,
        [property: JsonPropertyName("expires_in"), JsonRequired] int ExpiresIn);

    private sealed record ErrorReply([property: JsonPropertyName("error")] string? Error);
}
