namespace OllamaManagementStudio.Client;

/// <summary>Finds agents and calls them. Safe for concurrent use; keep one instance for the life of the application.</summary>
public interface IStudioClient
{
    /// <summary>Lists the agents the API key can use, sorted by name.</summary>
    /// <exception cref="StudioException">The server refused the key.</exception>
    /// <exception cref="HttpRequestException">The server could not be reached.</exception>
    Task<IReadOnlyList<StudioAgent>> ListAgentsAsync(CancellationToken cancellationToken = default);

    /// <summary>Finds one agent by name (ignoring case) or id. Null if it does not exist or the key cannot use it.</summary>
    Task<StudioAgent?> FindAgentAsync(string nameOrId, CancellationToken cancellationToken = default);

    /// <summary>Lists the online agents that have a model installed, those that keep it loaded first.</summary>
    Task<IReadOnlyList<StudioAgent>> FindAgentsWithModelAsync(string model, CancellationToken cancellationToken = default);

    /// <summary>Lists the online agents that have the given tags, sorted by name.</summary>
    /// <param name="tags">At least one. Case is ignored.</param>
    /// <param name="matchAll">True for agents that have every tag, false for those that have any of them.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    Task<IReadOnlyList<StudioAgent>> FindAgentsWithTagsAsync(IEnumerable<string> tags, bool matchAll = true, CancellationToken cancellationToken = default);

    /// <summary>Lists the tags in use on the agents the API key can use, sorted by name.</summary>
    /// <exception cref="StudioException">The server refused the key, or doesn't have tags yet (404).</exception>
    Task<IReadOnlyList<StudioTag>> ListTagsAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Exchanges the API key for a token for one agent. The token is reused until shortly before it expires.
    /// Only needed when you send requests yourself; <see cref="CreateAgentClient(StudioAgent)"/> does this for you.
    /// </summary>
    /// <param name="agentId">See <see cref="StudioAgent.Id"/>.</param>
    /// <param name="forceRefresh">Fetch a new token, for example after the agent refused the current one.</param>
    /// <param name="cancellationToken">Cancels waiting for the token.</param>
    Task<AgentAccessToken> GetAccessTokenAsync(Guid agentId, bool forceRefresh = false, CancellationToken cancellationToken = default);

    /// <summary>
    /// Creates an <see cref="HttpClient"/> for Ollama's API on an agent, with <see cref="HttpClient.BaseAddress"/> set.
    /// It adds and renews the token by itself, and can be given to Ollama or OpenAI libraries. Dispose it when done;
    /// that does not affect the HTTP client or factory this object was created with.
    /// </summary>
    HttpClient CreateAgentClient(StudioAgent agent);
}
