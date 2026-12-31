using System.Net;
using System.Text.Json.Serialization;

namespace OllamaManagementStudio.Client;

/// <summary>State of an agent as the management server last saw it.</summary>
public enum AgentStatus
{
    /// <summary>A state this version of the library does not know.</summary>
    Unknown,
    /// <summary>Connected, with Ollama running and a valid certificate.</summary>
    Online,
    /// <summary>Connected, but Ollama, its certificate or its selected model has a problem. Calls may fail.</summary>
    NeedsAttention,
    /// <summary>Not connected to the management server.</summary>
    Offline,
}

/// <summary>What an API key may do on an agent.</summary>
public static class AgentPermissions
{
    /// <summary>Run and list models.</summary>
    public const string Infer = "infer";
    /// <summary>Pull and delete models.</summary>
    public const string Models = "models";
    /// <summary>Start and stop the selected model.</summary>
    public const string Control = "control";
}

/// <summary>An Ollama machine that the API key can use.</summary>
public sealed record StudioAgent
{
    /// <summary>Stable identifier, unaffected by renaming.</summary>
    [JsonPropertyName("id")] public required Guid Id { get; init; }
    /// <summary>Name shown in the web UI.</summary>
    [JsonPropertyName("name")] public required string Name { get; init; }
    /// <summary>Base address for Ollama's API on this agent.</summary>
    [JsonPropertyName("url")] public required Uri Url { get; init; }
    /// <summary>Status exactly as the server sent it.</summary>
    [JsonPropertyName("status")] public string? StatusText { get; init; }
    /// <summary>When the agent last reported, in UTC.</summary>
    [JsonPropertyName("last_seen")] public DateTime? LastSeen { get; init; }
    /// <summary>See <see cref="AgentPermissions"/>.</summary>
    [JsonPropertyName("permissions")] public IReadOnlyList<string> Permissions { get; init; } = [];
    /// <summary>Installed models the key may use. For an offline agent, those it last reported.</summary>
    [JsonPropertyName("models")] public IReadOnlyList<StudioModel> Models { get; init; } = [];
    /// <summary>The model an operator keeps loaded, which therefore answers without a loading delay.</summary>
    [JsonPropertyName("running_model")] public string? RunningModel { get; init; }

    /// <summary>What an administrator says the agent is for, such as <c>chat</c>. Lower case. Empty from servers that don't have tags yet.</summary>
    [JsonPropertyName("tags")] public IReadOnlyList<string> Tags { get; init; } = [];

    /// <summary>State of the agent.</summary>
    [JsonIgnore] public AgentStatus Status => StatusText switch
    {
        "online" => AgentStatus.Online,
        "needs_attention" => AgentStatus.NeedsAttention,
        "offline" => AgentStatus.Offline,
        _ => AgentStatus.Unknown,
    };

    /// <summary>Whether a model is installed here. "llama3.2" means "llama3.2:latest", as in Ollama.</summary>
    public bool HasModel(string model)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(model);
        return Models.Any(m => string.Equals(WithTag(m.Name), WithTag(model), StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Whether the agent has a tag, ignoring case.</summary>
    public bool HasTag(string tag)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(tag);
        return Tags.Contains(tag.Trim(), StringComparer.OrdinalIgnoreCase);
    }

    internal static string WithTag(string model) => model.IndexOf(':', model.LastIndexOf('/') + 1) < 0 ? model + ":latest" : model;
}

/// <summary>A model installed on an agent.</summary>
public sealed record StudioModel
{
    /// <summary>Name to use in requests, for example <c>llama3.2:3b</c>.</summary>
    [JsonPropertyName("name")] public required string Name { get; init; }
    /// <summary>Size on disk in bytes.</summary>
    [JsonPropertyName("size")] public long Size { get; init; }
    /// <summary>For example <c>3.2B</c>.</summary>
    [JsonPropertyName("parameter_size")] public string? ParameterSize { get; init; }
    /// <summary>For example <c>Q4_K_M</c>.</summary>
    [JsonPropertyName("quantization")] public string? Quantization { get; init; }
    /// <summary>The most tokens the model supports, for the conversation and the answer together. Null if unknown.</summary>
    [JsonPropertyName("context_length")] public int? ContextLength { get; init; }
    /// <summary>
    /// The tokens it has room for as it is loaded now, often fewer than <see cref="ContextLength"/>.
    /// Null if it is not loaded or unknown. A request with another <c>num_ctx</c> makes Ollama load it again.
    /// </summary>
    [JsonPropertyName("loaded_context_length")] public int? LoadedContextLength { get; init; }
}

/// <summary>A tag that administrators gave to agents.</summary>
public sealed record StudioTag
{
    /// <summary>In lower case.</summary>
    [JsonPropertyName("name")] public required string Name { get; init; }
    /// <summary>How many agents that the API key can use have it, whatever their status.</summary>
    [JsonPropertyName("agents")] public int AgentCount { get; init; }
}

/// <summary>A token that works on one agent.</summary>
/// <param name="Token">Value for an <c>Authorization: Bearer</c> header.</param>
/// <param name="ExpiresAt">When it stops working.</param>
public sealed record AgentAccessToken(string Token, DateTimeOffset ExpiresAt)
{
    /// <summary>Leaves the token out, so that it does not end up in logs.</summary>
    public override string ToString() => $"AgentAccessToken (expires {ExpiresAt:u})";
}

/// <summary>The management server refused a request or could not be understood.</summary>
public class StudioException : Exception
{
    /// <summary>Creates the exception.</summary>
    public StudioException(string message, HttpStatusCode? statusCode = null, Exception? inner = null) : base(message, inner) => StatusCode = statusCode;

    /// <summary>401: the API key is wrong, expired or revoked. 403: it has no access to the agent. 429: too many requests.</summary>
    public HttpStatusCode? StatusCode { get; }
}
