namespace OllamaManagementStudio.Client;

/// <summary>Where the management server is, and the API key to use there.</summary>
public class StudioClientOptions
{
    /// <summary>Address of the management server, for example <c>https://studio.lan:7443</c>. Must be https.</summary>
    public Uri? ServerUrl { get; set; }

    /// <summary>A key created on the server's Account page. It is sent only to <see cref="ServerUrl"/>, never to agents.</summary>
    public string? ApiKey { get; set; }

    internal void Validate()
    {
        if (ServerUrl is not { IsAbsoluteUri: true } || ServerUrl.Scheme != Uri.UriSchemeHttps)
            throw new ArgumentException("ServerUrl must be an absolute https:// address.", nameof(ServerUrl));
        if (string.IsNullOrWhiteSpace(ApiKey))
            throw new ArgumentException("ApiKey is required.", nameof(ApiKey));
    }
}
