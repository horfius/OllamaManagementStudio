using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;

namespace OllamaManagementStudio.Client;

/// <summary>Adds the token to requests for one agent and passes them to the caller's own HTTP client.</summary>
internal sealed class AgentHandler(StudioClient studio, StudioAgent agent, Func<HttpClient> http) : HttpMessageHandler
{
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        // An absolute address in a request must not carry the token to another host
        if (!IsAgent(request.RequestUri))
            throw new InvalidOperationException($"This client only sends requests to {agent.Url}.");

        var token = await studio.GetTokenAsync(agent.Id, null, cancellationToken).ConfigureAwait(false);
        var response = await SendAsync(request, token, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.Unauthorized || !CanRepeat(request.Content)) return response;

        // Access may have changed since the token was issued; a new one reflects that
        response.Dispose();
        token = await studio.GetTokenAsync(agent.Id, token, cancellationToken).ConfigureAwait(false);
        return await SendAsync(request, token, cancellationToken).ConfigureAwait(false);
    }

    private async Task<HttpResponseMessage> SendAsync(HttpRequestMessage original, AgentAccessToken token, CancellationToken cancellationToken)
    {
        // HttpClient refuses to send a message twice, and the outer client has already marked this one as sent
        var request = new HttpRequestMessage(original.Method, original.RequestUri)
        {
            Content = original.Content,
            Version = original.Version,
            VersionPolicy = original.VersionPolicy,
        };
        foreach (var header in original.Headers) request.Headers.TryAddWithoutValidation(header.Key, header.Value);
        foreach (var option in original.Options) ((IDictionary<string, object?>)request.Options)[option.Key] = option.Value;
        // Replaces what a library may have set itself, such as OpenAI clients with their "API key"
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token.Token);

        // Headers only: the body has to arrive piece by piece for streamed answers
        var response = await http().SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        // The caller's HTTP client may follow redirects, and an agent must not choose which machine answers
        if (!IsAgent(response.RequestMessage?.RequestUri ?? request.RequestUri))
        {
            response.Dispose();
            throw new HttpRequestException($"The agent {agent.Name} redirected the request to another address. Set AllowAutoRedirect to false on your HTTP handler, so that such requests are never sent.");
        }
        response.RequestMessage = original;
        return response;
    }

    private bool IsAgent(Uri? address) =>
        address is not null && Uri.Compare(address, agent.Url, UriComponents.SchemeAndServer, UriFormat.Unescaped, StringComparison.OrdinalIgnoreCase) == 0;

    // A stream can be read only once
    private static bool CanRepeat(HttpContent? content) => content is null or ByteArrayContent or ReadOnlyMemoryContent or JsonContent;
}
