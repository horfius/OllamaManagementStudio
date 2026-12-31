# OllamaManagementStudio.Client

Finds the Ollama agents managed by an Ollama Management Studio server and calls them. You supply an API key; the library exchanges it for short-lived tokens, reuses them and renews them. The key itself is sent only to the management server.

Works with .NET 10 and later. Create the key on the server's **Account** page.

## With dependency injection

```csharp
builder.Services.AddOllamaManagementStudio(options =>
{
    options.ServerUrl = new Uri("https://studio.lan:7443");
    options.ApiKey = builder.Configuration["Studio:ApiKey"];
});
```

```csharp
public class Greeter(IStudioClient studio)
{
    public async Task<string> GreetAsync(CancellationToken ct)
    {
        var agent = (await studio.FindAgentsWithModelAsync("llama3.2:3b", ct)).First();
        using var ollama = studio.CreateAgentClient(agent);
        var response = await ollama.PostAsJsonAsync("api/generate", new { model = "llama3.2:3b", prompt = "Hello", stream = false }, ct);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadAsStringAsync(ct);
    }
}
```

## Without dependency injection

```csharp
// Without redirects, an agent cannot pass your requests on to another machine
var http = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false })
{
    Timeout = TimeSpan.FromMinutes(30), // loading a model can take minutes
};
var studio = new StudioClient(http, new StudioClientOptions
{
    ServerUrl = new Uri("https://studio.lan:7443"),
    ApiKey = Environment.GetEnvironmentVariable("STUDIO_API_KEY"),
});

foreach (var agent in await studio.ListAgentsAsync())
    Console.WriteLine($"{agent.Name}: {agent.Status}, {agent.Models.Count} models");
```

A constructor that takes an `IHttpClientFactory` exists too; it requests clients named `StudioClient.HttpClientName`. Keep one `StudioClient` for the life of the application, because it holds the tokens.

## Methods

| Method | Purpose |
|---|---|
| `ListAgentsAsync` | Agents the key can use, with status, permissions and models |
| `FindAgentAsync` | One agent by name or id, or null |
| `FindAgentsWithModelAsync` | Online agents that have a model, those that keep it loaded first |
| `FindAgentsWithTagsAsync` | Online agents that have all, or any, of the given tags |
| `ListTagsAsync` | The tags in use on the agents the key can use |
| `CreateAgentClient` | An `HttpClient` for Ollama's API on an agent, which handles tokens by itself. It can be given to Ollama or OpenAI libraries |
| `GetAccessTokenAsync` | The token alone, if you send requests yourself |

## Tags and context sizes

Administrators can tag agents with what they are for, such as `chat` or `coding`. Tags help you choose an agent; they don't grant or limit access.

```csharp
var agents = await studio.FindAgentsWithTagsAsync(["chat"], cancellationToken: ct);
var model = agents.SelectMany(a => a.Models).First(m => m.Name == "llama3.2:3b");
var room = model.LoadedContextLength ?? model.ContextLength; // tokens, or null if unknown
```

`ContextLength` is the most a model supports. `LoadedContextLength` is what it has room for as it is loaded now, which is often much less. For a model that isn't loaded, Ollama decides when it loads it.

Older servers and agents don't report these: tags are then empty and the sizes null.

## Errors

`StudioException` means the management server refused the request. `StatusCode` is 401 for a wrong, expired or revoked key and 403 for an agent the key can't use. `HttpRequestException` means the server or agent could not be reached. Answers from an agent, including errors, are returned unchanged.

## Private certificate authority

The server and agents usually have certificates from your own CA. The simplest solution is to add its root certificate to the operating system's trusted roots. To trust it in this application only:

```csharp
var root = X509CertificateLoader.LoadCertificateFromFile("root.crt");

builder.Services.AddOllamaManagementStudio(options => { /* ... */ })
    .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
    {
        SslOptions =
        {
            CertificateChainPolicy = new X509ChainPolicy
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust,
                CustomTrustStore = { root },
                RevocationMode = X509RevocationMode.NoCheck,
            },
        },
    });
```

Without dependency injection, pass the same handler to `new HttpClient(handler)` and set `AllowAutoRedirect = false` on it. With dependency injection the library sets that itself.
