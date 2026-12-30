using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Text;
using AgentService.Services;
using AgentService.Tls;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using OllamaManagementStudio.Shared;

namespace AgentService.Tests;

/// <summary>The real agent, enrolled with a fake server and in front of a fake Ollama.</summary>
public sealed class AgentFixture : IAsyncLifetime
{
    private string? _directory;

    public FakeOllama Ollama { get; private set; } = null!;
    public FakeServer Server { get; private set; } = null!;
    public WebApplication App { get; private set; } = null!;
    public HttpClient Client { get; private set; } = null!;

    public string[] ExtraArguments { get; init; } = [];

    public static readonly OllamaTimings Timings = new()
    {
        ProbeInterval = TimeSpan.FromMilliseconds(100),
        ConfirmDelay = TimeSpan.FromMilliseconds(50),
        StartTimeout = TimeSpan.FromSeconds(5),
        HealthyAfter = TimeSpan.FromSeconds(1),
        FirstPause = TimeSpan.FromMilliseconds(200),
        LongestPause = TimeSpan.FromSeconds(1),
        ModelCheckInterval = TimeSpan.FromMilliseconds(100),
        UnloadTimeout = TimeSpan.FromSeconds(1),
    };

    public T Get<T>() where T : notnull => App.Services.GetRequiredService<T>();

    public async Task InitializeAsync()
    {
        Ollama = await FakeOllama.StartAsync();
        Server = await FakeServer.StartAsync();
        _directory = Directory.CreateTempSubdirectory("oms-agent-").FullName;
        App = await Program.CreateAsync([.. Arguments(Server, Ollama, _directory), .. ExtraArguments], Timings);
        await App.StartAsync();
        await Eventually(() => App.Services.GetRequiredService<CertificateHolder>().Context is not null);
        if (ExtraArguments.Length == 0) await Eventually(() => Get<OllamaWatchdog>().IsUp);
        Client = CreateClient();
    }

    public static string[] Arguments(FakeServer server, FakeOllama ollama, string directory) =>
    [
        $"--Agent:ServerUrl={server.Url}", $"--Agent:JoinToken={FakeServer.JoinToken}", $"--Agent:ServerFingerprint={server.Fingerprint}",
        "--Agent:Port=0", "--Agent:BindAddress=127.0.0.1", $"--Agent:DataDirectory={directory}",
        $"--Ollama:Url={ollama.Url}", "--Ollama:HostMode=External", "--Agent:MaxConcurrentRequestsPerKey=2",
        // Attempts to open a plaintext listener through configuration
        "--urls=http://127.0.0.1:0", "--http_ports=0", "--preferHostingUrls=true", "--Kestrel:Endpoints:Plain:Url=http://127.0.0.1:0",
        "--Logging:LogLevel:Default=None",
    ];

    public HttpClient CreateClient() => new(new SocketsHttpHandler
    {
        SslOptions = new SslClientAuthenticationOptions
        {
            RemoteCertificateValidationCallback = (_, cert, chain, errors) => CertificateTrust.Validate(cert, chain, errors, [Server.Root]),
        },
    }) { BaseAddress = new Uri(App.Urls.Single()) };

    public async Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, string? token = null, string? body = null,
        string? contentType = "application/json", Action<HttpRequestMessage>? configure = null)
    {
        // Sends the path exactly as written
        var uri = new Uri(Client.BaseAddress!.GetLeftPart(UriPartial.Authority) + path, new UriCreationOptions { DangerousDisablePathAndQueryCanonicalization = true });
        var request = new HttpRequestMessage(method, uri);
        request.Headers.UserAgent.ParseAdd("test/1");
        if (token is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        if (body is not null)
        {
            request.Content = new ByteArrayContent(Encoding.UTF8.GetBytes(body));
            if (contentType is not null) request.Content.Headers.TryAddWithoutValidation("Content-Type", contentType);
        }
        configure?.Invoke(request);
        return await Client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead);
    }

    /// <summary>Fails if the request got through to Ollama.</summary>
    public async Task AssertRefusedAsync(HttpStatusCode expected, HttpMethod method, string path, string? token, string? body = null,
        string? contentType = "application/json", Action<HttpRequestMessage>? configure = null)
    {
        var before = Ollama.Forwarded.Length;
        using var response = await SendAsync(method, path, token, body, contentType, configure);
        var text = await response.Content.ReadAsStringAsync();
        Assert.True(expected == response.StatusCode, $"{method} {path} gave {(int)response.StatusCode}: {text}");
        Assert.Contains("\"error\"", text);
        Assert.Equal(before, Ollama.Forwarded.Length);
    }

    public static async Task Eventually(Func<bool> condition)
    {
        for (var i = 0; i < 400; i++)
        {
            if (condition()) return;
            await Task.Delay(50);
        }
        Assert.Fail("The expected state was not reached in time.");
    }

    public async Task DisposeAsync()
    {
        Client?.Dispose();
        if (App is not null)
        {
            await App.StopAsync();
            await App.DisposeAsync();
        }
        await Server.DisposeAsync();
        await Ollama.DisposeAsync();
        if (_directory is not null) Directory.Delete(_directory, recursive: true);
    }
}
