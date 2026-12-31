using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using OllamaManagementStudio.Client;

namespace Client.Tests;

public class StudioClientTests
{
    private const string ApiKey = "oms_key";
    private static readonly Guid Gpu = Guid.NewGuid(), Cpu = Guid.NewGuid();
    private readonly FakeNetwork _network = new();
    private static StudioClientOptions Options => new() { ServerUrl = new Uri("https://studio.lan:7443"), ApiKey = ApiKey };
    private StudioClient Create() => new(new HttpClient(_network), Options);

    [Fact]
    public async Task Lists_and_finds_agents()
    {
        var studio = Create();
        var agents = await studio.ListAgentsAsync();
        Assert.Equal([AgentStatus.Online, AgentStatus.Online, AgentStatus.Unknown, AgentStatus.Offline], agents.Select(a => a.Status));
        Assert.Equal("3.2B", agents[0].Models[0].ParameterSize);
        Assert.Equal(Gpu, (await studio.FindAgentAsync("GPU"))!.Id);
        Assert.Equal("gpu", (await studio.FindAgentAsync(Gpu.ToString()))!.Name);
        Assert.Null(await studio.FindAgentAsync("nope"));

        // The agent that has it loaded comes first; one in an unknown state is left out
        Assert.Equal(["gpu", "cpu"], (await studio.FindAgentsWithModelAsync("llama3")).Select(a => a.Name));
        Assert.Empty(await studio.FindAgentsWithModelAsync("llama3:70b"));
    }

    [Fact]
    public async Task Finds_agents_by_tag()
    {
        var studio = Create();
        async Task<string[]> Find(bool all, params string[] tags) => [.. (await studio.FindAgentsWithTagsAsync(tags, all)).Select(a => a.Name)];
        Assert.Equal(["cpu", "gpu"], await Find(true, "Chat"));
        Assert.Equal(["gpu"], await Find(true, "chat", " vision "));
        Assert.Equal(["cpu", "gpu"], await Find(false, "chat", "vision"));
        Assert.Empty(await Find(true, "spare")); // only on an agent in an unknown state
        await Assert.ThrowsAsync<ArgumentException>(() => Find(true));
        await Assert.ThrowsAsync<ArgumentException>(() => Find(false, "chat", " "));

        var tags = await studio.ListTagsAsync();
        Assert.Equal(new StudioTag { Name = "chat", AgentCount = 2 }, tags[0]);

        // A server that sends neither tags nor sizes still works
        var model = (await studio.FindAgentAsync("new"))!.Models[0];
        Assert.Equal((131072, 8192), (model.ContextLength, model.LoadedContextLength));
        Assert.Null((await studio.FindAgentAsync("plain"))!.Models[0].ContextLength);
        Assert.False((await studio.FindAgentAsync("plain"))!.HasTag("chat"));
    }

    [Fact]
    public async Task Agents_get_tokens_and_never_the_key()
    {
        var studio = Create();
        using var gpu = studio.CreateAgentClient((await studio.FindAgentAsync("gpu"))!);
        gpu.DefaultRequestHeaders.Authorization = new("Bearer", "set by some library");
        await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => gpu.GetAsync("api/tags")));

        Assert.Equal(1, _network.TokensIssued);
        var calls = _network.Requests.Where(r => r.Host == "gpu.lan").ToList();
        Assert.Equal(20, calls.Count);
        Assert.All(calls, r => Assert.Equal("Bearer token-1", r.Authorization));
        await Assert.ThrowsAsync<InvalidOperationException>(() => gpu.GetAsync("https://elsewhere.lan/api/tags"));
        Assert.DoesNotContain(_network.Requests, r => r.Host == "elsewhere.lan");
    }

    [Fact]
    public async Task Refused_token_is_replaced_once_and_the_body_sent_again()
    {
        var studio = Create();
        using var gpu = studio.CreateAgentClient((await studio.FindAgentAsync("gpu"))!);
        await gpu.GetAsync("api/tags");
        _network.Refused.Add("token-1");
        var response = await gpu.PostAsJsonAsync("api/chat", new { model = "llama3" });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("llama3", _network.Requests.Last().Body);
        Assert.Equal(2, _network.TokensIssued);

        // A stream cannot be sent twice, so the caller sees the refusal
        _network.Refused.Add("token-2");
        Assert.Equal(HttpStatusCode.Unauthorized, (await gpu.PostAsync("api/chat", new StreamContent(new MemoryStream([1])))).StatusCode);

        // Permanently refused: no endless loop
        _network.Refused.Add("token-3");
        Assert.Equal(HttpStatusCode.Unauthorized, (await gpu.GetAsync("api/tags")).StatusCode);
        Assert.Equal(3, _network.TokensIssued);
    }

    [Fact]
    public async Task Tokens_are_renewed_before_they_expire_and_on_request()
    {
        var studio = Create();
        _network.TokenSeconds = 30; // less than the safety margin
        Assert.Equal("token-1", (await studio.GetAccessTokenAsync(Gpu)).Token);
        _network.TokenSeconds = 900;
        var token = await studio.GetAccessTokenAsync(Gpu);
        Assert.Equal("token-2", token.Token);
        Assert.DoesNotContain("token-2", token.ToString());
        Assert.Equal("token-2", (await studio.GetAccessTokenAsync(Gpu)).Token);
        Assert.Equal("token-3", (await studio.GetAccessTokenAsync(Gpu, forceRefresh: true)).Token);
        Assert.Equal("token-4", (await studio.GetAccessTokenAsync(Cpu)).Token); // one token per agent
    }

    [Fact]
    public async Task Refusals_and_odd_answers_become_clear_errors()
    {
        var studio = new StudioClient(new HttpClient(_network), new StudioClientOptions { ServerUrl = Options.ServerUrl, ApiKey = "oms_wrong" });
        var refused = await Assert.ThrowsAsync<StudioException>(() => studio.ListAgentsAsync());
        Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        Assert.Equal("The API key is not valid.", refused.Message);

        _network.Override = () => new(HttpStatusCode.BadGateway) { Content = new StringContent("<html>") };
        Assert.Contains("502", (await Assert.ThrowsAsync<StudioException>(() => Create().ListAgentsAsync())).Message);
        _network.Override = () => new(HttpStatusCode.OK) { Content = new StringContent("<html>") };
        await Assert.ThrowsAsync<StudioException>(() => Create().ListAgentsAsync());

        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Create().ListAgentsAsync(cancelled.Token));
    }

    [Theory]
    [InlineData("http://studio.lan:7443", ApiKey)]
    [InlineData(null, ApiKey)]
    [InlineData("https://studio.lan:7443", " ")]
    public void Unsafe_or_missing_options_are_refused(string? url, string key) =>
        Assert.Throws<ArgumentException>(() => new StudioClient(new HttpClient(), new StudioClientOptions { ServerUrl = url is null ? null : new Uri(url), ApiKey = key }));

    [Fact]
    public async Task Works_through_dependency_injection()
    {
        var services = new ServiceCollection();
        services.AddOllamaManagementStudio(o => (o.ServerUrl, o.ApiKey) = (Options.ServerUrl, ApiKey))
            .ConfigurePrimaryHttpMessageHandler(() => _network);
        await using var provider = services.BuildServiceProvider(validateScopes: true);
        var studio = provider.GetRequiredService<IStudioClient>();
        Assert.Same(studio, provider.GetRequiredService<IStudioClient>());
        var agent = (await studio.FindAgentAsync("gpu"))!;
        using (var first = studio.CreateAgentClient(agent)) await first.GetAsync("api/tags");
        using var second = studio.CreateAgentClient(agent); // disposing the first must not break the shared handler
        Assert.Equal(HttpStatusCode.OK, (await second.GetAsync("api/tags")).StatusCode);
        Assert.Equal(1, _network.TokensIssued);
    }

    [Fact]
    public async Task Redirects_are_never_followed()
    {
        var services = new ServiceCollection();
        var sockets = new SocketsHttpHandler();
        services.AddOllamaManagementStudio(o => (o.ServerUrl, o.ApiKey) = (Options.ServerUrl, ApiKey)).ConfigurePrimaryHttpMessageHandler(() => sockets);
        using var provider = services.BuildServiceProvider();
        provider.GetRequiredService<IHttpClientFactory>().CreateClient(StudioClient.HttpClientName);
        Assert.False(sockets.AllowAutoRedirect);

        // An application's own client may follow them; then the answer is refused
        var studio = Create();
        using var gpu = studio.CreateAgentClient((await studio.FindAgentAsync("gpu"))!);
        _network.RedirectedTo = new Uri("https://internal.lan/admin");
        Assert.Contains("redirected", (await Assert.ThrowsAsync<HttpRequestException>(() => gpu.GetAsync("api/tags"))).Message);
    }

    private sealed record Seen(string Host, string? Authorization, string Body);

    /// <summary>The management server and its agents.</summary>
    private sealed class FakeNetwork : HttpMessageHandler
    {
        private int _tokens;
        private readonly List<Seen> _requests = [];
        public int TokensIssued => _tokens;
        /// <summary>Answers for an agent as if a redirect had been followed.</summary>
        public Uri? RedirectedTo { get; set; }
        public int TokenSeconds { get; set; } = 900;
        public HashSet<string> Refused { get; } = [];
        public Func<HttpResponseMessage>? Override { get; set; }
        public List<Seen> Requests { get { lock (_requests) return [.. _requests]; } }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            var authorization = request.Headers.Authorization?.ToString();
            var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(ct);
            lock (_requests) _requests.Add(new(request.RequestUri!.Host, authorization, body));
            await Task.Delay(20, ct);
            if (Override is { } custom) return custom();
            if (request.RequestUri.Host != "studio.lan")
                return new(Refused.Contains(request.Headers.Authorization!.Parameter!) ? HttpStatusCode.Unauthorized : HttpStatusCode.OK)
                    { RequestMessage = new(request.Method, RedirectedTo ?? request.RequestUri) };
            if (authorization != "Bearer " + ApiKey) return Json(new { error = "The API key is not valid." }, HttpStatusCode.Unauthorized);
            if (request.RequestUri.AbsolutePath == "/api/v1/token")
            {
                Assert.True(JsonDocument.Parse(body).RootElement.GetProperty("agent").TryGetGuid(out _));
                return Json(new { access_token = $"token-{Interlocked.Increment(ref _tokens)}", token_type = "Bearer", expires_in = TokenSeconds });
            }
            if (request.RequestUri.AbsolutePath == "/api/v1/tags") return Json(new[] { new { name = "chat", agents = 2 }, new { name = "vision", agents = 1 } });
            Assert.Equal("/api/v1/agents", request.RequestUri.AbsolutePath);
            object[] models = [new { name = "llama3:latest", size = 1, parameter_size = "3.2B", context_length = 131072, loaded_context_length = 8192 }];
            return Json(new object[]
            {
                new { id = Cpu, name = "cpu", url = "https://cpu.lan:11443", status = "online", models, permissions = new[] { "infer" }, tags = new[] { "chat" } },
                new { id = Gpu, name = "gpu", url = "https://gpu.lan:11443", status = "online", models, running_model = "llama3:latest", tags = new[] { "chat", "vision" } },
                new { id = Guid.NewGuid(), name = "new", url = "https://new.lan:11443", status = "added in a later version", models, tags = new[] { "spare" } },
                new { id = Guid.NewGuid(), name = "plain", url = "https://plain.lan:11443", status = "offline", models = new[] { new { name = "old:latest", size = 1 } } },
            });
        }

        private static HttpResponseMessage Json(object value, HttpStatusCode status = HttpStatusCode.OK) => new(status) { Content = JsonContent.Create(value) };
    }
}
