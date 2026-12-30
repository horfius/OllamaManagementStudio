using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Microsoft.IdentityModel.Tokens;
using OllamaManagementStudio.Shared;

namespace AgentService.Tests;

public class ProxyTests(AgentFixture agent) : IClassFixture<AgentFixture>
{
    private const string Chat = """{"model":"allowed","messages":[]}""";

    private string Token(string scope = Scopes.Infer, params string[] models) => agent.Server.CreateToken(scope, models.Length == 0 ? ["allowed"] : models);

    [Fact]
    public async Task Forwards_a_permitted_request_with_the_canonical_model()
    {
        using var response = await agent.SendAsync(HttpMethod.Post, "/api/chat", Token(), """{"MODEL":"Registry.Ollama.ai/library/Allowed","messages":[{"content":"é"}],"n":1.50}""");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = agent.Ollama.Forwarded.Last(r => r.Body.Contains("1.50")).Body;
        Assert.Equal("""{"model":"allowed:latest","messages":[{"content":"é"}],"n":1.50}""", body);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("application/x-www-form-urlencoded")]
    [InlineData("application/json; charset=utf-8")]
    public async Task Accepts_the_content_types_ollama_clients_send(string? contentType)
    {
        using var response = await agent.SendAsync(HttpMethod.Post, "/api/generate", Token(), Chat, contentType);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("application/json", agent.Ollama.Forwarded.Last(r => r.Target == "/api/generate").Headers["Content-Type"]);
    }

    [Fact]
    public async Task Refuses_other_content_types_and_compression()
    {
        await agent.AssertRefusedAsync(HttpStatusCode.UnsupportedMediaType, HttpMethod.Post, "/api/chat", Token(), Chat, "text/plain");
        await agent.AssertRefusedAsync(HttpStatusCode.UnsupportedMediaType, HttpMethod.Post, "/api/chat", Token(), Chat,
            configure: r => r.Content!.Headers.ContentEncoding.Add("gzip"));
        await agent.AssertRefusedAsync(HttpStatusCode.BadRequest, HttpMethod.Post, "/api/chat", Token(), "a=b", "application/x-www-form-urlencoded");
    }

    [Fact]
    public async Task Refuses_invalid_tokens()
    {
        var hmac = new SigningCredentials(new SymmetricSecurityKey(agent.Server.SigningKey.ExportSubjectPublicKeyInfo()) { KeyId = "k1" }, SecurityAlgorithms.HmacSha256);
        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var forged = new SigningCredentials(new ECDsaSecurityKey(otherKey) { KeyId = "k1" }, SecurityAlgorithms.EcdsaSha256);
        var none = Base64UrlEncoder.Encode("""{"alg":"none","typ":"JWT","kid":"k1"}""") + $".{Token().Split('.')[1]}.";
        string?[] tokens =
        [
            null,
            "nonsense",
            none,
            agent.Server.CreateToken(credentials: hmac),
            agent.Server.CreateToken(credentials: forged),
            agent.Server.CreateToken(expires: DateTime.UtcNow.AddMinutes(-2), issued: DateTime.UtcNow.AddMinutes(-20)),
            agent.Server.CreateToken(issuer: "oms:other"),
            agent.Server.CreateToken(audience: TokenConstants.AgentAudience(Guid.NewGuid())),
            agent.Server.CreateToken(audience: TokenConstants.ServerAudience),
        ];
        foreach (var token in tokens)
            await agent.AssertRefusedAsync(HttpStatusCode.Unauthorized, HttpMethod.Post, "/api/chat", token, Chat);
    }

    [Theory]
    [InlineData("""{"model":"secret"}""", HttpStatusCode.Forbidden)]
    [InlineData("""{"Model":"SECRET:latest"}""", HttpStatusCode.Forbidden)]
    [InlineData("""{"mod\u0065l":"secret"}""", HttpStatusCode.Forbidden)]
    [InlineData("""{"name":"secret"}""", HttpStatusCode.Forbidden)]
    [InlineData("""{"model":"registry.ollama.ai/library/secret:latest"}""", HttpStatusCode.Forbidden)]
    [InlineData("""{"model":"allowed:120b-cloud"}""", HttpStatusCode.Forbidden)]
    [InlineData("""{"model":"allowed","model":"secret"}""", HttpStatusCode.BadRequest)]
    [InlineData("""{"model":"allowed","MODEL":"secret"}""", HttpStatusCode.BadRequest)]
    [InlineData("""{"model":"allowed","name":"secret"}""", HttpStatusCode.BadRequest)]
    [InlineData("""{"model":["secret"]}""", HttpStatusCode.BadRequest)]
    [InlineData("""{"model":"../secret"}""", HttpStatusCode.BadRequest)]
    [InlineData("""{"prompt":"x"}""", HttpStatusCode.BadRequest)]
    [InlineData("""{"model":"allowed"}{"model":"secret"}""", HttpStatusCode.BadRequest)]
    [InlineData("""["secret"]""", HttpStatusCode.BadRequest)]
    public async Task Model_restrictions_cannot_be_bypassed(string body, HttpStatusCode expected)
    {
        foreach (var path in (string[])["/api/generate", "/api/show", "/v1/chat/completions", "/v1/messages"])
            await agent.AssertRefusedAsync(expected, HttpMethod.Post, path, Token(), body);
        await agent.AssertRefusedAsync(expected, HttpMethod.Post, "/api/pull", Token(Scopes.Models), body);
        await agent.AssertRefusedAsync(expected, HttpMethod.Delete, "/api/delete", Token(Scopes.Models), body);
    }

    [Theory]
    [InlineData("/api/tags", "models", "name")]
    [InlineData("/api/ps", "models", "name")]
    [InlineData("/v1/models", "data", "id")]
    public async Task Lists_only_permitted_models(string path, string property, string id)
    {
        foreach (var name in (string[])["allowed:latest", "secret:latest", "big:120b-cloud"]) agent.Ollama.Loaded[name] = DateTimeOffset.UtcNow.AddMinutes(5);
        Assert.Equal(["allowed:latest"], await ListAsync(Token()));
        Assert.Equal(["allowed:latest", "secret:latest"], await ListAsync(Token(Scopes.Infer, "*")));

        async Task<string[]> ListAsync(string token)
        {
            using var response = await agent.SendAsync(HttpMethod.Get, path, token);
            return [.. JsonNode.Parse(await response.Content.ReadAsStringAsync())![property]!.AsArray().Select(m => (string)m![id]!).Order()];
        }
    }

    [Fact]
    public async Task Looks_up_only_permitted_models()
    {
        await agent.AssertRefusedAsync(HttpStatusCode.Forbidden, HttpMethod.Get, "/v1/models/secret", Token());
        using var single = await agent.SendAsync(HttpMethod.Get, "/v1/models/Allowed", Token());
        Assert.Equal(HttpStatusCode.OK, single.StatusCode);
    }

    [Theory]
    [InlineData("GET", "/", 404)]
    [InlineData("GET", "/api/generate", 404)]
    [InlineData("POST", "/api/unknown", 404)]
    [InlineData("POST", "/api/tags", 404)]
    [InlineData("POST", "/api/chat/extra", 404)]
    [InlineData("GET", "/api%2ftags", 400)]
    [InlineData("GET", "/api/x/%2e%2e/tags", 400)]
    [InlineData("GET", "/api/x/../tags", 400)]
    [InlineData("GET", "/api%5ctags", 400)]
    [InlineData("GET", "/v1/models/a%252fb", 400)]
    public async Task Unlisted_paths_never_reach_ollama(string method, string path, int status)
    {
        var everything = Token("infer models control", "*");
        await agent.AssertRefusedAsync((HttpStatusCode)status, new HttpMethod(method), path, everything, method == "POST" ? Chat : null);
    }

    [Fact]
    public async Task Requires_the_right_scope()
    {
        await agent.AssertRefusedAsync(HttpStatusCode.Forbidden, HttpMethod.Post, "/api/chat", Token(Scopes.Models), Chat);
        await agent.AssertRefusedAsync(HttpStatusCode.Forbidden, HttpMethod.Post, "/api/pull", Token(Scopes.Infer), Chat);
        await agent.AssertRefusedAsync(HttpStatusCode.Forbidden, HttpMethod.Get, "/ollama/service", Token("infer models", "*"));
        await agent.AssertRefusedAsync(HttpStatusCode.Unauthorized, HttpMethod.Get, "/ollama/service", null);
        await agent.AssertRefusedAsync(HttpStatusCode.Unauthorized, HttpMethod.Get, "/unknown", null);
        using var status = await agent.SendAsync(HttpMethod.Get, "/ollama/service", Token(Scopes.Control));
        Assert.Contains("\"status\":\"Running\"", await status.Content.ReadAsStringAsync());
        using var health = await agent.SendAsync(HttpMethod.Get, "/healthz");
        Assert.Equal(HttpStatusCode.OK, health.StatusCode);
    }

    [Fact]
    public async Task Registry_overrides_are_dropped()
    {
        foreach (var path in (string[])["/api/pull", "/api/push"])
        {
            using var response = await agent.SendAsync(HttpMethod.Post, path, Token(Scopes.Models, "*"), """{"model":"allowed","Insecure":true,"username":"a","password":"b","stream":false}""");
            Assert.Equal("""{"model":"allowed:latest","stream":false}""", agent.Ollama.Forwarded.Last(r => r.Target == path).Body);
        }
    }

    [Fact]
    public async Task Many_properties_are_refused()
    {
        var body = "{\"model\":\"allowed\"," + string.Join(',', Enumerable.Range(0, 1000).Select(i => $"\"p{i}\":0")) + "}";
        await agent.AssertRefusedAsync(HttpStatusCode.BadRequest, HttpMethod.Post, "/api/chat", Token(), body);
    }

    [Fact]
    public void Memory_is_shared_between_callers_and_given_back()
    {
        var budget = new Proxy.BodyBudget();
        var caller = Guid.NewGuid();
        var held = budget.Reserve(caller);
        held.Add(Proxy.BodyBudget.PerCaller);
        Assert.Throws<Proxy.RequestRejectedException>(() => budget.Reserve(caller).Add(1));
        var others = Enumerable.Range(0, Proxy.BodyBudget.Total / Proxy.BodyBudget.PerCaller - 1).Select(_ => budget.Reserve(Guid.NewGuid())).ToList();
        others.ForEach(o => o.Add(Proxy.BodyBudget.PerCaller));
        Assert.Throws<Proxy.RequestRejectedException>(() => budget.Reserve(Guid.NewGuid()).Add(1));
        held.Dispose();
        held.Dispose();
        budget.Reserve(caller).Add(Proxy.BodyBudget.PerCaller);
    }

    [Fact]
    public async Task A_large_body_needs_little_more_memory_than_its_size()
    {
        var context = new Microsoft.AspNetCore.Http.DefaultHttpContext();
        var json = System.Text.Encoding.UTF8.GetBytes("{\"model\":\"allowed\",\"prompt\":[" + string.Join(',', Enumerable.Repeat("0", 4_000_000)) + "]}");
        context.Request.Body = new MemoryStream(json);
        using var memory = new Proxy.BodyBudget().Reserve(Guid.NewGuid());
        var grant = new Security.AccessGrant(null, Guid.NewGuid(), [Scopes.Infer], ["allowed:latest"], 0);
        var before = GC.GetTotalAllocatedBytes(true);
        await Proxy.ModelRequest.ReadAsync(context.Request, grant, new(), memory);
        var allocated = GC.GetTotalAllocatedBytes(true) - before;
        Assert.True(allocated < 8L * json.Length, $"{allocated / (double)json.Length:0.0} times the body"); // was 18
    }

    [Fact]
    public async Task Creating_models_needs_access_to_all_models()
    {
        const string copyBody = """{"source":"allowed","destination":"other"}""";
        var digest = "sha256:" + new string('a', 64);
        var limited = Token(Scopes.Models);
        var all = Token(Scopes.Models, "*");
        foreach (var path in (string[])["/api/copy", "/api/create", "/api/push", "/api/blobs/" + digest])
            await agent.AssertRefusedAsync(HttpStatusCode.Forbidden, HttpMethod.Post, path, limited, copyBody);
        await agent.AssertRefusedAsync(HttpStatusCode.BadRequest, HttpMethod.Post, "/api/blobs/sha256:abc", all, "x");
        await agent.AssertRefusedAsync(HttpStatusCode.Forbidden, HttpMethod.Post, "/api/copy", all, """{"source":"big:120b-cloud","destination":"mine"}""");
        await agent.AssertRefusedAsync(HttpStatusCode.Forbidden, HttpMethod.Post, "/api/create", all, """{"model":"mine","from":"x","remote_host":"https://example.com"}""");

        foreach (var body in (string[])["""{"source":"https://ollama.com/x:cloud","destination":"mine"}""", """{"source":["x:cloud"],"destination":"mine"}""", """{"source":"x","destination":"a b"}"""])
            await agent.AssertRefusedAsync(HttpStatusCode.BadRequest, HttpMethod.Post, "/api/copy", all, body);
        await agent.AssertRefusedAsync(HttpStatusCode.BadRequest, HttpMethod.Post, "/api/create", all, """{"model":"mine","from":"//x:cloud"}""");
        // Go reads U+017F as "s"
        await agent.AssertRefusedAsync(HttpStatusCode.BadRequest, HttpMethod.Post, "/api/copy", all, """{"\u017fource":"big:120b-cloud","destination":"mine"}""");
        await agent.AssertRefusedAsync(HttpStatusCode.BadRequest, HttpMethod.Post, "/api/create", all, """{"model":"mine","from":"x","remote_ho\u017ft":"https://example.com"}""");

        using var copy = await agent.SendAsync(HttpMethod.Post, "/api/copy", all, copyBody);
        Assert.Equal(HttpStatusCode.OK, copy.StatusCode);
        using var blob = await agent.SendAsync(HttpMethod.Post, "/api/blobs/" + digest, all, "content", "application/octet-stream");
        Assert.Equal(HttpStatusCode.OK, blob.StatusCode);
        Assert.Equal("content", agent.Ollama.Forwarded.Last(r => r.Target.StartsWith("/api/blobs")).Body);
    }

    [Fact]
    public async Task Withholds_credentials_and_origin_from_ollama()
    {
        using var response = await agent.SendAsync(HttpMethod.Post, "/v1/completions?x=1", Token(), Chat, configure: r =>
        {
            foreach (var name in (string[])["X-Api-Key", "Cookie", "Origin", "Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Custom"])
                r.Headers.TryAddWithoutValidation(name, "value");
        });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var headers = agent.Ollama.Forwarded.Single(r => r.Target == "/v1/completions").Headers;
        Assert.Equal(new Uri(agent.Ollama.Url).Authority, headers["Host"]);
        Assert.Equal("value", headers["X-Custom"]);
        Assert.DoesNotContain(headers.Keys, h => h.StartsWith("X-Forwarded") || h is "Authorization" or "X-Api-Key" or "Cookie" or "Origin" or "Forwarded");
    }

    [Fact]
    public async Task Streams_limits_parallel_requests_and_cancels()
    {
        const string body = """{"model":"allowed","messages":"wait-for-test"}""";
        var token = Token();
        using var first = await agent.SendAsync(HttpMethod.Post, "/api/chat", token, body);
        using var reader = new StreamReader(await first.Content.ReadAsStreamAsync());
        Assert.Equal("{\"part\":1}", await reader.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(5)));

        var second = await agent.SendAsync(HttpMethod.Post, "/api/chat", token, body);
        await agent.AssertRefusedAsync(HttpStatusCode.TooManyRequests, HttpMethod.Post, "/api/chat", token, body);
        second.Dispose();
        await agent.Ollama.Aborted.Task.WaitAsync(TimeSpan.FromSeconds(5));

        agent.Ollama.Continue.Release();
        Assert.Equal("{\"part\":2}", await reader.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public async Task Serves_http2()
    {
        var request = new HttpRequestMessage(HttpMethod.Get, new Uri(agent.Client.BaseAddress!, "/api/version"))
            { Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionExact };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Token());
        using var response = await agent.Client.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public Task Refuses_an_oversized_body() =>
        agent.AssertRefusedAsync(HttpStatusCode.RequestEntityTooLarge, HttpMethod.Post, "/api/chat", Token(), configure: r =>
        {
            r.Headers.ExpectContinue = true; // lets the agent answer before the body is sent
            r.Content = new ByteArrayContent(new byte[Proxy.BodyBudget.MaxBody + 1]);
        });
}
