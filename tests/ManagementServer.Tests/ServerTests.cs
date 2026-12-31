using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using ManagementServer.Data;
using ManagementServer.Security;
using ManagementServer.Services;
using Microsoft.AspNetCore.SignalR.Client;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using OllamaManagementStudio.Shared;

namespace ManagementServer.Tests;

[Collection("server")]
public class ServerTests(ServerFixture server)
{
    private ApiKeyService Keys => server.Get<ApiKeyService>();
    private UserService Users => server.Get<UserService>();
    private CommandService Commands => server.Get<CommandService>();

    // Transport

    [Fact]
    public async Task Plain_http_gets_no_response()
    {
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, server.Port);
        await tcp.GetStream().WriteAsync("GET /login HTTP/1.1\r\nHost: localhost\r\n\r\n"u8.ToArray());
        var buffer = new byte[1024];
        int read;
        try { read = await tcp.GetStream().ReadAsync(buffer).AsTask().WaitAsync(TimeSpan.FromSeconds(10)); }
        catch (IOException) { read = 0; }
        Assert.DoesNotContain("HTTP/", Encoding.ASCII.GetString(buffer, 0, read));
        Assert.All(server.App.Urls, u => Assert.StartsWith("https://", u)); // the fixture also passes --urls=http://...
    }

    [Fact]
    public async Task Pages_require_sign_in()
    {
        foreach (var path in new[] { "/agents", "/users", "/certificates", "/account", "/audit" })
        {
            var response = await server.Http.GetAsync(path);
            Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
            Assert.Contains("/login", response.Headers.Location!.ToString());
        }
        Assert.Equal(HttpStatusCode.Unauthorized, (await server.Http.PostAsync(ServerRoutes.AgentHub + "/negotiate", null)).StatusCode);
    }

    [Fact]
    public async Task Admin_can_sign_in_and_see_every_page()
    {
        using var handler = server.CreateHandler();
        using var http = new HttpClient(handler) { BaseAddress = new Uri(server.Url) };
        var form = await http.GetStringAsync("/login");
        var fields = Regex.Matches(form, "<input type=\"hidden\" name=\"([^\"]+)\" value=\"([^\"]*)\"").ToDictionary(m => m.Groups[1].Value, m => m.Groups[2].Value);
        fields["Input.UserName"] = "Admin";
        fields["Input.Password"] = ServerFixture.AdminPassword;
        var response = await http.PostAsync("/login?ReturnUrl=//evil.example", new FormUrlEncodedContent(fields));
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.EndsWith("/agents", response.Headers.Location!.ToString());
        Assert.Contains("__Host-oms", response.Headers.GetValues("Set-Cookie").First(c => c.Contains("oms")));

        var agent = await server.JoinAsync();
        foreach (var path in new[] { "/agents", "/users", "/certificates", "/account", "/audit", "/backups", "/status", "/agents/join", $"/agents/{agent.Id}" })
        {
            var page = await http.GetAsync(path);
            Assert.True(page.IsSuccessStatusCode, $"{path}: {page.StatusCode}");
            Assert.DoesNotContain("Something went wrong", await page.Content.ReadAsStringAsync());
        }
        foreach (var asset in new[] { "/app.css", "/app.js", "/_framework/blazor.web.js" }) Assert.Equal(HttpStatusCode.OK, (await http.GetAsync(asset)).StatusCode);
    }

    // Passwords and accounts

    [Fact]
    public async Task Passwords_are_salted_and_peppered()
    {
        var first = new PasswordHasher(server.Get<SecretStore>());
        var a = await first.HashAsync("the same password");
        var b = await first.HashAsync("the same password");
        Assert.NotEqual(a, b);
        Assert.True((await first.VerifyAsync("the same password", a)).Ok);
        Assert.False((await first.VerifyAsync("the same passwore", a)).Ok);

        var other = Directory.CreateTempSubdirectory();
        Assert.False((await new PasswordHasher(new SecretStore(other.FullName, true)).VerifyAsync("the same password", a)).Ok);
        other.Delete(true);
    }

    [Fact]
    public void Missing_pepper_is_never_replaced_once_users_exist()
    {
        var empty = Directory.CreateTempSubdirectory();
        Assert.Throws<InvalidOperationException>(() => new SecretStore(empty.FullName, mayCreate: false));
        Assert.Empty(empty.GetFiles());
        empty.Delete(true);
    }

    [Fact]
    public async Task Five_failures_lock_the_account()
    {
        var id = await server.CreateUserAsync();
        await using var db = server.Db();
        var name = (await db.Users.FindAsync(id))!.UserName;
        Assert.NotNull(await Users.SignInAsync(name, "initial password 1"));
        for (var i = 0; i < 5; i++) Assert.Null(await Users.SignInAsync(name, "wrong password!!"));
        Assert.Null(await Users.SignInAsync(name, "initial password 1"));
    }

    [Fact]
    public async Task Parallel_guesses_cannot_outrun_the_lockout()
    {
        var id = await server.CreateUserAsync();
        await using var db = server.Db();
        var name = (await db.Users.FindAsync(id))!.UserName;
        // The correct password comes sixth, after five wrong attempts have been admitted
        var wrong = Enumerable.Range(0, 5).Select(i => Users.SignInAsync(name, $"wrong password {i}")).ToList();
        while (await db.Users.AsNoTracking().Where(u => u.Id == id).Select(u => u.LockedUntil).SingleAsync() is null) await Task.Delay(5);
        Assert.Null(await Users.SignInAsync(name, "initial password 1"));
        Assert.All(await Task.WhenAll(wrong), Assert.Null);
        Assert.Single(await db.AuditEvents.Where(e => e.Actor == name && e.Action == "user.locked-out").ToListAsync());
    }

    [Fact]
    public async Task Setup_works_once()
    {
        await Assert.ThrowsAsync<UserErrorException>(() => Users.CreateFirstAdminAsync("x", "second", "another password"));
        Assert.Equal(HttpStatusCode.OK, (await server.Http.GetAsync("/setup")).StatusCode);
    }

    [Fact]
    public async Task Non_admins_are_refused_by_the_services_themselves()
    {
        var agent = await server.JoinAsync();
        var user = await server.CreateUserAsync(new GrantInput(agent.Id, ["llama3"], false));
        await Assert.ThrowsAsync<AccessDeniedException>(() => Users.ListAsync(user));
        await Assert.ThrowsAsync<AccessDeniedException>(() => Users.UpdateAsync(user, user, true, false, [], null));
        await Assert.ThrowsAsync<AccessDeniedException>(() => server.Get<AgentDirectory>().CreateAsync(user, "x", "x.lan", 1));
        await Assert.ThrowsAsync<AccessDeniedException>(() => server.Get<AgentDirectory>().RemoveAsync(user, agent.Id));
        await Assert.ThrowsAsync<AccessDeniedException>(() => server.Get<CertificateIssuer>().TestAndSaveAsync(user, new EstOptions("https://x", null, null, null, null)));
        await Assert.ThrowsAsync<AccessDeniedException>(() => Commands.SendAsync(user, agent.Id, CommandType.DeleteModel, "llama3"));

        await Keys.CreateAsync(server.AdminId, "admin key", null, null, [Scopes.Infer]);
        var adminKey = (await Keys.ListOwnAsync(server.AdminId))[0];
        await Assert.ThrowsAsync<AccessDeniedException>(() => Keys.RevokeAsync(user, adminKey.Id));
        Assert.Empty(await Keys.ListOwnAsync(user));
    }

    [Fact]
    public async Task Last_admin_cannot_be_demoted() =>
        await Assert.ThrowsAsync<UserErrorException>(() => Users.UpdateAsync(server.AdminId, server.AdminId, false, false, [], null));

    [Fact]
    public async Task Disabling_a_user_ends_the_session()
    {
        var id = await server.CreateUserAsync();
        await using var db = server.Db();
        var principal = server.Session(id);
        Assert.NotNull(await Users.ValidateSessionAsync(principal));
        await Users.UpdateAsync(server.AdminId, id, false, true, [], null);
        Assert.Null(await Users.ValidateSessionAsync(principal));
    }

    [Fact]
    public async Task Sign_out_ends_the_session_everywhere_and_needs_a_token()
    {
        using var http = server.CreateClient();
        var form = await http.GetStringAsync("/login");
        static Dictionary<string, string> Hidden(string html) => Regex.Matches(html, "<input type=\"hidden\" name=\"([^\"]+)\" value=\"([^\"]*)\"").ToDictionary(m => m.Groups[1].Value, m => m.Groups[2].Value);
        var fields = Hidden(form);
        (fields["Input.UserName"], fields["Input.Password"]) = ("admin", ServerFixture.AdminPassword);
        var signedIn = await http.PostAsync("/login", new FormUrlEncodedContent(fields));
        var stolen = signedIn.Headers.GetValues("Set-Cookie").Single(c => c.StartsWith("__Host-oms=")).Split(';')[0];

        Assert.Equal(HttpStatusCode.BadRequest, (await http.PostAsync("/logout", null)).StatusCode);
        var token = Hidden(await http.GetStringAsync("/agents"));
        Assert.Equal(HttpStatusCode.Redirect, (await http.PostAsync("/logout", new FormUrlEncodedContent(token))).StatusCode);

        using var handler = server.CreateHandler();
        handler.UseCookies = false;
        using var thief = new HttpClient(handler) { BaseAddress = new Uri(server.Url), DefaultRequestHeaders = { { "Cookie", stolen } } };
        Assert.Equal(HttpStatusCode.Redirect, (await thief.GetAsync("/agents")).StatusCode);
    }

    [Fact]
    public async Task Theme_follows_the_system_until_chosen_and_belongs_to_the_account()
    {
        var id = await server.CreateUserAsync();
        await using var db = server.Db();
        var name = (await db.Users.SingleAsync(u => u.Id == id)).UserName;

        async Task<HttpClient> SignInAsync()
        {
            var http = server.CreateClient();
            var response = await PostAsync(http, "/login", "login", ("Input.UserName", name), ("Input.Password", "initial password 1"));
            Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
            return http;
        }
        static async Task<HttpResponseMessage> PostAsync(HttpClient http, string path, string form, params (string, string)[] values)
        {
            var html = await http.GetStringAsync(path);
            var fields = new Dictionary<string, string>
            {
                ["_handler"] = form,
                ["__RequestVerificationToken"] = Regex.Match(html, "name=\"__RequestVerificationToken\" value=\"([^\"]*)\"").Groups[1].Value,
            };
            foreach (var (key, value) in values) fields[key] = value;
            return await http.PostAsync(path, new FormUrlEncodedContent(fields));
        }
        static async Task<string> ThemeAsync(HttpClient http) => Regex.Match(await http.GetStringAsync("/account"), "<html[^>]*>").Value;

        using var first = await SignInAsync();
        using var second = await SignInAsync();
        Assert.DoesNotContain("data-theme", await ThemeAsync(first));
        foreach (var (choice, expected) in new[] { ("Light", "data-theme=\"light\""), ("Dark", "data-theme=\"dark\"") })
        {
            var saved = await PostAsync(first, "/account", "theme", ("Appearance.Theme", choice));
            Assert.Equal(HttpStatusCode.Redirect, saved.StatusCode);
            Assert.Contains("Theme saved.", await first.GetStringAsync(saved.Headers.Location));
            Assert.Contains(expected, await ThemeAsync(first));
            Assert.Contains(expected, await ThemeAsync(second)); // another browser, already signed in
        }
        Assert.Contains("<option value=\"Dark\" selected", await first.GetStringAsync("/account"));

        // The other form on the page still works, and nobody else is affected
        Assert.Contains("current password is incorrect", await (await PostAsync(first, "/account", "password",
            ("Input.Current", "wrong"), ("Input.Next", "another password 2"), ("Input.Repeat", "another password 2"))).Content.ReadAsStringAsync());
        Assert.DoesNotContain("data-theme", await server.Http.GetStringAsync("/login"));
        Assert.Equal(Theme.System, (await db.Users.AsNoTracking().SingleAsync(u => u.Id == server.AdminId)).Theme);

        await PostAsync(first, "/account", "theme", ("Appearance.Theme", "System"));
        Assert.DoesNotContain("data-theme", await ThemeAsync(second));
        await Assert.ThrowsAsync<UserErrorException>(() => Users.SetOwnThemeAsync(server.Session(id), (Theme)7));
    }

    [Fact]
    public async Task Sessions_have_a_maximum_age()
    {
        var principal = server.Session(server.AdminId);
        Assert.NotNull(await Users.ValidateSessionAsync(principal));
        await using var db = server.Db();
        await db.Sessions.Where(s => s.Id == principal.SessionId()).ExecuteUpdateAsync(s => s.SetProperty(x => x.CreatedAt, DateTime.UtcNow.AddDays(-8)));
        Assert.Null(await Users.ValidateSessionAsync(principal));
    }

    [Fact]
    public async Task A_stranger_cannot_lock_out_a_known_browser()
    {
        var id = await server.CreateUserAsync();
        await using var db = server.Db();
        var name = (await db.Users.FindAsync(id))!.UserName;
        var device = Users.CreateDeviceToken((await Users.SignInAsync(name, "initial password 1"))!);
        for (var i = 0; i < 5; i++) await Users.SignInAsync(name, "wrong password!!");
        Assert.Null(await Users.SignInAsync(name, "initial password 1"));
        Assert.NotNull(await Users.SignInAsync(name, "initial password 1", device));
        Assert.Null(await Users.SignInAsync(name, "initial password 1")); // still locked for everyone else
        Assert.Null(await Users.SignInAsync(name, "initial password 1", "made up"));

        for (var i = 0; i < 5; i++) await Users.SignInAsync(name, "wrong password!!", device);
        Assert.Null(await Users.SignInAsync(name, "initial password 1", device)); // the cookie is no way around the limit
    }

    [Fact]
    public async Task An_administrators_reset_always_wins()
    {
        for (var delay = 0; delay < 200; delay += 40)
        {
            var id = await server.CreateUserAsync();
            var intruder = server.Session(id);
            var change = Users.ChangeOwnPasswordAsync(intruder, "initial password 1", "the intruder's own");
            await Task.Delay(delay);
            await Users.UpdateAsync(server.AdminId, id, false, false, [], "set by the administrator");
            try { intruder = await change; } catch (UserErrorException) { }
            Assert.Null(await Users.ValidateSessionAsync(intruder));
            await using var db = server.Db();
            var user = (await db.Users.FindAsync(id))!;
            Assert.True(user.MustChangePassword);
            Assert.Null(await Users.SignInAsync(user.UserName, "the intruder's own"));
            Assert.NotNull(await Users.SignInAsync(user.UserName, "set by the administrator"));
        }
    }

    [Fact]
    public async Task Guessing_the_current_password_ends_the_session()
    {
        var session = server.Session(await server.CreateUserAsync());
        for (var i = 0; i < 5; i++) await Assert.ThrowsAsync<UserErrorException>(() => Users.ChangeOwnPasswordAsync(session, "wrong password!!", "a brand new password"));
        Assert.Null(await Users.ValidateSessionAsync(session));
        await Assert.ThrowsAsync<UserErrorException>(() => Users.ChangeOwnPasswordAsync(session, "initial password 1", "a brand new password"));
    }

    [Fact]
    public async Task Two_admins_cannot_demote_each_other()
    {
        Guid[] ids = [await server.CreateUserAsync(), await server.CreateUserAsync()];
        foreach (var id in ids) await Users.UpdateAsync(server.AdminId, id, true, false, [], null);
        await using var db = server.Db();
        await db.Users.Where(u => u.Id == server.AdminId).ExecuteUpdateAsync(s => s.SetProperty(u => u.IsAdmin, false));
        try
        {
            var results = await Task.WhenAll(new[] { (ids[0], ids[1]), (ids[1], ids[0]) }.Select(async pair =>
            {
                try { await Users.UpdateAsync(pair.Item1, pair.Item2, false, false, [], null); return true; }
                catch (Exception e) when (e is UserErrorException or AccessDeniedException) { return false; }
            }));
            Assert.Single(results, true);
        }
        finally
        {
            await db.Users.Where(u => u.Id == server.AdminId).ExecuteUpdateAsync(s => s.SetProperty(u => u.IsAdmin, true));
            foreach (var id in ids) await Users.UpdateAsync(server.AdminId, id, false, false, [], null);
        }
    }

    [Fact]
    public async Task Password_reset_can_revoke_api_keys()
    {
        var agent = await server.JoinAsync();
        var id = await server.CreateUserAsync(new GrantInput(agent.Id, ["*"], false));
        var key = await Keys.CreateAsync(id, "left behind", null, null, [Scopes.Infer]);
        Assert.Equal("left behind", (await Keys.ListForUserAsync(server.AdminId, id)).Single().Name);
        await Assert.ThrowsAsync<AccessDeniedException>(() => Keys.ListForUserAsync(id, server.AdminId));
        await Users.UpdateAsync(server.AdminId, id, false, false, [new GrantInput(agent.Id, ["*"], false)], "set by the administrator", revokeKeys: true);
        Assert.Equal(HttpStatusCode.Unauthorized, (await server.ExchangeAsync(key, agent.Name)).StatusCode);

        key = await Keys.CreateAsync(id, "second", null, null, [Scopes.Infer]);
        await Users.ChangeOwnPasswordAsync(server.Session(id), "set by the administrator", "a brand new password", revokeKeys: true);
        Assert.Equal(HttpStatusCode.Unauthorized, (await server.ExchangeAsync(key, agent.Name)).StatusCode);
    }

    [Fact]
    public async Task Malformed_agent_requests_are_refused_cleanly()
    {
        foreach (var path in new[] { ServerRoutes.AgentEnroll, ServerRoutes.AgentToken })
            Assert.Equal(HttpStatusCode.Unauthorized, (await server.Http.PostAsJsonAsync(path, new { })).StatusCode);
        var large = new StringContent("{\"agent\":\"" + new string('a', 100_000) + "\"}", Encoding.UTF8, "application/json");
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, (await server.Http.PostAsync(ServerRoutes.Token, large)).StatusCode);

        // Without a version the join must still be recorded
        var (id, token) = await server.Get<AgentDirectory>().CreateAsync(server.AdminId, "no-version", "nv.lan", 1);
        var agent = new TestAgent(server, id, "no-version");
        Assert.Equal(HttpStatusCode.OK, (await server.Http.PostAsJsonAsync(ServerRoutes.AgentEnroll, new { token, publicKey = Convert.ToBase64String(agent.Key.ExportSubjectPublicKeyInfo()) })).StatusCode);
        await using var db = server.Db();
        Assert.True(await db.AuditEvents.AnyAsync(e => e.Actor == "no-version" && e.Action == "agent.join"));
    }

    // API keys and tokens

    [Fact]
    public async Task Token_is_limited_to_the_grant()
    {
        var agent = await server.JoinAsync();
        var other = await server.JoinAsync();
        var user = await server.CreateUserAsync(new GrantInput(agent.Id, ["Llama3"], false));
        var key = await Keys.CreateAsync(user, "k", null, null, Scopes.All);

        var response = await server.ExchangeAsync(key, agent.Name.ToUpperInvariant());
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var token = (await response.Content.ReadFromJsonAsync<TokenResponse>())!;
        var claims = TestAgent.Claims(token.AccessToken);
        Assert.Equal(TokenConstants.AgentAudience(agent.Id), claims.GetProperty("aud").GetString());
        Assert.Equal("infer", claims.GetProperty("scope").GetString()); // asked for everything, allowed only this
        Assert.Equal("llama3:latest", claims.GetProperty("models").EnumerateArray().Single().GetString());
        Assert.Equal(900, claims.GetProperty("exp").GetInt64() - claims.GetProperty("iat").GetInt64());

        Assert.Equal(HttpStatusCode.Forbidden, (await server.ExchangeAsync(key, other.Name)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await server.ExchangeAsync(key, "no-such-agent")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await server.ExchangeAsync(key, null)).StatusCode); // only one agent, so no need to name it
    }

    [Fact]
    public async Task Key_lists_only_the_agents_and_models_it_can_use()
    {
        var agent = await server.JoinAsync();
        var second = await server.JoinAsync();
        var hidden = await server.JoinAsync();
        var (joining, _) = await server.Get<AgentDirectory>().CreateAsync(server.AdminId, "joining" + agent.Name, "x.lan", 1);
        var user = await server.CreateUserAsync(new GrantInput(agent.Id, ["mine"], false), new GrantInput(second.Id, ["*"], true), new GrantInput(joining, ["*"], true));
        await using var hub = await agent.ConnectAsync();
        await hub.InvokeAsync<AgentWelcome>(nameof(IAgentHub.Hello), TestAgent.Status("mine:latest", "secret:latest") with { Selected = new SelectedModel("secret:latest", ModelState.Running, null) });

        async Task<(HttpStatusCode Status, string Body)> ListAsync(string key)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, ServerRoutes.Agents) { Headers = { { "Authorization", "Bearer " + key } } };
            using var response = await server.Http.SendAsync(request);
            return (response.StatusCode, await response.Content.ReadAsStringAsync());
        }
        var (status, body) = await ListAsync(await Keys.CreateAsync(user, "k", null, null, Scopes.All));
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.DoesNotContain("secret", body);
        var listed = System.Text.Json.JsonSerializer.Deserialize<List<AgentListing>>(body)!;
        Assert.Equal(new[] { agent.Id, second.Id }.Order(), listed.Select(a => a.Id).Order());
        var online = listed.Single(a => a.Id == agent.Id);
        Assert.Equal("online", online.Status);
        Assert.Equal([Scopes.Infer], online.Permissions);
        Assert.Equal("mine:latest", online.Models.Single().Name);
        Assert.Null(online.RunningModel);
        Assert.Equal("offline", listed.Single(a => a.Id == second.Id).Status);
        Assert.Equal(Scopes.All.Order(), listed.Single(a => a.Id == second.Id).Permissions.Order());

        // A key made for one agent lists only that one, and one with nothing left to do there lists nothing
        Assert.Equal(second.Id, System.Text.Json.JsonSerializer.Deserialize<List<AgentListing>>((await ListAsync(await Keys.CreateAsync(user, "one", null, second.Id, Scopes.All))).Body)!.Single().Id);
        Assert.Equal("[]", (await ListAsync(await Keys.CreateAsync(user, "none", null, agent.Id, [Scopes.Control]))).Body);
        Assert.Equal(HttpStatusCode.Unauthorized, (await ListAsync("oms_nonsense")).Status);
    }

    [Fact]
    public async Task Agents_can_be_found_by_tag_without_showing_the_tags_of_others()
    {
        var directory = server.Get<AgentDirectory>();
        var agent = await server.JoinAsync();
        var second = await server.JoinAsync();
        var hidden = await server.JoinAsync();
        await directory.UpdateTagsAsync(server.AdminId, agent.Id, "Vision, chat chat");
        await directory.UpdateTagsAsync(server.AdminId, second.Id, "chat");
        await directory.UpdateTagsAsync(server.AdminId, hidden.Id, "chat, private");
        var user = await server.CreateUserAsync(new GrantInput(agent.Id, ["mine"], false), new GrantInput(second.Id, ["*"], true));
        await using var hub = await agent.ConnectAsync();
        var status = TestAgent.Status("mine:latest");
        await hub.InvokeAsync<AgentWelcome>(nameof(IAgentHub.Hello), status with { Models = [status.Models[0] with { ContextLength = 131072, LoadedContextLength = -1 }] });

        var key = await Keys.CreateAsync(user, "k", null, null, [Scopes.Infer]);
        async Task<T> GetAsync<T>(string path)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, path) { Headers = { { "Authorization", "Bearer " + key } } };
            using var response = await server.Http.SendAsync(request);
            return (await response.EnsureSuccessStatusCode().Content.ReadFromJsonAsync<T>())!;
        }
        Assert.Equal([new TagListing("chat", 2), new TagListing("vision", 1)], await GetAsync<List<TagListing>>(ServerRoutes.Tags));
        Assert.Equal(2, (await GetAsync<List<AgentListing>>(ServerRoutes.Agents + "?tag=chat")).Count);
        var found = (await GetAsync<List<AgentListing>>(ServerRoutes.Agents + "?tag=CHAT&tag=vision")).Single();
        Assert.Equal((agent.Id, "chat,vision"), (found.Id, string.Join(',', found.Tags)));
        Assert.Equal((131072, (int?)null), (found.Models.Single().ContextLength, found.Models.Single().LoadedContextLength));
        Assert.Empty(await GetAsync<List<AgentListing>>(ServerRoutes.Agents + "?tag=private"));
        Assert.Equal(HttpStatusCode.Unauthorized, (await server.Http.GetAsync(ServerRoutes.Tags)).StatusCode);

        await Assert.ThrowsAsync<AccessDeniedException>(() => directory.UpdateTagsAsync(user, second.Id, "mine"));
        foreach (var bad in (string[])["<b>", new string('a', 33), "a b c d e f g h i j k"])
            await Assert.ThrowsAsync<UserErrorException>(() => directory.UpdateTagsAsync(server.AdminId, agent.Id, bad));
        await directory.UpdateTagsAsync(server.AdminId, agent.Id, " ");
        Assert.Empty((await directory.GetAsync(server.AdminId, agent.Id))!.Agent.Tags);
    }

    [Fact]
    public async Task Token_issued_right_after_an_access_change_is_newer_than_the_revocation()
    {
        var agent = await server.JoinAsync();
        var user = await server.CreateUserAsync(new GrantInput(agent.Id, ["*"], false));
        var key = await Keys.CreateAsync(user, "k", null, null, [Scopes.Infer]);
        await Users.UpdateAsync(server.AdminId, user, false, false, [new GrantInput(agent.Id, ["llama3"], false)], null);
        var token = await (await server.ExchangeAsync(key, null)).Content.ReadFromJsonAsync<TokenResponse>();
        var revokedAt = (await server.Get<RevocationService>().RecentAsync()).Where(r => r.UserId == user).Max(r => r.At);
        Assert.True(TestAgent.Claims(token!.AccessToken).GetProperty("iat").GetInt64() > revokedAt);
    }

    [Fact]
    public async Task Bad_revoked_and_expired_keys_are_refused()
    {
        var agent = await server.JoinAsync();
        var key = await Keys.CreateAsync(server.AdminId, "revoke me", null, null, [Scopes.Infer]);
        Assert.Equal(HttpStatusCode.OK, (await server.ExchangeAsync(key, agent.Name)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await server.ExchangeAsync(key[..^1] + (key[^1] == 'A' ? 'B' : 'A'), agent.Name)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await server.ExchangeAsync("oms_nonsense", agent.Name)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await server.ExchangeAsync("", agent.Name)).StatusCode);

        var id = (await Keys.ListOwnAsync(server.AdminId)).Single(k => k.Name == "revoke me").Id;
        await using (var db = server.Db()) await db.ApiKeys.Where(k => k.Id == id).ExecuteUpdateAsync(s => s.SetProperty(k => k.ExpiresAt, DateTime.UtcNow.AddMinutes(-1)));
        Assert.Equal(HttpStatusCode.Unauthorized, (await server.ExchangeAsync(key, agent.Name)).StatusCode);
        await using (var db = server.Db()) await db.ApiKeys.Where(k => k.Id == id).ExecuteUpdateAsync(s => s.SetProperty(k => k.ExpiresAt, (DateTime?)null));
        Assert.Equal(HttpStatusCode.OK, (await server.ExchangeAsync(key, agent.Name)).StatusCode);
        await Keys.RevokeAsync(server.AdminId, id);
        Assert.Equal(HttpStatusCode.Unauthorized, (await server.ExchangeAsync(key, agent.Name)).StatusCode);
    }

    [Fact]
    public async Task Secrets_are_not_in_the_database_files()
    {
        var key = await Keys.CreateAsync(server.AdminId, "leak check", null, null, [Scopes.Infer]);
        var (_, join) = await server.Get<AgentDirectory>().CreateAsync(server.AdminId, "leak", "leak.lan", 1);
        await using (var db = server.Db()) await db.Database.ExecuteSqlRawAsync("PRAGMA wal_checkpoint(TRUNCATE)");
        foreach (var file in Directory.GetFiles(server.DataDirectory, "studio.db*"))
        {
            await using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var reader = new StreamReader(stream, Encoding.Latin1);
            var content = await reader.ReadToEndAsync();
            foreach (var secret in new[] { key.Split('_', 3)[2], join, ServerFixture.AdminPassword, "PRIVATE KEY" }) Assert.DoesNotContain(secret, content);
        }
    }

    // Agents

    [Fact]
    public async Task Join_token_works_once_even_when_raced()
    {
        var (id, token) = await server.Get<AgentDirectory>().CreateAsync(server.AdminId, "race", "race.lan", 1);
        var results = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => new TestAgent(server, id, "race").EnrollAsync(token)));
        Assert.Single(results, r => r.StatusCode == HttpStatusCode.OK);
        Assert.Equal(7, results.Count(r => r.StatusCode == HttpStatusCode.Unauthorized));
    }

    [Fact]
    public async Task Expired_join_token_is_refused()
    {
        var (id, token) = await server.Get<AgentDirectory>().CreateAsync(server.AdminId, "late", "late.lan", 1);
        await using (var db = server.Db()) await db.Agents.Where(a => a.Id == id).ExecuteUpdateAsync(s => s.SetProperty(a => a.JoinTokenExpiresAt, DateTime.UtcNow.AddSeconds(-1)));
        Assert.Equal(HttpStatusCode.Unauthorized, (await new TestAgent(server, id, "late").EnrollAsync(token)).StatusCode);
    }

    [Fact]
    public async Task Agent_assertions_are_checked_and_single_use()
    {
        var agent = await server.JoinAsync();
        var assertion = agent.Assertion();
        Assert.Equal(HttpStatusCode.OK, (await agent.SignInAsync(assertion)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await agent.SignInAsync(assertion)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await agent.SignInAsync(agent.Assertion(ECDsa.Create(ECCurve.NamedCurves.nistP256)))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await agent.SignInAsync(agent.Assertion(audience: "other"))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await agent.SignInAsync(agent.Assertion(seconds: -120))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await agent.SignInAsync(agent.Assertion(seconds: 3600))).StatusCode);
    }

    [Fact]
    public async Task Application_token_cannot_open_the_agent_hub()
    {
        var agent = await server.JoinAsync();
        var key = await Keys.CreateAsync(server.AdminId, "hub", null, null, Scopes.All);
        var token = await (await server.ExchangeAsync(key, agent.Name)).Content.ReadFromJsonAsync<TokenResponse>();
        await Assert.ThrowsAnyAsync<Exception>(() => agent.ConnectAsync(token!.AccessToken));
    }

    [Fact]
    public async Task Replaced_machine_cannot_return_with_an_old_token()
    {
        var old = await server.JoinAsync();
        var oldToken = (await (await old.SignInAsync(old.Assertion())).Content.ReadFromJsonAsync<TokenResponse>())!.AccessToken;
        var replacement = new TestAgent(server, old.Id, old.Name);
        Assert.Equal(HttpStatusCode.OK, (await replacement.EnrollAsync(await server.Get<AgentDirectory>().RenewJoinTokenAsync(server.AdminId, old.Id))).StatusCode);

        await using var hub = await old.ConnectAsync(oldToken);
        await Assert.ThrowsAnyAsync<Exception>(() => hub.InvokeAsync<AgentWelcome>(nameof(IAgentHub.Hello), TestAgent.Status()));
        await using var good = await replacement.ConnectAsync();
        await good.InvokeAsync<AgentWelcome>(nameof(IAgentHub.Hello), TestAgent.Status());
    }

    [Fact]
    public async Task Malformed_status_does_not_break_the_agent_list()
    {
        var agent = await server.JoinAsync();
        await using var hub = await agent.ConnectAsync();
        await hub.InvokeAsync<AgentWelcome>(nameof(IAgentHub.Hello), new AgentStatus(OllamaState.Running, null, null, null, null!, null!, null!, null!, new SelectedModel(null!, ModelState.Running, null), null, null));
        Assert.Empty((await server.Get<AgentDirectory>().GetAsync(server.AdminId, agent.Id))!.Status!.Models);

        var broken = await server.JoinAsync();
        await using var db = server.Db();
        await db.Agents.Where(a => a.Id == broken.Id).ExecuteUpdateAsync(s => s.SetProperty(a => a.LastStatusJson, "{\"Models\":[null],\"Ollama\":\"?\"}"));
        Assert.NotEmpty(await server.Get<AgentDirectory>().ListAsync(server.AdminId));
    }

    [Fact]
    public async Task Low_disk_space_on_an_agent_raises_an_alarm_until_it_is_over()
    {
        static AgentStatus Status(long free) => TestAgent.Status() with { Resources = new(new DiskSpace(500_000_000_000, free), new DiskSpace(20_000_000_000, 5_000_000_000), null) };
        var agent = await server.JoinAsync();
        var alarms = server.Get<AlarmService>();
        async Task<Alarm[]> OwnAsync() => [.. (await alarms.GetAsync(server.AdminId)).Alarms.Where(a => a.Source == agent.Name)];
        Assert.Empty(await OwnAsync()); // only just joined

        await using var hub = await agent.ConnectAsync();
        await hub.InvokeAsync<AgentWelcome>(nameof(IAgentHub.Hello), Status(4_000_000_000));
        var alarm = Assert.Single(await OwnAsync());
        Assert.Contains("4.0 GB is free", alarm.Message);
        await hub.InvokeAsync(nameof(IAgentHub.ReportStatus), Status(3_000_000_000));
        Assert.Equal(alarm.Since, Assert.Single(await OwnAsync()).Since);

        await alarms.SetThresholdAsync(server.AdminId, 2);
        Assert.Empty(await OwnAsync());
        await alarms.SetThresholdAsync(server.AdminId, AlarmService.DefaultModelDiskGigabytes);
        await hub.InvokeAsync(nameof(IAgentHub.ReportStatus), Status(100_000_000_000));
        Assert.Empty(await OwnAsync());

        // Only those who manage the agent see its machine
        var user = await server.CreateUserAsync(new GrantInput(agent.Id, ["*"], false));
        Assert.Null((await server.Get<AgentDirectory>().GetAsync(user, agent.Id))!.Status!.Resources);
        Assert.NotNull((await server.Get<AgentDirectory>().GetAsync(server.AdminId, agent.Id))!.Status!.Resources);
        await Assert.ThrowsAsync<AccessDeniedException>(() => alarms.GetAsync(user));
        await Assert.ThrowsAsync<AccessDeniedException>(() => alarms.SetThresholdAsync(user, 1));
    }

    [Fact]
    public async Task Old_delete_is_not_repeated_but_an_old_pull_is()
    {
        var agent = await server.JoinAsync();
        await using (var db = server.Db())
        {
            foreach (var type in new[] { CommandType.DeleteModel, CommandType.PullModel })
                db.Commands.Add(new Data.Command { AgentId = agent.Id, Type = type, Model = "m:latest", State = CommandState.Running, RequestedBy = "t", CreatedAt = DateTime.UtcNow.AddHours(-2) });
            await db.SaveChangesAsync();
        }
        var received = new List<AgentCommand>();
        await using var hub = await agent.ConnectAsync();
        hub.On<AgentCommand>(nameof(IAgentClient.ExecuteCommand), received.Add);
        await hub.InvokeAsync<AgentWelcome>(nameof(IAgentHub.Hello), TestAgent.Status());
        await hub.InvokeAsync(nameof(IAgentHub.ReportStatus), TestAgent.Status()); // a round trip, so earlier messages have arrived
        Assert.Equal(CommandType.PullModel, Assert.Single(received).Type);
    }

    [Fact]
    public async Task Restricted_manager_cannot_displace_or_see_another_model()
    {
        var agent = await server.JoinAsync();
        var user = await server.CreateUserAsync(new GrantInput(agent.Id, ["mine"], true));
        await using var hub = await agent.ConnectAsync();
        var status = TestAgent.Status("mine:latest", "secret:latest") with { Selected = new SelectedModel("secret:latest", ModelState.Faulting, "broken") };
        await hub.InvokeAsync<AgentWelcome>(nameof(IAgentHub.Hello), status);
        await Commands.SendAsync(server.AdminId, agent.Id, CommandType.PullModel, "secret");

        await Assert.ThrowsAsync<UserErrorException>(() => Commands.SendAsync(user, agent.Id, CommandType.StartModel, "mine"));
        Assert.Empty(await Commands.RecentAsync(user, agent.Id));
        var view = (await server.Get<AgentDirectory>().GetAsync(user, agent.Id))!;
        Assert.Null(view.Status!.Selected);
        Assert.Null(view.Problem);
        Assert.Contains("broken", (await server.Get<AgentDirectory>().GetAsync(server.AdminId, agent.Id))!.Problem);

        await hub.InvokeAsync(nameof(IAgentHub.ReportStatus), status with { Selected = null });
        await Commands.SendAsync(user, agent.Id, CommandType.StartModel, "mine");
    }

    [Fact]
    public async Task Command_reaches_the_agent_and_its_result_is_stored()
    {
        var agent = await server.JoinAsync();
        await Assert.ThrowsAsync<UserErrorException>(() => Commands.SendAsync(server.AdminId, agent.Id, CommandType.PullModel, "llama3"));

        await using var hub = await agent.ConnectAsync();
        var received = new TaskCompletionSource<AgentCommand>();
        hub.On<AgentCommand>(nameof(IAgentClient.ExecuteCommand), c => received.TrySetResult(c));
        await hub.InvokeAsync<AgentWelcome>(nameof(IAgentHub.Hello), TestAgent.Status("llama3:latest"));
        Assert.Equal(AgentHealth.Online, (await server.Get<AgentDirectory>().GetAsync(server.AdminId, agent.Id))!.Health);

        await Assert.ThrowsAsync<UserErrorException>(() => Commands.SendAsync(server.AdminId, agent.Id, CommandType.PullModel, "gpt-oss:120b-cloud"));
        var id = await Commands.SendAsync(server.AdminId, agent.Id, CommandType.PullModel, "Qwen3");
        var command = await received.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal((id, "qwen3:latest"), (command.Id, command.Model));

        // Another agent must not be able to finish it
        var intruder = await server.JoinAsync();
        await using var intruderHub = await intruder.ConnectAsync();
        await intruderHub.InvokeAsync<AgentWelcome>(nameof(IAgentHub.Hello), TestAgent.Status());
        await intruderHub.InvokeAsync(nameof(IAgentHub.ReportCommand), new CommandUpdate(id, CommandState.Failed, null, null, null, "forged"));
        Assert.Equal(CommandState.Queued, (await Commands.RecentAsync(server.AdminId, agent.Id)).Single().State);

        await hub.InvokeAsync(nameof(IAgentHub.ReportCommand), new CommandUpdate(id, CommandState.Running, "pulling", 5, 10, null));
        await intruderHub.InvokeAsync(nameof(IAgentHub.ReportCommand), new CommandUpdate(id, CommandState.Running, "forged", 9, 10, null));
        Assert.Equal(5, server.Get<AgentRegistry>().Progress[id].Completed);

        // A reconnect gets the unfinished command again
        await hub.StopAsync();
        await using var second = await agent.ConnectAsync();
        var resent = new TaskCompletionSource<AgentCommand>();
        second.On<AgentCommand>(nameof(IAgentClient.ExecuteCommand), c => resent.TrySetResult(c));
        await second.InvokeAsync<AgentWelcome>(nameof(IAgentHub.Hello), TestAgent.Status());
        Assert.Equal(id, (await resent.Task.WaitAsync(TimeSpan.FromSeconds(5))).Id);
        await second.InvokeAsync(nameof(IAgentHub.ReportCommand), new CommandUpdate(id, CommandState.Succeeded, null, null, null, null));
        Assert.Equal(CommandState.Succeeded, (await Commands.RecentAsync(server.AdminId, agent.Id)).Single().State);
    }

    [Fact]
    public async Task Revocations_are_pushed_and_removed_agents_are_cut_off()
    {
        var agent = await server.JoinAsync();
        await using var hub = await agent.ConnectAsync();
        var pushed = new TaskCompletionSource<Revocation[]>();
        var closed = new TaskCompletionSource();
        hub.On<Revocation[]>(nameof(IAgentClient.ApplyRevocations), r => pushed.TrySetResult(r));
        hub.Closed += _ => { closed.TrySetResult(); return Task.CompletedTask; };
        await hub.InvokeAsync<AgentWelcome>(nameof(IAgentHub.Hello), TestAgent.Status());

        await Keys.CreateAsync(server.AdminId, "pushed", null, null, [Scopes.Infer]);
        var id = (await Keys.ListOwnAsync(server.AdminId)).Single(k => k.Name == "pushed").Id;
        await Keys.RevokeAsync(server.AdminId, id);
        Assert.Contains(await pushed.Task.WaitAsync(TimeSpan.FromSeconds(5)), r => r.KeyId == id);

        await server.Get<AgentDirectory>().RemoveAsync(server.AdminId, agent.Id);
        await closed.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(HttpStatusCode.Unauthorized, (await agent.SignInAsync(agent.Assertion())).StatusCode);
    }

    // Certificates

    [Fact]
    public async Task Certificate_is_issued_only_for_assigned_names()
    {
        await using var ca = await FakeCa.StartAsync();
        var issuer = server.Get<CertificateIssuer>();
        await Assert.ThrowsAsync<UserErrorException>(() => issuer.TestAndSaveAsync(server.AdminId, ca.Options with { TrustPem = null })); // untrusted CA
        await Assert.ThrowsAsync<UserErrorException>(() => issuer.TestAndSaveAsync(server.AdminId, ca.Options with { Label = "missing" }));
        Assert.Contains("CN=Test Issuing CA", await issuer.TestAndSaveAsync(server.AdminId, ca.Options));

        var agent = await server.JoinAsync("gpu1.lan", "10.0.0.5");
        await using var hub = await agent.ConnectAsync();
        var welcome = await hub.InvokeAsync<AgentWelcome>(nameof(IAgentHub.Hello), TestAgent.Status());
        Assert.Equal(["gpu1.lan", "10.0.0.5"], welcome.CertificateNames);

        Task<CertificateIssueResponse> Request(byte[] csr) => hub.InvokeAsync<CertificateIssueResponse>(nameof(IAgentHub.RequestCertificate), new CertificateIssueRequest(Convert.ToBase64String(csr)));
        var issued = await Request(agent.Csr("gpu1.lan", "gpu1.lan", "10.0.0.5"));
        Assert.Null(issued.Error);
        var chain = CertificateTrust.LoadPem(issued.CertificatesPem!);
        Assert.Equal(["CN=gpu1.lan", "CN=Test Issuing CA"], chain.Select(c => c.Subject));

        var before = ca.Requests;
        Assert.NotNull((await Request(agent.Csr("gpu1.lan", "gpu1.lan", "victim.lan"))).Error);
        Assert.NotNull((await Request(agent.Csr("victim.lan", "gpu1.lan"))).Error);
        var extra = new CertificateRequest("CN=gpu1.lan", agent.Key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("gpu1.lan");
        san.AddEmailAddress("a@b.c");
        extra.CertificateExtensions.Add(san.Build());
        Assert.NotNull((await Request(extra.CreateSigningRequest())).Error);
        Assert.NotNull((await Request([1, 2, 3])).Error);
        Assert.Equal(before, ca.Requests); // refused here, never sent to the CA
    }
}

/// <summary>Works on the only administrator, so it needs a server of its own.</summary>
public class RecoveryTests : IAsyncLifetime
{
    private readonly ServerFixture _server = new();
    public Task InitializeAsync() => _server.InitializeAsync();
    public Task DisposeAsync() => _server.DisposeAsync();

    private async Task<(int Code, string Output)> RunAsync(params string[] arguments)
    {
        var start = new System.Diagnostics.ProcessStartInfo("dotnet") { RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in (string[])[typeof(Program).Assembly.Location, .. arguments, $"--Server:DataDirectory={_server.DataDirectory}"]) start.ArgumentList.Add(a);
        using var process = System.Diagnostics.Process.Start(start)!;
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        return (process.ExitCode, await output + await error);
    }

    [Fact]
    public async Task Signing_keys_are_replaced_without_a_gap()
    {
        var tokens = _server.Get<TokenService>();
        var agent = new Agent { Id = Guid.NewGuid(), Name = "a", CertificateNames = [], PublicKey = [1] };
        string UsedKey() => new Microsoft.IdentityModel.JsonWebTokens.JsonWebToken(tokens.CreateHubToken(agent)).Kid;
        string[] Published() => [.. System.Text.Json.JsonSerializer.SerializeToElement(tokens.Jwks()).GetProperty("keys").EnumerateArray().Select(k => k.GetProperty("kid").GetString()!)];
        async Task AgeAsync(double days)
        {
            await using var db = _server.Db();
            foreach (var key in await db.SigningKeys.ToListAsync()) key.ActivatesAt -= TimeSpan.FromDays(days);
            await db.SaveChangesAsync();
            await tokens.RefreshKeysAsync();
        }

        var first = Assert.Single(Published());
        await AgeAsync(88);
        Assert.Equal([first], Published());

        await AgeAsync(1.5); // the next key is published a day before it is used
        Assert.Equal(2, Published().Length);
        Assert.Equal(first, UsedKey());
        var second = Published().Single(k => k != first);

        await AgeAsync(1.1); // in use, while tokens signed with the first are still valid
        Assert.Equal(second, UsedKey());
        Assert.Contains(first, Published());

        await AgeAsync(1.1);
        Assert.Equal([second], Published());
    }

    [Fact]
    public async Task Keys_keep_working_while_the_database_cannot_be_written()
    {
        var agent = await _server.JoinAsync();
        var key = await _server.Get<ApiKeyService>().CreateAsync(_server.AdminId, "k", null, null, [Scopes.Infer]);
        await using var db = _server.Db();
        await db.Database.ExecuteSqlRawAsync("CREATE TRIGGER full BEFORE UPDATE ON ApiKeys BEGIN SELECT RAISE(FAIL, 'database or disk is full'); END");
        Assert.Equal(HttpStatusCode.OK, (await _server.ExchangeAsync(key, agent.Name)).StatusCode);
        var alarms = _server.Get<AlarmService>();
        Assert.Contains((await alarms.CheckAsync()).Alarms, a => a.Source is null && a.Message.Contains("disk is full"));

        await db.Database.ExecuteSqlRawAsync("DROP TRIGGER full");
        Assert.Equal(HttpStatusCode.OK, (await _server.ExchangeAsync(key, agent.Name)).StatusCode);
        Assert.DoesNotContain((await alarms.CheckAsync()).Alarms, a => a.Message.Contains("disk is full"));
        Assert.Contains("disk is full", DatabaseHealth.Explain(new DbUpdateException("x", new Microsoft.Data.Sqlite.SqliteException("full", 13))));
    }

    [Fact]
    public async Task The_only_administrator_can_be_recovered_while_the_server_runs()
    {
        var users = _server.Get<UserService>();
        var session = _server.Session(_server.AdminId);
        for (var i = 0; i < 5; i++) await users.SignInAsync("admin", "wrong password!!");

        // Not while someone else could do it
        var other = await _server.CreateUserAsync();
        await users.UpdateAsync(_server.AdminId, other, true, false, [], null);
        var refused = await RunAsync("reset-admin");
        Assert.Equal(1, refused.Code);
        Assert.Contains("more than one administrator", refused.Output);
        Assert.NotNull(await users.ValidateSessionAsync(session));
        await users.UpdateAsync(_server.AdminId, other, false, false, [], null);

        var (code, output) = await RunAsync("reset-admin");
        Assert.True(code == 0, output);
        var password = Regex.Match(output, "[0-9a-f]{24}").Value;
        Assert.Null(await users.ValidateSessionAsync(session));
        Assert.Null(await users.SignInAsync("admin", ServerFixture.AdminPassword));
        Assert.NotNull(await users.SignInAsync("admin", password)); // also lifts the lock
        await using var db = _server.Db();
        Assert.True((await db.Users.SingleAsync(u => u.Id == _server.AdminId)).MustChangePassword);
        Assert.True(await db.AuditEvents.AnyAsync(e => e.Action == "user.reset-admin"));

        Assert.Contains("Unknown command", (await RunAsync("reset-admni")).Output);
    }
}

/// <summary>Stops and replaces the server's database, so it needs a server of its own.</summary>
public class BackupTests : IAsyncLifetime
{
    private readonly ServerFixture _server = new();
    private DatabaseFiles Files => new(new ServerOptions { DataDirectory = _server.DataDirectory });
    public Task InitializeAsync() => _server.InitializeAsync();
    public Task DisposeAsync() => _server.DisposeAsync();

    [Fact]
    public async Task Copies_are_made_on_schedule_and_on_request_and_limited()
    {
        var backups = _server.Get<BackupService>();
        await backups.RunIfDueAsync();
        await backups.RunIfDueAsync(); // not due again
        Assert.Equal(BackupKind.Auto, Assert.Single(Files.List()).Kind);

        await backups.SaveSettingsAsync(_server.AdminId, new(null, 2));
        Assert.Equal(new BackupSettings(null, 2), (await backups.GetAsync(_server.AdminId)).Settings);
        for (var i = 0; i < 3; i++) await backups.BackUpNowAsync(_server.AdminId);
        Assert.Equal([BackupKind.Manual, BackupKind.Manual], Files.List().Select(f => f.Kind));

        var user = await _server.CreateUserAsync();
        await Assert.ThrowsAsync<AccessDeniedException>(() => backups.GetAsync(user));
        await Assert.ThrowsAsync<AccessDeniedException>(() => backups.BackUpNowAsync(user));
        await Assert.ThrowsAsync<AccessDeniedException>(() => backups.SaveSettingsAsync(user, new(1, 1)));
        await Assert.ThrowsAsync<UserErrorException>(() => backups.SaveSettingsAsync(_server.AdminId, new(1, 0)));

        // A failure is shown and does not stop anything
        Directory.Delete(Path.Combine(_server.DataDirectory, "backups"), true);
        await File.WriteAllTextAsync(Path.Combine(_server.DataDirectory, "backups"), "in the way");
        await Assert.ThrowsAsync<UserErrorException>(() => backups.BackUpNowAsync(_server.AdminId));
        Assert.NotNull(backups.LastError);
        File.Delete(Path.Combine(_server.DataDirectory, "backups"));
        await backups.BackUpNowAsync(_server.AdminId);
        Assert.Null(backups.LastError);
    }

    [Fact]
    public async Task Rolls_back_without_reviving_revoked_keys()
    {
        var keys = _server.Get<ApiKeyService>();
        var agent = await _server.JoinAsync();
        var revoked = await keys.CreateAsync(_server.AdminId, "revoked later", null, null, [Scopes.Infer]);
        var kept = await keys.CreateAsync(_server.AdminId, "kept", null, null, [Scopes.Infer]);
        var session = _server.Session(_server.AdminId);
        var copy = await _server.Get<BackupService>().BackUpNowAsync(_server.AdminId);
        await keys.RevokeAsync(_server.AdminId, (await keys.ListOwnAsync(_server.AdminId)).Single(k => k.Name == "revoked later").Id);
        var later = await _server.CreateUserAsync();

        await Assert.ThrowsAsync<UserErrorException>(() => Files.RollBackAsync("latest")); // still running
        await _server.App.StopAsync();
        await Assert.ThrowsAsync<UserErrorException>(() => Files.RollBackAsync("../studio.db"));
        var (restored, replaced) = await Files.RollBackAsync("latest");
        Assert.Equal(copy.Name, restored.Name);

        await using (var app = await ServerFixture.StartAsync(_server.DataDirectory, _server.Port))
        {
            await using var db = await app.Services.GetRequiredService<IDbContextFactory<AppDbContext>>().CreateDbContextAsync();
            Assert.Null(await db.Users.FindAsync(later));
            Assert.True(await db.AuditEvents.AnyAsync(e => e.Action == "database.rollback"));
            using var http = _server.CreateClient();
            async Task<HttpStatusCode> UseAsync(string key)
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, ServerRoutes.Token) { Content = JsonContent.Create(new { agent = agent.Name }), Headers = { { "Authorization", "Bearer " + key } } };
                return (await http.SendAsync(request)).StatusCode;
            }
            Assert.Equal(HttpStatusCode.Unauthorized, await UseAsync(revoked));
            Assert.Equal(HttpStatusCode.OK, await UseAsync(kept));
            var users = app.Services.GetRequiredService<UserService>();
            Assert.Null(await users.ValidateSessionAsync(session));
            Assert.NotNull(await users.SignInAsync("admin", ServerFixture.AdminPassword));
            await app.StopAsync();
        }

        // And forward again
        await Files.RollBackAsync(replaced!.Name);
        await using var again = new AppDbContext(new DbContextOptionsBuilder<AppDbContext>().UseSqlite($"Data Source={Path.Combine(_server.DataDirectory, "studio.db")};Pooling=false").Options);
        Assert.NotNull(await again.Users.FindAsync(later));
    }

    [Fact]
    public async Task A_damaged_copy_changes_nothing()
    {
        var copy = await _server.Get<BackupService>().BackUpNowAsync(_server.AdminId);
        await _server.App.StopAsync();
        await File.WriteAllTextAsync(Path.Combine(_server.DataDirectory, "backups", copy.Name), "not a database, but long enough to be read as one: " + new string('x', 5000));
        Assert.Contains("damaged", (await Assert.ThrowsAsync<UserErrorException>(() => Files.RollBackAsync(copy.Name))).Message);
        await using var app = await ServerFixture.StartAsync(_server.DataDirectory, _server.Port);
        Assert.NotNull(await app.Services.GetRequiredService<UserService>().SignInAsync("admin", ServerFixture.AdminPassword));
        await app.StopAsync();
    }

    [Fact]
    public async Task An_upgrade_makes_a_copy_and_an_older_version_refuses_a_newer_database()
    {
        var directory = Directory.CreateTempSubdirectory("oms-upgrade-").FullName;
        var options = new DbContextOptionsBuilder<AppDbContext>().UseSqlite($"Data Source={Path.Combine(directory, "studio.db")};Pooling=false").Options;
        await using (var db = new AppDbContext(options)) await Microsoft.EntityFrameworkCore.Infrastructure.AccessorExtensions.GetService<Microsoft.EntityFrameworkCore.Migrations.IMigrator>(db.Database).MigrateAsync("Initial");

        var port = ServerFixture.FreePort();
        await using (var app = await ServerFixture.StartAsync(directory, port)) await app.StopAsync();
        Assert.Equal(BackupKind.Upgrade, Assert.Single(new DatabaseFiles(new ServerOptions { DataDirectory = directory }).List()).Kind);

        await using (var db = new AppDbContext(options)) await db.Database.ExecuteSqlRawAsync("INSERT INTO __EFMigrationsHistory VALUES ('99990101000000_Future', '99.0')");
        Assert.Contains("newer version", (await Assert.ThrowsAsync<UserErrorException>(() => ServerFixture.StartAsync(directory, port))).Message);
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        try { Directory.Delete(directory, true); } catch (IOException) { }
    }
}

/// <summary>Uses up rate limits, so it needs a server of its own.</summary>
public class RateLimitTests : IAsyncLifetime
{
    private readonly ServerFixture _server = new();
    public Task InitializeAsync() => _server.InitializeAsync();
    public Task DisposeAsync() => _server.DisposeAsync();

    [Fact]
    public async Task Floods_are_limited_without_locking_agents_out()
    {
        var agent = await _server.JoinAsync();
        var bogus = await Task.WhenAll(Enumerable.Range(0, 650).Select(_ => _server.ExchangeAsync("oms_bogus", null)));
        Assert.Contains(bogus, r => r.StatusCode == HttpStatusCode.TooManyRequests);
        Assert.Equal(HttpStatusCode.OK, (await agent.SignInAsync(agent.Assertion())).StatusCode);

        // Every spelling of the path that reaches the form counts towards the same limit
        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 110; i++) statuses.Add((await _server.Http.PostAsync(i % 2 == 0 ? "/login/" : "/LOGIN", new StringContent(""))).StatusCode);
        Assert.Contains(HttpStatusCode.TooManyRequests, statuses);

        Assert.False((await _server.Http.GetAsync("/login")).Headers.Contains("Strict-Transport-Security"));
    }
}

/// <summary>Replaces the server certificate, so it needs a server of its own.</summary>
public class ServerCertificateTests : IAsyncLifetime
{
    private readonly ServerFixture _server = new();
    public Task InitializeAsync() => _server.InitializeAsync();
    public Task DisposeAsync() => _server.DisposeAsync();

    [Fact]
    public async Task Certificate_folder_wins_and_is_reloaded()
    {
        await using var ca = await FakeCa.StartAsync();
        var folder = Directory.CreateTempSubdirectory();
        string Served()
        {
            using var tcp = new TcpClient("localhost", _server.Port);
            using var tls = new System.Net.Security.SslStream(tcp.GetStream(), false, (_, c, chain, e) => CertificateTrust.Validate(c, chain, e, [ca.Root]));
            tls.AuthenticateAsClient("localhost");
            return tls.RemoteCertificate!.GetSerialNumberString();
        }
        void Write(byte[] pfx)
        {
            var all = X509CertificateLoader.LoadPkcs12Collection(pfx, null, X509KeyStorageFlags.Exportable);
            var leaf = all.First(c => c.HasPrivateKey);
            File.WriteAllText(Path.Combine(folder.FullName, "tls.crt"), string.Join('\n', all.OrderByDescending(c => c.HasPrivateKey).Select(c => c.ExportCertificatePem())));
            File.WriteAllText(Path.Combine(folder.FullName, "tls.key"), leaf.GetECDsaPrivateKey()!.ExportPkcs8PrivateKeyPem());
        }

        await _server.App.StopAsync();
        Write(ca.IssueServerPfx("localhost"));
        await using var app = await ServerFixture.StartAsync(_server.DataDirectory, _server.Port, $"--Server:CertificateDirectory={folder.FullName}");
        var service = app.Services.GetRequiredService<ServerCertificateService>();
        Assert.True(service.Info.IsFromDirectory);
        var first = Served();
        await Assert.ThrowsAsync<UserErrorException>(() => service.ReplaceAsync(_server.AdminId, ca.IssueServerPfx("localhost"), null, null));

        await File.WriteAllTextAsync(Path.Combine(folder.FullName, "tls.key"), "half written");
        await service.ReloadFromDirectoryAsync();
        Assert.Equal(first, Served());
        Write(ca.IssueServerPfx("localhost"));
        await service.ReloadFromDirectoryAsync();
        Assert.NotEqual(first, Served());

        // An unusable folder at startup falls back instead of keeping everyone out
        await app.StopAsync();
        File.Delete(Path.Combine(folder.FullName, "tls.key"));
        await using var degraded = await ServerFixture.StartAsync(_server.DataDirectory, _server.Port, $"--Server:CertificateDirectory={folder.FullName}");
        service = degraded.Services.GetRequiredService<ServerCertificateService>();
        Assert.True(service.Info.IsTemporary);
        Assert.NotNull(service.FolderError);
        Write(ca.IssueServerPfx("localhost"));
        await service.ReloadFromDirectoryAsync();
        Assert.Null(service.FolderError);
        Served();
        folder.Delete(true);
    }

    [Fact]
    public async Task Uploaded_certificate_is_served_at_once_and_after_a_restart()
    {
        await using var ca = await FakeCa.StartAsync();
        var service = _server.Get<ServerCertificateService>();
        Assert.True(service.Info.IsTemporary);
        Assert.Throws<UserErrorException>(() => service.Inspect("junk"u8.ToArray(), null, null));

        var agent = await _server.JoinAsync();
        await using var hub = await agent.ConnectAsync();
        var anchor = new TaskCompletionSource<string>();
        hub.On<string>(nameof(IAgentClient.UpdateTrustAnchor), pem => anchor.TrySetResult(pem));
        await hub.InvokeAsync<AgentWelcome>(nameof(IAgentHub.Hello), TestAgent.Status());

        await service.ReplaceAsync(_server.AdminId, ca.IssueServerPfx("localhost"), null, null);
        Assert.Equal(CertificateTrust.Fingerprint(ca.Root), CertificateTrust.Fingerprint(CertificateTrust.LoadPem(await anchor.Task.WaitAsync(TimeSpan.FromSeconds(5)))[0]));

        async Task AssertServedAsync()
        {
            X509Certificate2? seen = null;
            using var handler = new SocketsHttpHandler { SslOptions = { RemoteCertificateValidationCallback = (_, c, chain, e) => { seen = new X509Certificate2(c!); return CertificateTrust.Validate(c, chain, e, [ca.Root]); } } };
            using var http = new HttpClient(handler);
            Assert.Equal("ok", await http.GetStringAsync(_server.Url + "/healthz"));
            Assert.Equal("CN=localhost", seen!.Subject);
        }
        await AssertServedAsync();

        await _server.App.StopAsync();
        await using var restarted = await ServerFixture.StartAsync(_server.DataDirectory, _server.Port);
        await AssertServedAsync();
    }
}

public class SharedTests
{
    [Theory]
    [InlineData("llama3", "llama3:latest")]
    [InlineData("LLama3:Latest", "llama3:latest")]
    [InlineData("library/llama3", "llama3:latest")]
    [InlineData("registry.ollama.ai/library/llama3:8b", "llama3:8b")]
    [InlineData("hf.co/User/Repo:Q4_K_M", "hf.co/user/repo:q4_k_m")]
    [InlineData("localhost:5000/me/model", "localhost:5000/me/model:latest")]
    public void Model_names_have_one_canonical_form(string input, string expected)
    {
        Assert.True(ModelName.TryNormalize(input, out var name));
        Assert.Equal(expected, name);
    }

    [Theory]
    [InlineData("")]
    [InlineData("a b")]
    [InlineData("../x")]
    [InlineData("a:b:c")]
    [InlineData("a/b/c/d")]
    [InlineData("https://x/y")]
    public void Invalid_model_names_are_refused(string input) => Assert.False(ModelName.TryNormalize(input, out _));

    [Fact]
    public void Trust_needs_the_anchor_and_the_right_host()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var a = new CertificateRequest("CN=a", key, HashAlgorithmName.SHA256).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        using var b = new CertificateRequest("CN=b", key, HashAlgorithmName.SHA256).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        const System.Net.Security.SslPolicyErrors untrusted = System.Net.Security.SslPolicyErrors.RemoteCertificateChainErrors;
        Assert.True(CertificateTrust.Validate(a, null, untrusted, [a]));
        Assert.False(CertificateTrust.Validate(a, null, untrusted, [b]));
        Assert.False(CertificateTrust.Validate(a, null, untrusted, []));
        Assert.False(CertificateTrust.Validate(a, null, untrusted | System.Net.Security.SslPolicyErrors.RemoteCertificateNameMismatch, [a]));
        Assert.False(CertificateTrust.Validate(b, null, System.Net.Security.SslPolicyErrors.None, [a])); // OS trust is not enough once pinned
    }
}
