using System.Threading.RateLimiting;
using ManagementServer.Components;
using ManagementServer.Data;
using ManagementServer.Endpoints;
using ManagementServer.Hubs;
using ManagementServer.Security;
using ManagementServer.Services;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using OllamaManagementStudio.Shared;

namespace ManagementServer;

public static class ServerApp
{
    /// <exception cref="UserErrorException">The database is in use by another server, or was made by a newer version.</exception>
    public static async Task<WebApplication> CreateAsync(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);
        var options = ServerOptions.Read(builder.Configuration);

        // A directory the operator chose keeps its permissions; the default one is always locked down
        if (options.DataDirectory is null || !Directory.Exists(options.DataPath)) PrivateDirectory.Create(options.DataPath, "Server:DataDirectory");
        PrivateDirectory.Create(options.SecretsPath, "Server:SecretsDirectory");
        PrivateDirectory.Create(KeyRing(options), "Server:SecretsDirectory");
        var files = new DatabaseFiles(options);
        var exclusive = files.Lock();
        try { return await CreateAsync(builder, options, files, exclusive); }
        catch
        {
            exclusive.Dispose();
            throw;
        }
    }

    private static async Task<WebApplication> CreateAsync(WebApplicationBuilder builder, ServerOptions options, DatabaseFiles files, IDisposable exclusive)
    {
        builder.Services.AddSingleton(files);
        AddStorage(builder.Services, options);

        // Application
        builder.Services.AddSingleton<PasswordHasher>();
        builder.Services.AddSingleton<TokenService>();
        builder.Services.AddSingleton<SettingsService>();
        builder.Services.AddSingleton<ServerCertificateService>();
        builder.Services.AddSingleton<AgentRegistry>();
        builder.Services.AddSingleton<RevocationService>();
        builder.Services.AddSingleton<UserService>();
        builder.Services.AddSingleton<ApiKeyService>();
        builder.Services.AddSingleton<AgentDirectory>();
        builder.Services.AddSingleton<CommandService>();
        builder.Services.AddSingleton<CertificateIssuer>();
        builder.Services.AddSingleton(options);
        builder.Services.AddSingleton<DatabaseHealth>();
        builder.Services.AddSingleton<AlarmService>();
        builder.Services.AddHostedService(s => s.GetRequiredService<AlarmService>());
        builder.Services.AddSingleton<BackupService>();
        builder.Services.AddHostedService(s => s.GetRequiredService<BackupService>());
        builder.Services.AddHostedService<MaintenanceService>();
        builder.Services.AddHostedService<CertificateFolderWatcher>();

        // Sign-in: cookies for people, signed tokens for agents
        builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
            .AddCookie(o =>
            {
                o.Cookie.Name = "__Host-oms";
                o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
                o.Cookie.SameSite = SameSiteMode.Lax;
                o.LoginPath = "/login";
                o.AccessDeniedPath = "/denied";
                o.ExpireTimeSpan = TimeSpan.FromHours(8);
                o.Events.OnValidatePrincipal = async context =>
                {
                    var user = await context.HttpContext.RequestServices.GetRequiredService<UserService>().ValidateSessionAsync(context.Principal);
                    if (user is null)
                    {
                        context.RejectPrincipal();
                        return;
                    }
                    context.HttpContext.SetTheme(user.Theme);
                    if (user.MustChangePassword) context.HttpContext.Items["must-change-password"] = true;
                };
            })
            .AddJwtBearer(AgentHub.Scheme, o => o.MapInboundClaims = false);
        builder.Services.AddOptions<JwtBearerOptions>(AgentHub.Scheme).Configure<TokenService>((o, tokens) => o.TokenValidationParameters = tokens.HubTokenParameters());
        builder.Services.AddAuthorization();
        builder.Services.AddCascadingAuthenticationState();
        builder.Services.AddScoped<AuthenticationStateProvider, SessionStateProvider>();

        builder.Services.AddRateLimiter(o =>
        {
            o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            static string Client(HttpContext http)
            {
                if (http.Connection.RemoteIpAddress is not { } address) return "";
                if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
                // An IPv6 user has a whole /64 to choose addresses from
                return address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? Convert.ToHexString(address.GetAddressBytes(), 0, 8) : address.ToString();
            }
            o.AddPolicy(ApiEndpoints.RateLimit, http => RateLimitPartition.GetFixedWindowLimiter(Client(http),
                _ => new FixedWindowRateLimiterOptions { PermitLimit = 600, Window = TimeSpan.FromMinutes(1) }));
            // Separate, so a flood of bad API keys through an agent cannot stop that agent from signing in
            o.AddPolicy(ApiEndpoints.AgentRateLimit, http => RateLimitPartition.GetFixedWindowLimiter(Client(http),
                _ => new FixedWindowRateLimiterOptions { PermitLimit = 120, Window = TimeSpan.FromMinutes(1) }));
            // Password forms are Blazor pages, so they are limited here rather than by endpoint. This only bounds the load;
            // guessing is stopped by the lockout per account. Behind NAT or Docker Desktop many people share one address.
            o.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(http =>
                HttpMethods.IsPost(http.Request.Method) && http.Request.Path.Value?.TrimEnd('/').ToLowerInvariant() is ("/login" or "/setup" or "/account")
                    ? RateLimitPartition.GetFixedWindowLimiter(Client(http), _ => new FixedWindowRateLimiterOptions { PermitLimit = 100, Window = TimeSpan.FromMinutes(1) })
                    : RateLimitPartition.GetNoLimiter(""));
        });

        builder.Services.AddRazorComponents().AddInteractiveServerComponents();
        builder.Services.AddSignalR();
        builder.Services.Configure<Microsoft.AspNetCore.SignalR.HubOptions<AgentHub>>(o =>
        {
            o.MaximumReceiveMessageSize = 1024 * 1024;
            o.MaximumParallelInvocationsPerClient = 4; // a slow certificate request must not hold up status reports
        });

        builder.WebHost.ConfigureKestrel((_, kestrel) =>
        {
            kestrel.Configure(); // discards endpoints from configuration, which could be plain HTTP
            kestrel.AddServerHeader = false;
            kestrel.Limits.MaxRequestBodySize = 64 * 1024; // only small forms and JSON; certificates are uploaded over the page's WebSocket
            kestrel.ListenAnyIP(options.Port, listen => listen.UseHttps(new TlsHandshakeCallbackOptions
            {
                OnConnection = _ => ValueTask.FromResult(new System.Net.Security.SslServerAuthenticationOptions
                {
                    ServerCertificateContext = kestrel.ApplicationServices.GetRequiredService<ServerCertificateService>().Context,
                }),
            }));
        });

        var app = builder.Build();
        app.Lifetime.ApplicationStopped.Register(exclusive.Dispose);

        await using (var db = await app.Services.GetRequiredService<IDbContextFactory<AppDbContext>>().CreateDbContextAsync())
        {
            if (await DatabaseFiles.NeedsUpgradeAsync(db))
            {
                var copy = await files.CreateAsync(BackupKind.Upgrade);
                app.Logger.LogInformation("Upgrading the database. Its previous state is in {Backup}", copy.Name);
            }
            await db.Database.MigrateAsync();
            await db.Database.ExecuteSqlRawAsync("PRAGMA journal_mode=WAL;");
        }
        _ = app.Services.GetRequiredService<SecretStore>(); // fail now, not at the first sign-in
        await app.Services.GetRequiredService<TokenService>().RefreshKeysAsync();
        await app.Services.GetRequiredService<ServerCertificateService>().InitializeAsync(options);
        await app.Services.GetRequiredService<UserService>().InitializeAsync();

        app.UseExceptionHandler("/error", createScopeForErrors: true);
        // No HSTS: there is no HTTP listener to protect, and it would force HTTPS on every other port of this host name
        app.Use(async (context, next) =>
        {
            var headers = context.Response.Headers;
            headers.XContentTypeOptions = "nosniff";
            headers["Referrer-Policy"] = "no-referrer";
            headers.ContentSecurityPolicy =
                "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";
            await next();
        });
        // A mistyped address in a browser gets a page; API clients keep their plain status codes
        app.UseWhen(context => HttpMethods.IsGet(context.Request.Method) && context.Request.Headers.Accept.ToString().Contains("text/html"),
            browser => browser.UseStatusCodePagesWithReExecute("/not-found"));
        app.UseRouting();
        app.UseRateLimiter();
        app.UseAuthentication();
        app.UseAuthorization();
        app.Use(async (context, next) =>
        {
            var isPage = HttpMethods.IsGet(context.Request.Method) && context.GetEndpoint()?.Metadata.GetMetadata<Microsoft.AspNetCore.Components.Endpoints.ComponentTypeMetadata>() is not null;
            var path = context.Request.Path;
            if (isPage && path != "/setup" && context.RequestServices.GetRequiredService<UserService>().SetupRequired) context.Response.Redirect("/setup");
            else if (isPage && path != "/account" && context.Items.ContainsKey("must-change-password")) context.Response.Redirect("/account");
            else await next();
        });
        app.UseAntiforgery();

        app.MapStaticAssets();
        app.MapApi();
        app.MapPost("/logout", async (HttpContext http, Microsoft.AspNetCore.Antiforgery.IAntiforgery antiforgery, UserService users) =>
        {
            if (http.User.Identity?.IsAuthenticated != true) return Results.LocalRedirect("/login");
            if (!await antiforgery.IsRequestValidAsync(http)) return Results.BadRequest();
            await users.SignOutAsync(http.User);
            await Microsoft.AspNetCore.Authentication.AuthenticationHttpContextExtensions.SignOutAsync(http);
            return Results.LocalRedirect("/login");
        });
        app.MapHub<AgentHub>(OllamaManagementStudio.Shared.ServerRoutes.AgentHub);
        app.MapRazorComponents<App>().AddInteractiveServerRenderMode(o => o.ContentSecurityFrameAncestorsPolicy = null);

        return app;
    }

    private static string KeyRing(ServerOptions options) => Path.Combine(options.SecretsPath, "data-protection");

    /// <summary>The database, and the secrets that protect parts of it.</summary>
    public static void AddStorage(IServiceCollection services, ServerOptions options)
    {
        var connection = new SqliteConnectionStringBuilder { DataSource = options.DatabasePath, ForeignKeys = true }.ToString();
        services.AddDbContextFactory<AppDbContext>(o => o.UseSqlite(connection));

        var protection = services.AddDataProtection().SetApplicationName("OllamaManagementStudio").PersistKeysToFileSystem(new DirectoryInfo(KeyRing(options)));
        if (OperatingSystem.IsWindows()) protection.ProtectKeysWithDpapi();
        services.AddSingleton(provider =>
        {
            using var db = provider.GetRequiredService<IDbContextFactory<AppDbContext>>().CreateDbContext();
            return new SecretStore(options.SecretsPath, mayCreate: !db.Users.Any());
        });
    }

    /// <summary>Starts listening, and refuses to continue if anything managed to add a plain HTTP endpoint.</summary>
    public static async Task StartHttpsOnlyAsync(this WebApplication app)
    {
        await app.StartAsync();
        var addresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()?.Addresses ?? [];
        if (addresses.Any(a => a.StartsWith("http://", StringComparison.OrdinalIgnoreCase)))
            throw new InvalidOperationException("Refusing to run with a plain HTTP listener.");
    }
}
