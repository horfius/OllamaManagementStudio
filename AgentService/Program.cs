using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using AgentService.Proxy;
using AgentService.Security;
using AgentService.Server;
using AgentService.Services;
using AgentService.Services.Hosting;
using AgentService.State;
using AgentService.Tls;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.Hosting.WindowsServices;
using OllamaManagementStudio.Shared;

namespace AgentService
{
    public class Program
    {
        private const long MaxRequestBodySize = 100 * 1024 * 1024;

        public static async Task<int> Main(string[] args)
        {
            try
            {
                if (args is ["join", ..])
                    return await JoinAsync(args[1..]);

                if (args is ["healthcheck", ..])
                    return await CheckHealthAsync(args[1..]);

                var app = await CreateAsync(args);
                await app.RunAsync();
                return 0;
            }
            catch (Exception e) when (e is EnrollmentException or UnauthorizedAccessException or InvalidOperationException or IOException)
            {
                await Console.Error.WriteLineAsync(e.Message);
                return 1;
            }
        }

        private static async Task<int> JoinAsync(string[] args)
        {
            var builder = CreateBuilder([]);
            builder.Configuration.AddCommandLine(args, new Dictionary<string, string>
            {
                ["--server"] = "Agent:ServerUrl",
                ["--token"] = "Agent:JoinToken",
                ["--token-file"] = "Agent:JoinTokenFile",
                ["--fingerprint"] = "Agent:ServerFingerprint",
                ["--data"] = "Agent:DataDirectory",
                ["--ollama"] = "Ollama:Url",
            });
            var options = ReadOptions(builder.Configuration);
            var ollamaUrl = builder.Configuration["Ollama:Url"];
            if (ollamaUrl is not null)
                ParseOllamaAddress(ollamaUrl);

            var store = new AgentStore(options.DataPath);
            try
            {
                await Enrollment.EnrollAsync(store, options, ollamaUrl);
            }
            catch (Exception e) when (e is HttpRequestException or TaskCanceledException)
            {
                throw new EnrollmentException($"Could not reach the management server: {e.InnerException?.Message ?? e.Message}");
            }
            Console.WriteLine($"Enrolled as {store.State}. Start AgentService to connect.");
            return 0;
        }

        /// <summary>For the container's health check, since the image has neither curl nor wget for it.</summary>
        private static async Task<int> CheckHealthAsync(string[] args)
        {
            var options = ReadOptions(CreateBuilder(args).Configuration);
            var address = string.IsNullOrWhiteSpace(options.BindAddress) ? IPAddress.Loopback : IPAddress.Parse(options.BindAddress);
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            try
            {
                if (!File.Exists(Path.Combine(options.DataPath, AgentStore.CertificateFile)))
                {
                    // Without a certificate no TLS handshake can succeed, yet the agent works and waits for one
                    using var tcp = new TcpClient();
                    await tcp.ConnectAsync(address, options.Port, limit.Token);
                    return 0;
                }

                // Not validated, because the certificate is issued for the names clients use and not for this address.
                // The connection stays on this machine and carries no secret; the answer only means "alive".
                using var http = new HttpClient(new SocketsHttpHandler
                {
                    UseProxy = false,
                    SslOptions = new SslClientAuthenticationOptions { RemoteCertificateValidationCallback = (_, _, _, _) => true },
                });
                using var response = await http.GetAsync(new UriBuilder(Uri.UriSchemeHttps, address.ToString(), options.Port, "/healthz").Uri, limit.Token);
                return response.IsSuccessStatusCode ? 0 : 1;
            }
            catch (Exception e) when (e is HttpRequestException or SocketException or OperationCanceledException)
            {
                await Console.Error.WriteLineAsync(e.Message);
                return 1;
            }
        }

        /// <summary>Enrolls if necessary and builds the application.</summary>
        internal static async Task<WebApplication> CreateAsync(string[] args, OllamaTimings? timings = null)
        {
            var builder = CreateBuilder(args);
            var options = ReadOptions(builder.Configuration);
            var store = new AgentStore(options.DataPath);
            using (var loggers = LoggerFactory.Create(l => l.AddConfiguration(builder.Configuration.GetSection("Logging")).AddConsole()))
            {
                var logger = loggers.CreateLogger("Enrollment");
                var ollamaUrl = builder.Configuration["Ollama:Url"];
                if (!store.IsEnrolled)
                    await Enrollment.EnsureAsync(store, options, ollamaUrl, logger);
                else if (!await Enrollment.RejoinIfRequestedAsync(store, options, ollamaUrl, logger))
                    options.ServerUrl = null; // stay with the server that knows this identity
            }

            builder.Services.AddSingleton(timings ?? new OllamaTimings());
            ConfigureServices(builder, options, store);
            ConfigureKestrel(builder, options);
            var app = builder.Build();
            ConfigurePipeline(app);
            return app;
        }

        private static WebApplicationBuilder CreateBuilder(string[] args)
        {
            var builder = WebApplication.CreateBuilder(new WebApplicationOptions
            {
                Args = args,
                // Windows starts services in System32, where there is no appsettings.json
                ContentRootPath = WindowsServiceHelpers.IsWindowsService() ? AppContext.BaseDirectory : null,
            });
            builder.Services.AddWindowsService(o => o.ServiceName = "OllamaManagementAgent");
            return builder;
        }

        private static AgentOptions ReadOptions(IConfiguration configuration) => configuration.GetSection("Agent").Get<AgentOptions>() ?? new AgentOptions();

        private static Uri ParseOllamaAddress(string url)
        {
            if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
                throw new EnrollmentException("Ollama:Url must be an http:// or https:// URL.");
            return new Uri(uri.GetLeftPart(UriPartial.Authority));
        }

        private static void ConfigureServices(WebApplicationBuilder builder, AgentOptions options, AgentStore store)
        {
            var services = builder.Services;
            var ollama = builder.Configuration.GetSection("Ollama").Get<OllamaOptions>() ?? new OllamaOptions();
            var ollamaAddress = ParseOllamaAddress(new[] { ollama.Url, store.State.OllamaUrl }.FirstOrDefault(u => !string.IsNullOrWhiteSpace(u)) ?? OllamaOptions.DefaultUrl);

            services.AddSingleton(store);
            services.AddSingleton(_ => new ServerConnection(store, options.ServerUrl));
            services.AddSingleton<StatusSignal>();
            services.AddSingleton<StatusReporter>();

            // Registered first, so it stops Ollama last
            services.AddSingleton(_ => new OllamaModelService(ollamaAddress));
            services.AddSingleton(s => OllamaHostFactory.Create(ollama, ollamaAddress, s.GetRequiredService<ILoggerFactory>()));
            services.AddSingleton<OllamaWatchdog>();
            services.AddHostedService(s => s.GetRequiredService<OllamaWatchdog>());
            services.AddSingleton<OllamaLifecycleManagementService>();
            services.AddSingleton<IOllamaLifecycleManagement>(s => s.GetRequiredService<OllamaLifecycleManagementService>());
            services.AddHostedService(s => s.GetRequiredService<OllamaLifecycleManagementService>());

            services.AddSingleton<AgentHubConnection>();
            services.AddSingleton<IAgentHub>(s => s.GetRequiredService<AgentHubConnection>());
            services.AddSingleton<CommandRunner>();
            services.AddHostedService<ServerLink>();

            services.AddSingleton<CertificateHolder>();
            services.AddSingleton<CertificateManager>();
            services.AddHostedService(s => s.GetRequiredService<CertificateManager>());

            services.AddSingleton<RevocationList>();
            services.AddSingleton<SigningKeyCache>();
            services.AddHostedService(s => s.GetRequiredService<SigningKeyCache>());
            services.AddSingleton<ApiKeyExchanger>();
            services.AddSingleton<CredentialValidator>();
            services.AddAuthentication(AgentAuthenticationHandler.SchemeName)
                .AddScheme<AuthenticationSchemeOptions, AgentAuthenticationHandler>(AgentAuthenticationHandler.SchemeName, null);
            var authorization = services.AddAuthorizationBuilder()
                // An endpoint without a policy of its own is closed
                .SetFallbackPolicy(new Microsoft.AspNetCore.Authorization.AuthorizationPolicyBuilder().RequireAssertion(_ => false).Build());
            foreach (var scope in Scopes.All)
                authorization.AddPolicy(scope, p => p.RequireAuthenticatedUser().RequireClaim(TokenConstants.ScopeClaim, scope));

            services.AddHttpForwarder();
            services.AddSingleton(s => ActivatorUtilities.CreateInstance<OllamaProxy>(s, ollamaAddress));
            services.AddPerKeyConcurrencyLimit(options.MaxConcurrentRequestsPerKey);

            services.AddControllers().AddApplicationPart(typeof(Program).Assembly); // tests start it from another assembly
            // Learn more about configuring OpenAPI at https://aka.ms/aspnet/openapi
            services.AddOpenApi();
        }

        private static void ConfigureKestrel(WebApplicationBuilder builder, AgentOptions options)
        {
            // Endpoints come from here only: ASPNETCORE_URLS and similar settings could otherwise add a plaintext listener
            builder.WebHost.PreferHostingUrls(false);
            builder.WebHost.ConfigureKestrel((_, kestrel) =>
            {
                kestrel.Configure(new ConfigurationBuilder().Build());
                kestrel.AddServerHeader = false;
                kestrel.Limits.MaxRequestBodySize = MaxRequestBodySize;

                var holder = kestrel.ApplicationServices.GetRequiredService<CertificateHolder>();
                var tls = new TlsHandshakeCallbackOptions
                {
                    OnConnection = _ => ValueTask.FromResult(new SslServerAuthenticationOptions
                    {
                        ServerCertificateContext = holder.Context ?? throw new AuthenticationException("No certificate has been issued yet."),
                        ApplicationProtocols = [SslApplicationProtocol.Http2, SslApplicationProtocol.Http11],
                    }),
                };
                if (string.IsNullOrWhiteSpace(options.BindAddress)) kestrel.ListenAnyIP(options.Port, listen => listen.UseHttps(tls));
                else kestrel.Listen(IPAddress.Parse(options.BindAddress), options.Port, listen => listen.UseHttps(tls));
            });
        }

        private static void ConfigurePipeline(WebApplication app)
        {
            app.UseJsonErrors();
            app.UseUnambiguousPaths();
            app.UseRouting();
            app.UseAuthentication();
            app.UseAuthorization();
            app.UseRateLimiter();

            app.MapGet("/healthz", () => Results.Ok()).AllowAnonymous();
            app.MapControllers();
            app.Services.GetRequiredService<OllamaProxy>().Map(app);
            if (app.Environment.IsDevelopment())
                app.MapOpenApi().RequireAuthorization(Scopes.Control);

            // Also catches known paths with another method, which would otherwise be 405
            app.Map("/{**path}", (HttpContext context) => JsonError.WriteAsync(context, StatusCodes.Status404NotFound, "Not found."))
                .RequireAuthorization();
        }
    }
}
