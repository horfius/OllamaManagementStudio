using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using OllamaManagementStudio.Client;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>Registration for dependency injection.</summary>
public static class StudioClientServiceCollectionExtensions
{
    /// <summary>Registers <see cref="IStudioClient"/> as a singleton that uses <see cref="IHttpClientFactory"/>.</summary>
    /// <returns>The builder of the underlying HTTP client, for example to trust a private CA or add resilience.</returns>
    public static IHttpClientBuilder AddOllamaManagementStudio(this IServiceCollection services, Action<StudioClientOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        services.Configure(configure);
        services.TryAddSingleton<IStudioClient>(provider => new StudioClient(
            provider.GetRequiredService<IHttpClientFactory>(), provider.GetRequiredService<IOptions<StudioClientOptions>>().Value));
        return services.AddHttpClient(StudioClient.HttpClientName);
    }
}
