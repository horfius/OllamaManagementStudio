using ManagementServer.Security;
using ManagementServer.Services;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;

namespace ManagementServer.Components;

/// <summary>Base for signed-in components: who is acting, and one place that turns failures into messages.</summary>
public abstract class ActorPage : ComponentBase, IDisposable
{
    private readonly CancellationTokenSource _closed = new();

    [CascadingParameter] private Task<AuthenticationState> AuthenticationState { get; set; } = null!;
    [Inject] private UserService Sessions { get; set; } = null!;
    [Inject] private ILoggerFactory LoggerFactory { get; set; } = null!;

    protected Guid ActorId { get; private set; }
    protected string? Error { get; set; }
    protected string? Notice { get; set; }
    protected bool Busy { get; private set; }
    protected bool Loaded { get; private set; }

    protected override async Task OnInitializedAsync()
    {
        var user = (await AuthenticationState).User;
        if (user.Identity?.IsAuthenticated != true) return;
        ActorId = user.UserId();
        await RunAsync(LoadAsync);
        Loaded = true;
    }

    protected virtual Task LoadAsync() => Task.CompletedTask;

    /// <summary>
    /// A page stays open long after it was authorized, so every action checks that the session still exists.
    /// Anything that bypasses <see cref="RunAsync"/> must call this itself.
    /// </summary>
    protected async Task RequireSessionAsync()
    {
        if (await Sessions.ValidateSessionAsync((await AuthenticationState).User) is not { } user || user.Id != ActorId)
            throw new UserErrorException("Your session has ended. Reload the page and sign in again.");
    }

    /// <summary>
    /// Refreshes the page until it is closed. Quiet, so that a message the user is reading stays.
    /// Ends when the user may no longer see it.
    /// </summary>
    protected async Task PollAsync(TimeSpan every, Func<Task> refresh, Action? onDenied = null)
    {
        using var timer = new PeriodicTimer(every);
        try
        {
            while (await timer.WaitForNextTickAsync(_closed.Token))
            {
                if (!Loaded) continue;
                try
                {
                    await RequireSessionAsync();
                    await refresh();
                }
                catch (Exception e) when (e is UserErrorException or AccessDeniedException)
                {
                    Error = e.Message;
                    onDenied?.Invoke();
                    StateHasChanged();
                    return;
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    LoggerFactory.CreateLogger(GetType()).LogWarning("Refreshing the page failed: {Reason}", e.Message);
                }
                if (!_closed.IsCancellationRequested) StateHasChanged();
            }
        }
        catch (OperationCanceledException) { } // closed
    }

    public void Dispose() => _closed.Cancel();

    /// <returns>True when the action succeeded.</returns>
    protected async Task<bool> RunAsync(Func<Task> action)
    {
        Error = null;
        Notice = null;
        Busy = true;
        try
        {
            await RequireSessionAsync();
            await action();
            return true;
        }
        catch (Exception e) when (e is UserErrorException or AccessDeniedException)
        {
            Error = e.Message;
        }
        catch (Exception e)
        {
            LoggerFactory.CreateLogger(GetType()).LogError(e, "Action failed");
            Error = DatabaseHealth.Explain(e) ?? "Something went wrong. The server log has the details.";
        }
        finally
        {
            Busy = false;
        }
        return false;
    }
}
