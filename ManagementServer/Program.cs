using ManagementServer;
using ManagementServer.Security;

if (await ServerCommands.TryRunAsync(args) is { } exitCode) return exitCode;

try
{
    await using var app = await ServerApp.CreateAsync(args);
    await app.StartHttpsOnlyAsync();
    await app.WaitForShutdownAsync();
    return 0;
}
catch (UserErrorException e)
{
    await Console.Error.WriteLineAsync(e.Message);
    return 1;
}

public partial class Program;
