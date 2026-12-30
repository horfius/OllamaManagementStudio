using ManagementServer;

if (await ServerCommands.TryRunAsync(args) is { } exitCode) return exitCode;

await using var app = await ServerApp.CreateAsync(args);
await app.StartHttpsOnlyAsync();
await app.WaitForShutdownAsync();
return 0;

public partial class Program;
