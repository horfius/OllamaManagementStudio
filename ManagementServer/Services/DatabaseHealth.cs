using System.Data.Common;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace ManagementServer.Services;

/// <summary>Remembers whether the database can be written to. A full disk must not stop what works without writing.</summary>
public class DatabaseHealth(ILogger<DatabaseHealth> logger)
{
    /// <summary>Why the last unimportant write failed; null after a success.</summary>
    public string? LastError { get; private set; }

    /// <summary>For writes that nobody would miss, such as when a key was last used.</summary>
    public async Task TryWriteAsync(Func<Task> write)
    {
        try
        {
            await write();
            LastError = null;
        }
        catch (Exception e) when (e is DbException or DbUpdateException)
        {
            if (LastError is null) logger.LogError("The database cannot be written to: {Reason}", (e.InnerException ?? e).Message);
            LastError = Explain(e) ?? (e.InnerException ?? e).Message;
        }
    }

    /// <summary>A message for whoever tried to change something, or null if the storage is not to blame.</summary>
    public static string? Explain(Exception e) => (e as SqliteException ?? e.InnerException as SqliteException)?.SqliteErrorCode switch
    {
        13 => "The server's disk is full, so nothing can be saved. Free some space on it.",
        8 => "The server's database is read-only, so nothing can be saved. Check the permissions of its data directory.",
        10 => "The server can't write to its disk, so nothing can be saved. Check the disk.",
        _ => null,
    };
}
