using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace AgentService.State;

/// <summary>What enrollment produced. Kept in one file so that it is always written as a whole.</summary>
public record AgentState
{
    public required Guid AgentId { get; init; }
    public required string Name { get; init; }
    public required string Issuer { get; init; }
    public required string ServerUrl { get; init; }
    public required string IdentityKeyPem { get; init; }
    public required string AnchorsPem { get; init; }

    /// <summary>Enrolled without a fingerprint, so the OS trust store vouches for the server.</summary>
    public bool SystemTrust { get; init; }
    public string[] CertificateNames { get; init; } = [];
    public string? OllamaUrl { get; init; }

    /// <summary>SHA-256 of the join token used, to notice when a new one is configured.</summary>
    public string? JoinTokenHash { get; init; }

    // The generated version would print the private key
    public override string ToString() => $"{Name} ({AgentId})";
}

/// <summary>The agent's data directory, readable only by the account that runs it and administrators.</summary>
public sealed class AgentStore
{
    public const string SigningKeysFile = "jwks.json";
    public const string RevocationsFile = "revocations.json";
    public const string CertificateFile = "tls.pem";
    public const string KnownKeysFile = "known-keys.json";
    public const string PendingCertificateFile = "tls.pending.json";
    private const string StateFile = "agent.json";
    private readonly Lock _lock = new();
    private readonly string _directory;
    private volatile AgentState? _state;

    public AgentStore(string directory)
    {
        _directory = directory;
        if (OperatingSystem.IsWindows()) RestrictWindows(directory);
        else
        {
            const UnixFileMode ownerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
            Directory.CreateDirectory(directory, ownerOnly);
            File.SetUnixFileMode(directory, ownerOnly);
        }
        if (Read(StateFile) is { } json) _state = JsonSerializer.Deserialize<AgentState>(json);
    }

    public bool IsEnrolled => _state is not null;

    public AgentState State => _state ?? throw new InvalidOperationException("This agent is not enrolled.");

    public void SaveState(AgentState state)
    {
        lock (_lock)
        {
            Write(StateFile, JsonSerializer.Serialize(state));
            _state = state;
        }
    }

    public void UpdateState(Func<AgentState, AgentState> change)
    {
        lock (_lock) SaveState(change(State));
    }

    public string? Read(string name)
    {
        var path = Path.Combine(_directory, name);
        return File.Exists(path) ? File.ReadAllText(path) : null;
    }

    /// <summary>Replaces the file in one step, so a crash leaves either the old or the new content.</summary>
    public void Write(string name, string content)
    {
        var path = Path.Combine(_directory, name);
        var temporary = $"{path}.{Guid.NewGuid():N}.tmp";
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        try
        {
            using (var stream = new FileStream(temporary, options))
            {
                stream.Write(Encoding.UTF8.GetBytes(content));
                stream.Flush(flushToDisk: true);
            }
            File.Move(temporary, path, overwrite: true);
        }
        catch
        {
            File.Delete(temporary);
            throw;
        }
    }

    public void Delete(string name) => File.Delete(Path.Combine(_directory, name));

    [SupportedOSPlatform("windows")]
    private static void RestrictWindows(string path)
    {
        using var identity = WindowsIdentity.GetCurrent();
        SecurityIdentifier[] trusted =
        [
            identity.User!,
            new(WellKnownSidType.LocalSystemSid, null),
            new(WellKnownSidType.BuiltinAdministratorsSid, null),
        ];

        var directory = new DirectoryInfo(path);
        if (directory.Exists)
        {
            // Any user may create folders in ProgramData, and an owner can always change the permissions back
            var owner = directory.GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier));
            if (!trusted.Contains(owner))
                throw new UnauthorizedAccessException($"{path} belongs to another user. Delete it or choose another Agent:DataDirectory.");
        }

        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in trusted)
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));

        if (directory.Exists) directory.SetAccessControl(security);
        else
        {
            directory.Parent?.Create();
            directory.Create(security);
        }
    }
}
