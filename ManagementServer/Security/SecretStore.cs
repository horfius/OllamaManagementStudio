using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;

namespace ManagementServer.Security;

/// <summary>Key material that must stay out of the database.</summary>
public class SecretStore
{
    public byte[] Pepper { get; }
    public byte[] ApiKeyHmacKey { get; }

    /// <param name="mayCreate">False once users exist: a new pepper would silently invalidate every password.</param>
    public SecretStore(string directory, bool mayCreate)
    {
        Pepper = LoadOrCreate(Path.Combine(directory, "pepper-v1.key"), mayCreate);
        ApiKeyHmacKey = LoadOrCreate(Path.Combine(directory, "apikey-v1.key"), mayCreate);
    }

    private static byte[] LoadOrCreate(string path, bool mayCreate)
    {
        if (File.Exists(path))
        {
            var key = Convert.FromBase64String(File.ReadAllText(path).Trim());
            return key.Length >= 32 ? key : throw new InvalidOperationException($"{path} is too short to be a valid key.");
        }
        if (!mayCreate)
            throw new InvalidOperationException(
                $"{path} is missing but the database already has users. Restore the secrets directory from backup; without it no password or API key can be verified.");

        var created = RandomNumberGenerator.GetBytes(32);
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        using var writer = new StreamWriter(path, options);
        writer.Write(Convert.ToBase64String(created));
        return created;
    }

    /// <summary>Creates the directory so that only the service account (and Windows administrators) can read it.</summary>
    public static void CreatePrivateDirectory(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            const UnixFileMode ownerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
            Directory.CreateDirectory(path, ownerOnly);
            File.SetUnixFileMode(path, ownerOnly);
            return;
        }

        SecurityIdentifier[] allowed =
        [
            WindowsIdentity.GetCurrent().User!,
            new(WellKnownSidType.LocalSystemSid, null),
            new(WellKnownSidType.BuiltinAdministratorsSid, null),
        ];
        var directory = new DirectoryInfo(path);
        // Any user may create folders in ProgramData, and an owner can always change the permissions back
        if (directory.Exists && !allowed.Contains(directory.GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier))))
            throw new InvalidOperationException($"{path} belongs to another user. Delete it or choose another Server:DataDirectory.");

        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in allowed)
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        Directory.CreateDirectory(path);
        directory.SetAccessControl(security);
    }
}
