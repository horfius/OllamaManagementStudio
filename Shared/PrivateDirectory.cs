using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace OllamaManagementStudio.Shared;

public static class PrivateDirectory
{
    /// <summary>Creates or restricts a folder so that only the account running this program, and Windows administrators, can use it.</summary>
    /// <param name="setting">The setting to name when the folder cannot be used.</param>
    public static void Create(string path, string setting)
    {
        if (OperatingSystem.IsWindows())
        {
            CreateOnWindows(path, setting);
            return;
        }
        const UnixFileMode ownerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        Directory.CreateDirectory(path, ownerOnly);
        File.SetUnixFileMode(path, ownerOnly);
    }

    [SupportedOSPlatform("windows")]
    private static void CreateOnWindows(string path, string setting)
    {
        using var identity = WindowsIdentity.GetCurrent();
        SecurityIdentifier[] trusted =
        [
            identity.User!,
            new(WellKnownSidType.LocalSystemSid, null),
            new(WellKnownSidType.BuiltinAdministratorsSid, null),
        ];

        var directory = new DirectoryInfo(path);
        // Any user may create folders in ProgramData, and an owner can always change the permissions back
        if (directory.Exists && !trusted.Contains(directory.GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier))))
            throw new UnauthorizedAccessException($"{path} belongs to another user. Delete it or choose another {setting}.");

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
