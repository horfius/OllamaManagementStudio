using System.Runtime.InteropServices;

namespace OllamaManagementStudio.Shared;

/// <summary>Bytes on the disk that holds a folder.</summary>
public record DiskSpace(long Total, long Free)
{
    /// <returns>Null if the folder's disk cannot be determined, such as for a network path on Windows.</returns>
    public static DiskSpace? Of(string path)
    {
        try
        {
            var folder = new DirectoryInfo(path);
            while (!folder.Exists && folder.Parent is { } parent) folder = parent;
            var drive = new DriveInfo(folder.FullName);
            return new DiskSpace(drive.TotalSize, drive.AvailableFreeSpace);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException) { return null; }
    }
}

public partial record MemorySpace(long Total, long Free)
{
    /// <summary>Memory of the machine; in a container, that of its host.</summary>
    public static MemorySpace? Current()
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                var status = new MemoryStatus { Length = (uint)Marshal.SizeOf<MemoryStatus>() };
                return GlobalMemoryStatusEx(ref status) ? new MemorySpace((long)status.TotalPhysical, (long)status.AvailablePhysical) : null;
            }
            if (!OperatingSystem.IsLinux()) return null;
            var lines = File.ReadAllLines("/proc/meminfo");
            long Read(string name) => long.Parse(lines.First(l => l.StartsWith(name + ":")).Split(' ', StringSplitOptions.RemoveEmptyEntries)[1]) * 1024;
            return new MemorySpace(Read("MemTotal"), Read("MemAvailable"));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException or FormatException) { return null; }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryStatus
    {
        public uint Length, Load;
        public ulong TotalPhysical, AvailablePhysical, TotalPageFile, AvailablePageFile, TotalVirtual, AvailableVirtual, AvailableExtendedVirtual;
    }

    [DllImport("kernel32.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GlobalMemoryStatusEx(ref MemoryStatus status);
}

/// <param name="Models">The disk Ollama stores models on; null if the agent does not know where that is.</param>
/// <param name="Data">The disk with the agent's identity and certificate.</param>
public record MachineResources(DiskSpace? Models, DiskSpace? Data, MemorySpace? Memory);
