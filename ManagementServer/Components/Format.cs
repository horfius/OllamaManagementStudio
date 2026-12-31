using System.Globalization;

namespace ManagementServer.Components;

public static class Format
{
    public static string Bytes(long bytes)
    {
        string[] units = ["B", "KB", "MB", "GB", "TB"];
        double value = bytes;
        var unit = 0;
        while (value >= 1000 && unit < units.Length - 1) { value /= 1000; unit++; }
        return value.ToString(unit == 0 || value >= 100 ? "0" : "0.0", CultureInfo.InvariantCulture) + " " + units[unit];
    }

    /// <summary>The context a model has now, if it is loaded, and the most it supports.</summary>
    public static string Context(int? loaded, int? max) => (loaded, max) switch
    {
        (null, null) => "–",
        ({ } now, null) => Number(now),
        (null, { } most) => Number(most),
        ({ } now, { } most) => $"{Number(now)} of {Number(most)}",
    };

    private static string Number(int value) => value.ToString("N0", CultureInfo.InvariantCulture);

    public static string Ago(DateTime? utc)
    {
        if (utc is not { } time) return "Never";
        var age = DateTime.UtcNow - time;
        return age.TotalSeconds < 60 ? "Just now"
            : age.TotalMinutes < 60 ? $"{(int)age.TotalMinutes} min ago"
            : age.TotalHours < 48 ? $"{(int)age.TotalHours} h ago"
            : $"{(int)age.TotalDays} days ago";
    }

    public static string Date(DateTime? utc) => utc?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) ?? "Never";
    public static string Time(DateTime? utc) => utc?.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture) ?? "–";
}
