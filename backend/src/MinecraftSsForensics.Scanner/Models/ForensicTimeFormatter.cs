using System;
using System.Globalization;

namespace MinecraftSsForensics.Scanner.Models;

/// <summary>
/// Converts UTC/DateTimeOffset timestamps cleanly to 12-hour India Standard Time (IST, UTC+05:30)
/// for consistent user-facing reports, CMD summaries, and finding explanations.
/// </summary>
public static class ForensicTimeFormatter
{
    private static readonly TimeZoneInfo IstTimeZone = ResolveIstTimeZone();

    private static TimeZoneInfo ResolveIstTimeZone()
    {
        foreach (string id in new[] { "India Standard Time", "Asia/Kolkata" })
        {
            try
            {
                return TimeZoneInfo.FindSystemTimeZoneById(id);
            }
            catch { }
        }

        return TimeZoneInfo.CreateCustomTimeZone(
            "IST",
            TimeSpan.FromHours(5.5),
            "India Standard Time",
            "IST");
    }

    public static DateTimeOffset ToIst(DateTimeOffset value)
        => TimeZoneInfo.ConvertTime(value, IstTimeZone);

    public static DateTimeOffset ToIst(DateTime value)
    {
        DateTime utc = value.Kind switch
        {
            DateTimeKind.Utc => value,
            DateTimeKind.Local => value.ToUniversalTime(),
            _ => DateTime.SpecifyKind(value, DateTimeKind.Utc)
        };
        return TimeZoneInfo.ConvertTime(new DateTimeOffset(utc, TimeSpan.Zero), IstTimeZone);
    }

    /// <summary>Formats as 'yyyy-MM-dd hh:mm:ss tt IST' (e.g. '2026-12-17 12:45:10 AM IST').</summary>
    public static string FormatIstDateTime(DateTimeOffset value)
        => ToIst(value).ToString("yyyy-MM-dd h:mm:ss tt 'IST'", CultureInfo.InvariantCulture);

    public static string FormatIstDateTime(DateTime value)
        => ToIst(value).ToString("yyyy-MM-dd h:mm:ss tt 'IST'", CultureInfo.InvariantCulture);

    public static string FormatIstDateTime(DateTimeOffset? value, string fallback = "Unavailable")
        => value.HasValue && value.Value > DateTimeOffset.MinValue
            ? FormatIstDateTime(value.Value)
            : fallback;

    public static string FormatIstDateTime(DateTime? value, string fallback = "Unavailable")
        => value.HasValue && value.Value > DateTime.MinValue
            ? FormatIstDateTime(value.Value)
            : fallback;

    /// <summary>Formats compactly for timeline / table rows: 'MM-dd h:mm:ss tt'.</summary>
    public static string FormatIstCompact(DateTimeOffset value)
        => ToIst(value).ToString("MM-dd h:mm:ss tt", CultureInfo.InvariantCulture);

    public static string FormatIstDateMinute(DateTimeOffset value)
        => ToIst(value).ToString("yyyy-MM-dd h:mm tt 'IST'", CultureInfo.InvariantCulture);
}
