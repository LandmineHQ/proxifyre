using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;

namespace ProxiFyre;

/// <summary>
/// Maps the console tone keys used by the view models onto theme brushes, so a
/// view model can stay free of WPF brush types while the palette stays in one
/// place.
/// </summary>
internal sealed class ToneBrushConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        return UiBrushes.ForTone(value as string) is { } brush
            ? brush
            : UiBrushes.Neutral;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        throw new NotSupportedException();
    }
}

internal sealed class ToneSurfaceBrushConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        return UiBrushes.SurfaceForTone(value as string) is { } brush
            ? brush
            : UiBrushes.NeutralSurface;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        throw new NotSupportedException();
    }
}

/// <summary>Collapses an element whose bound text is null or whitespace.</summary>
internal sealed class EmptyTextToCollapsedConverter : IValueConverter
{
    public static readonly EmptyTextToCollapsedConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        return string.IsNullOrWhiteSpace(value as string) ? Visibility.Collapsed : Visibility.Visible;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        throw new NotSupportedException();
    }
}

/// <summary>Visible when the bound value is true.</summary>
internal sealed class ConsoleBoolVisibilityConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        return value is true ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        throw new NotSupportedException();
    }
}

/// <summary>Visible when the bound value is false; used for empty-state panels.</summary>
internal sealed class ConsoleBoolToCollapsedConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        return value is true ? Visibility.Collapsed : Visibility.Visible;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        throw new NotSupportedException();
    }
}

/// <summary>Maps a <see cref="LogLevel"/> to the tone key used by the log strip.</summary>
internal sealed class LogLevelToneConverter : IValueConverter
{
    public static readonly LogLevelToneConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        return value switch
        {
            LogLevel.Error => "error",
            LogLevel.Warn => "warning",
            LogLevel.Info => "running",
            _ => "neutral"
        };
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        throw new NotSupportedException();
    }
}

internal static class UiBrushes
{
    private static readonly SolidColorBrush RunningBrush = FromHex("#15803D");
    private static readonly SolidColorBrush RunningSurfaceBrush = FromHex("#F0FDF4");
    private static readonly SolidColorBrush BusyBrush = FromHex("#0891B2");
    private static readonly SolidColorBrush BusySurfaceBrush = FromHex("#ECFEFF");
    private static readonly SolidColorBrush WarningBrush = FromHex("#B45309");
    private static readonly SolidColorBrush WarningSurfaceBrush = FromHex("#FFFBEB");
    private static readonly SolidColorBrush ErrorBrush = FromHex("#B91C1C");
    private static readonly SolidColorBrush ErrorSurfaceBrush = FromHex("#FEF2F2");
    private static readonly SolidColorBrush NeutralBrush = FromHex("#475569");
    private static readonly SolidColorBrush NeutralSurfaceBrush = FromHex("#F1F5F9");

    public static SolidColorBrush Running => RunningBrush;

    public static SolidColorBrush Busy => BusyBrush;

    public static SolidColorBrush Warning => WarningBrush;

    public static SolidColorBrush Error => ErrorBrush;

    public static SolidColorBrush Neutral => NeutralBrush;

    public static SolidColorBrush NeutralSurface => NeutralSurfaceBrush;

    public static SolidColorBrush SurfaceForTone(string? tone) => tone switch
    {
        "running" => RunningSurfaceBrush,
        "busy" => BusySurfaceBrush,
        "warning" => WarningSurfaceBrush,
        "error" => ErrorSurfaceBrush,
        _ => NeutralSurfaceBrush
    };

    public static SolidColorBrush ForTone(string? tone) => tone switch
    {
        "running" => RunningBrush,
        "busy" => BusyBrush,
        "warning" => WarningBrush,
        "error" => ErrorBrush,
        _ => NeutralBrush
    };

    private static SolidColorBrush FromHex(string value)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(value));
        brush.Freeze();
        return brush;
    }
}
