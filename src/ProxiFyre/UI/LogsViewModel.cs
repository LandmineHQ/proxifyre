using System.Collections.ObjectModel;
using System.Collections.Specialized;

namespace ProxiFyre;

/// <summary>
/// One line in the log pane. <see cref="Level"/> and <see cref="Category"/> are
/// parsed from the strings the host writes so the console can filter and colour
/// them; an unstructured line keeps its defaults and still renders.
/// </summary>
internal sealed class LogLine
{
    private static readonly char[] Separators = [' ', '\t'];

    /// <summary>
    /// Builds a line from a structured record. Preferred entry point for the
    /// host: level, category and detail arrive typed, so the pane never has to
    /// re-parse text it just wrote.
    /// </summary>
    public LogLine(LogRecord record)
    {
        RawText = record.ToDisplayString();
        Timestamp = record.Timestamp;
        TimestampText = record.Timestamp.ToLocalTime().ToString("HH:mm:ss");
        Level = record.Level;
        Category = string.IsNullOrWhiteSpace(record.Source) ? record.Category : record.Source;
        Message = record.Message;
        Detail = record.Detail;
    }

    public LogLine(string text)
    {
        RawText = text ?? string.Empty;
        Timestamp = DateTimeOffset.Now;
        var span = RawText.AsSpan();

        // Host format: "HH:mm:ss  [LEVEL] message"
        if (span.Length > 8 && span[2] == ':' && span[5] == ':')
        {
            TimestampText = span[..8].ToString();
            var rest = span[8..].TrimStart();
            if (rest.Length > 2 && rest[0] == '[')
            {
                var close = rest.IndexOf(']');
                if (close > 1 && TryParseLevel(rest[1..close], out var bracketLevel))
                {
                    Level = bracketLevel;
                    Message = rest[(close + 1)..].TrimStart().ToString();
                    return;
                }
            }

            Message = rest.ToString();
            return;
        }

        // Structured record rendered through LogRecord.ToDisplayString():
        // "HH:mm:ss.fff  LEVEL  category  message"
        var parts = RawText.Split(Separators, 4, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length >= 3 && TryParseLevel(parts[1], out var structuredLevel))
        {
            TimestampText = parts[0];
            Level = structuredLevel;
            Category = parts[2];
            Message = parts.Length > 3 ? parts[3] : string.Empty;
            return;
        }

        Message = RawText;
    }

    public string RawText { get; }

    public string TimestampText { get; } = string.Empty;

    public DateTimeOffset Timestamp { get; }

    public LogLevel Level { get; } = LogLevel.Info;

    public string Category { get; } = LogCategories.Ui;

    public string Message { get; } = string.Empty;

    public string? Detail { get; }

    /// <summary>One-line display text plus the multi-line detail, for a cell tooltip.</summary>
    public string Tooltip => string.IsNullOrEmpty(Detail) ? RawText : RawText + Environment.NewLine + Detail;

    public string LevelText => Level switch
    {
        LogLevel.Trace => "TRACE",
        LogLevel.Debug => "DEBUG",
        LogLevel.Warn => "WARN",
        LogLevel.Error => "ERROR",
        _ => "INFO"
    };

    public string LevelTone => Level switch
    {
        LogLevel.Error => "error",
        LogLevel.Warn => "warning",
        LogLevel.Trace or LogLevel.Debug => "neutral",
        _ => "running"
    };

    public override string ToString() => RawText;

    private static bool TryParseLevel(ReadOnlySpan<char> token, out LogLevel level)
    {
        if (token.Equals("TRACE", StringComparison.OrdinalIgnoreCase))
        {
            level = LogLevel.Trace;
            return true;
        }

        if (token.Equals("DEBUG", StringComparison.OrdinalIgnoreCase))
        {
            level = LogLevel.Debug;
            return true;
        }

        if (token.Equals("INFO", StringComparison.OrdinalIgnoreCase)
            || token.Equals("INFORMATION", StringComparison.OrdinalIgnoreCase))
        {
            level = LogLevel.Info;
            return true;
        }

        if (token.Equals("WARN", StringComparison.OrdinalIgnoreCase)
            || token.Equals("WARNING", StringComparison.OrdinalIgnoreCase))
        {
            level = LogLevel.Warn;
            return true;
        }

        if (token.Equals("ERROR", StringComparison.OrdinalIgnoreCase)
            || token.Equals("ERR", StringComparison.OrdinalIgnoreCase)
            || token.Equals("FATAL", StringComparison.OrdinalIgnoreCase))
        {
            level = LogLevel.Error;
            return true;
        }

        level = LogLevel.Info;
        return false;
    }
}

/// <summary>
/// One entry in the level drop-down. <see cref="Maximum"/> turns the same control
/// into an exact-level filter ("仅 Error") without a second code path.
/// </summary>
internal sealed record LogLevelChoice(string Label, LogLevel Minimum, LogLevel? Maximum = null)
{
    public override string ToString() => Label;

    public bool Matches(LogLevel level) =>
        level >= Minimum && (Maximum is not { } maximum || level <= maximum);
}

/// <summary>
/// Filtering and projection for the log pane. The host keeps ownership of the
/// raw <see cref="ObservableCollection{T}"/> of formatted lines; this view model
/// listens to it and maintains a filtered list incrementally, so appending one
/// line costs one comparison rather than a full re-filter. The host's public API
/// does not change.
/// </summary>
internal sealed class LogsViewModel : ObservableObject
{
    public const int MaxVisibleLines = 2000;
    public const string AllCategories = "全部类别";

    private readonly ObservableCollection<string> _source;
    private readonly List<LogLine> _all = [];
    private readonly Dictionary<string, int> _levelCounts = new(StringComparer.Ordinal);
    private string _searchText = string.Empty;
    private string _selectedCategory = AllCategories;
    private LogLevelChoice _selectedLevel;
    private bool _autoScroll = true;
    private string? _logDirectory;
    private int _hiddenByLevel;
    private int _hiddenByCategory;
    private int _hiddenBySearch;

    public LogsViewModel(ObservableCollection<string> source)
    {
        _source = source ?? throw new ArgumentNullException(nameof(source));
        LevelChoices =
        [
            new LogLevelChoice("全部级别", LogLevel.Trace),
            new LogLevelChoice("Debug 及以上", LogLevel.Debug),
            new LogLevelChoice("Info 及以上", LogLevel.Info),
            new LogLevelChoice("Warn 及以上", LogLevel.Warn),
            new LogLevelChoice("仅 Error", LogLevel.Error, LogLevel.Error)
        ];
        _selectedLevel = LevelChoices[0];
        Categories = new ObservableCollection<string> { AllCategories };

        foreach (var line in _source)
        {
            AppendCore(line);
        }

        _source.CollectionChanged += Source_CollectionChanged;
    }

    /// <summary>Filtered lines in display order. This is the ListBox item source.</summary>
    public ObservableCollection<LogLine> Visible { get; } = [];

    public ObservableCollection<string> Categories { get; }

    public IReadOnlyList<LogLevelChoice> LevelChoices { get; }

    public LogLevelChoice SelectedLevel
    {
        get => _selectedLevel;
        set
        {
            if (value is null || !SetProperty(ref _selectedLevel, value))
            {
                return;
            }

            RebuildVisible();
        }
    }

    public string SelectedCategory
    {
        get => _selectedCategory;
        set
        {
            if (!SetProperty(ref _selectedCategory, value ?? AllCategories))
            {
                return;
            }

            RebuildVisible();
        }
    }

    public string SearchText
    {
        get => _searchText;
        set
        {
            if (!SetProperty(ref _searchText, value ?? string.Empty))
            {
                return;
            }

            OnPropertyChanged(nameof(HasSearchText));
            RebuildVisible();
        }
    }

    public bool HasSearchText => _searchText.Length > 0;

    /// <summary>
    /// When true the pane follows new lines. Turning it off keeps the scroll
    /// position so the user can read while the relay keeps logging.
    /// </summary>
    public bool AutoScroll
    {
        get => _autoScroll;
        set
        {
            if (!SetProperty(ref _autoScroll, value))
            {
                return;
            }

            OnPropertyChanged(nameof(ScrollStateText));
        }
    }

    public string ScrollStateText => _autoScroll ? "自动滚动已开启" : "自动滚动已暂停";

    /// <summary>
    /// Directory the host can reveal. When null the page disables the button
    /// rather than opening an unrelated folder.
    /// </summary>
    public string? LogDirectory
    {
        get => _logDirectory;
        set
        {
            if (!SetProperty(ref _logDirectory, value))
            {
                return;
            }

            OnPropertyChanged(nameof(CanOpenLogDirectory));
            OnPropertyChanged(nameof(LogDirectoryTooltip));
        }
    }

    public bool CanOpenLogDirectory => !string.IsNullOrWhiteSpace(_logDirectory);

    public string LogDirectoryTooltip => CanOpenLogDirectory
        ? _logDirectory!
        : "宿主尚未提供日志目录。";

    public int VisibleCount => Visible.Count;

    public int TotalCount => _all.Count;

    public string CounterText => $"显示 {VisibleCount} / {TotalCount} 行";

    public int WarnCount => Count(LogLevel.Warn);

    public int ErrorCount => Count(LogLevel.Error);

    public string FilterSummary
    {
        get
        {
            if (_all.Count == 0)
            {
                return "尚无日志。";
            }

            if (VisibleCount == TotalCount)
            {
                return $"{_all.Count} 行，未设置筛选。";
            }

            var reasons = new List<string>(3);
            if (_hiddenByLevel > 0)
            {
                reasons.Add($"级别隐藏 {_hiddenByLevel}");
            }

            if (_hiddenByCategory > 0)
            {
                reasons.Add($"类别隐藏 {_hiddenByCategory}");
            }

            if (_hiddenBySearch > 0)
            {
                reasons.Add($"搜索隐藏 {_hiddenBySearch}");
            }

            return $"{_selectedLevel.Label} · {_selectedCategory} · {string.Join(" · ", reasons)}";
        }
    }

    /// <summary>Raised when the pane should scroll to the newest visible line.</summary>
    public event EventHandler? ScrollToEndRequested;

    public void RequestScrollToEnd() => ScrollToEndRequested?.Invoke(this, EventArgs.Empty);

    /// <summary>
    /// Structured append used by the host, so the pane never has to re-parse its
    /// own text. <paramref name="detail"/> is kept off the single display line and
    /// shown in the tooltip instead.
    /// </summary>
    public void Append(
        LogLevel level,
        string message,
        string category = LogCategories.General,
        string source = "",
        string? detail = null)
    {
        if (string.IsNullOrEmpty(message))
        {
            return;
        }

        AppendCore(new LogLine(new LogRecord(
            DateTimeOffset.Now,
            level,
            category,
            source,
            message,
            detail)));
        RaiseCounters();

        if (_autoScroll)
        {
            ScrollToEndRequested?.Invoke(this, EventArgs.Empty);
        }
    }

    /// <summary>
    /// Newest WARN/ERROR lines from the whole buffer, ignoring the active filter:
    /// the overview must not hide a warning because the log page happens to be
    /// filtered to INFO.
    /// </summary>
    public IReadOnlyList<OverviewAlert> GetRecentAlerts(int max = 5)
    {
        var take = Math.Max(1, max);
        return _all
            .Where(line => line.Level is LogLevel.Warn or LogLevel.Error)
            .TakeLast(take)
            .Select(line => new OverviewAlert(
                line.Timestamp,
                line.Level,
                string.IsNullOrEmpty(line.TimestampText)
                    ? line.RawText
                    : $"{line.TimestampText} {line.Message}"))
            .ToArray();
    }

    /// <summary>
    /// Visible lines as text, for clipboard copy. Copying the visible set keeps
    /// the clipboard consistent with the active filter.
    /// </summary>
    public IReadOnlyList<string> GetVisibleText() => Visible.Select(line => line.RawText).ToArray();

    public void ClearFilters()
    {
        _searchText = string.Empty;
        _selectedLevel = LevelChoices[0];
        _selectedCategory = AllCategories;
        OnPropertyChanged(nameof(SearchText));
        OnPropertyChanged(nameof(HasSearchText));
        OnPropertyChanged(nameof(SelectedLevel));
        OnPropertyChanged(nameof(SelectedCategory));
        RebuildVisible();
    }

    private void Source_CollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        switch (e.Action)
        {
            case NotifyCollectionChangedAction.Add:
                foreach (var item in e.NewItems ?? Array.Empty<object>())
                {
                    AppendCore(item as string);
                }

                break;
            case NotifyCollectionChangedAction.Remove:
                foreach (var item in e.OldItems ?? Array.Empty<object>())
                {
                    RemoveCore(item as string);
                }

                break;
            case NotifyCollectionChangedAction.Reset:
                _all.Clear();
                Visible.Clear();
                _levelCounts.Clear();
                Categories.Clear();
                Categories.Add(AllCategories);
                foreach (var line in _source)
                {
                    AppendCore(line);
                }

                break;
            default:
                RebuildAll();
                break;
        }

        RaiseCounters();

        if (_autoScroll && e.Action == NotifyCollectionChangedAction.Add)
        {
            ScrollToEndRequested?.Invoke(this, EventArgs.Empty);
        }
    }

    private void AppendCore(string? text)
    {
        if (text is null)
        {
            return;
        }

        AppendCore(new LogLine(text));
    }

    private void AppendCore(LogLine line)
    {
        _all.Add(line);
        _levelCounts[line.LevelText] = (_levelCounts.TryGetValue(line.LevelText, out var counted) ? counted : 0) + 1;
        EnsureCategory(line.Category);

        if (PassesFilter(line, out var hiddenReason))
        {
            Visible.Add(line);
        }
        else
        {
            IncrementHidden(hiddenReason);
        }

        if (_all.Count > MaxVisibleLines)
        {
            TrimOldest();
        }
    }

    private void TrimOldest()
    {
        var removed = _all[0];
        _all.RemoveAt(0);
        _levelCounts[removed.LevelText] = Math.Max(
            0,
            (_levelCounts.TryGetValue(removed.LevelText, out var value) ? value : 0) - 1);

        if (Visible.Remove(removed))
        {
            return;
        }

        if (PassesFilter(removed, out var hiddenReason))
        {
            return;
        }

        DecrementHidden(hiddenReason);
    }

    private void RemoveCore(string? text)
    {
        if (text is null)
        {
            return;
        }

        for (var index = _all.Count - 1; index >= 0; index--)
        {
            if (!string.Equals(_all[index].RawText, text, StringComparison.Ordinal))
            {
                continue;
            }

            var line = _all[index];
            _all.RemoveAt(index);
            _levelCounts[line.LevelText] = Math.Max(0, (_levelCounts.TryGetValue(line.LevelText, out var value) ? value : 0) - 1);
            Visible.Remove(line);
            return;
        }
    }

    private void RebuildAll()
    {
        _all.Clear();
        Visible.Clear();
        _levelCounts.Clear();
        Categories.Clear();
        Categories.Add(AllCategories);
        foreach (var line in _source)
        {
            AppendCore(line);
        }
    }

    private void RebuildVisible()
    {
        _hiddenByLevel = 0;
        _hiddenByCategory = 0;
        _hiddenBySearch = 0;
        Visible.Clear();
        foreach (var line in _all)
        {
            if (PassesFilter(line, out var hiddenReason))
            {
                Visible.Add(line);
                continue;
            }

            switch (hiddenReason)
            {
                case HiddenReason.Level:
                    _hiddenByLevel++;
                    break;
                case HiddenReason.Category:
                    _hiddenByCategory++;
                    break;
                case HiddenReason.Search:
                    _hiddenBySearch++;
                    break;
            }
        }

        RaiseCounters();
    }

    private void CountHidden(LogLine line)
    {
        if (!PassesFilter(line, out var reason))
        {
            IncrementHidden(reason);
        }
    }

    private void IncrementHidden(HiddenReason reason)
    {
        switch (reason)
        {
            case HiddenReason.Level:
                _hiddenByLevel++;
                break;
            case HiddenReason.Category:
                _hiddenByCategory++;
                break;
            case HiddenReason.Search:
                _hiddenBySearch++;
                break;
        }
    }

    private void DecrementHidden(HiddenReason reason)
    {
        switch (reason)
        {
            case HiddenReason.Level:
                _hiddenByLevel = Math.Max(0, _hiddenByLevel - 1);
                break;
            case HiddenReason.Category:
                _hiddenByCategory = Math.Max(0, _hiddenByCategory - 1);
                break;
            case HiddenReason.Search:
                _hiddenBySearch = Math.Max(0, _hiddenBySearch - 1);
                break;
        }
    }

    private bool PassesFilter(LogLine line, out HiddenReason hiddenReason)
    {
        if (!_selectedLevel.Matches(line.Level))
        {
            hiddenReason = HiddenReason.Level;
            return false;
        }

        if (_selectedCategory != AllCategories
            && !string.Equals(line.Category, _selectedCategory, StringComparison.OrdinalIgnoreCase))
        {
            hiddenReason = HiddenReason.Category;
            return false;
        }

        if (_searchText.Length > 0
            && !line.RawText.Contains(_searchText, StringComparison.OrdinalIgnoreCase))
        {
            hiddenReason = HiddenReason.Search;
            return false;
        }

        hiddenReason = HiddenReason.None;
        return true;
    }

    private void EnsureCategory(string category)
    {
        if (string.IsNullOrWhiteSpace(category)
            || category == AllCategories
            || Categories.Contains(category))
        {
            return;
        }

        Categories.Add(category);
    }

    private int Count(LogLevel level)
    {
        var key = level switch
        {
            LogLevel.Trace => "TRACE",
            LogLevel.Debug => "DEBUG",
            LogLevel.Warn => "WARN",
            LogLevel.Error => "ERROR",
            _ => "INFO"
        };
        return _levelCounts.TryGetValue(key, out var value) ? value : 0;
    }

    private void RaiseCounters()
    {
        OnPropertyChanged(nameof(VisibleCount));
        OnPropertyChanged(nameof(TotalCount));
        OnPropertyChanged(nameof(CounterText));
        OnPropertyChanged(nameof(FilterSummary));
        OnPropertyChanged(nameof(WarnCount));
        OnPropertyChanged(nameof(ErrorCount));
    }

    private enum HiddenReason
    {
        None,
        Level,
        Category,
        Search
    }
}
