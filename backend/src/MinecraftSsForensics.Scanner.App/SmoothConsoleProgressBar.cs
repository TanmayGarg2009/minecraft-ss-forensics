using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using MinecraftSsForensics.Scanner.Engine;

namespace MinecraftSsForensics.Scanner.App;

/// <summary>
/// Thread-safe, single-line console progress bar driven by a dedicated lightweight thread
/// so the elapsed timer never freezes on ThreadPool contention or Windows QuickEdit clicks.
/// Switches from static ETA equilibrium to "Working..." while waiting at a stage ceiling.
/// </summary>
public sealed class SmoothConsoleProgressBar : IProgress<ScanProgressUpdate>, IDisposable
{
    private static readonly int[] StageMilestones = { 5, 12, 14, 48, 50, 59, 60, 66, 76, 80, 84, 90, 94, 98, 100 };
    private const int STD_INPUT_HANDLE = -10;
    private const uint ENABLE_QUICK_EDIT_MODE = 0x0040;
    private const uint ENABLE_EXTENDED_FLAGS = 0x0080;

    private readonly TextWriter _output;
    private readonly bool _isInteractive;
    private readonly bool _useUnicodeBlocks;
    private readonly Stopwatch _stopwatch = Stopwatch.StartNew();
    private readonly object _sync = new();
    private readonly ManualResetEventSlim _stopEvent = new(false);
    private readonly Thread? _renderThread;

    private IntPtr _savedConsoleInHandle = IntPtr.Zero;
    private uint _savedConsoleMode;
    private bool _consoleModeModified;

    private int _targetPct = 1;
    private int _displayedPct;
    private int _lastCreepAdvanceMs;
    private int _lastProgressAdvanceMs;
    private int _lastRenderMs = -1000;
    private int _lastDisplayedSec = -1;
    private int _lastRedirectedBucket = -1;
    private double? _smoothedEtaSeconds;
    private int _lastEtaTickMs;
    private int _lastLineLength;
    private bool _finished;
    private bool _disposed;

    public SmoothConsoleProgressBar(TextWriter output, bool interactiveOverride = false)
    {
        _output = output;
        _isInteractive = interactiveOverride || !Console.IsOutputRedirected;
        _useUnicodeBlocks = _isInteractive &&
                            (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("WT_SESSION")) ||
                             TryGetUtf8Console());

        if (_isInteractive)
        {
            if (!interactiveOverride && OperatingSystem.IsWindows())
                TryDisableQuickEditMode();

            _displayedPct = 1;
            _lastProgressAdvanceMs = 0;
            RenderInteractiveLineLocked();
            _renderThread = new Thread(RenderLoop)
            {
                IsBackground = true,
                Name = "SsForensicsProgressBar"
            };
            _renderThread.Start();
        }
        else
        {
            _displayedPct = 0;
        }
    }

    private static bool TryGetUtf8Console()
    {
        try { return Console.OutputEncoding.CodePage == 65001; }
        catch { return false; }
    }

    private void TryDisableQuickEditMode()
    {
        try
        {
            IntPtr hIn = GetStdHandle(STD_INPUT_HANDLE);
            if (hIn == IntPtr.Zero || hIn == new IntPtr(-1)) return;
            if (!GetConsoleMode(hIn, out uint mode)) return;
            if ((mode & ENABLE_QUICK_EDIT_MODE) == 0) return;

            uint newMode = (mode & ~ENABLE_QUICK_EDIT_MODE) | ENABLE_EXTENDED_FLAGS;
            if (SetConsoleMode(hIn, newMode))
            {
                _savedConsoleInHandle = hIn;
                _savedConsoleMode = mode;
                _consoleModeModified = true;
            }
        }
        catch { }
    }

    private void RestoreQuickEditMode()
    {
        if (!_consoleModeModified) return;
        try
        {
            SetConsoleMode(_savedConsoleInHandle, _savedConsoleMode);
        }
        catch { }
        finally
        {
            _consoleModeModified = false;
        }
    }

    public void Report(ScanProgressUpdate value)
    {
        if (value == null) return;
        int pct = Math.Clamp(value.PercentComplete, 1, 100);

        lock (_sync)
        {
            if (_finished || _disposed) return;

            if (pct > _targetPct)
            {
                _targetPct = pct;
                _lastProgressAdvanceMs = (int)_stopwatch.ElapsedMilliseconds;
            }

            if (!_isInteractive)
            {
                int bucket = pct / 20;
                if (pct >= 100 || bucket > _lastRedirectedBucket)
                {
                    _lastRedirectedBucket = bucket;
                    _displayedPct = pct;
                    int nowMs = (int)_stopwatch.ElapsedMilliseconds;
                    UpdateEtaLocked(nowMs);
                    _output.WriteLine(FormatProgressLine(pct, _stopwatch.Elapsed, GetCurrentEta(), waitingAtCeiling: false, asciiOnly: true));
                }
            }
        }
    }

    public void Complete()
    {
        lock (_sync)
        {
            if (_finished || _disposed) return;
            _targetPct = 100;
        }

        if (_isInteractive)
        {
            var swCatchup = Stopwatch.StartNew();
            while (swCatchup.ElapsedMilliseconds < 1200)
            {
                lock (_sync)
                {
                    if (_displayedPct >= 100)
                        break;

                    _displayedPct = Math.Min(100, _displayedPct + 1);
                    _smoothedEtaSeconds = 0;
                    RenderInteractiveLineLocked();
                }
                Thread.Sleep(18);
            }

            lock (_sync)
            {
                _displayedPct = 100;
                _smoothedEtaSeconds = 0;
                _finished = true;
                RenderInteractiveLineLocked();
                try { _output.WriteLine(); } catch { }
            }
        }
        else
        {
            lock (_sync)
            {
                if (_displayedPct < 100)
                {
                    _displayedPct = 100;
                    _smoothedEtaSeconds = 0;
                    _output.WriteLine(FormatProgressLine(100, _stopwatch.Elapsed, TimeSpan.Zero, waitingAtCeiling: false, asciiOnly: true));
                }
                _finished = true;
            }
        }
        _stopEvent.Set();
    }

    private void RenderLoop()
    {
        while (!_stopEvent.Wait(100))
        {
            OnTimerTick();
        }
    }

    private void OnTimerTick()
    {
        lock (_sync)
        {
            if (_finished || _disposed) return;

            int nowMs = (int)_stopwatch.ElapsedMilliseconds;
            int currentSec = nowMs / 1000;
            int nextCeiling = GetNextStageCeiling(_targetPct);
            bool advanced = false;

            if (_displayedPct < _targetPct)
            {
                _displayedPct++;
                _lastCreepAdvanceMs = nowMs;
                _lastProgressAdvanceMs = nowMs;
                advanced = true;
            }
            else if (_displayedPct < nextCeiling && (nowMs - _lastCreepAdvanceMs) >= 620)
            {
                _displayedPct++;
                _lastCreepAdvanceMs = nowMs;
                _lastProgressAdvanceMs = nowMs;
                advanced = true;
            }

            UpdateEtaLocked(nowMs);

            if (advanced || currentSec != _lastDisplayedSec || (nowMs - _lastRenderMs) >= 250)
            {
                _lastRenderMs = nowMs;
                _lastDisplayedSec = currentSec;
                RenderInteractiveLineLocked();
            }
        }
    }

    private void UpdateEtaLocked(int nowMs)
    {
        if (_displayedPct >= 100)
        {
            _smoothedEtaSeconds = 0;
            return;
        }

        if (_stopwatch.Elapsed.TotalSeconds < 1.5 || _displayedPct < 3)
        {
            _lastEtaTickMs = nowMs;
            return;
        }

        int dtMs = Math.Max(0, nowMs - _lastEtaTickMs);
        _lastEtaTickMs = nowMs;

        double ratePct = Math.Max(_displayedPct, _targetPct);
        double instantRemaining = _stopwatch.Elapsed.TotalSeconds * (100.0 - _displayedPct) / Math.Max(2.0, ratePct);
        instantRemaining = Math.Clamp(instantRemaining, 1.0, 999.0);

        if (_smoothedEtaSeconds == null)
        {
            _smoothedEtaSeconds = instantRemaining;
        }
        else
        {
            double decayed = Math.Max(1.0, _smoothedEtaSeconds.Value - (dtMs / 1000.0));
            _smoothedEtaSeconds = (decayed * 0.80) + (instantRemaining * 0.20);
        }
    }

    private TimeSpan? GetCurrentEta()
    {
        if (_displayedPct >= 100) return TimeSpan.Zero;
        if (_smoothedEtaSeconds == null) return null;
        return TimeSpan.FromSeconds(Math.Max(1, Math.Round(_smoothedEtaSeconds.Value)));
    }

    private void RenderInteractiveLineLocked()
    {
        try
        {
            int nowMs = (int)_stopwatch.ElapsedMilliseconds;
            bool waitingAtCeiling = _displayedPct < 100 && (nowMs - _lastProgressAdvanceMs) >= 4000;
            string line = FormatProgressLine(_displayedPct, _stopwatch.Elapsed, GetCurrentEta(), waitingAtCeiling, !_useUnicodeBlocks);

            try
            {
                int winWidth = Console.WindowWidth;
                if (winWidth > 20 && line.Length >= winWidth)
                    line = line[..(winWidth - 1)];
            }
            catch { }

            int pad = Math.Max(0, _lastLineLength - line.Length);
            _lastLineLength = line.Length;
            _output.Write("\r" + line + (pad > 0 ? new string(' ', pad) : string.Empty));
            _output.Flush();
        }
        catch { }
    }

    private static int GetNextStageCeiling(int currentTarget)
    {
        foreach (int m in StageMilestones)
        {
            if (m > currentTarget)
                return Math.Min(99, m - 1);
        }
        return 99;
    }

    public static string FormatProgressLine(int percent, TimeSpan elapsed, TimeSpan? eta, bool asciiOnly = false)
        => FormatProgressLine(percent, elapsed, eta, waitingAtCeiling: false, asciiOnly: asciiOnly);

    public static string FormatProgressLine(int percent, TimeSpan elapsed, TimeSpan? eta, bool waitingAtCeiling, bool asciiOnly)
    {
        int clamped = Math.Clamp(percent, 0, 100);
        const int barWidth = 30;
        int filled = (int)Math.Round(clamped / 100.0 * barWidth);
        char fillChar = asciiOnly ? '=' : '\u2588';
        char emptyChar = asciiOnly ? '-' : '\u2591';
        string bar = new string(fillChar, filled) + new string(emptyChar, barWidth - filled);

        string elapsedStr = FormatDuration(elapsed);
        string etaStr = clamped >= 100
            ? "Done      "
            : waitingAtCeiling
                ? "Working..."
                : eta.HasValue
                    ? $"ETA {FormatDuration(eta.Value)}"
                    : "ETA --:--";

        return $"  [{bar}] {clamped,3}%  |  {elapsedStr} elapsed  |  {etaStr}";
    }

    private static string FormatDuration(TimeSpan ts)
    {
        if (ts.TotalHours >= 1)
            return $"{(int)ts.TotalHours:D2}:{ts.Minutes:D2}:{ts.Seconds:D2}";
        return $"{ts.Minutes:D2}:{ts.Seconds:D2}";
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed) return;
            _disposed = true;
        }
        _stopEvent.Set();
        try { _renderThread?.Join(500); } catch { }
        RestoreQuickEditMode();
        _stopEvent.Dispose();
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GetStdHandle(int nStdHandle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetConsoleMode(IntPtr hConsoleHandle, out uint lpMode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetConsoleMode(IntPtr hConsoleHandle, uint dwMode);
}
