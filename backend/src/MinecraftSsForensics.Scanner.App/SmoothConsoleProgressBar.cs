using System;
using System.Diagnostics;
using System.Threading;
using MinecraftSsForensics.Scanner.Engine;

namespace MinecraftSsForensics.Scanner.App;

/// <summary>
/// Thread-safe, single-line console progress bar that steps smoothly 1% at a time
/// and computes a real-time smoothed ETA without noisy per-stage text output.
/// </summary>
public sealed class SmoothConsoleProgressBar : IProgress<ScanProgressUpdate>, IDisposable
{
    private static readonly int[] StageMilestones = { 5, 12, 14, 48, 50, 59, 60, 66, 76, 80, 84, 90, 94, 98, 100 };

    private readonly TextWriter _output;
    private readonly bool _isInteractive;
    private readonly bool _useUnicodeBlocks;
    private readonly Stopwatch _stopwatch = Stopwatch.StartNew();
    private readonly object _sync = new();
    private readonly Timer? _timer;

    private int _targetPct = 1;
    private int _displayedPct;
    private int _lastCreepAdvanceMs;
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
                             Console.OutputEncoding.CodePage == 65001);

        if (_isInteractive)
        {
            _displayedPct = 1;
            RenderInteractiveLineLocked();
            _timer = new Timer(_ => OnTimerTick(), null, 85, 85);
        }
        else
        {
            _displayedPct = 0;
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
            }

            if (!_isInteractive)
            {
                int bucket = pct / 20;
                if (pct >= 100 || bucket > _lastRedirectedBucket)
                {
                    _lastRedirectedBucket = bucket;
                    _displayedPct = pct;
                    UpdateEtaLocked((int)_stopwatch.ElapsedMilliseconds);
                    _output.WriteLine(FormatProgressLine(pct, _stopwatch.Elapsed, GetCurrentEta(), asciiOnly: true));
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
            // Animate remaining percentages cleanly 1% by 1% up to 100%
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
                _output.WriteLine();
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
                    _output.WriteLine(FormatProgressLine(100, _stopwatch.Elapsed, TimeSpan.Zero, asciiOnly: true));
                }
                _finished = true;
            }
        }
    }

    private void OnTimerTick()
    {
        lock (_sync)
        {
            if (_finished || _disposed) return;

            int nowMs = (int)_stopwatch.ElapsedMilliseconds;
            int nextCeiling = GetNextStageCeiling(_targetPct);
            bool advanced = false;

            if (_displayedPct < _targetPct)
            {
                _displayedPct++;
                _lastCreepAdvanceMs = nowMs;
                advanced = true;
            }
            else if (_displayedPct < nextCeiling && (nowMs - _lastCreepAdvanceMs) >= 620)
            {
                _displayedPct++;
                _lastCreepAdvanceMs = nowMs;
                advanced = true;
            }

            UpdateEtaLocked(nowMs);

            if (advanced || (nowMs % 340 < 90))
            {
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
            // Gently tick down with real elapsed wall time while blending with actual pace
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
        string line = FormatProgressLine(_displayedPct, _stopwatch.Elapsed, GetCurrentEta(), !_useUnicodeBlocks);
        int pad = Math.Max(0, _lastLineLength - line.Length);
        _lastLineLength = line.Length;
        _output.Write("\r" + line + (pad > 0 ? new string(' ', pad) : string.Empty));
        _output.Flush();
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
    {
        int clamped = Math.Clamp(percent, 0, 100);
        const int barWidth = 30;
        int filled = (int)Math.Round(clamped / 100.0 * barWidth);
        char fillChar = asciiOnly ? '=' : '\u2588';
        char emptyChar = asciiOnly ? '-' : '\u2591';
        string bar = new string(fillChar, filled) + new string(emptyChar, barWidth - filled);

        string elapsedStr = FormatDuration(elapsed);
        string etaStr = clamped >= 100
            ? "Done     "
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
            _timer?.Dispose();
        }
    }
}
