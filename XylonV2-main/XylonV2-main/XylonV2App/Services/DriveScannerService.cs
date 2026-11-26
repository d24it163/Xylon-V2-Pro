using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace XylonV2App.Services
{
    public class DriveScanProgressEventArgs : EventArgs
    {
        public long SessionId { get; set; }
        public string CurrentFile { get; set; }
        public string CurrentDirectory { get; set; }
        public int FilesScanned { get; set; }
        public int FilesDiscovered { get; set; }
        public int ThreatsFound { get; set; }
        public ScanItemResult ResultItem { get; set; }
        public bool IsThreat { get; set; }
    }

    public class DriveScanCompletedEventArgs : EventArgs
    {
        public long SessionId { get; set; }
        public bool WasCancelled { get; set; }
        public int TotalFilesScanned { get; set; }
        public int TotalThreatsFound { get; set; }
        public TimeSpan Elapsed { get; set; }
    }

    public class DriveScannerService
    {
        private CancellationTokenSource cts;
        private volatile bool isPaused = false;
        private readonly ManualResetEventSlim pauseEvent = new ManualResetEventSlim(true);
        private long currentSessionId = 0;

        public event EventHandler<DriveScanProgressEventArgs> ProgressUpdated;
        public event EventHandler<DriveScanCompletedEventArgs> ScanCompleted;

        public bool IsRunning { get; private set; }
        public bool IsPaused { get { return isPaused; } }
        public long ActiveSessionId { get { return Interlocked.Read(ref currentSessionId); } }
        public int TotalFilesScanned { get; private set; }
        public int TotalFilesDiscovered { get; private set; }
        public int TotalThreatsFound { get; private set; }

        private static readonly HashSet<string> SkippedSystemFolders = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "$Recycle.Bin",
            "System Volume Information",
            "Config.Msi",
            "WinSxS",
            "$WinREAgent",
            "Recovery",
            "Installer"
        };

        public void Pause()
        {
            isPaused = true;
            pauseEvent.Reset();
        }

        public void Resume()
        {
            isPaused = false;
            pauseEvent.Set();
        }

        public void Stop()
        {
            isPaused = false;
            if (cts != null && !cts.IsCancellationRequested)
            {
                try { cts.Cancel(); } catch { }
            }
            pauseEvent.Set();
        }

        public async Task StartDriveScanAsync(
            List<string> targetRoots,
            Func<string, bool, ScanItemResult> analyzer,
            bool recursive)
        {
            if (IsRunning || targetRoots == null || targetRoots.Count == 0) return;

            long sessionId = Interlocked.Increment(ref currentSessionId);
            IsRunning = true;
            TotalFilesScanned = 0;
            TotalFilesDiscovered = 0;
            TotalThreatsFound = 0;
            cts = new CancellationTokenSource();
            var token = cts.Token;
            isPaused = false;
            pauseEvent.Set();

            // Determine if this is a focused single-file/small-target scan vs full drive sweep
            bool isSingleFileOnly = (targetRoots.Count == 1 && File.Exists(targetRoots[0]));
            bool isFullDriveMode = false;
            foreach (var r in targetRoots)
            {
                string trimmed = r.TrimEnd('\\');
                if (trimmed.Length == 2 && trimmed[1] == ':')
                {
                    isFullDriveMode = true;
                    break;
                }
            }

            await Task.Run(() =>
            {
                var sw = Stopwatch.StartNew();
                int filesScanned = 0;
                int filesDiscovered = 0;
                int threatsFound = 0;
                DateTime lastUiUpdate = DateTime.MinValue;
                bool wasCancelled = false;

                try
                {
                    foreach (var root in targetRoots)
                    {
                        if (token.IsCancellationRequested) { wasCancelled = true; break; }

                        if (File.Exists(root))
                        {
                            WaitIfPaused(token);
                            if (token.IsCancellationRequested) { wasCancelled = true; break; }

                            filesDiscovered++;
                            TotalFilesDiscovered = filesDiscovered;
                            filesScanned++;
                            TotalFilesScanned = filesScanned;

                            ScanItemResult res = null;
                            try { res = analyzer(root, false); } catch { }

                            bool isThreat = (res != null && res.ThreatScore >= 40);
                            if (isThreat) { threatsFound++; TotalThreatsFound = threatsFound; }

                            OnProgress(sessionId, root, Path.GetDirectoryName(root) ?? "", filesScanned, filesDiscovered, threatsFound, res, isThreat);
                        }
                        else if (Directory.Exists(root))
                        {
                            var dirStack = new Stack<string>();
                            dirStack.Push(root);

                            while (dirStack.Count > 0)
                            {
                                if (token.IsCancellationRequested) { wasCancelled = true; break; }
                                WaitIfPaused(token);
                                if (token.IsCancellationRequested) { wasCancelled = true; break; }

                                string currentDir = dirStack.Pop();

                                if (recursive)
                                {
                                    try
                                    {
                                        string[] subDirs = Directory.GetDirectories(currentDir);
                                        foreach (var sd in subDirs)
                                        {
                                            string name = Path.GetFileName(sd);
                                            if (string.IsNullOrEmpty(name)) continue;

                                            if (SkippedSystemFolders.Contains(name) || name.StartsWith("$", StringComparison.OrdinalIgnoreCase))
                                                continue;

                                            // In full-drive scan, skip C:\Windows\servicing & C:\Windows\SoftwareDistribution bloat,
                                            // or massive Windows core binaries unless specifically targeted
                                            if (isFullDriveMode && string.Equals(name, "Windows", StringComparison.OrdinalIgnoreCase))
                                            {
                                                // Still queue Temp inside Windows instead of ignoring Temp completely
                                                string winTemp = Path.Combine(sd, "Temp");
                                                if (Directory.Exists(winTemp)) dirStack.Push(winTemp);
                                                continue;
                                            }

                                            // Skip NTFS reparse points / junctions to avoid loops & duplicate scans
                                            try
                                            {
                                                var di = new DirectoryInfo(sd);
                                                if ((di.Attributes & FileAttributes.ReparsePoint) != 0)
                                                    continue;
                                            }
                                            catch { continue; }

                                            dirStack.Push(sd);
                                        }
                                    }
                                    catch { }
                                }

                                string[] files = null;
                                try
                                {
                                    files = Directory.GetFiles(currentDir);
                                }
                                catch { }

                                if (files != null && files.Length > 0)
                                {
                                    filesDiscovered += files.Length;
                                    TotalFilesDiscovered = filesDiscovered;

                                    foreach (var file in files)
                                    {
                                        if (token.IsCancellationRequested) { wasCancelled = true; break; }
                                        WaitIfPaused(token);
                                        if (token.IsCancellationRequested) { wasCancelled = true; break; }

                                        filesScanned++;
                                        TotalFilesScanned = filesScanned;

                                        ScanItemResult res = null;
                                        try
                                        {
                                            // Pass batch flag when scanning large directories/drives
                                            bool batchMode = isFullDriveMode || filesDiscovered > 150;
                                            res = analyzer(file, batchMode);
                                        }
                                        catch { }

                                        bool isThreat = (res != null && res.ThreatScore >= 40);
                                        if (isThreat) { threatsFound++; TotalThreatsFound = threatsFound; }

                                        // Include full item in table if:
                                        // 1) it is a threat/suspicious item, OR
                                        // 2) it's a single-file scan or small folder scan (<= 200 items)
                                        bool includeResultRow = isThreat || isSingleFileOnly || (!isFullDriveMode && filesScanned <= 200);

                                        if (includeResultRow)
                                        {
                                            OnProgress(sessionId, file, currentDir, filesScanned, filesDiscovered, threatsFound, res, isThreat);
                                            lastUiUpdate = DateTime.UtcNow;
                                        }
                                        else if ((DateTime.UtcNow - lastUiUpdate).TotalMilliseconds >= 65)
                                        {
                                            lastUiUpdate = DateTime.UtcNow;
                                            OnProgress(sessionId, file, currentDir, filesScanned, filesDiscovered, threatsFound, null, false);
                                        }

                                        // Thermal & memory safety: light yield + periodic Gen1/Gen2 check if RAM rises
                                        if (filesScanned % 400 == 0)
                                        {
                                            Thread.Sleep(4);
                                            if (GC.GetTotalMemory(false) > 140 * 1024 * 1024)
                                            {
                                                GC.Collect(1, GCCollectionMode.Optimized);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if (token.IsCancellationRequested)
                        wasCancelled = true;
                }
                catch
                {
                    if (token.IsCancellationRequested) wasCancelled = true;
                }
                finally
                {
                    sw.Stop();
                    TotalFilesScanned = filesScanned;
                    TotalFilesDiscovered = filesDiscovered;
                    TotalThreatsFound = threatsFound;
                    IsRunning = false;
                    OnCompleted(new DriveScanCompletedEventArgs
                    {
                        SessionId = sessionId,
                        WasCancelled = wasCancelled,
                        TotalFilesScanned = filesScanned,
                        TotalThreatsFound = threatsFound,
                        Elapsed = sw.Elapsed
                    });
                }
            });
        }

        private void WaitIfPaused(CancellationToken token)
        {
            if (!pauseEvent.IsSet)
            {
                try { pauseEvent.Wait(token); }
                catch (OperationCanceledException) { }
            }
        }

        private void OnProgress(long sessionId, string currentFile, string currentDir, int filesScanned, int filesDiscovered, int threatsFound, ScanItemResult res, bool isThreat)
        {
            var handler = ProgressUpdated;
            if (handler != null)
            {
                try
                {
                    handler(this, new DriveScanProgressEventArgs
                    {
                        SessionId = sessionId,
                        CurrentFile = currentFile,
                        CurrentDirectory = currentDir,
                        FilesScanned = filesScanned,
                        FilesDiscovered = filesDiscovered,
                        ThreatsFound = threatsFound,
                        ResultItem = res,
                        IsThreat = isThreat
                    });
                }
                catch { }
            }
        }

        private void OnCompleted(DriveScanCompletedEventArgs args)
        {
            var handler = ScanCompleted;
            if (handler != null)
            {
                try { handler(this, args); }
                catch { }
            }
        }
    }
}
