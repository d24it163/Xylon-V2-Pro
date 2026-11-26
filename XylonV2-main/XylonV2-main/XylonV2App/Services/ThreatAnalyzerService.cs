using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using ProcessHacker.Native.Image;
using XylonV2.Engine;

namespace XylonV2App.Services
{
    public static class ThreatAnalyzerService
    {
        private const string EicarSignature = @"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        private const long MaxHashFileSizeBytes = 2L * 1024 * 1024 * 1024;
        private const long MaxBatchHashSizeBytes = 512L * 1024 * 1024;
        private const int MaxHeuristicReadBytes = 4 * 1024 * 1024;

        private static readonly HashSet<string> PeExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".exe", ".dll", ".sys", ".scr", ".com", ".ocx", ".cpl", ".drv", ".msi"
        };

        private static readonly HashSet<string> ScriptAndPayloadExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".bat", ".cmd", ".ps1", ".vbs", ".js", ".wsf", ".hta", ".bin", ".pif", ".elf", ".sh"
        };

        private static readonly string[] InjectionApis = new string[]
        {
            "CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory",
            "NtCreateThreadEx", "ZwUnmapViewOfSection", "RtlCreateUserThread",
            "NtQueueApcThread", "QueueUserAPC"
        };

        private static readonly string[] BrowserStealerIndicators = new string[]
        {
            "Login Data", "Chrome\\User Data", "Firefox\\Profiles",
            "PreferenceMACs", "CryptUnprotectData", "SQLite3_Open",
            "Cookies", "Web Data"
        };

        private static readonly string[] WalletStealerIndicators = new string[]
        {
            "wallet.dat", "Ethereum\\keystore", "Electrum\\wallets",
            "AtomicWallet", "\\Bitcoin\\", "\\Coinbase\\", "\\Exodus\\",
            "SetClipboardData", "EmptyClipboard", "BCryptDecrypt"
        };

        private static readonly string[] GameHackIndicators = new string[]
        {
            "AimBot", "WallHack", "TriggerBot", "SpeedHack",
            "DrawESP", "NoRecoil", "EasyAntiCheat bypass",
            "BattlEye bypass", "VAC bypass", "BYPASS_VAC"
        };

        private static readonly string[] RansomwareIndicators = new string[]
        {
            "YOUR FILES HAVE BEEN ENCRYPTED", "ALL YOUR FILES HAVE BEEN ENCRYPTED",
            "DECRYPT_INSTRUCTIONS", "HOW_TO_DECRYPT", "RANSOM_NOTE"
        };

        public static ScanItemResult AnalyzeFile(
            string filePath,
            bool enableCloudCheck,
            string cloudProvider,
            string vtApiKey,
            bool isBatchDriveScan)
        {
            var r = new ScanItemResult
            {
                FilePath = filePath,
                FileName = Path.GetFileName(filePath)
            };

            var log = new StringBuilder();
            log.AppendLine("=== XYLON V2 MULTI-LAYER HEURISTIC & CLOUD ANALYSIS ===");
            log.AppendLine("File: " + r.FileName);
            log.AppendLine("Path: " + filePath);

            try
            {
                var fi = new FileInfo(filePath);
                if (!fi.Exists)
                {
                    r.ThreatVerdict = "MISSING";
                    r.ThreatName = "File.NotFound";
                    r.RecommendedAction = "None";
                    r.DetailedLog = "File no longer exists on disk.";
                    return r;
                }

                r.FileSize = fi.Length;
                log.AppendLine("Size: " + fi.Length.ToString("N0") + " bytes");

                if (fi.Length == 0)
                {
                    r.ThreatVerdict = "CLEAN";
                    r.ThreatName = "Clean.EmptyFile";
                    r.RecommendedAction = "No Action Needed";
                    r.CloudIntelligence = "Skipped (0-byte file)";
                    r.DetailedLog = log.ToString() + "Empty 0-byte file.";
                    return r;
                }

                string ext = Path.GetExtension(filePath) ?? "";
                bool isPe = PeExtensions.Contains(ext);
                bool isScriptOrBin = ScriptAndPayloadExtensions.Contains(ext);

                // 1. Streaming SHA256 + MD5 (supports >120MB files with 64 KB buffer; skips hashing >512MB non-PE blobs during massive drive sweeps)
                bool shouldHash = fi.Length <= MaxHashFileSizeBytes &&
                    (!isBatchDriveScan || isPe || isScriptOrBin || fi.Length <= MaxBatchHashSizeBytes);
                if (shouldHash)
                {
                    ComputeHashesStreaming(filePath, out string md5, out string sha256);
                    r.MD5 = md5;
                    r.SHA256 = sha256;
                    if (!string.IsNullOrEmpty(md5)) log.AppendLine("MD5:    " + md5);
                    if (!string.IsNullOrEmpty(sha256)) log.AppendLine("SHA256: " + sha256);
                }
                else
                {
                    r.CloudIntelligence = "Bounded Prefix Scan (> 2 GB)";
                    log.AppendLine("Note: Streaming hash skipped (> size guard); running bounded 4 MB prefix & PE analysis.");
                }

                int score = 0;
                var detectedTypes = new List<string>();
                bool isSignedTrusted = false;

                // 2. EICAR Standard AV Test String Check (applies to any small file <= 1 MB regardless of extension)
                byte[] inspectBuffer = null;
                int inspectBytesRead = 0;
                if (fi.Length <= 1024 * 1024 || isPe || isScriptOrBin)
                {
                    inspectBuffer = ReadBoundedPrefix(filePath, MaxHeuristicReadBytes, out inspectBytesRead);
                }

                if (inspectBuffer != null && inspectBytesRead > 0 && fi.Length <= 1024 * 1024)
                {
                    string asciiText = Encoding.ASCII.GetString(inspectBuffer, 0, inspectBytesRead);
                    if (asciiText.IndexOf(EicarSignature, StringComparison.Ordinal) >= 0)
                    {
                        r.ThreatScore = 100;
                        r.ThreatVerdict = "MALICIOUS";
                        r.ThreatName = "EICAR-Test-File (Standard AV Signature)";
                        r.RecommendedAction = "Quarantine Immediately";
                        r.CloudIntelligence = "Xylon Signature DB: Standard EICAR Match";
                        log.AppendLine("[CRITICAL] Standard EICAR Anti-Virus Test Signature detected!");
                        log.AppendLine("Verdict: MALICIOUS (" + r.ThreatName + ") [Score: 100/100]");
                        r.DetailedLog = log.ToString();
                        return r;
                    }
                }

                // 3. Authenticode Digital Signature Verification (PE executables)
                if (isPe)
                {
                    try
                    {
                        var signInfo = SignInfo.AnalyzeFile(filePath, X509RevocationMode.NoCheck);
                        if (signInfo != null && signInfo.Result == SignResult.FileSignedAndVerified)
                        {
                            isSignedTrusted = true;
                            log.AppendLine("Digital Signature: VERIFIED (" + signInfo.Publisher + ")");
                        }
                        else
                        {
                            log.AppendLine("Digital Signature: Unsigned or Unverified");
                        }
                    }
                    catch
                    {
                        log.AppendLine("Digital Signature: Check unavailable");
                    }
                }

                // 4. Multi-Cluster Behavioral Heuristics (PE binaries, scripts, and .bin payloads)
                if ((isPe || isScriptOrBin) && inspectBuffer != null && inspectBytesRead > 0)
                {
                    string asciiContent = Encoding.ASCII.GetString(inspectBuffer, 0, inspectBytesRead);
                    string utf16Content = isPe ? Encoding.Unicode.GetString(inspectBuffer, 0, inspectBytesRead - (inspectBytesRead % 2)) : "";

                    // A) Process Injection API Cluster
                    int injHits = CountDistinctMatches(asciiContent, utf16Content, InjectionApis, log, "Injection API");
                    if (injHits >= 3)
                    {
                        score += 65;
                        detectedTypes.Add("Trojan:Win32/ProcessInjector.Gen");
                    }
                    else if (injHits == 2 && !isSignedTrusted)
                    {
                        score += 20;
                    }

                    // B) Browser Credential Stealer Cluster
                    int browserHits = CountDistinctMatches(asciiContent, utf16Content, BrowserStealerIndicators, log, "Browser Stealer");
                    bool hasExfilHook = ContainsAny(asciiContent, utf16Content, "GetAsyncKeyState", "SetWindowsHookEx", "attacker", "exfil", "passwords");
                    if (browserHits >= 3 || (browserHits >= 2 && hasExfilHook))
                    {
                        score += 65;
                        detectedTypes.Add("PWS:Win32/BrowserStealer.Gen");
                    }

                    // C) Cryptocurrency Wallet Stealer Cluster
                    int walletHits = CountDistinctMatches(asciiContent, utf16Content, WalletStealerIndicators, log, "Wallet Target");
                    if (walletHits >= 2)
                    {
                        score += 70;
                        detectedTypes.Add("TrojanSpy:Win32/WalletStealer.Gen");
                    }

                    // D) Ransomware Indicators
                    int ransomHits = CountDistinctMatches(asciiContent, utf16Content, RansomwareIndicators, log, "Ransomware Indicator");
                    if (ransomHits >= 1)
                    {
                        score += 75;
                        detectedTypes.Add("Ransom:Win32/FileCryptor.Gen");
                    }

                    // E) Game Hack / Memory Cheat Cluster
                    int cheatHits = CountDistinctMatches(asciiContent, utf16Content, GameHackIndicators, log, "Memory Hack/Cheat");
                    if (cheatHits >= 3)
                    {
                        score += 65;
                        detectedTypes.Add("HackTool:Win32/GameHack.Gen");
                    }

                    // F) Malicious Script / Dropper Patterns
                    bool hasHiddenPs = ContainsIgnoreCase(asciiContent, "-WindowStyle Hidden") && ContainsIgnoreCase(asciiContent, "-EncodedCommand");
                    bool hasDownloadExec = (ContainsIgnoreCase(asciiContent, "DownloadString") || ContainsIgnoreCase(asciiContent, "Invoke-WebRequest")) &&
                                           (ContainsIgnoreCase(asciiContent, "-exec bypass") || ContainsIgnoreCase(asciiContent, "cmd.exe /c"));
                    bool hasDarkC2 = ContainsIgnoreCase(asciiContent, ".onion/") || ContainsIgnoreCase(asciiContent, ":4444/") || ContainsIgnoreCase(asciiContent, "shellcode");
                    if (hasHiddenPs || hasDownloadExec || hasDarkC2)
                    {
                        score += 35;
                        log.AppendLine("  ⚠️ Suspicious Dropper / C2 Execution Pattern flagged");
                        if (detectedTypes.Count == 0)
                            detectedTypes.Add("TrojanDownloader:Win32/ScriptDropper.Gen");
                    }

                    // G) Fast PE Section Packer Inspection (non-intrusive, via MappedImage)
                    if (isPe && !isSignedTrusted)
                    {
                        try
                        {
                            CheckPePackerSections(filePath, ref score, log, detectedTypes);
                        }
                        catch { }
                    }
                }
                else if (!isPe && !isScriptOrBin)
                {
                    log.AppendLine("Non-executable file (" + (string.IsNullOrEmpty(ext) ? "no ext" : ext) + ") — EICAR & hash check applied.");
                }

                // Apply Authenticode Trust Discount (validly signed binaries require strong evidence to flag)
                if (isSignedTrusted && score > 0 && score < 85)
                {
                    score = Math.Max(0, score - 45);
                    log.AppendLine("Authenticode Trust Discount applied (-45).");
                }

                // 5. Local Threat DB + Cloud Threat Intelligence Check
                if (!string.IsNullOrEmpty(r.SHA256))
                {
                    // Always check local DB / cache instantaneously
                    var localCloud = CloudThreatIntelligence.CheckLocalCacheDetailed(r.SHA256);
                    if (localCloud != null)
                    {
                        ApplyCloudResult(localCloud, ref score, detectedTypes, r, log);
                    }
                    else if (enableCloudCheck)
                    {
                        // During batch drive scans, only query network APIs for unsigned PE/scripts or suspicious files
                        // so normal docs/system files never stall the scan!
                        bool shouldQueryRemote = !isBatchDriveScan || (!isSignedTrusted && (isPe || isScriptOrBin || score > 0));
                        if (shouldQueryRemote)
                        {
                            var cloudRes = CloudThreatIntelligence.QueryCloudDetailedAsync(r.SHA256, r.MD5, cloudProvider, vtApiKey)
                                .GetAwaiter().GetResult();
                            ApplyCloudResult(cloudRes, ref score, detectedTypes, r, log);
                        }
                        else
                        {
                            r.CloudIntelligence = isSignedTrusted ? "Skipped (Trusted Signature)" : "Skipped (Clean Local Document)";
                        }
                    }
                }

                r.ThreatScore = Math.Min(100, Math.Max(0, score));
                string primaryThreat = detectedTypes.Count > 0 ? detectedTypes[0] : "";

                if (r.ThreatScore >= 60)
                {
                    r.ThreatVerdict = "MALICIOUS";
                    r.ThreatName = string.IsNullOrEmpty(primaryThreat) ? "Trojan:Win32/MalwarePayload.Gen" : primaryThreat;
                    r.RecommendedAction = "Quarantine Immediately";
                }
                else if (r.ThreatScore >= 35)
                {
                    r.ThreatVerdict = "SUSPICIOUS";
                    r.ThreatName = string.IsNullOrEmpty(primaryThreat) ? "Suspicious:Win32/AnomalousHeuristics" : primaryThreat;
                    r.RecommendedAction = "Inspect / Sandbox";
                }
                else
                {
                    r.ThreatVerdict = "CLEAN";
                    r.ThreatName = isSignedTrusted ? "Clean.SignedSoftware" : "Clean.NoThreatDetected";
                    r.RecommendedAction = "No Action Needed";
                }

                log.AppendLine("Verdict: " + r.ThreatVerdict + " (" + r.ThreatName + ") [Score: " + r.ThreatScore + "/100]");
                r.DetailedLog = log.ToString();
                return r;
            }
            catch (UnauthorizedAccessException)
            {
                r.ThreatVerdict = "LOCKED";
                r.ThreatName = "Access.Denied";
                r.RecommendedAction = "Skip (In Use / Protected)";
                r.CloudIntelligence = "N/A";
                r.DetailedLog = log.ToString() + "File is protected or locked by Windows.";
                return r;
            }
            catch (IOException ioEx)
            {
                r.ThreatVerdict = "LOCKED";
                r.ThreatName = "File.InUse";
                r.RecommendedAction = "Skip (In Use)";
                r.CloudIntelligence = "N/A";
                r.DetailedLog = log.ToString() + "I/O locked: " + ioEx.Message;
                return r;
            }
            catch (Exception ex)
            {
                r.ThreatVerdict = "ERROR";
                r.ThreatName = "Scan.Error";
                r.RecommendedAction = "Retry";
                r.DetailedLog = log.ToString() + "Scan error: " + ex.Message;
                return r;
            }
        }

        private static void ApplyCloudResult(CloudLookupResult cloudRes, ref int score, List<string> detectedTypes, ScanItemResult r, StringBuilder log)
        {
            if (cloudRes == null) return;
            r.CloudIntelligence = cloudRes.DisplayText;
            log.AppendLine("Cloud Intel: " + cloudRes.DisplayText);

            if (cloudRes.IsKnownMalware)
            {
                score = Math.Max(score + 75, 90);
                if (!string.IsNullOrEmpty(cloudRes.MalwareFamily))
                    detectedTypes.Insert(0, cloudRes.MalwareFamily);
                log.AppendLine("  🚨 Confirmed malicious in Threat Intelligence Database!");
            }
            else if (cloudRes.IsKnownClean)
            {
                score = Math.Max(0, score - 60);
                log.AppendLine("  ✅ Verified clean in NSRL / Global DB (-60 score).");
            }
        }

        private static unsafe void CheckPePackerSections(string filePath, ref int score, StringBuilder log, List<string> detectedTypes)
        {
            using (var mapped = new MappedImage(filePath))
            {
                for (int i = 0; i < mapped.NumberOfSections; i++)
                {
                    var sec = &mapped.Sections[i];
                    string secName = mapped.GetSectionName(sec) ?? "";
                    if (secName.IndexOf("UPX", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        secName.IndexOf(".vmp", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        secName.IndexOf(".themida", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        score += 20;
                        log.AppendLine("  ⚠️ Packed PE Section detected: " + secName);
                        if (detectedTypes.Count == 0)
                            detectedTypes.Add("Packer:Win32/" + secName.Trim('.').ToUpperInvariant());
                        break;
                    }
                }
            }
        }

        private static int CountDistinctMatches(string ascii, string utf16, string[] patterns, StringBuilder log, string label)
        {
            int hits = 0;
            foreach (var p in patterns)
            {
                bool matched = ascii.IndexOf(p, StringComparison.OrdinalIgnoreCase) >= 0 ||
                               (!string.IsNullOrEmpty(utf16) && utf16.IndexOf(p, StringComparison.OrdinalIgnoreCase) >= 0);
                if (matched)
                {
                    hits++;
                    log.AppendLine(string.Format("  ⚠️ {0} matched: {1}", label, p));
                }
            }
            return hits;
        }

        private static bool ContainsAny(string ascii, string utf16, params string[] patterns)
        {
            foreach (var p in patterns)
            {
                if (ascii.IndexOf(p, StringComparison.OrdinalIgnoreCase) >= 0 ||
                    (!string.IsNullOrEmpty(utf16) && utf16.IndexOf(p, StringComparison.OrdinalIgnoreCase) >= 0))
                    return true;
            }
            return false;
        }

        private static bool ContainsIgnoreCase(string text, string pattern)
        {
            return text.IndexOf(pattern, StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static byte[] ReadBoundedPrefix(string filePath, int maxBytes, out int bytesRead)
        {
            bytesRead = 0;
            using (var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 65536))
            {
                int toRead = (int)Math.Min(fs.Length, maxBytes);
                byte[] buffer = new byte[toRead];
                int offset = 0;
                while (offset < toRead)
                {
                    int read = fs.Read(buffer, offset, toRead - offset);
                    if (read <= 0) break;
                    offset += read;
                }
                bytesRead = offset;
                return buffer;
            }
        }

        private static void ComputeHashesStreaming(string filePath, out string md5Hex, out string sha256Hex)
        {
            md5Hex = "";
            sha256Hex = "";
            try
            {
                using (var md5 = MD5.Create())
                using (var sha256 = SHA256.Create())
                using (var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 65536))
                {
                    byte[] buffer = new byte[65536];
                    int read;
                    while ((read = fs.Read(buffer, 0, buffer.Length)) > 0)
                    {
                        md5.TransformBlock(buffer, 0, read, null, 0);
                        sha256.TransformBlock(buffer, 0, read, null, 0);
                    }
                    md5.TransformFinalBlock(new byte[0], 0, 0);
                    sha256.TransformFinalBlock(new byte[0], 0, 0);

                    md5Hex = BitConverter.ToString(md5.Hash).Replace("-", "").ToLowerInvariant();
                    sha256Hex = BitConverter.ToString(sha256.Hash).Replace("-", "").ToLowerInvariant();
                }
            }
            catch { }
        }
    }
}
