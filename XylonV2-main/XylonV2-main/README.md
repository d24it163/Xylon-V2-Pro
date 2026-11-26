# Xylon V2 Pro — Unified Endpoint Security & Live System Telemetry Suite

**Repository:** [https://github.com/d24it163/Xylon-V2-Pro](https://github.com/d24it163/Xylon-V2-Pro)  
**Authors:** Tirth (`D24IT163`) & Jay (`D24IT165`)  
**Institution:** Smt. Kundanben Dinsha Patel Department of Information Technology (KDPIT), Chandubhai S. Patel Institute of Technology (CSPIT), CHARUSAT — Minor Project (`IT452`)

---

## Overview

**Xylon V2 Pro** is a non-intrusive, standard user-mode (`AsInvoker`) Windows desktop endpoint security and live telemetry suite built in C# (`.NET Framework 4.6`, Windows Forms) over the core `XylonV2` engine, `Xylon.PH` (Process Hacker Native wrapper), `dnlib`, and `libyara.NET`.

## Key Modules (12 Tabs)
1. **Home Dashboard:** Real-time telemetry KPIs (shield status, detected threats, monitored processes, memory, sockets, quarantine count) and security log feed.
2. **Threat & Drive Scan:** Async BFS multi-drive/folder/file scanner with `SessionId` cancellation, Pause/Resume/Stop, NTFS junction skip, selectable drive checkboxes (USB manual scan via Tab 1), and streaming SHA-256/MD5 hashing up to `2 GB` (`512 MB` batch).
3. **Web & URL Shield:** Domain typosquatting, risky TLD & IP inspection, live clipboard monitor, and optional URLhaus reputation lookups.
4. **Live Network & Alerts:** Active TCP connection inspector (`iphlpapi` / `IPGlobalProperties`) and high-risk port anomaly alerting.
5. **Smart Email Filter:** RFC 5322 header unfolding, quoted-printable decoding (`=\r\n` / `=3D`), DKIM/SPF/DMARC verification, spoofing/Reply-To checks, and local embedded link analysis.
6. **Real-Time Shields:** Whole-PC background filesystem watcher (`Created`, `Modified`, `Renamed` / browser downloads, `Deleted`), isolated Demo Sandbox (`%TEMP%\XylonV2_LiveTest`), `.eml` sniffer, and dynamic sidebar shield state sync.
7. **Dynamic Process Explorer:** Non-blocking async process snapshot with image path resolution and confirmed termination guard.
8. **PE Header Detective:** 32-bit/64-bit PE section entropy & packer anomaly inspector, imported DLL APIs, and exports (`MappedImage`).
9. **Live Memory Scanner:** Committed `ReadWrite` / `ExecuteReadWrite` virtual memory pattern search.
10. **Startup & Persistence:** `HKCU` / `HKLM` Run key viewer with confirmation-guarded removal.
11. **Windows Services Inspector:** Background async service status viewer.
12. **Quarantine Vault:** Reversible GUID-backed `.qdata` / `.qinfo` file isolation store in `%LOCALAPPDATA%\XylonV2_Quarantine`.

## Repository Layout
* `XylonV2-main/XylonV2-main/XylonV2/` — Core VB.NET antivirus, PE/YARA, Authenticode, and startup toast (`Notify`) library
* `XylonV2-main/XylonV2-main/XylonV2App/` — Unified 12-tab C# WinForms desktop application & security services
* `XylonV2-main/XylonV2-main/packages/` — Offline binary dependencies (`Xylon.PH.dll`, `dnlib`, `TaskScheduler`, `libyara.NET`)
* `Xylon.PH-main/` — Process Hacker native managed wrapper reference source
* `SafeTestSuite/` — 15-file 100% harmless test samples covering AV, Web URL, Email, PE Headers, Memory/Socket Demo, and Real-Time Shield
* `Xylon_V2_Pro_Minor_Project_Report_IT452.docx` — Complete 37-page CHARUSAT B.Tech Minor Project report

## Build & Run (Windows, .NET Framework 4.6)
1. Build `XylonV2.vbproj` first (updates `XylonV2\bin\Debug\XylonV2.dll`):
   ```powershell
   msbuild XylonV2-main\XylonV2-main\XylonV2\XylonV2.vbproj /t:Rebuild /p:Configuration=Debug
   ```
2. Build `XylonV2App.csproj`:
   ```powershell
   msbuild XylonV2-main\XylonV2-main\XylonV2App\XylonV2App.csproj /t:Rebuild /p:Configuration=Debug
   ```
3. Run `XylonV2-main\XylonV2-main\XylonV2App\bin\Debug\XylonV2App.exe` and follow `SafeTestSuite\HOW_TO_TEST.txt`.
