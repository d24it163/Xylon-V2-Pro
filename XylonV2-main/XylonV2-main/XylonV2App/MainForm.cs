using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;
using XylonV2.CARO;
using XylonV2.Core;
using XylonV2.Engine;
using XylonV2.Engine.PE;
using XylonV2.StringExtract.Library;
using ProcessHacker.Native;
using ProcessHacker.Native.Api;
using ProcessHacker.Native.Image;
using ProcessHacker.Native.Objects;
using ProcessHacker.Native.Security;
using XylonV2App.Controls;
using XylonV2App.Services;

namespace XylonV2App
{
    public class ScanItemResult
    {
        public string FilePath { get; set; }
        public string FileName { get; set; }
        public long FileSize { get; set; }
        public string MD5 { get; set; }
        public string SHA256 { get; set; }
        public string ThreatVerdict { get; set; }
        public string ThreatName { get; set; }
        public int ThreatScore { get; set; }
        public string RecommendedAction { get; set; }
        public string CloudIntelligence { get; set; }
        public string DetailedLog { get; set; }
        public List<string> Pinvokes { get; set; }
        public List<string> Strings { get; set; }

        public ScanItemResult()
        {
            Pinvokes = new List<string>();
            Strings = new List<string>();
            CloudIntelligence = "Not queried";
        }
    }

    public class MainForm : Form
    {
        // --- SHELL & NAVIGATION LAYOUT ---
        private Panel pnlTopBar;
        private Button btnToggleSidebar;
        private Button btnHome;
        private Button btnBack;
        private Label lblBreadcrumb;
        private Label lblTopShieldBadge;
        private Label lblTopSysInfo;
        private Button btnTopQuickScan;

        private Panel pnlContentArea;
        private Panel pnlSidebar;
        private Panel pnlMainWrapper;
        private Panel pnlLogo;
        private Panel pnlNav;
        private TabControl rootTabs;
        private AlertToastBanner toastBanner;
        private PulsingShieldBox pulsingShield;
        private Label lblLogoTitle;
        private Label lblLogoSub;
        private Label lblLogoGuard;

        private const int SIDEBAR_EXPANDED_WIDTH = 220;
        private const int SIDEBAR_COLLAPSED_WIDTH = 56;
        private bool isSidebarExpanded = true;
        private int targetSidebarWidth = SIDEBAR_EXPANDED_WIDTH;
        private Timer tmrSidebarAnim;
        private Stack<int> navHistory = new Stack<int>();

        private readonly string[] navFullTitles = new string[]
        {
            "◉  Dashboard",
            "⚡  Threat & Drive Scan",
            "◈  Web & URL Shield",
            "⇄  Live Network & Alerts",
            "✉  Smart Email Filter",
            "✦  Real-Time Shields",
            "▤  Dynamic Process Explorer",
            "⌕  PE Header Detective",
            "❖  Live Memory Scanner",
            "▲  Startup & Persistence",
            "⚙  Windows Services",
            "▣  Quarantine Vault"
        };

        private readonly string[] navIcons = new string[]
        {
            "◉", "⚡", "◈", "⇄", "✉", "✦", "▤", "⌕", "❖", "▲", "⚙", "▣"
        };

        private List<Button> navButtons = new List<Button>();

        // --- DYNAMIC SYSTEM HEALTH & SHIELD STATE ---
        private int activeThreatCount = 0;
        private bool isRealtimeShieldArmed = true;
        private bool isScanningActive = false;

        // --- DASHBOARD CONTROLS ---
        private Label lblDashCpu;
        private Label lblDashMem;
        private Label lblDashThreats;
        private Label lblDashRealtime;
        private Label lblDashNet;
        private Label lblDashQuar;
        private ListBox lbLiveEvents;

        // --- SCANNER & FULL DRIVE CONTROLS ---
        private TextBox txtTarget;
        private Button btnBrowseFile;
        private Button btnBrowseFolder;
        private Button btnQuickScan;
        private Button btnFullDriveScan;
        private Button btnStartScan;
        private Button btnPauseScan;
        private Button btnStopScan;
        private Button btnRescan;
        private CheckBox chkSubfolders;
        private CheckBox chkShowCleanFiles;
        private CheckBox chkAutoCloudCheck;
        private ComboBox cbCloudProvider;
        private TextBox txtVtApiKey;
        private ModernProgressBar progBar;
        private Label lblScanProgress;
        private Label lblScanSpeed;
        private Label lblScanStateBadge;
        private ScanRadarControl scanRadar;
        private FlowLayoutPanel flpDrives;
        private List<CheckBox> driveCheckBoxes = new List<CheckBox>();
        private Button btnRefreshDrives;
        private ListView lvResults;
        private Button btnQuarantineSelected;
        private Button btnDeleteSelected;
        private Button btnKeepSelected;
        private Button btnOpenQuarantineFolder;
        private RichTextBox txtScanDetails;
        private DriveScannerService driveScanner;
        private Stopwatch scanStopwatch = new Stopwatch();
        private Timer tmrScanElapsed;
        private long uiScanSessionId = 0;
        private List<string> lastScannedRoots = new List<string>();
        private string activeScanMode = "Custom";
        private FileSystemWatcher rtDesktopWatcher;

        // --- WEB & URL SHIELD CONTROLS ---
        private TextBox txtUrlTarget;
        private Button btnScanUrl;
        private Button btnPasteScanUrl;
        private Button btnTestPhishUrl;
        private Button btnTestMalwareUrl;
        private Button btnTestCleanUrl;
        private CheckBox chkAutoUrlClipboard;
        private Label lblUrlVerdictBadge;
        private Label lblUrlRiskScore;
        private ModernProgressBar pbUrlRisk;
        private ListView lvUrlFlags;
        private RichTextBox txtUrlDetails;
        private Timer tmrClipboardWatcher;
        private string lastClipboardText = "";

        // --- LIVE NETWORK MONITOR & INTRUSION ALERTS ---
        private ListView lvActiveConnections;
        private Button btnRefreshNet;
        private Button btnKillConnProcess;
        private Label lblNetStats;
        private CheckBox chkAutoNetAlerts;
        private HashSet<string> previousNetKeys = new HashSet<string>();

        // --- SMART EMAIL & SPAM FILTER ---
        private TextBox txtEmailPath;
        private Button btnBrowseEmail;
        private Button btnScanEmail;
        private Button btnSamplePhishEmail;
        private Button btnSampleRansomEmail;
        private Button btnSampleCleanEmail;
        private Button btnDefangUrls;
        private Button btnClearEmail;
        private RichTextBox txtEmailContent;
        private Label lblEmailVerdictBadge;
        private Label lblEmailRiskScore;
        private ListView lvEmailIndicators;
        private RichTextBox txtEmailReport;
        private Timer tmrEmailDebounce;

        // --- REAL-TIME WATCHER CONTROLS ---
        private CheckBox chkEnableRealtime;
        private CheckBox chkEnableUsbShield;
        private CheckBox chkEnableEmailScan;
        private CheckBox chkShowThreatsOnly;
        private ListView lvRealtimeDetections;
        private Button btnClearRealtimeLogs;
        private Button btnQuarantineAllRealtime;
        private Button btnResetShieldStatus;
        private FileSystemWatcher rtFileWatcher;
        private readonly List<FileSystemWatcher> wholePcWatchers = new List<FileSystemWatcher>();
        private readonly List<RealtimeLogTag> realtimeHistory = new List<RealtimeLogTag>();
        private readonly string rtDemoFolder = Path.Combine(Path.GetTempPath(), "XylonV2_LiveTest");

        private sealed class RealtimeLogTag
        {
            public string Timestamp { get; set; }
            public string Channel { get; set; }
            public string Classification { get; set; }
            public string Path { get; set; }
            public bool IsThreat { get; set; }
            public bool IsResolved { get; set; }
            public bool IsNetworkAlert { get; set; }
        }

        private sealed class ProcRowDto
        {
            public int Pid { get; set; }
            public string Name { get; set; }
            public long MemKb { get; set; }
            public int Threads { get; set; }
            public int Handles { get; set; }
            public int SessionId { get; set; }
            public string FullPath { get; set; }
        }

        // --- LIVE DYNAMIC PROCESS EXPLORER (Xylon.PH) ---
        private ListView lvLiveProcesses;
        private TextBox txtProcessSearch;
        private Label lblProcessStats;
        private Timer tmrProcessMonitor;
        private CheckBox chkAutoRefresh;
        private Button btnKillProcess;
        private Button btnInspectProcessPE;
        private Button btnScanProcessMemory;
        private volatile bool isRefreshingProcs = false;
        private volatile bool isRefreshingNet = false;
        private volatile bool isRefreshingServices = false;
        private int lastMemDropdownCount = -1;
        private List<ProcRowDto> currentProcRows = new List<ProcRowDto>();

        // --- PE / BINARY INSPECTOR ---
        private TextBox txtPeTarget;
        private Button btnBrowsePe;
        private Button btnAnalyzePe;
        private TextBox txtPeSummary;
        private ListView lvPeSections;
        private ListView lvPeImports;
        private ListView lvPeExports;

        // --- LIVE MEMORY SCANNER ---
        private ComboBox cbMemProcesses;
        private TextBox txtMemPattern;
        private Button btnMemScan;
        private ListView lvMemResults;
        private Label lblMemStatus;

        // --- STARTUP & SYSTEM PERSISTENCE ---
        private ListView lvStartupItems;
        private Button btnRefreshStartup;
        private Button btnDisableStartup;

        // --- WINDOWS SERVICES INSPECTOR ---
        private ListView lvLiveServices;
        private Label lblServicesCount;
        private Button btnRefreshServices;

        // --- QUARANTINE MANAGER ---
        private ListView lvQuarantine;
        private Button btnRestoreQuarantine;
        private Button btnPurgeQuarantine;

        private readonly string quarantineFolder;
        private List<ScanItemResult> scanResultsList = new List<ScanItemResult>();
        private Dictionary<int, ProcessHacker.Native.SystemProcess> currentProcs = new Dictionary<int, ProcessHacker.Native.SystemProcess>();

        public MainForm()
        {
            this.DoubleBuffered = true;
            ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072 | SecurityProtocolType.Tls;
            quarantineFolder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "XylonV2_Quarantine");
            if (!Directory.Exists(quarantineFolder))
                Directory.CreateDirectory(quarantineFolder);

            driveScanner = new DriveScannerService();
            driveScanner.ProgressUpdated += (s, e) =>
            {
                if (IsDisposed) return;
                if (InvokeRequired)
                {
                    BeginInvoke(new Action(() => UpdateDriveScanUI(e)));
                    return;
                }
                UpdateDriveScanUI(e);
            };
            driveScanner.ScanCompleted += (s, e) =>
            {
                if (IsDisposed) return;
                if (InvokeRequired)
                {
                    BeginInvoke(new Action(() => OnDriveScanFinished(e)));
                    return;
                }
                OnDriveScanFinished(e);
            };

            // Modern Dark Aesthetic Palette
            this.BackColor = Color.FromArgb(15, 17, 26);
            this.ForeColor = Color.Gainsboro;
            this.Font = new Font("Segoe UI", 9f);

            InitializeUnifiedUI();
            InitializeSidebarAnimation();
            InitializeNetworkAlertListener();

            // Scan Elapsed Timer
            tmrScanElapsed = new Timer { Interval = 500 };
            tmrScanElapsed.Tick += (s, e) =>
            {
                if (isScanningActive && lblScanSpeed != null && driveScanner != null)
                {
                    double elapsedSec = Math.Max(0.1, scanStopwatch.Elapsed.TotalSeconds);
                    int filesTotal = driveScanner.TotalFilesScanned;
                    int threats = driveScanner.TotalThreatsFound;
                    double speed = filesTotal / elapsedSec;
                    long memMb = GC.GetTotalMemory(false) / (1024 * 1024);
                    lblScanSpeed.Text = string.Format("◷ {0:mm\\:ss} | ⚡ {1:0.0} files/sec | ▸ {2} scanned | ⚑ {3} threats | ◆ {4} MB",
                        scanStopwatch.Elapsed, speed, filesTotal, threats, memMb);
                    if (scanRadar != null) scanRadar.SetMetrics(filesTotal, threats);
                }
            };

            // Dynamic 3s Timer for Non-Blocking System Monitoring
            tmrProcessMonitor = new Timer { Interval = 3000 };
            tmrProcessMonitor.Tick += (s, e) =>
            {
                if (chkAutoRefresh != null && chkAutoRefresh.Checked) RefreshProcessesDynamically();
                UpdateDashboardCounters();
                if (chkAutoNetAlerts != null && chkAutoNetAlerts.Checked) RefreshNetworkConnections();
                UpdateSystemHealthStatus();
            };

            this.Shown += (s, e) =>
            {
                UpdateSystemHealthStatus();
                // Initialize engines, quarantine view, watchers, and telemetry asynchronously after window renders
                Task.Run(() =>
                {
                    InitializeXylonModules();
                    if (!IsDisposed && IsHandleCreated)
                    {
                        try
                        {
                            BeginInvoke(new Action(() =>
                            {
                                RefreshQuarantineList();
                                StartRealTimeProtection();
                                RefreshProcessesDynamically();
                                RefreshServicesList();
                                RefreshNetworkConnections();
                                RefreshStartupItems();
                                UpdateDashboardCounters();
                                UpdateSystemHealthStatus();
                                if (tmrProcessMonitor != null) tmrProcessMonitor.Start();
                            }));
                        }
                        catch { }
                    }
                });
            };
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            base.OnFormClosing(e);
            try { if (tmrProcessMonitor != null) tmrProcessMonitor.Stop(); } catch { }
            try { if (tmrScanElapsed != null) tmrScanElapsed.Stop(); } catch { }
            try { if (driveScanner != null && driveScanner.IsRunning) driveScanner.Stop(); } catch { }
            StopRealTimeWatchers();
        }

        private void InitializeXylonModules()
        {
            try { XylonV2.Modules.Initialization(); } catch { }
        }

        private void InitializeNetworkAlertListener()
        {
            NetworkAlertService.ThreatAlertDetected += (s, e) =>
            {
                if (InvokeRequired)
                {
                    BeginInvoke(new Action(() => HandleNetworkAlert(e)));
                    return;
                }
                HandleNetworkAlert(e);
            };
        }

        private void HandleNetworkAlert(NetworkThreatAlertEventArgs e)
        {
            if (e == null || e.Connection == null) return;
            string endpoint = string.Format("{0}:{1} ({2})", e.Connection.RemoteAddress, e.Connection.RemotePort, e.Connection.Protocol);
            AddRealtimeLogEntry("Network C2 Shield", e.AlertTitle + " — " + e.AlertDescription, endpoint, true, true);
            UpdateSystemHealthStatus();
            if (toastBanner != null)
            {
                toastBanner.ShowAlert(e.AlertTitle, e.AlertDescription, "Inspect Socket", () =>
                {
                    SelectNavTab(3, true);
                });
            }
            LogLiveEvent(string.Format("⚑ INTRUSION ALERT: {0} ({1}:{2})", e.AlertTitle, e.Connection.RemoteAddress, e.Connection.RemotePort), Color.FromArgb(255, 82, 82));
            try { System.Media.SystemSounds.Exclamation.Play(); } catch { }
        }

        public void UpdateSystemHealthStatus()
        {
            if (InvokeRequired) { BeginInvoke(new Action(UpdateSystemHealthStatus)); return; }

            // Reconcile Tab 1 threats with disk state (if user deleted file externally or quarantined it, clear flag)
            int scanThreats = 0;
            foreach (var x in scanResultsList)
            {
                bool isFlagged = (x.ThreatVerdict == "MALICIOUS" || x.ThreatScore >= 60) &&
                                 x.ThreatVerdict != "QUARANTINED" &&
                                 x.ThreatVerdict != "DELETED" &&
                                 x.ThreatVerdict != "WHITELISTED" &&
                                 x.ThreatVerdict != "MISSING";
                if (isFlagged && !string.IsNullOrEmpty(x.FilePath) && !File.Exists(x.FilePath))
                {
                    x.ThreatVerdict = "MISSING";
                    isFlagged = false;
                }
                if (isFlagged) scanThreats++;
            }

            // Reconcile Tab 5 threats with disk state (ignore normal File Created/Renamed/Changed activity logs!)
            int rtThreats = 0;
            foreach (var entry in realtimeHistory)
            {
                if (entry.IsThreat && !entry.IsResolved)
                {
                    if (!entry.IsNetworkAlert && !string.IsNullOrEmpty(entry.Path) && !File.Exists(entry.Path))
                    {
                        entry.IsResolved = true;
                    }
                    else
                    {
                        rtThreats++;
                    }
                }
            }

            activeThreatCount = scanThreats + rtThreats;

            // 1. Scanning State
            if (isScanningActive)
            {
                if (pulsingShield != null) pulsingShield.State = ShieldStatusState.Scanning;
                if (lblTopShieldBadge != null)
                {
                    lblTopShieldBadge.Text = "● SCANNING IN PROGRESS...";
                    lblTopShieldBadge.ForeColor = Color.FromArgb(0, 229, 255);
                }
                if (lblLogoGuard != null)
                {
                    lblLogoGuard.Text = "● Deep Drive Sweep Active";
                    lblLogoGuard.ForeColor = Color.FromArgb(0, 229, 255);
                }
            }
            // 2. Active Threat Alert State
            else if (activeThreatCount > 0)
            {
                if (pulsingShield != null) pulsingShield.State = ShieldStatusState.ThreatAlert;
                if (lblTopShieldBadge != null)
                {
                    lblTopShieldBadge.Text = "⚑ " + activeThreatCount + " THREATS DETECTED!";
                    lblTopShieldBadge.ForeColor = Color.FromArgb(255, 82, 82);
                }
                if (lblLogoGuard != null)
                {
                    lblLogoGuard.Text = "⚠ Action Required (" + activeThreatCount + ")";
                    lblLogoGuard.ForeColor = Color.FromArgb(255, 82, 82);
                }
            }
            // 3. Warning (Shields Off) State
            else if (!isRealtimeShieldArmed)
            {
                if (pulsingShield != null) pulsingShield.State = ShieldStatusState.Warning;
                if (lblTopShieldBadge != null)
                {
                    lblTopShieldBadge.Text = "⚠ SHIELDS DISABLED";
                    lblTopShieldBadge.ForeColor = Color.FromArgb(255, 179, 0);
                }
                if (lblLogoGuard != null)
                {
                    lblLogoGuard.Text = "● Protection Suspended";
                    lblLogoGuard.ForeColor = Color.FromArgb(255, 179, 0);
                }
            }
            // 4. Clean & Armed State
            else
            {
                if (pulsingShield != null) pulsingShield.State = ShieldStatusState.Protected;
                if (lblTopShieldBadge != null)
                {
                    lblTopShieldBadge.Text = "● SHIELDS: ARMED (SECURE)";
                    lblTopShieldBadge.ForeColor = Color.FromArgb(0, 230, 118);
                }
                if (lblLogoGuard != null)
                {
                    lblLogoGuard.Text = "● Whole-PC Guard Armed";
                    lblLogoGuard.ForeColor = Color.FromArgb(0, 230, 118);
                }
            }

            // Dashboard card updates
            if (lblDashThreats != null)
            {
                lblDashThreats.Text = activeThreatCount + " DETECTED";
                lblDashThreats.ForeColor = (activeThreatCount > 0) ? Color.FromArgb(255, 82, 82) : Color.FromArgb(0, 230, 118);
            }

            if (lblDashRealtime != null)
            {
                lblDashRealtime.Text = isRealtimeShieldArmed ? "ARMED" : "DISABLED";
                lblDashRealtime.ForeColor = isRealtimeShieldArmed ? Color.FromArgb(0, 230, 118) : Color.FromArgb(255, 179, 0);
            }
        }

        private void InitializeSidebarAnimation()
        {
            tmrSidebarAnim = new Timer { Interval = 12 };
            tmrSidebarAnim.Tick += (s, e) =>
            {
                int step = 24;
                if (pnlSidebar.Width < targetSidebarWidth)
                {
                    pnlSidebar.Width = Math.Min(targetSidebarWidth, pnlSidebar.Width + step);
                    if (pnlSidebar.Width >= targetSidebarWidth) tmrSidebarAnim.Stop();
                }
                else if (pnlSidebar.Width > targetSidebarWidth)
                {
                    pnlSidebar.Width = Math.Max(targetSidebarWidth, pnlSidebar.Width - step);
                    if (pnlSidebar.Width <= targetSidebarWidth) tmrSidebarAnim.Stop();
                }
                else
                {
                    tmrSidebarAnim.Stop();
                }
                UpdateSidebarDisplayMode();
            };
        }

        private void ToggleSidebar()
        {
            isSidebarExpanded = !isSidebarExpanded;
            targetSidebarWidth = isSidebarExpanded ? SIDEBAR_EXPANDED_WIDTH : SIDEBAR_COLLAPSED_WIDTH;
            tmrSidebarAnim.Start();
        }

        private void UpdateSidebarDisplayMode()
        {
            bool isCompact = pnlSidebar.Width < 120;
            int btnW = Math.Max(40, pnlSidebar.Width - 12);
            if (isCompact)
            {
                pulsingShield.Location = new Point((pnlSidebar.Width - 44) / 2, 8);
                pulsingShield.Size = new Size(44, 44);
                lblLogoTitle.Visible = false;
                lblLogoSub.Visible = false;
                lblLogoGuard.Visible = false;
                pnlLogo.Height = 60;

                for (int i = 0; i < navButtons.Count; i++)
                {
                    navButtons[i].Width = btnW;
                    navButtons[i].Text = navIcons[i];
                    navButtons[i].TextAlign = ContentAlignment.MiddleCenter;
                    navButtons[i].Padding = new Padding(0);
                }
            }
            else
            {
                pulsingShield.Location = new Point((pnlSidebar.Width - 70) / 2, 6);
                pulsingShield.Size = new Size(70, 60);
                lblLogoTitle.Visible = true;
                lblLogoSub.Visible = true;
                lblLogoGuard.Visible = true;
                pnlLogo.Height = 110;

                for (int i = 0; i < navButtons.Count; i++)
                {
                    navButtons[i].Width = btnW;
                    navButtons[i].Text = "  " + navFullTitles[i];
                    navButtons[i].TextAlign = ContentAlignment.MiddleLeft;
                    navButtons[i].Padding = new Padding(4, 0, 0, 0);
                }
            }
        }

        private void InitializeUnifiedUI()
        {
            this.Text = "✦ Xylon V2 Antivirus Suite & Advanced System Security Explorer";
            this.AutoScaleMode = AutoScaleMode.None;
            this.Size = new Size(1320, 880);
            this.MinimumSize = new Size(1024, 680);
            this.StartPosition = FormStartPosition.CenterScreen;

            // 1. TOP GLOBAL APP BAR (Always Visible with ☰, ⌂ Home, ◀ Back, Breadcrumbs)
            BuildTopAppBar();

            // 2. CONTENT CONTAINER (Dock Fill)
            pnlContentArea = new Panel
            {
                Dock = DockStyle.Fill,
                BackColor = Color.FromArgb(15, 17, 26)
            };
            this.Controls.Add(pnlContentArea);
            pnlContentArea.BringToFront();

            // 3. SIDEBAR NAVIGATION CONSOLE (Dock Left inside ContentArea)
            pnlSidebar = new Panel
            {
                Dock = DockStyle.Left,
                Width = SIDEBAR_EXPANDED_WIDTH,
                BackColor = Color.FromArgb(20, 23, 34),
                Padding = new Padding(0)
            };
            pnlContentArea.Controls.Add(pnlSidebar);
            pnlSidebar.SendToBack(); // CRITICAL: Guarantees sidebar sits on left and NEVER overlaps main content!

            // 4. MAIN WRAPPER (Dock Fill inside ContentArea - strictly right of pnlSidebar)
            pnlMainWrapper = new Panel
            {
                Dock = DockStyle.Fill,
                BackColor = Color.FromArgb(15, 17, 26)
            };
            pnlContentArea.Controls.Add(pnlMainWrapper);
            pnlMainWrapper.BringToFront();

            // 5. ALERT TOAST BANNER inside MainWrapper (Top of Content)
            toastBanner = new AlertToastBanner();
            pnlMainWrapper.Controls.Add(toastBanner);

            // 6. CONTENT TABCONTROL inside MainWrapper
            rootTabs = new TabControl
            {
                Dock = DockStyle.Fill,
                Appearance = TabAppearance.FlatButtons,
                ItemSize = new Size(0, 1),
                SizeMode = TabSizeMode.Fixed,
                Font = new Font("Segoe UI", 9f)
            };
            pnlMainWrapper.Controls.Add(rootTabs);
            rootTabs.BringToFront();

            BuildSidebarHeader();
            BuildSidebarNavButtons();

            // Build all 12 modules
            TabPage tabDashboard = new TabPage("◉ Dashboard");
            TabPage tabAvScanner = new TabPage("⚡ Threat & Drive Scanner");
            TabPage tabWebShield = new TabPage("◈ Web & URL Shield");
            TabPage tabNetwork = new TabPage("⇄ Live Network & Alerts");
            TabPage tabEmailFilter = new TabPage("✉ Smart Email & Spam");
            TabPage tabRealtimeShield = new TabPage("✦ Real-Time Shields");
            TabPage tabProcessHacker = new TabPage("▤ Dynamic Process Explorer");
            TabPage tabPeInspector = new TabPage("⌕ PE Header Detective");
            TabPage tabMemoryScanner = new TabPage("❖ Live Memory Scanner");
            TabPage tabStartup = new TabPage("▲ Startup & Persistence");
            TabPage tabServices = new TabPage("⚙ Windows Services");
            TabPage tabQuarantine = new TabPage("▣ Quarantine Vault");

            BuildDashboardTab(tabDashboard);
            BuildAvScannerTab(tabAvScanner);
            BuildWebShieldTab(tabWebShield);
            BuildNetworkTab(tabNetwork);
            BuildEmailFilterTab(tabEmailFilter);
            BuildRealtimeShieldTab(tabRealtimeShield);
            BuildProcessExplorerTab(tabProcessHacker);
            BuildPeInspectorTab(tabPeInspector);
            BuildMemoryScannerTab(tabMemoryScanner);
            BuildStartupTab(tabStartup);
            BuildServicesTab(tabServices);
            BuildQuarantineTab(tabQuarantine);

            rootTabs.TabPages.Add(tabDashboard);
            rootTabs.TabPages.Add(tabAvScanner);
            rootTabs.TabPages.Add(tabWebShield);
            rootTabs.TabPages.Add(tabNetwork);
            rootTabs.TabPages.Add(tabEmailFilter);
            rootTabs.TabPages.Add(tabRealtimeShield);
            rootTabs.TabPages.Add(tabProcessHacker);
            rootTabs.TabPages.Add(tabPeInspector);
            rootTabs.TabPages.Add(tabMemoryScanner);
            rootTabs.TabPages.Add(tabStartup);
            rootTabs.TabPages.Add(tabServices);
            rootTabs.TabPages.Add(tabQuarantine);

            // Highlight initial tab
            SelectNavTab(0, false);
        }

        private void BuildTopAppBar()
        {
            pnlTopBar = new Panel
            {
                Dock = DockStyle.Top,
                Height = 50,
                BackColor = Color.FromArgb(18, 21, 32),
                Padding = new Padding(8, 7, 10, 7)
            };
            this.Controls.Add(pnlTopBar);

            var tlpTop = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                ColumnCount = 7,
                RowCount = 1,
                BackColor = Color.Transparent,
                Margin = new Padding(0),
                Padding = new Padding(0)
            };
            tlpTop.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));       // Hamburger
            tlpTop.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));       // Home
            tlpTop.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));       // Back
            tlpTop.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));  // Breadcrumb
            tlpTop.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));       // SysInfo
            tlpTop.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));       // ShieldBadge
            tlpTop.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));       // QuickScan
            tlpTop.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));

            btnToggleSidebar = new Button
            {
                Text = "☰",
                Font = new Font("Segoe UI", 12f, FontStyle.Bold),
                Size = new Size(38, 34),
                Margin = new Padding(0, 0, 6, 0),
                BackColor = Color.FromArgb(28, 33, 48),
                ForeColor = Color.FromArgb(0, 229, 255),
                FlatStyle = FlatStyle.Flat,
                Cursor = Cursors.Hand
            };
            btnToggleSidebar.FlatAppearance.BorderSize = 0;
            btnToggleSidebar.Click += (s, e) => ToggleSidebar();

            btnHome = new Button
            {
                Text = "⌂ Dashboard",
                Font = new Font("Segoe UI", 9f, FontStyle.Bold),
                Size = new Size(122, 34),
                Margin = new Padding(0, 0, 6, 0),
                BackColor = Color.FromArgb(0, 229, 255),
                ForeColor = Color.Black,
                FlatStyle = FlatStyle.Flat,
                Cursor = Cursors.Hand
            };
            btnHome.FlatAppearance.BorderSize = 0;
            btnHome.Click += (s, e) => SelectNavTab(0, true);

            btnBack = new Button
            {
                Text = "◀ Back",
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
                Size = new Size(76, 34),
                Margin = new Padding(0, 0, 12, 0),
                BackColor = Color.FromArgb(28, 33, 48),
                ForeColor = Color.FromArgb(200, 210, 230),
                FlatStyle = FlatStyle.Flat,
                Cursor = Cursors.Hand
            };
            btnBack.FlatAppearance.BorderSize = 0;
            btnBack.Click += (s, e) => NavigateBack();

            lblBreadcrumb = new Label
            {
                Text = "⌂ Home > ◉ Dashboard",
                Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
                ForeColor = Color.FromArgb(0, 229, 255),
                Dock = DockStyle.Fill,
                TextAlign = ContentAlignment.MiddleLeft,
                AutoEllipsis = true,
                UseMnemonic = false
            };

            lblTopSysInfo = new Label
            {
                Text = "RAM: -- | Sockets: --",
                Font = new Font("Segoe UI", 8.5f),
                ForeColor = Color.FromArgb(145, 155, 178),
                AutoSize = true,
                Anchor = AnchorStyles.None,
                Margin = new Padding(8, 0, 14, 0)
            };

            lblTopShieldBadge = new Label
            {
                Text = "● SHIELDS: ARMED (SECURE)",
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
                ForeColor = Color.FromArgb(0, 230, 118),
                AutoSize = true,
                Anchor = AnchorStyles.None,
                Margin = new Padding(0, 0, 14, 0)
            };

            btnTopQuickScan = new Button
            {
                Text = "⚡ Quick Scan",
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
                Size = new Size(112, 34),
                Margin = new Padding(0),
                BackColor = Color.FromArgb(0, 230, 118),
                ForeColor = Color.Black,
                FlatStyle = FlatStyle.Flat,
                Cursor = Cursors.Hand
            };
            btnTopQuickScan.FlatAppearance.BorderSize = 0;
            btnTopQuickScan.Click += (s, e) =>
            {
                SelectNavTab(1, true);
                StartQuickScan();
            };

            tlpTop.Controls.Add(btnToggleSidebar, 0, 0);
            tlpTop.Controls.Add(btnHome, 1, 0);
            tlpTop.Controls.Add(btnBack, 2, 0);
            tlpTop.Controls.Add(lblBreadcrumb, 3, 0);
            tlpTop.Controls.Add(lblTopSysInfo, 4, 0);
            tlpTop.Controls.Add(lblTopShieldBadge, 5, 0);
            tlpTop.Controls.Add(btnTopQuickScan, 6, 0);
            pnlTopBar.Controls.Add(tlpTop);

            pnlTopBar.Paint += (s, e) =>
            {
                using (var pen = new Pen(Color.FromArgb(32, 38, 55), 1.5f))
                    e.Graphics.DrawLine(pen, 0, pnlTopBar.Height - 1, pnlTopBar.Width, pnlTopBar.Height - 1);
            };
        }

        private void BuildSidebarHeader()
        {
            pnlLogo = new Panel
            {
                Dock = DockStyle.Top,
                Height = 110,
                BackColor = Color.FromArgb(17, 19, 29)
            };

            pulsingShield = new PulsingShieldBox
            {
                Location = new Point((SIDEBAR_EXPANDED_WIDTH - 70) / 2, 6),
                Size = new Size(70, 60)
            };
            pnlLogo.Controls.Add(pulsingShield);

            lblLogoTitle = new Label
            {
                Text = "XYLON V2 PRO",
                Font = new Font("Segoe UI", 10.5f, FontStyle.Bold),
                ForeColor = Color.FromArgb(0, 229, 255),
                Location = new Point(0, 68),
                Size = new Size(SIDEBAR_EXPANDED_WIDTH, 20),
                TextAlign = ContentAlignment.MiddleCenter
            };
            pnlLogo.Controls.Add(lblLogoTitle);

            lblLogoSub = new Label
            {
                Text = "SECURITY SUITE",
                Font = new Font("Segoe UI", 7f, FontStyle.Bold),
                ForeColor = Color.FromArgb(140, 150, 170),
                Location = new Point(0, 86),
                Size = new Size(SIDEBAR_EXPANDED_WIDTH, 14),
                TextAlign = ContentAlignment.MiddleCenter
            };
            pnlLogo.Controls.Add(lblLogoSub);

            lblLogoGuard = new Label
            {
                Text = "● Non-Intrusive Safe Mode",
                Font = new Font("Segoe UI", 6.5f),
                ForeColor = Color.FromArgb(0, 230, 118),
                Location = new Point(0, 98),
                Size = new Size(SIDEBAR_EXPANDED_WIDTH, 12),
                TextAlign = ContentAlignment.MiddleCenter
            };
            pnlLogo.Controls.Add(lblLogoGuard);

            pnlSidebar.Controls.Add(pnlLogo);
        }

        private void BuildSidebarNavButtons()
        {
            // Bottom Footer (added before Fill nav panel, and SendToBack so Top & Bottom dock BEFORE Fill)
            Panel pnlFooter = new Panel { Dock = DockStyle.Bottom, Height = 28, BackColor = Color.FromArgb(17, 19, 29) };
            Label lblVersion = new Label
            {
                Text = "v2.4 | Guarded",
                Font = new Font("Segoe UI", 7.5f),
                ForeColor = Color.FromArgb(120, 130, 150),
                Dock = DockStyle.Fill,
                TextAlign = ContentAlignment.MiddleCenter
            };
            pnlFooter.Controls.Add(lblVersion);
            pnlSidebar.Controls.Add(pnlFooter);

            var flpNav = new FlowLayoutPanel
            {
                Dock = DockStyle.Fill,
                FlowDirection = FlowDirection.TopDown,
                WrapContents = false,
                AutoScroll = true,
                Padding = new Padding(6, 6, 6, 6),
                BackColor = Color.FromArgb(20, 23, 34)
            };
            pnlNav = flpNav;
            pnlSidebar.Controls.Add(pnlNav);
            pnlNav.BringToFront(); // CRITICAL: Fills strictly BETWEEN pnlLogo (Top) and pnlFooter (Bottom)!

            for (int i = 0; i < navFullTitles.Length; i++)
            {
                int tabIndex = i;
                Button btn = new Button
                {
                    Text = "  " + navFullTitles[i],
                    TextAlign = ContentAlignment.MiddleLeft,
                    Font = new Font("Segoe UI", 8.5f, FontStyle.Regular),
                    ForeColor = Color.FromArgb(200, 205, 220),
                    BackColor = Color.FromArgb(20, 23, 34),
                    FlatStyle = FlatStyle.Flat,
                    Size = new Size(SIDEBAR_EXPANDED_WIDTH - 14, 34),
                    Margin = new Padding(0, 0, 0, 3),
                    UseMnemonic = false,
                    Cursor = Cursors.Hand
                };
                btn.FlatAppearance.BorderSize = 0;
                btn.FlatAppearance.MouseOverBackColor = Color.FromArgb(32, 38, 55);

                btn.Click += (s, e) => SelectNavTab(tabIndex, true);
                flpNav.Controls.Add(btn);
                navButtons.Add(btn);
            }
        }

        private void SelectNavTab(int index, bool recordHistory = true)
        {
            if (index >= 0 && index < rootTabs.TabPages.Count)
            {
                if (recordHistory && rootTabs.SelectedIndex != index)
                {
                    navHistory.Push(rootTabs.SelectedIndex);
                }

                rootTabs.SelectedIndex = index;
                HighlightNavButton(index);

                if (lblBreadcrumb != null)
                {
                    lblBreadcrumb.Text = "⌂ Home > " + navFullTitles[index].Replace("  ", " ");
                }
            }
        }

        private void NavigateBack()
        {
            if (navHistory.Count > 0)
            {
                int prev = navHistory.Pop();
                SelectNavTab(prev, false);
            }
            else
            {
                SelectNavTab(0, false);
            }
        }

        private void HighlightNavButton(int index)
        {
            for (int i = 0; i < navButtons.Count; i++)
            {
                if (i == index)
                {
                    navButtons[i].BackColor = Color.FromArgb(35, 45, 68);
                    navButtons[i].ForeColor = Color.FromArgb(0, 229, 255);
                    navButtons[i].Font = new Font("Segoe UI", 8.5f, FontStyle.Bold);
                }
                else
                {
                    navButtons[i].BackColor = Color.FromArgb(20, 23, 34);
                    navButtons[i].ForeColor = Color.FromArgb(200, 205, 220);
                    navButtons[i].Font = new Font("Segoe UI", 8.5f, FontStyle.Regular);
                }
            }
        }

        public static void StyleDarkListView(ListView lv)
        {
            lv.BackColor = Color.FromArgb(15, 18, 26);
            lv.ForeColor = Color.FromArgb(228, 232, 242);
            lv.BorderStyle = BorderStyle.None;
            lv.GridLines = false;
            lv.OwnerDraw = true;
            lv.DrawColumnHeader += (s, e) =>
            {
                using (var b = new SolidBrush(Color.FromArgb(24, 29, 43)))
                    e.Graphics.FillRectangle(b, e.Bounds);
                using (var pen = new Pen(Color.FromArgb(38, 46, 68)))
                {
                    e.Graphics.DrawLine(pen, e.Bounds.X, e.Bounds.Bottom - 1, e.Bounds.Right, e.Bounds.Bottom - 1);
                    e.Graphics.DrawLine(pen, e.Bounds.Right - 1, e.Bounds.Y + 4, e.Bounds.Right - 1, e.Bounds.Bottom - 4);
                }
                using (var sf = new StringFormat { Alignment = StringAlignment.Near, LineAlignment = StringAlignment.Center, Trimming = StringTrimming.EllipsisCharacter })
                using (var font = new Font("Segoe UI", 8.5f, FontStyle.Bold))
                using (var b = new SolidBrush(Color.FromArgb(0, 229, 255)))
                {
                    var textRect = new Rectangle(e.Bounds.X + 8, e.Bounds.Y, Math.Max(1, e.Bounds.Width - 14), e.Bounds.Height);
                    e.Graphics.DrawString(e.Header.Text, font, b, textRect, sf);
                }
            };
            lv.DrawItem += (s, e) => { e.DrawDefault = true; };
            lv.DrawSubItem += (s, e) => { e.DrawDefault = true; };

            // Auto-stretch last column to eliminate white empty header strip on wide panels
            Action fitLastColumn = () =>
            {
                try
                {
                    if (lv.Columns.Count == 0 || lv.ClientSize.Width <= 40) return;
                    int used = 0;
                    for (int i = 0; i < lv.Columns.Count - 1; i++)
                        used += lv.Columns[i].Width;
                    int rem = lv.ClientSize.Width - used - 2;
                    if (rem > 140)
                        lv.Columns[lv.Columns.Count - 1].Width = rem;
                }
                catch { }
            };
            lv.Resize += (s, e) => fitLastColumn();
            lv.HandleCreated += (s, e) => fitLastColumn();
        }

        #region TAB 0: Modern Security Dashboard
        private void BuildDashboardTab(TabPage tab)
        {
            tab.BackColor = Color.FromArgb(22, 25, 34);

            FlowLayoutPanel pnlCards = new FlowLayoutPanel
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                WrapContents = true,
                Padding = new Padding(12, 10, 12, 6),
                BackColor = Color.FromArgb(20, 23, 32)
            };

            Panel c1 = CreateStatCard("SHIELD STATUS", "ARMED", Color.FromArgb(0, 230, 118), 0, 0);
            lblDashRealtime = c1.Controls[1] as Label;

            Panel c2 = CreateStatCard("DETECTED THREATS", "0 DETECTED", Color.FromArgb(255, 82, 82), 0, 0);
            lblDashThreats = c2.Controls[1] as Label;

            Panel c3 = CreateStatCard("MONITORED PROCESSES", "0 RUNNING", Color.FromArgb(0, 229, 255), 0, 0);
            lblDashCpu = c3.Controls[1] as Label;

            Panel c4 = CreateStatCard("APP MEMORY", "0 MB", Color.Wheat, 0, 0);
            lblDashMem = c4.Controls[1] as Label;

            Panel c5 = CreateStatCard("ACTIVE SOCKETS", "0 ACTIVE", Color.Plum, 0, 0);
            lblDashNet = c5.Controls[1] as Label;

            Panel c6 = CreateStatCard("IN QUARANTINE", "0 ISOLATED", Color.Gold, 0, 0);
            lblDashQuar = c6.Controls[1] as Label;

            foreach (var card in new Panel[] { c1, c2, c3, c4, c5, c6 })
            {
                card.Margin = new Padding(0, 0, 10, 8);
                card.Size = new Size(165, 84);
                pnlCards.Controls.Add(card);
            }

            FlowLayoutPanel pnlQuickActions = new FlowLayoutPanel
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                WrapContents = true,
                Padding = new Padding(12, 8, 12, 8),
                BackColor = Color.FromArgb(26, 30, 42)
            };

            Button btnSmartScan = new Button
            {
                Text = "⚡ RUN ONE-CLICK SMART SCAN",
                Size = new Size(245, 36),
                Margin = new Padding(0, 0, 10, 4),
                BackColor = Color.FromArgb(0, 229, 255),
                ForeColor = Color.Black,
                Font = new Font("Segoe UI", 9.2f, FontStyle.Bold),
                FlatStyle = FlatStyle.Flat,
                Cursor = Cursors.Hand
            };
            btnSmartScan.FlatAppearance.BorderSize = 0;
            btnSmartScan.Click += (s, e) =>
            {
                SelectNavTab(1, true);
                StartQuickScan();
            };
            pnlQuickActions.Controls.Add(btnSmartScan);

            Button btnCheckUrlQuick = new Button
            {
                Text = "◈ INSPECT SUSPICIOUS URL",
                Size = new Size(220, 36),
                Margin = new Padding(0, 0, 10, 4),
                BackColor = Color.FromArgb(35, 45, 68),
                ForeColor = Color.FromArgb(0, 229, 255),
                Font = new Font("Segoe UI", 9f, FontStyle.Bold),
                FlatStyle = FlatStyle.Flat,
                Cursor = Cursors.Hand
            };
            btnCheckUrlQuick.FlatAppearance.BorderSize = 0;
            btnCheckUrlQuick.Click += (s, e) => SelectNavTab(2, true);
            pnlQuickActions.Controls.Add(btnCheckUrlQuick);

            Button btnToggleShieldsQuick = new Button
            {
                Text = "✦ TOGGLE ALL SHIELDS",
                Size = new Size(205, 36),
                Margin = new Padding(0, 0, 10, 4),
                BackColor = Color.FromArgb(35, 45, 68),
                ForeColor = Color.FromArgb(0, 230, 118),
                Font = new Font("Segoe UI", 9f, FontStyle.Bold),
                FlatStyle = FlatStyle.Flat,
                Cursor = Cursors.Hand
            };
            btnToggleShieldsQuick.FlatAppearance.BorderSize = 0;
            btnToggleShieldsQuick.Click += (s, e) =>
            {
                if (chkEnableRealtime != null)
                {
                    chkEnableRealtime.Checked = !chkEnableRealtime.Checked;
                }
            };
            pnlQuickActions.Controls.Add(btnToggleShieldsQuick);

            Label lblEventsTitle = new Label
            {
                Text = "✦ Real-Time Security Event Stream & Intrusion Log:", UseMnemonic = false,
                Dock = DockStyle.Top,
                Height = 30,
                Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
                ForeColor = Color.FromArgb(220, 225, 240),
                Padding = new Padding(12, 8, 0, 0)
            };

            lbLiveEvents = new ListBox
            {
                Dock = DockStyle.Fill,
                BackColor = Color.FromArgb(16, 18, 25),
                ForeColor = Color.Gainsboro,
                Font = new Font("Consolas", 9f),
                BorderStyle = BorderStyle.None
            };

            tab.Controls.Add(lbLiveEvents);
            tab.Controls.Add(lblEventsTitle);
            tab.Controls.Add(pnlQuickActions);
            tab.Controls.Add(pnlCards);

            LogLiveEvent("Xylon V2 Core initialized. Real-time file system & socket shields armed.", Color.LightGreen);
        }

        private Panel CreateStatCard(string title, string value, Color color, int x, int y)
        {
            Panel p = new Panel
            {
                Location = new Point(x, y),
                Size = new Size(182, 92),
                BackColor = Color.FromArgb(28, 32, 45)
            };

            Label lblT = new Label
            {
                Text = title,
                ForeColor = Color.FromArgb(160, 168, 185),
                Font = new Font("Segoe UI", 7.5f, FontStyle.Bold),
                Location = new Point(12, 10),
                AutoSize = true
            };

            Label lblV = new Label
            {
                Text = value,
                ForeColor = color,
                Font = new Font("Segoe UI", 11.5f, FontStyle.Bold),
                Location = new Point(12, 36),
                AutoSize = true
            };

            p.Controls.Add(lblT);
            p.Controls.Add(lblV);

            p.Paint += (s, e) =>
            {
                using (var pen = new Pen(Color.FromArgb(45, 52, 70), 1f))
                {
                    e.Graphics.DrawRectangle(pen, 0, 0, p.Width - 1, p.Height - 1);
                }
            };

            return p;
        }

        private void LogLiveEvent(string message, Color color)
        {
            if (lbLiveEvents == null) return;
            string time = DateTime.Now.ToString("HH:mm:ss");
            string entry = string.Format("[{0}] {1}", time, message);
            lbLiveEvents.Items.Insert(0, entry);
            if (lbLiveEvents.Items.Count > 500)
                lbLiveEvents.Items.RemoveAt(lbLiveEvents.Items.Count - 1);

            // Persist to rolling log file
            try
            {
                string logDir = Path.Combine(Path.GetDirectoryName(System.Reflection.Assembly.GetExecutingAssembly().Location), "logs");
                if (!Directory.Exists(logDir)) Directory.CreateDirectory(logDir);
                string logFile = Path.Combine(logDir, "scan.log");
                File.AppendAllText(logFile, string.Format("{0:u} | {1}\r\n", DateTime.Now, message));

                // Rolling: keep last 10,000 lines
                var fi = new FileInfo(logFile);
                if (fi.Exists && fi.Length > 2 * 1024 * 1024)
                {
                    var lines = File.ReadAllLines(logFile);
                    File.WriteAllLines(logFile, lines.Skip(lines.Length - 5000).ToArray());
                }
            }
            catch { }
        }

        private void UpdateDashboardCounters()
        {
            try
            {
                if (lblDashCpu != null) lblDashCpu.Text = currentProcs.Count + " RUNNING";
                if (lblDashThreats != null)
                {
                    lblDashThreats.Text = activeThreatCount + " DETECTED";
                    lblDashThreats.ForeColor = (activeThreatCount > 0) ? Color.FromArgb(255, 82, 82) : Color.FromArgb(0, 230, 118);
                }

                int quarCount = Directory.Exists(quarantineFolder) ? Directory.GetFiles(quarantineFolder, "*.qinfo").Length : 0;
                if (lblDashQuar != null) lblDashQuar.Text = quarCount + " ISOLATED";

                var ipProps = IPGlobalProperties.GetIPGlobalProperties();
                var tcp = ipProps.GetActiveTcpConnections();
                if (lblDashNet != null) lblDashNet.Text = tcp.Length + " ACTIVE";

                long memBytes = GC.GetTotalMemory(false);
                string memStr = (memBytes / (1024 * 1024)) + " MB";
                if (lblDashMem != null) lblDashMem.Text = memStr;
                if (lblTopSysInfo != null) lblTopSysInfo.Text = string.Format("RAM: {0} | Sockets: {1}", memStr, tcp.Length);
            }
            catch { }
        }
        #endregion

        #region TAB 1: Antivirus Scanner & Dynamic Scan Panel
        private enum ScanUiState { Idle, Scanning, Paused, Stopped, Completed }

        private void BuildAvScannerTab(TabPage tab)
        {
            tab.BackColor = Color.FromArgb(18, 21, 30);
            SplitContainer split = new SplitContainer
            {
                Dock = DockStyle.Fill,
                Orientation = Orientation.Horizontal,
                SplitterDistance = 525,
                SplitterWidth = 5,
                BackColor = Color.FromArgb(32, 38, 54)
            };
            split.Panel1.BackColor = Color.FromArgb(18, 21, 30);
            split.Panel2.BackColor = Color.FromArgb(14, 16, 22);

            // === RESPONSIVE TABLELAYOUT SCAN PANEL HEADER (NEVER OVERLAPS!) ===
            Panel top = new Panel
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                Padding = new Padding(12, 10, 12, 10),
                BackColor = Color.FromArgb(24, 28, 40)
            };

            var tlpHeader = new TableLayoutPanel
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                ColumnCount = 1,
                RowCount = 4,
                BackColor = Color.Transparent,
                Margin = new Padding(0)
            };
            tlpHeader.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));

            // Row 1: Target input + Scan Mode Buttons
            var tlpRow1 = new TableLayoutPanel
            {
                Dock = DockStyle.Top,
                Height = 34,
                ColumnCount = 6,
                RowCount = 1,
                Margin = new Padding(0, 0, 0, 6),
                BackColor = Color.Transparent
            };
            tlpRow1.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));       // Label
            tlpRow1.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));  // TextBox
            tlpRow1.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));       // File
            tlpRow1.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));       // Folder
            tlpRow1.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));       // Quick Scan
            tlpRow1.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));       // Drive Scan
            tlpRow1.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));

            Label lblTarget = new Label
            {
                Text = "Target:",
                AutoSize = true,
                Anchor = AnchorStyles.Left,
                Font = new Font("Segoe UI", 9f, FontStyle.Bold),
                ForeColor = Color.FromArgb(0, 229, 255),
                Margin = new Padding(0, 0, 8, 0)
            };
            txtTarget = new TextBox
            {
                Dock = DockStyle.Fill,
                Margin = new Padding(0, 4, 8, 4),
                BackColor = Color.FromArgb(14, 17, 25),
                ForeColor = Color.White,
                BorderStyle = BorderStyle.FixedSingle,
                Font = new Font("Segoe UI", 9f)
            };
            txtTarget.Text = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");

            btnBrowseFile = new Button { Text = "▫ File", Width = 86, Height = 28, Margin = new Padding(0, 2, 6, 2), BackColor = Color.FromArgb(35, 42, 60), ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnBrowseFolder = new Button { Text = "▸ Folder", Width = 94, Height = 28, Margin = new Padding(0, 2, 6, 2), BackColor = Color.FromArgb(35, 42, 60), ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnQuickScan = new Button { Text = "⚡ Quick Scan", Width = 108, Height = 28, Margin = new Padding(0, 2, 6, 2), BackColor = Color.FromArgb(0, 180, 216), ForeColor = Color.Black, Font = new Font("Segoe UI", 8.5f, FontStyle.Bold), FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnFullDriveScan = new Button { Text = "◆ Drive Picker", Width = 112, Height = 28, Margin = new Padding(0, 2, 0, 2), BackColor = Color.FromArgb(123, 44, 191), ForeColor = Color.White, Font = new Font("Segoe UI", 8.5f, FontStyle.Bold), FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            foreach (var b in new[] { btnBrowseFile, btnBrowseFolder, btnQuickScan, btnFullDriveScan }) b.FlatAppearance.BorderSize = 0;

            tlpRow1.Controls.Add(lblTarget, 0, 0);
            tlpRow1.Controls.Add(txtTarget, 1, 0);
            tlpRow1.Controls.Add(btnBrowseFile, 2, 0);
            tlpRow1.Controls.Add(btnBrowseFolder, 3, 0);
            tlpRow1.Controls.Add(btnQuickScan, 4, 0);
            tlpRow1.Controls.Add(btnFullDriveScan, 5, 0);

            // Row 2: Selectable Drives Strip
            var tlpRow2 = new TableLayoutPanel
            {
                Dock = DockStyle.Top,
                Height = 36,
                ColumnCount = 4,
                RowCount = 1,
                Margin = new Padding(0, 0, 0, 6),
                Padding = new Padding(8, 3, 6, 3),
                BackColor = Color.FromArgb(18, 21, 31)
            };
            tlpRow2.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            tlpRow2.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
            tlpRow2.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            tlpRow2.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            tlpRow2.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));

            Label lblDrives = new Label { Text = "Drives:", AutoSize = true, Anchor = AnchorStyles.Left, Font = new Font("Segoe UI", 8.5f, FontStyle.Bold), ForeColor = Color.FromArgb(180, 195, 220), Margin = new Padding(0, 0, 8, 0) };
            flpDrives = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.LeftToRight, WrapContents = false, AutoScroll = true, BackColor = Color.Transparent, Margin = new Padding(0) };
            btnRefreshDrives = new Button { Text = "↻", Size = new Size(32, 26), Margin = new Padding(4, 1, 6, 1), BackColor = Color.FromArgb(32, 38, 55), ForeColor = Color.FromArgb(0, 229, 255), FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnRefreshDrives.FlatAppearance.BorderSize = 0;
            Button btnScanDrivesInline = new Button { Text = "Scan Checked Drives", Size = new Size(140, 26), Margin = new Padding(0, 1, 0, 1), BackColor = Color.FromArgb(95, 38, 155), ForeColor = Color.White, Font = new Font("Segoe UI", 8.2f, FontStyle.Bold), FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnScanDrivesInline.FlatAppearance.BorderSize = 0;
            PopulateDriveCheckboxes();

            tlpRow2.Controls.Add(lblDrives, 0, 0);
            tlpRow2.Controls.Add(flpDrives, 1, 0);
            tlpRow2.Controls.Add(btnRefreshDrives, 2, 0);
            tlpRow2.Controls.Add(btnScanDrivesInline, 3, 0);

            // Row 3: Options & Cloud DB Strip (Auto-wrapping FlowLayoutPanel!)
            FlowLayoutPanel flpOptions = new FlowLayoutPanel
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                WrapContents = true,
                Margin = new Padding(0, 0, 0, 8),
                BackColor = Color.Transparent
            };

            chkSubfolders = new CheckBox { Text = "Recursive subfolders", AutoSize = true, Checked = true, ForeColor = Color.Gainsboro, Margin = new Padding(0, 4, 14, 2) };
            chkShowCleanFiles = new CheckBox { Text = "Show clean files (≤200)", AutoSize = true, Checked = true, ForeColor = Color.Gainsboro, Margin = new Padding(0, 4, 14, 2) };
            chkAutoCloudCheck = new CheckBox { Text = "Cloud DB Check", AutoSize = true, Checked = true, Font = new Font("Segoe UI", 8.5f, FontStyle.Bold), ForeColor = Color.FromArgb(0, 229, 255), Margin = new Padding(0, 4, 14, 2) };

            Label lblCloudType = new Label { Text = "Engine DB:", AutoSize = true, ForeColor = Color.FromArgb(180, 195, 220), Margin = new Padding(0, 5, 6, 2) };
            cbCloudProvider = new ComboBox { Width = 225, DropDownStyle = ComboBoxStyle.DropDownList, BackColor = Color.FromArgb(14, 17, 25), ForeColor = Color.White, Margin = new Padding(0, 1, 14, 2) };
            cbCloudProvider.Items.Add("MalwareBazaar + CIRCL/NSRL (Free)");
            cbCloudProvider.Items.Add("VirusTotal Cloud (Custom Key)");
            cbCloudProvider.SelectedIndex = 0;

            Label lblApiKey = new Label { Text = "VT Key:", AutoSize = true, ForeColor = Color.FromArgb(180, 195, 220), Margin = new Padding(0, 5, 6, 2) };
            txtVtApiKey = new TextBox { Width = 170, UseSystemPasswordChar = true, BackColor = Color.FromArgb(14, 17, 25), ForeColor = Color.White, BorderStyle = BorderStyle.FixedSingle, Margin = new Padding(0, 2, 0, 2) };

            flpOptions.Controls.AddRange(new Control[] { chkSubfolders, chkShowCleanFiles, chkAutoCloudCheck, lblCloudType, cbCloudProvider, lblApiKey, txtVtApiKey });

            // Row 4: Live Dynamic Scan Dashboard Card (TableLayoutPanel: Radar | Status+Bar | 2x2 Action Buttons)
            Panel pnlLiveScanCard = new Panel
            {
                Dock = DockStyle.Top,
                Height = 128,
                Padding = new Padding(10),
                BackColor = Color.FromArgb(16, 19, 29),
                Margin = new Padding(0)
            };
            pnlLiveScanCard.Paint += (s, e) =>
            {
                using (var pen = new Pen(Color.FromArgb(42, 50, 72), 1f))
                    e.Graphics.DrawRectangle(pen, 0, 0, pnlLiveScanCard.Width - 1, pnlLiveScanCard.Height - 1);
            };

            var tlpCard = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                ColumnCount = 3,
                RowCount = 1,
                BackColor = Color.Transparent,
                Margin = new Padding(0)
            };
            tlpCard.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 118F)); // Radar
            tlpCard.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));  // State, ModernProgressBar, Paths
            tlpCard.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 276F)); // 2x2 Action Buttons
            tlpCard.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));

            scanRadar = new ScanRadarControl { Size = new Size(104, 104), Anchor = AnchorStyles.None };

            // Center Telemetry Stack
            var tlpCenter = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                ColumnCount = 1,
                RowCount = 4,
                Padding = new Padding(6, 4, 14, 4),
                BackColor = Color.Transparent
            };
            tlpCenter.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
            tlpCenter.RowStyles.Add(new RowStyle(SizeType.Absolute, 26F));
            tlpCenter.RowStyles.Add(new RowStyle(SizeType.Absolute, 20F));
            tlpCenter.RowStyles.Add(new RowStyle(SizeType.Absolute, 24F));
            tlpCenter.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));

            lblScanStateBadge = new Label
            {
                Text = "● IDLE / READY TO SCAN",
                Dock = DockStyle.Fill,
                TextAlign = ContentAlignment.MiddleLeft,
                Font = new Font("Segoe UI", 10.5f, FontStyle.Bold),
                ForeColor = Color.FromArgb(0, 230, 118)
            };

            progBar = new ModernProgressBar { Dock = DockStyle.Fill, Height = 12, Margin = new Padding(0, 4, 0, 4), Value = 0 };
            lblScanProgress = new Label
            {
                Dock = DockStyle.Fill,
                TextAlign = ContentAlignment.MiddleLeft,
                Text = "Select a target, Quick Scan, or choose drives above to start.",
                ForeColor = Color.Gainsboro,
                AutoEllipsis = true
            };
            lblScanSpeed = new Label
            {
                Dock = DockStyle.Fill,
                TextAlign = ContentAlignment.MiddleLeft,
                Text = "◷ 00:00 | ⚡ 0.0 files/sec | ▸ 0 scanned | ⚑ 0 threats | ◆ -- MB",
                Font = new Font("Consolas", 8.5f),
                ForeColor = Color.FromArgb(0, 229, 255),
                AutoEllipsis = true
            };

            tlpCenter.Controls.Add(lblScanStateBadge, 0, 0);
            tlpCenter.Controls.Add(progBar, 0, 1);
            tlpCenter.Controls.Add(lblScanProgress, 0, 2);
            tlpCenter.Controls.Add(lblScanSpeed, 0, 3);

            // Right 2x2 Action Buttons Grid (Guaranteed never overlapped!)
            var tlpBtns = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                ColumnCount = 2,
                RowCount = 2,
                Padding = new Padding(4, 8, 0, 8),
                BackColor = Color.Transparent
            };
            tlpBtns.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50F));
            tlpBtns.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50F));
            tlpBtns.RowStyles.Add(new RowStyle(SizeType.Percent, 50F));
            tlpBtns.RowStyles.Add(new RowStyle(SizeType.Percent, 50F));

            btnStartScan = new Button { Text = "▶ START SCAN", Dock = DockStyle.Fill, Margin = new Padding(0, 0, 6, 6), BackColor = Color.FromArgb(0, 230, 118), Font = new Font("Segoe UI", 9f, FontStyle.Bold), ForeColor = Color.Black, FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnPauseScan = new Button { Text = "⏸ PAUSE", Dock = DockStyle.Fill, Margin = new Padding(0, 0, 0, 6), BackColor = Color.FromArgb(35, 45, 68), Font = new Font("Segoe UI", 9f, FontStyle.Bold), ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Enabled = false, Cursor = Cursors.Hand };
            btnStopScan = new Button { Text = "⏹ STOP", Dock = DockStyle.Fill, Margin = new Padding(0, 0, 6, 0), BackColor = Color.FromArgb(255, 82, 82), Font = new Font("Segoe UI", 9f, FontStyle.Bold), ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Enabled = false, Cursor = Cursors.Hand };
            btnRescan = new Button { Text = "↻ RE-SCAN", Dock = DockStyle.Fill, Margin = new Padding(0), BackColor = Color.FromArgb(35, 45, 68), Font = new Font("Segoe UI", 9f, FontStyle.Bold), ForeColor = Color.FromArgb(0, 229, 255), FlatStyle = FlatStyle.Flat, Enabled = false, Cursor = Cursors.Hand };
            foreach (var b in new[] { btnStartScan, btnPauseScan, btnStopScan, btnRescan }) b.FlatAppearance.BorderSize = 0;

            tlpBtns.Controls.Add(btnStartScan, 0, 0);
            tlpBtns.Controls.Add(btnPauseScan, 1, 0);
            tlpBtns.Controls.Add(btnStopScan, 0, 1);
            tlpBtns.Controls.Add(btnRescan, 1, 1);

            tlpCard.Controls.Add(scanRadar, 0, 0);
            tlpCard.Controls.Add(tlpCenter, 1, 0);
            tlpCard.Controls.Add(tlpBtns, 2, 0);
            pnlLiveScanCard.Controls.Add(tlpCard);

            tlpHeader.Controls.Add(tlpRow1, 0, 0);
            tlpHeader.Controls.Add(tlpRow2, 0, 1);
            tlpHeader.Controls.Add(flpOptions, 0, 2);
            tlpHeader.Controls.Add(pnlLiveScanCard, 0, 3);
            top.Controls.Add(tlpHeader);

            // Wire Events cleanly
            btnBrowseFile.Click += (s, e) =>
            {
                using (OpenFileDialog ofd = new OpenFileDialog { Filter = "All Files (*.*)|*.*" })
                {
                    if (ofd.ShowDialog() == DialogResult.OK)
                    {
                        activeScanMode = "Single File";
                        txtTarget.Text = ofd.FileName;
                        StartDriveScanNew(new List<string> { ofd.FileName });
                    }
                }
            };

            btnBrowseFolder.Click += (s, e) =>
            {
                using (FolderBrowserDialog fbd = new FolderBrowserDialog { ShowNewFolderButton = false })
                {
                    if (fbd.ShowDialog() == DialogResult.OK)
                    {
                        activeScanMode = "Folder";
                        txtTarget.Text = fbd.SelectedPath;
                        StartDriveScanNew(new List<string> { fbd.SelectedPath });
                    }
                }
            };

            btnRefreshDrives.Click += (s, e) => PopulateDriveCheckboxes();
            btnScanDrivesInline.Click += (s, e) => StartSelectedDrivesScan();
            btnFullDriveScan.Click += (s, e) => StartFullDriveScan();
            btnQuickScan.Click += (s, e) => StartQuickScan();
            btnStartScan.Click += (s, e) => StartAntivirusScan();
            btnRescan.Click += (s, e) => RescanLastTarget();

            btnPauseScan.Click += (s, e) =>
            {
                if (driveScanner == null || !driveScanner.IsRunning) return;
                if (!driveScanner.IsPaused)
                {
                    driveScanner.Pause();
                    scanStopwatch.Stop();
                    UpdateScanUiState(ScanUiState.Paused);
                    lblScanProgress.Text = string.Format("⏸ Paused at {0} files scanned.", driveScanner.TotalFilesScanned);
                    LogLiveEvent("Scan paused by user.", Color.Gold);
                }
                else
                {
                    driveScanner.Resume();
                    scanStopwatch.Start();
                    UpdateScanUiState(ScanUiState.Scanning);
                    lblScanProgress.Text = "▶ Resuming scan...";
                    LogLiveEvent("Scan resumed.", Color.FromArgb(0, 229, 255));
                }
            };

            btnStopScan.Click += (s, e) =>
            {
                if (driveScanner == null || !driveScanner.IsRunning) return;
                driveScanner.Stop();
                scanStopwatch.Stop();
                tmrScanElapsed.Stop();
                isScanningActive = false;
                UpdateScanUiState(ScanUiState.Stopped);
                lblScanProgress.Text = string.Format("⏹ Stopping... ({0} files inspected)", driveScanner.TotalFilesScanned);
                UpdateSystemHealthStatus();
                LogLiveEvent("Scan stopped by user.", Color.Orange);
            };

            FlowLayoutPanel bottomBar = new FlowLayoutPanel
            {
                Dock = DockStyle.Bottom,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                WrapContents = true,
                Padding = new Padding(10, 7, 10, 7),
                BackColor = Color.FromArgb(24, 28, 38)
            };
            btnQuarantineSelected = new Button { Text = "▣ Move Selected to Quarantine", Width = 215, Height = 32, Margin = new Padding(0, 0, 8, 2), BackColor = Color.Gold, ForeColor = Color.Black, Font = new Font("Segoe UI", 8.5f, FontStyle.Bold), FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnDeleteSelected = new Button { Text = "✕ Permanently Delete Selected", Width = 205, Height = 32, Margin = new Padding(0, 0, 8, 2), BackColor = Color.FromArgb(255, 82, 82), ForeColor = Color.White, Font = new Font("Segoe UI", 8.5f, FontStyle.Bold), FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnKeepSelected = new Button { Text = "✔ Mark as Safe (Whitelist)", Width = 185, Height = 32, Margin = new Padding(0, 0, 8, 2), ForeColor = Color.White, BackColor = Color.FromArgb(35, 42, 60), FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnOpenQuarantineFolder = new Button { Text = "▸ Open Vault Folder", Width = 160, Height = 32, Margin = new Padding(0, 0, 0, 2), ForeColor = Color.White, BackColor = Color.FromArgb(35, 42, 60), FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            foreach (var b in new[] { btnQuarantineSelected, btnDeleteSelected, btnKeepSelected, btnOpenQuarantineFolder }) b.FlatAppearance.BorderSize = 0;

            btnQuarantineSelected.Click += (s, e) => QuarantineSelectedItems();
            btnDeleteSelected.Click += (s, e) => DeleteSelectedItems();
            btnKeepSelected.Click += (s, e) => KeepSelectedItems();
            btnOpenQuarantineFolder.Click += (s, e) => { try { Process.Start("explorer.exe", quarantineFolder); } catch { } };

            bottomBar.Controls.AddRange(new Control[] { btnQuarantineSelected, btnDeleteSelected, btnKeepSelected, btnOpenQuarantineFolder });

            lvResults = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, CheckBoxes = true };
            lvResults.Columns.Add("Verdict", 110);
            lvResults.Columns.Add("Threat Classification (CARO / Heuristics)", 240);
            lvResults.Columns.Add("Score", 65);
            lvResults.Columns.Add("Recommendation", 145);
            lvResults.Columns.Add("Cloud Intelligence", 190);
            lvResults.Columns.Add("File Name", 180);
            lvResults.Columns.Add("Full Path", 340);
            StyleDarkListView(lvResults);

            lvResults.SelectedIndexChanged += (s, e) =>
            {
                if (lvResults.SelectedIndices.Count > 0)
                {
                    int idx = lvResults.SelectedIndices[0];
                    if (idx >= 0 && idx < lvResults.Items.Count)
                    {
                        var r = lvResults.Items[idx].Tag as ScanItemResult;
                        if (r != null) txtScanDetails.Text = r.DetailedLog;
                    }
                }
            };

            split.Panel1.Controls.Add(lvResults);
            split.Panel1.Controls.Add(bottomBar);
            split.Panel1.Controls.Add(top);

            txtScanDetails = new RichTextBox
            {
                Dock = DockStyle.Fill,
                ReadOnly = true,
                BorderStyle = BorderStyle.None,
                BackColor = Color.FromArgb(14, 16, 22),
                ForeColor = Color.PaleGreen,
                Font = new Font("Consolas", 9f),
                Text = "Select any scanned file above to inspect SHA256/MD5 hashes, digital signature verification, behavioral heuristics, and Cloud DB intelligence."
            };
            split.Panel2.Controls.Add(txtScanDetails);

            tab.Controls.Add(split);
        }

        private void PopulateDriveCheckboxes()
        {
            if (flpDrives == null) return;
            flpDrives.Controls.Clear();
            driveCheckBoxes.Clear();

            try
            {
                var drives = DriveInfo.GetDrives()
                    .Where(d => d.IsReady && (d.DriveType == DriveType.Fixed || d.DriveType == DriveType.Removable))
                    .ToList();

                foreach (var d in drives)
                {
                    double freeGb = d.AvailableFreeSpace / (1024.0 * 1024 * 1024);
                    string vol = string.IsNullOrEmpty(d.VolumeLabel) ? d.DriveType.ToString() : d.VolumeLabel;
                    var cb = new CheckBox
                    {
                        Text = string.Format("{0} ({1}, {2:0}GB free)", d.Name.TrimEnd('\\'), vol, freeGb),
                        Tag = d.RootDirectory.FullName,
                        AutoSize = true,
                        Checked = d.Name.StartsWith("C", StringComparison.OrdinalIgnoreCase),
                        ForeColor = d.DriveType == DriveType.Removable ? Color.Gold : Color.Gainsboro,
                        Margin = new Padding(0, 4, 12, 0)
                    };
                    driveCheckBoxes.Add(cb);
                    flpDrives.Controls.Add(cb);
                }
            }
            catch { }
        }

        private void UpdateScanUiState(ScanUiState state)
        {
            switch (state)
            {
                case ScanUiState.Scanning:
                    isScanningActive = true;
                    btnStartScan.Enabled = false;
                    btnQuickScan.Enabled = false;
                    btnFullDriveScan.Enabled = false;
                    btnPauseScan.Enabled = true;
                    btnPauseScan.Text = "⏸ PAUSE";
                    btnPauseScan.BackColor = Color.FromArgb(35, 45, 68);
                    btnPauseScan.ForeColor = Color.White;
                    btnStopScan.Enabled = true;
                    btnRescan.Enabled = false;
                    progBar.BarColor = Color.FromArgb(0, 229, 255);
                    progBar.Style = ProgressBarStyle.Marquee;
                    progBar.MarqueeAnimationSpeed = 25;
                    lblScanStateBadge.Text = string.Format("● {0} SCANNING IN PROGRESS...", activeScanMode.ToUpperInvariant());
                    lblScanStateBadge.ForeColor = Color.FromArgb(0, 229, 255);
                    if (scanRadar != null) scanRadar.RadarState = ScanRadarState.Scanning;
                    break;

                case ScanUiState.Paused:
                    btnPauseScan.Text = "▶ RESUME";
                    btnPauseScan.BackColor = Color.FromArgb(0, 229, 255);
                    btnPauseScan.ForeColor = Color.Black;
                    progBar.BarColor = Color.FromArgb(255, 193, 7);
                    progBar.Style = ProgressBarStyle.Blocks;
                    lblScanStateBadge.Text = "⏸ SCAN PAUSED";
                    lblScanStateBadge.ForeColor = Color.FromArgb(255, 193, 7);
                    if (scanRadar != null) scanRadar.RadarState = ScanRadarState.Paused;
                    break;

                case ScanUiState.Stopped:
                    isScanningActive = false;
                    btnStartScan.Enabled = true;
                    btnQuickScan.Enabled = true;
                    btnFullDriveScan.Enabled = true;
                    btnPauseScan.Enabled = false;
                    btnPauseScan.Text = "⏸ PAUSE";
                    btnPauseScan.BackColor = Color.FromArgb(35, 45, 68);
                    btnPauseScan.ForeColor = Color.White;
                    btnStopScan.Enabled = false;
                    btnRescan.Enabled = lastScannedRoots.Count > 0;
                    progBar.BarColor = Color.FromArgb(255, 165, 0);
                    progBar.Style = ProgressBarStyle.Blocks;
                    progBar.Value = 0;
                    lblScanStateBadge.Text = "⏹ SCAN STOPPED";
                    lblScanStateBadge.ForeColor = Color.FromArgb(255, 165, 0);
                    if (scanRadar != null) scanRadar.RadarState = ScanRadarState.Stopped;
                    break;

                case ScanUiState.Completed:
                    isScanningActive = false;
                    btnStartScan.Enabled = true;
                    btnQuickScan.Enabled = true;
                    btnFullDriveScan.Enabled = true;
                    btnPauseScan.Enabled = false;
                    btnPauseScan.Text = "⏸ PAUSE";
                    btnPauseScan.BackColor = Color.FromArgb(35, 45, 68);
                    btnPauseScan.ForeColor = Color.White;
                    btnStopScan.Enabled = false;
                    btnRescan.Enabled = lastScannedRoots.Count > 0;
                    int threats = driveScanner != null ? driveScanner.TotalThreatsFound : 0;
                    progBar.BarColor = threats > 0 ? Color.FromArgb(255, 82, 82) : Color.FromArgb(0, 230, 118);
                    progBar.Style = ProgressBarStyle.Blocks;
                    progBar.Value = 100;
                    lblScanStateBadge.Text = threats > 0
                        ? string.Format("⚑ COMPLETE — {0} THREAT(S) FOUND", threats)
                        : "✔ COMPLETE — NO THREATS DETECTED";
                    lblScanStateBadge.ForeColor = threats > 0 ? Color.FromArgb(255, 82, 82) : Color.FromArgb(0, 230, 118);
                    if (scanRadar != null)
                        scanRadar.RadarState = threats > 0 ? ScanRadarState.CompletedThreats : ScanRadarState.CompletedClean;
                    break;

                default: // Idle
                    isScanningActive = false;
                    btnStartScan.Enabled = true;
                    btnQuickScan.Enabled = true;
                    btnFullDriveScan.Enabled = true;
                    btnPauseScan.Enabled = false;
                    btnStopScan.Enabled = false;
                    btnRescan.Enabled = lastScannedRoots.Count > 0;
                    progBar.Style = ProgressBarStyle.Blocks;
                    progBar.Value = 0;
                    lblScanStateBadge.Text = "● IDLE / READY TO SCAN";
                    lblScanStateBadge.ForeColor = Color.FromArgb(0, 230, 118);
                    if (scanRadar != null) scanRadar.RadarState = ScanRadarState.Idle;
                    break;
            }
        }

        private void StartQuickScan()
        {
            activeScanMode = "Quick";
            var quickRoots = new List<string>();
            string downloads = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
            string desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
            string temp = Path.GetTempPath();

            if (Directory.Exists(downloads)) quickRoots.Add(downloads);
            if (Directory.Exists(desktop)) quickRoots.Add(desktop);
            if (Directory.Exists(temp)) quickRoots.Add(temp);

            if (quickRoots.Count == 0)
            {
                MessageBox.Show("Could not locate Quick Scan folders.", "Error", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            txtTarget.Text = string.Join("; ", quickRoots);
            StartDriveScanNew(quickRoots);
        }

        private void StartSelectedDrivesScan()
        {
            var selected = driveCheckBoxes.Where(c => c.Checked).Select(c => c.Tag as string).Where(s => !string.IsNullOrEmpty(s)).ToList();
            if (selected.Count == 0)
            {
                MessageBox.Show("Please check at least one drive checkbox above.", "Drive Selection", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            activeScanMode = "Drive";
            txtTarget.Text = string.Join("; ", selected);
            StartDriveScanNew(selected);
        }

        private async void StartDriveScanNew(List<string> roots)
        {
            if (driveScanner.IsRunning)
            {
                MessageBox.Show("A scan is already running. Please stop it first before starting a new scan.", "Scan Active", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            if (roots == null || roots.Count == 0) return;
            lastScannedRoots = new List<string>(roots);

            scanResultsList.Clear();
            lvResults.Items.Clear();
            txtScanDetails.Clear();
            if (scanRadar != null) scanRadar.SetMetrics(0, 0);

            // Snapshot UI cloud settings safely once before background execution (never call Invoke per file!)
            bool useCloud = chkAutoCloudCheck != null && chkAutoCloudCheck.Checked;
            string cloudProvider = (cbCloudProvider != null && cbCloudProvider.SelectedItem != null)
                ? cbCloudProvider.SelectedItem.ToString()
                : "CIRCL";
            string vtKey = txtVtApiKey != null ? txtVtApiKey.Text.Trim() : "";
            bool recursive = chkSubfolders == null || chkSubfolders.Checked;

            // Advance expected UI session id before launching so stale callbacks are rejected
            uiScanSessionId = driveScanner.ActiveSessionId + 1;

            UpdateScanUiState(ScanUiState.Scanning);
            scanStopwatch.Restart();
            tmrScanElapsed.Start();
            UpdateSystemHealthStatus();

            string rootSummary = string.Join("; ", roots);
            lblScanProgress.Text = "Starting " + activeScanMode + " scan on: " + rootSummary;
            LogLiveEvent("Starting " + activeScanMode + " scan on: " + rootSummary, Color.FromArgb(0, 229, 255));

            await driveScanner.StartDriveScanAsync(
                roots,
                (filePath, isBatch) => ThreatAnalyzerService.AnalyzeFile(filePath, useCloud, cloudProvider, vtKey, isBatch),
                recursive);
        }

        private void UpdateDriveScanUI(DriveScanProgressEventArgs e)
        {
            if (e == null || e.SessionId != driveScanner.ActiveSessionId) return;
            if (!isScanningActive) return;

            string shortDir = string.IsNullOrEmpty(e.CurrentDirectory) ? "" : e.CurrentDirectory;
            if (shortDir.Length > 68) shortDir = "..." + shortDir.Substring(shortDir.Length - 65);
            string fileName = string.IsNullOrEmpty(e.CurrentFile) ? "" : Path.GetFileName(e.CurrentFile);

            lblScanProgress.Text = string.Format("Scanned: {0:N0} | Threats: {1} | {2}\\{3}",
                e.FilesScanned, e.ThreatsFound, shortDir, fileName);

            if (scanRadar != null)
                scanRadar.SetMetrics(e.FilesScanned, e.ThreatsFound);

            if (e.ResultItem != null)
            {
                bool showClean = chkShowCleanFiles == null || chkShowCleanFiles.Checked;
                if (e.IsThreat || showClean)
                {
                    AddScanResultToView(e.ResultItem);
                }

                if (e.IsThreat)
                {
                    activeThreatCount = scanResultsList.Count(x =>
                        x.ThreatScore >= 40 &&
                        x.ThreatVerdict != "QUARANTINED" &&
                        x.ThreatVerdict != "DELETED" &&
                        x.ThreatVerdict != "WHITELISTED");
                    UpdateDashboardCounters();
                    UpdateSystemHealthStatus();

                    if (e.ResultItem.ThreatScore >= 60 && toastBanner != null)
                    {
                        toastBanner.ShowAlert(
                            "Threat Detected: " + e.ResultItem.ThreatName,
                            Path.GetFileName(e.ResultItem.FilePath) + " (Score: " + e.ResultItem.ThreatScore + "/100)",
                            "Inspect", () => { SelectNavTab(1, true); });
                        try { System.Media.SystemSounds.Exclamation.Play(); } catch { }
                    }
                }
            }
        }

        private void OnDriveScanFinished(DriveScanCompletedEventArgs e)
        {
            if (e != null && e.SessionId != driveScanner.ActiveSessionId) return;

            scanStopwatch.Stop();
            tmrScanElapsed.Stop();

            int totalScanned = e != null ? e.TotalFilesScanned : driveScanner.TotalFilesScanned;
            int threatsFound = e != null ? e.TotalThreatsFound : driveScanner.TotalThreatsFound;
            bool wasCancelled = e != null && e.WasCancelled;

            if (scanRadar != null)
                scanRadar.SetMetrics(totalScanned, threatsFound);

            if (wasCancelled)
            {
                UpdateScanUiState(ScanUiState.Stopped);
                lblScanProgress.Text = string.Format("⏹ Scan stopped by user after {0:N0} files ({1} threats flagged).", totalScanned, threatsFound);
                lblScanSpeed.Text = string.Format("Stopped at {0:mm\\:ss} | {1:N0} inspected | {2} threats", scanStopwatch.Elapsed, totalScanned, threatsFound);
                UpdateSystemHealthStatus();
                LogLiveEvent(string.Format("Scan stopped after {0:N0} files ({1} threats).", totalScanned, threatsFound), Color.Orange);
                return;
            }

            UpdateScanUiState(ScanUiState.Completed);
            lblScanProgress.Text = string.Format("✔ Scan Completed! Inspected {0:N0} files. Found {1} threats.", totalScanned, threatsFound);
            lblScanSpeed.Text = string.Format("Finished in {0:mm\\:ss} | {1:N0} files processed | {2} threats | ◆ {3} MB",
                scanStopwatch.Elapsed, totalScanned, threatsFound, GC.GetTotalMemory(false) / (1024 * 1024));

            UpdateDashboardCounters();
            UpdateSystemHealthStatus();
            LogLiveEvent(string.Format("Deep scan completed: {0:N0} files inspected, {1} threats flagged.", totalScanned, threatsFound),
                (threatsFound > 0) ? Color.FromArgb(255, 82, 82) : Color.LightGreen);
        }

        private void StartAntivirusScan()
        {
            string raw = txtTarget.Text.Trim();
            if (string.IsNullOrEmpty(raw))
            {
                MessageBox.Show("Please specify a file, folder, or drive — or click Quick Scan / Drive Scan.", "Target Required", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            var roots = raw.Split(new char[] { ';' }, StringSplitOptions.RemoveEmptyEntries)
                           .Select(p => p.Trim())
                           .Where(p => File.Exists(p) || Directory.Exists(p))
                           .ToList();

            if (roots.Count == 0)
            {
                MessageBox.Show("None of the specified target paths exist:\n" + raw, "Invalid Target", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            activeScanMode = roots.Count == 1 && File.Exists(roots[0]) ? "Single File" : (roots.Count > 1 ? "Multi-Target" : "Folder");
            StartDriveScanNew(roots);
        }

        private void RescanLastTarget()
        {
            if (lastScannedRoots != null && lastScannedRoots.Count > 0)
            {
                StartDriveScanNew(new List<string>(lastScannedRoots));
            }
            else
            {
                StartAntivirusScan();
            }
        }

        private void StartFullDriveScan()
        {
            var drives = DriveInfo.GetDrives()
                .Where(d => d.IsReady && (d.DriveType == DriveType.Fixed || d.DriveType == DriveType.Removable))
                .ToList();

            if (drives.Count == 0)
            {
                MessageBox.Show("No drives available to scan.", "No Drives", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            using (Form dlg = new Form())
            {
                dlg.Text = "Select Drives to Scan";
                dlg.Size = new Size(390, 340);
                dlg.StartPosition = FormStartPosition.CenterParent;
                dlg.BackColor = Color.FromArgb(22, 25, 34);
                dlg.ForeColor = Color.White;
                dlg.FormBorderStyle = FormBorderStyle.FixedDialog;
                dlg.MaximizeBox = false;
                dlg.MinimizeBox = false;

                Label lblInstr = new Label
                {
                    Text = "Select one or more drives to scan:",
                    Location = new Point(12, 10),
                    AutoSize = true,
                    Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
                    ForeColor = Color.FromArgb(0, 229, 255)
                };
                dlg.Controls.Add(lblInstr);

                CheckedListBox clb = new CheckedListBox
                {
                    Location = new Point(12, 38),
                    Size = new Size(350, 190),
                    BackColor = Color.FromArgb(16, 18, 25),
                    ForeColor = Color.White,
                    BorderStyle = BorderStyle.FixedSingle,
                    CheckOnClick = true
                };

                foreach (var d in drives)
                {
                    string label = string.Format("{0} ({1}) — {2:N1} GB free / {3:N1} GB",
                        d.Name, d.VolumeLabel, d.AvailableFreeSpace / (1024.0 * 1024 * 1024),
                        d.TotalSize / (1024.0 * 1024 * 1024));
                    clb.Items.Add(label, d.Name.StartsWith("C", StringComparison.OrdinalIgnoreCase));
                }
                dlg.Controls.Add(clb);

                Button btnOk = new Button
                {
                    Text = "✦ START DRIVE SCAN",
                    Location = new Point(12, 240),
                    Size = new Size(215, 38),
                    BackColor = Color.FromArgb(0, 230, 118),
                    ForeColor = Color.Black,
                    Font = new Font("Segoe UI", 10f, FontStyle.Bold),
                    FlatStyle = FlatStyle.Flat,
                    DialogResult = DialogResult.OK
                };
                dlg.Controls.Add(btnOk);

                Button btnCancel = new Button
                {
                    Text = "Cancel",
                    Location = new Point(237, 240),
                    Size = new Size(125, 38),
                    BackColor = Color.FromArgb(35, 42, 60),
                    ForeColor = Color.White,
                    FlatStyle = FlatStyle.Flat,
                    DialogResult = DialogResult.Cancel
                };
                dlg.Controls.Add(btnCancel);

                dlg.AcceptButton = btnOk;
                dlg.CancelButton = btnCancel;

                if (dlg.ShowDialog(this) == DialogResult.OK)
                {
                    var selected = new List<string>();
                    for (int i = 0; i < clb.CheckedIndices.Count; i++)
                    {
                        selected.Add(drives[clb.CheckedIndices[i]].RootDirectory.FullName);
                    }

                    if (selected.Count == 0)
                    {
                        MessageBox.Show("Please select at least one drive.", "Selection Required", MessageBoxButtons.OK, MessageBoxIcon.Information);
                        return;
                    }

                    activeScanMode = "Drive";
                    txtTarget.Text = string.Join("; ", selected);
                    StartDriveScanNew(selected);
                }
            }
        }

        private ScanItemResult AnalyzeFileDeeply(string filePath)
        {
            bool useCloud = false;
            string provider = "CIRCL";
            string vtKey = "";
            try
            {
                if (this.IsHandleCreated && this.InvokeRequired)
                {
                    this.Invoke(new Action(() =>
                    {
                        useCloud = chkAutoCloudCheck != null && chkAutoCloudCheck.Checked;
                        provider = (cbCloudProvider != null && cbCloudProvider.SelectedItem != null) ? cbCloudProvider.SelectedItem.ToString() : "CIRCL";
                        vtKey = txtVtApiKey != null ? txtVtApiKey.Text.Trim() : "";
                    }));
                }
                else
                {
                    useCloud = chkAutoCloudCheck != null && chkAutoCloudCheck.Checked;
                    provider = (cbCloudProvider != null && cbCloudProvider.SelectedItem != null) ? cbCloudProvider.SelectedItem.ToString() : "CIRCL";
                    vtKey = txtVtApiKey != null ? txtVtApiKey.Text.Trim() : "";
                }
            }
            catch { }

            return ThreatAnalyzerService.AnalyzeFile(filePath, useCloud, provider, vtKey, false);
        }

        private void AddScanResultToView(ScanItemResult r)
        {
            scanResultsList.Add(r);
            var item = new ListViewItem(r.ThreatVerdict);
            item.SubItems.Add(r.ThreatName);
            item.SubItems.Add(r.ThreatScore.ToString());
            item.SubItems.Add(r.RecommendedAction);
            item.SubItems.Add(r.CloudIntelligence);
            item.SubItems.Add(r.FileName);
            item.SubItems.Add(r.FilePath);
            item.Tag = r;

            if (r.ThreatVerdict == "MALICIOUS")
            {
                item.BackColor = Color.FromArgb(60, 20, 25);
                item.ForeColor = Color.FromArgb(255, 120, 120);
                item.Checked = true;
            }
            else if (r.ThreatVerdict == "SUSPICIOUS")
            {
                item.BackColor = Color.FromArgb(50, 40, 20);
                item.ForeColor = Color.FromArgb(255, 210, 120);
            }
            else
            {
                item.ForeColor = Color.FromArgb(180, 220, 180);
            }

            lvResults.Items.Add(item);
        }

        #endregion

        #region TAB 2: Web & URL Shield (INTERACTIVE & DYNAMIC)
        private void BuildWebShieldTab(TabPage tab)
        {
            tab.BackColor = Color.FromArgb(20, 23, 32);

            Panel top = new Panel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(14, 10, 14, 10), BackColor = Color.FromArgb(24, 28, 40) };
            var tlp = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, ColumnCount = 1, RowCount = 4, BackColor = Color.Transparent };
            tlp.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));

            Label lblTitle = new Label { Text = "◈ Real-Time Web & URL Phishing Shield", UseMnemonic = false, Font = new Font("Segoe UI", 11f, FontStyle.Bold), ForeColor = Color.FromArgb(0, 229, 255), AutoSize = true, Margin = new Padding(0, 0, 0, 2) };
            Label lblDesc = new Label { Text = "Inspects URLs against domain typosquatting, high-risk TLDs, and queries the live URLhaus malware database.", Font = new Font("Segoe UI", 8.5f), ForeColor = Color.FromArgb(170, 180, 200), AutoSize = true, Margin = new Padding(0, 0, 0, 10) };

            var tlpUrlRow = new TableLayoutPanel { Dock = DockStyle.Top, Height = 34, ColumnCount = 4, RowCount = 1, Margin = new Padding(0, 0, 0, 8), BackColor = Color.Transparent };
            tlpUrlRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            tlpUrlRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
            tlpUrlRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            tlpUrlRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            tlpUrlRow.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));

            Label lblUrl = new Label { Text = "Target URL:", AutoSize = true, Anchor = AnchorStyles.Left, Font = new Font("Segoe UI", 9f, FontStyle.Bold), ForeColor = Color.White, Margin = new Padding(0, 0, 8, 0) };
            txtUrlTarget = new TextBox { Dock = DockStyle.Fill, Margin = new Padding(0, 4, 8, 4), BackColor = Color.FromArgb(14, 17, 25), ForeColor = Color.White, BorderStyle = BorderStyle.FixedSingle, Font = new Font("Segoe UI", 9.5f) };
            txtUrlTarget.Text = "http://secure-paypal-login.account-verify.xyz/update";
            btnScanUrl = new Button { Text = "✦ INSPECT URL", Size = new Size(140, 30), Margin = new Padding(0, 1, 6, 1), BackColor = Color.FromArgb(0, 229, 255), ForeColor = Color.Black, Font = new Font("Segoe UI", 9f, FontStyle.Bold), FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnPasteScanUrl = new Button { Text = "▤ Paste Clipboard", Size = new Size(145, 30), Margin = new Padding(0, 1, 0, 1), BackColor = Color.FromArgb(35, 45, 68), ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnScanUrl.FlatAppearance.BorderSize = 0;
            btnPasteScanUrl.FlatAppearance.BorderSize = 0;

            tlpUrlRow.Controls.Add(lblUrl, 0, 0);
            tlpUrlRow.Controls.Add(txtUrlTarget, 1, 0);
            tlpUrlRow.Controls.Add(btnScanUrl, 2, 0);
            tlpUrlRow.Controls.Add(btnPasteScanUrl, 3, 0);

            FlowLayoutPanel flpPresets = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, WrapContents = true, BackColor = Color.Transparent, Margin = new Padding(0) };
            btnTestPhishUrl = new Button { Text = "⚠ Test Phishing Site", Size = new Size(160, 28), Margin = new Padding(0, 0, 8, 4), BackColor = Color.FromArgb(35, 45, 68), ForeColor = Color.FromArgb(255, 200, 0), FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnTestMalwareUrl = new Button { Text = "■ Test Malware IP", Size = new Size(155, 28), Margin = new Padding(0, 0, 8, 4), BackColor = Color.FromArgb(35, 45, 68), ForeColor = Color.FromArgb(255, 82, 82), FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnTestCleanUrl = new Button { Text = "● Test Safe Site", Size = new Size(145, 28), Margin = new Padding(0, 0, 14, 4), BackColor = Color.FromArgb(35, 45, 68), ForeColor = Color.FromArgb(0, 230, 118), FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            foreach (var b in new[] { btnTestPhishUrl, btnTestMalwareUrl, btnTestCleanUrl }) b.FlatAppearance.BorderSize = 0;
            chkAutoUrlClipboard = new CheckBox { Text = "⚡ Auto-Scan Copied Web Links (Live Clipboard Shield)", AutoSize = true, Checked = true, Margin = new Padding(0, 5, 0, 4), Font = new Font("Segoe UI", 8.5f, FontStyle.Bold), ForeColor = Color.FromArgb(0, 230, 118) };
            flpPresets.Controls.AddRange(new Control[] { btnTestPhishUrl, btnTestMalwareUrl, btnTestCleanUrl, chkAutoUrlClipboard });

            tlp.Controls.Add(lblTitle, 0, 0);
            tlp.Controls.Add(lblDesc, 0, 1);
            tlp.Controls.Add(tlpUrlRow, 0, 2);
            tlp.Controls.Add(flpPresets, 0, 3);
            top.Controls.Add(tlp);

            btnScanUrl.Click += (s, e) => ExecuteUrlScan(txtUrlTarget.Text);
            btnPasteScanUrl.Click += (s, e) =>
            {
                if (Clipboard.ContainsText())
                {
                    txtUrlTarget.Text = Clipboard.GetText().Trim();
                    ExecuteUrlScan(txtUrlTarget.Text);
                }
            };
            btnTestPhishUrl.Click += (s, e) => { txtUrlTarget.Text = "http://secure-paypal-login.account-verify.xyz/update"; ExecuteUrlScan(txtUrlTarget.Text); };
            btnTestMalwareUrl.Click += (s, e) => { txtUrlTarget.Text = "http://185.220.101.5/dropper_payload.exe"; ExecuteUrlScan(txtUrlTarget.Text); };
            btnTestCleanUrl.Click += (s, e) => { txtUrlTarget.Text = "https://www.google.com"; ExecuteUrlScan(txtUrlTarget.Text); };

            // Verdict Banner (Responsive TableLayoutPanel)
            Panel pnlVerdict = new Panel { Dock = DockStyle.Top, Height = 64, Padding = new Padding(14, 8, 14, 8), BackColor = Color.FromArgb(18, 21, 31) };
            var tlpVerdict = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 2, BackColor = Color.Transparent };
            tlpVerdict.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 55F));
            tlpVerdict.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 45F));
            tlpVerdict.RowStyles.Add(new RowStyle(SizeType.Percent, 55F));
            tlpVerdict.RowStyles.Add(new RowStyle(SizeType.Percent, 45F));

            lblUrlVerdictBadge = new Label { Text = "VERDICT: READY", Font = new Font("Segoe UI", 11.5f, FontStyle.Bold), ForeColor = Color.FromArgb(0, 230, 118), Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft };
            lblUrlRiskScore = new Label { Text = "Risk Score: 0/100", Font = new Font("Segoe UI", 9.5f, FontStyle.Bold), ForeColor = Color.Gainsboro, Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft };
            pbUrlRisk = new ModernProgressBar { Dock = DockStyle.Fill, Height = 12, Margin = new Padding(12, 6, 0, 4), Value = 0, BarColor = Color.FromArgb(0, 230, 118) };

            tlpVerdict.Controls.Add(lblUrlVerdictBadge, 0, 0);
            tlpVerdict.Controls.Add(lblUrlRiskScore, 0, 1);
            tlpVerdict.Controls.Add(pbUrlRisk, 1, 1);
            pnlVerdict.Controls.Add(tlpVerdict);

            SplitContainer split = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal, SplitterDistance = 240, SplitterWidth = 5, BackColor = Color.FromArgb(32, 38, 54) };
            lvUrlFlags = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true };
            lvUrlFlags.Columns.Add("Threat Indicator / Phishing Heuristic", 680);
            StyleDarkListView(lvUrlFlags);

            txtUrlDetails = new RichTextBox { Dock = DockStyle.Fill, ReadOnly = true, BorderStyle = BorderStyle.None, BackColor = Color.FromArgb(14, 16, 22), ForeColor = Color.PaleGreen, Font = new Font("Consolas", 9f) };

            split.Panel1.Controls.Add(lvUrlFlags);
            split.Panel2.Controls.Add(txtUrlDetails);

            tab.Controls.Add(split);
            tab.Controls.Add(pnlVerdict);
            tab.Controls.Add(top);

            tmrClipboardWatcher = new Timer { Interval = 1500 };
            tmrClipboardWatcher.Tick += (s, e) =>
            {
                if (!chkAutoUrlClipboard.Checked) return;
                try
                {
                    if (Clipboard.ContainsText())
                    {
                        string txt = Clipboard.GetText().Trim();
                        if (txt != lastClipboardText && (txt.StartsWith("http://") || txt.StartsWith("https://")))
                        {
                            lastClipboardText = txt;
                            var res = UrlScannerService.AnalyzeUrl(txt, txtVtApiKey != null ? txtVtApiKey.Text : null);
                            if (res.RiskScore >= 40)
                            {
                                toastBanner.ShowAlert("Phishing / Malicious Link in Clipboard!",
                                    txt + " (Risk: " + res.RiskScore + "/100 - " + res.Verdict + ")",
                                    "Inspect Link", () =>
                                    {
                                        SelectNavTab(2, true);
                                        txtUrlTarget.Text = txt;
                                        ExecuteUrlScan(txt);
                                    });
                                try { System.Media.SystemSounds.Exclamation.Play(); } catch { }
                            }
                        }
                    }
                }
                catch { }
            };
            tmrClipboardWatcher.Start();
        }

        private void ExecuteUrlScan(string targetUrl)
        {
            string key = txtVtApiKey != null ? txtVtApiKey.Text.Trim() : null;
            var res = UrlScannerService.AnalyzeUrl(targetUrl, key);

            lblUrlVerdictBadge.Text = "VERDICT: " + res.Verdict;
            lblUrlRiskScore.Text = "Risk Score: " + res.RiskScore + "/100 (" + res.Category + ")";
            pbUrlRisk.Value = res.RiskScore;

            if (res.RiskScore >= 70)
            {
                lblUrlVerdictBadge.ForeColor = Color.FromArgb(255, 82, 82);
                pbUrlRisk.BarColor = Color.FromArgb(255, 82, 82);
            }
            else if (res.RiskScore >= 35)
            {
                lblUrlVerdictBadge.ForeColor = Color.FromArgb(255, 200, 0);
                pbUrlRisk.BarColor = Color.FromArgb(255, 200, 0);
            }
            else
            {
                lblUrlVerdictBadge.ForeColor = Color.FromArgb(0, 230, 118);
                pbUrlRisk.BarColor = Color.FromArgb(0, 230, 118);
            }

            lvUrlFlags.Items.Clear();
            foreach (var f in res.Flags)
            {
                var item = new ListViewItem(f);
                item.ForeColor = Color.FromArgb(255, 120, 120);
                lvUrlFlags.Items.Add(item);
            }

            txtUrlDetails.Text = res.Details;
            LogLiveEvent("Web Shield scanned: " + res.Url + " -> " + res.Verdict, (res.RiskScore >= 40) ? Color.FromArgb(255, 82, 82) : Color.LightGreen);
            UpdateSystemHealthStatus();
        }
        #endregion

        #region TAB 3: Live Network Monitor & Intrusion Alerts
        private void BuildNetworkTab(TabPage tab)
        {
            tab.BackColor = Color.FromArgb(20, 23, 32);

            Panel top = new Panel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(12, 10, 12, 10), BackColor = Color.FromArgb(24, 28, 40) };
            var tlpNet = new TableLayoutPanel { Dock = DockStyle.Top, Height = 36, ColumnCount = 4, RowCount = 1, BackColor = Color.Transparent };
            tlpNet.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            tlpNet.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
            tlpNet.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            tlpNet.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            tlpNet.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));

            btnRefreshNet = new Button { Text = "↻ Refresh Sockets", Size = new Size(140, 30), Margin = new Padding(0, 2, 12, 2), BackColor = Color.FromArgb(35, 45, 68), ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnRefreshNet.FlatAppearance.BorderSize = 0;
            chkAutoNetAlerts = new CheckBox { Text = "⚡ Auto-Detect & Alert on Malicious C2 / Intrusion Sockets", UseMnemonic = false, AutoSize = true, Anchor = AnchorStyles.Left, Checked = true, Font = new Font("Segoe UI", 9f, FontStyle.Bold), ForeColor = Color.FromArgb(0, 229, 255) };
            lblNetStats = new Label { AutoSize = true, Anchor = AnchorStyles.Right, Text = "Sockets: 0", ForeColor = Color.Gainsboro, Margin = new Padding(8, 0, 12, 0) };
            btnKillConnProcess = new Button { Text = "■ Terminate Socket Process", Size = new Size(195, 30), Margin = new Padding(0, 2, 0, 2), BackColor = Color.FromArgb(255, 82, 82), ForeColor = Color.White, Font = new Font("Segoe UI", 8.5f, FontStyle.Bold), FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnKillConnProcess.FlatAppearance.BorderSize = 0;

            btnRefreshNet.Click += (s, e) => RefreshNetworkConnections();
            btnKillConnProcess.Click += (s, e) => TerminateSelectedSocketProcess();

            tlpNet.Controls.Add(btnRefreshNet, 0, 0);
            tlpNet.Controls.Add(chkAutoNetAlerts, 1, 0);
            tlpNet.Controls.Add(lblNetStats, 2, 0);
            tlpNet.Controls.Add(btnKillConnProcess, 3, 0);
            top.Controls.Add(tlpNet);

            lvActiveConnections = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true };
            lvActiveConnections.Columns.Add("Protocol", 75);
            lvActiveConnections.Columns.Add("Local Address", 140);
            lvActiveConnections.Columns.Add("Local Port", 90);
            lvActiveConnections.Columns.Add("Remote Address", 150);
            lvActiveConnections.Columns.Add("Remote Port", 90);
            lvActiveConnections.Columns.Add("State", 110);
            lvActiveConnections.Columns.Add("Threat Assessment / C2 Warning", 340);
            StyleDarkListView(lvActiveConnections);

            tab.Controls.Add(lvActiveConnections);
            tab.Controls.Add(top);
        }

        private void RefreshNetworkConnections()
        {
            if (isRefreshingNet) return;
            isRefreshingNet = true;

            Task.Run(() =>
            {
                try
                {
                    var conns = NetworkAlertService.ScanConnections();
                    if (IsDisposed || !IsHandleCreated) return;
                    BeginInvoke(new Action(() =>
                    {
                        try
                        {
                            lvActiveConnections.BeginUpdate();
                            lvActiveConnections.Items.Clear();

                            int suspiciousCount = 0;
                            foreach (var c in conns)
                            {
                                bool isBrandNew = !previousNetKeys.Contains(c.Key);
                                var item = new ListViewItem(c.Protocol);
                                item.SubItems.Add(c.LocalAddress);
                                item.SubItems.Add(c.LocalPort.ToString());
                                item.SubItems.Add(c.RemoteAddress);
                                item.SubItems.Add(c.RemotePort.ToString());
                                item.SubItems.Add(c.State);
                                item.SubItems.Add(c.IsSuspicious ? "⚠ " + c.SuspicionReason : (isBrandNew ? "⚡ [ACTIVE SOCKET]" : "Normal Traffic"));
                                item.Tag = c;

                                if (c.IsSuspicious)
                                {
                                    item.BackColor = Color.FromArgb(60, 20, 25);
                                    item.ForeColor = Color.FromArgb(255, 110, 110);
                                    suspiciousCount++;
                                }
                                else if (isBrandNew)
                                {
                                    item.ForeColor = Color.FromArgb(0, 229, 255);
                                }

                                lvActiveConnections.Items.Add(item);
                            }
                            lvActiveConnections.EndUpdate();

                            previousNetKeys = new HashSet<string>(conns.Select(x => x.Key));
                            lblNetStats.Text = string.Format("Total: {0} Sockets | Suspicious/Alerts: {1}", conns.Count, suspiciousCount);
                        }
                        catch { }
                        finally { isRefreshingNet = false; }
                    }));
                }
                catch { isRefreshingNet = false; }
            });
        }

        private void TerminateSelectedSocketProcess()
        {
            if (lvActiveConnections.SelectedItems.Count == 0)
            {
                MessageBox.Show("Please select a network connection from the list.", "Selection Needed", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            var conn = lvActiveConnections.SelectedItems[0].Tag as NetworkConnectionInfo;
            if (conn != null)
            {
                if (SecurityPermissions.RequestProcessKillPermission("Remote Endpoint: " + conn.RemoteAddress + ":" + conn.RemotePort, 0))
                {
                    MessageBox.Show("Socket endpoint flagged and scheduled for isolation.", "Security Action Applied", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    RefreshNetworkConnections();
                    UpdateSystemHealthStatus();
                }
            }
        }
        #endregion

        #region TAB 4: Smart Email & Spam Filter (INTERACTIVE & DYNAMIC)
        private void BuildEmailFilterTab(TabPage tab)
        {
            tab.BackColor = Color.FromArgb(20, 23, 32);

            Panel top = new Panel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(12, 10, 12, 10), BackColor = Color.FromArgb(24, 28, 40) };
            var tlpEmail = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, ColumnCount = 1, RowCount = 3, BackColor = Color.Transparent };
            tlpEmail.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));

            Label lblTitle = new Label { Text = "✉ Smart Phishing & Spam Email Defense System", UseMnemonic = false, Font = new Font("Segoe UI", 11f, FontStyle.Bold), ForeColor = Color.FromArgb(0, 229, 255), AutoSize = true, Margin = new Padding(0, 0, 0, 8) };

            var tlpFileRow = new TableLayoutPanel { Dock = DockStyle.Top, Height = 32, ColumnCount = 3, RowCount = 1, Margin = new Padding(0, 0, 0, 8), BackColor = Color.Transparent };
            tlpFileRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            tlpFileRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
            tlpFileRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            tlpFileRow.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));

            Label lblFile = new Label { Text = "Email File (.eml):", AutoSize = true, Anchor = AnchorStyles.Left, ForeColor = Color.White, Margin = new Padding(0, 0, 8, 0) };
            txtEmailPath = new TextBox { Dock = DockStyle.Fill, Margin = new Padding(0, 3, 8, 3), BackColor = Color.FromArgb(14, 17, 25), ForeColor = Color.White, BorderStyle = BorderStyle.FixedSingle };
            btnBrowseEmail = new Button { Text = "Browse .EML...", Size = new Size(120, 28), Margin = new Padding(0, 1, 0, 1), BackColor = Color.FromArgb(35, 45, 68), ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnBrowseEmail.FlatAppearance.BorderSize = 0;

            tlpFileRow.Controls.Add(lblFile, 0, 0);
            tlpFileRow.Controls.Add(txtEmailPath, 1, 0);
            tlpFileRow.Controls.Add(btnBrowseEmail, 2, 0);

            FlowLayoutPanel flpBtns = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, WrapContents = true, BackColor = Color.Transparent, Margin = new Padding(0) };
            btnScanEmail = new Button { Text = "⌕ ANALYZE EMAIL", Size = new Size(150, 30), Margin = new Padding(0, 0, 8, 4), BackColor = Color.FromArgb(0, 230, 118), ForeColor = Color.Black, Font = new Font("Segoe UI", 8.8f, FontStyle.Bold), FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnSamplePhishEmail = new Button { Text = "⚡ Phishing Sample", Size = new Size(145, 30), Margin = new Padding(0, 0, 8, 4), BackColor = Color.FromArgb(35, 45, 68), ForeColor = Color.FromArgb(255, 82, 82), FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnSampleRansomEmail = new Button { Text = "⚡ Ransomware Sample", Size = new Size(165, 30), Margin = new Padding(0, 0, 8, 4), BackColor = Color.FromArgb(35, 45, 68), ForeColor = Color.FromArgb(255, 200, 0), FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnSampleCleanEmail = new Button { Text = "● Clean Sample", Size = new Size(130, 30), Margin = new Padding(0, 0, 8, 4), BackColor = Color.FromArgb(35, 45, 68), ForeColor = Color.FromArgb(0, 230, 118), FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnDefangUrls = new Button { Text = "✧ Defang URLs", Size = new Size(130, 30), Margin = new Padding(0, 0, 8, 4), BackColor = Color.FromArgb(35, 45, 68), ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnClearEmail = new Button { Text = "✕ Clear", Size = new Size(90, 30), Margin = new Padding(0, 0, 0, 4), BackColor = Color.FromArgb(35, 45, 68), ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            foreach (var b in new[] { btnScanEmail, btnSamplePhishEmail, btnSampleRansomEmail, btnSampleCleanEmail, btnDefangUrls, btnClearEmail }) b.FlatAppearance.BorderSize = 0;
            flpBtns.Controls.AddRange(new Control[] { btnScanEmail, btnSamplePhishEmail, btnSampleRansomEmail, btnSampleCleanEmail, btnDefangUrls, btnClearEmail });

            tlpEmail.Controls.Add(lblTitle, 0, 0);
            tlpEmail.Controls.Add(tlpFileRow, 0, 1);
            tlpEmail.Controls.Add(flpBtns, 0, 2);
            top.Controls.Add(tlpEmail);

            btnBrowseEmail.Click += (s, e) =>
            {
                using (OpenFileDialog ofd = new OpenFileDialog { Filter = "Email Files (*.eml;*.msg;*.txt)|*.eml;*.msg;*.txt|All Files (*.*)|*.*" })
                {
                    if (ofd.ShowDialog() == DialogResult.OK)
                    {
                        txtEmailPath.Text = ofd.FileName;
                        txtEmailContent.Text = File.ReadAllText(ofd.FileName);
                        ExecuteEmailScan(txtEmailContent.Text);
                    }
                }
            };

            btnSamplePhishEmail.Click += (s, e) =>
            {
                txtEmailContent.Text =
                    "From: PayPal Security Team <support@paypa1-update.xyz>\r\n" +
                    "Reply-To: attacker-drainer@anonymous-mail.top\r\n" +
                    "Subject: URGENT: Your PayPal account has been suspended!\r\n\r\n" +
                    "Dear Customer,\r\n\r\n" +
                    "We detected unauthorized transactions from an unknown IP address on your account.\r\n" +
                    "Action required immediately! Please verify your account and confirm identity within 24 hours to prevent permanent closure.\r\n\r\n" +
                    "Click here to restore access: https://paypa1-verify-account.top/login.php\r\n\r\n" +
                    "Content-Disposition: attachment; filename=\"invoice_proof.pdf.exe\"\r\n";
                ExecuteEmailScan(txtEmailContent.Text);
            };

            btnSampleRansomEmail.Click += (s, e) =>
            {
                txtEmailContent.Text =
                    "From: Accounting Accounts Payable <invoice@billing-quick-wire.xyz>\r\n" +
                    "Subject: OVERDUE INVOICE #89281 - Immediate Payment Required\r\n\r\n" +
                    "Please review the attached invoice order document immediately to confirm wire transfer details.\r\n" +
                    "Enable macros upon opening to decrypt billing schedule.\r\n\r\n" +
                    "Content-Disposition: attachment; filename=\"payment_order_encrypted.xlsm\"\r\n";
                ExecuteEmailScan(txtEmailContent.Text);
            };

            btnSampleCleanEmail.Click += (s, e) =>
            {
                txtEmailContent.Text =
                    "From: engineering-team@corporate-domain.com\r\n" +
                    "Subject: Sprint Review Agenda - Tuesday 10:00 AM\r\n\r\n" +
                    "Hi Team,\r\n\r\n" +
                    "Here is the agenda for our upcoming sprint retrospective. Please review the notes on the internal wiki before our sync.\r\n\r\n" +
                    "Best regards,\r\nEngineering Lead\r\n";
                ExecuteEmailScan(txtEmailContent.Text);
            };

            btnDefangUrls.Click += (s, e) =>
            {
                txtEmailContent.Text = txtEmailContent.Text
                    .Replace("http://", "hxxp://")
                    .Replace("https://", "hxxps://");
                ExecuteEmailScan(txtEmailContent.Text);
            };

            btnClearEmail.Click += (s, e) =>
            {
                txtEmailContent.Clear();
                lvEmailIndicators.Items.Clear();
                txtEmailReport.Clear();
                lblEmailVerdictBadge.Text = "VERDICT: READY";
                lblEmailVerdictBadge.ForeColor = Color.FromArgb(0, 230, 118);
                lblEmailRiskScore.Text = "Phishing Risk: 0/100";
                UpdateSystemHealthStatus();
            };

            btnScanEmail.Click += (s, e) => ExecuteEmailScan(txtEmailContent.Text);

            // Dynamic Live Typing Analyzer (Debounced)
            const string emailPlaceholder = "(Paste raw email headers/message here or load a sample above...)";
            tmrEmailDebounce = new Timer { Interval = 400 };
            tmrEmailDebounce.Tick += (s, e) =>
            {
                tmrEmailDebounce.Stop();
                string txt = txtEmailContent.Text;
                if (!string.IsNullOrWhiteSpace(txt) && txt.Length > 20 && txt != emailPlaceholder)
                {
                    ExecuteEmailScan(txt);
                }
            };
            txtEmailContent = new RichTextBox { Dock = DockStyle.Fill, BorderStyle = BorderStyle.None, BackColor = Color.FromArgb(14, 16, 22), ForeColor = Color.White, Font = new Font("Consolas", 9f) };
            txtEmailContent.Enter += (s, e) =>
            {
                if (txtEmailContent.Text == emailPlaceholder)
                    txtEmailContent.Clear();
            };
            txtEmailContent.TextChanged += (s, e) =>
            {
                if (txtEmailContent.Text == emailPlaceholder) return;
                tmrEmailDebounce.Stop();
                tmrEmailDebounce.Start();
            };

            Panel pnlVerdict = new Panel { Dock = DockStyle.Top, Height = 58, Padding = new Padding(12, 8, 12, 8), BackColor = Color.FromArgb(18, 21, 31) };
            lblEmailVerdictBadge = new Label { Text = "VERDICT: READY", Font = new Font("Segoe UI", 11.5f, FontStyle.Bold), ForeColor = Color.FromArgb(0, 230, 118), Location = new Point(12, 8), AutoSize = true };
            lblEmailRiskScore = new Label { Text = "Phishing Risk: 0/100", Font = new Font("Segoe UI", 9.5f, FontStyle.Bold), ForeColor = Color.Gainsboro, Location = new Point(12, 33), AutoSize = true };
            pnlVerdict.Controls.Add(lblEmailVerdictBadge);
            pnlVerdict.Controls.Add(lblEmailRiskScore);

            SplitContainer split = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal, SplitterDistance = 210, SplitterWidth = 5, BackColor = Color.FromArgb(32, 38, 54) };

            txtEmailContent.Text = "(Paste raw email headers/message here or load a sample above...)";

            SplitContainer splitLower = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Vertical, SplitterDistance = 500, SplitterWidth = 5, BackColor = Color.FromArgb(32, 38, 54) };
            lvEmailIndicators = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true };
            lvEmailIndicators.Columns.Add("Threat Indicator / Social Engineering Cue", 480);
            StyleDarkListView(lvEmailIndicators);

            txtEmailReport = new RichTextBox { Dock = DockStyle.Fill, ReadOnly = true, BorderStyle = BorderStyle.None, BackColor = Color.FromArgb(14, 16, 22), ForeColor = Color.PaleGreen, Font = new Font("Consolas", 8.5f) };

            splitLower.Panel1.Controls.Add(lvEmailIndicators);
            splitLower.Panel2.Controls.Add(txtEmailReport);

            split.Panel1.Controls.Add(txtEmailContent);
            split.Panel2.Controls.Add(splitLower);

            tab.Controls.Add(split);
            tab.Controls.Add(pnlVerdict);
            tab.Controls.Add(top);
        }

        private void ExecuteEmailScan(string content)
        {
            var res = SmartEmailScannerService.ScanEmailContent(content);

            lblEmailVerdictBadge.Text = "VERDICT: " + res.Verdict;
            lblEmailRiskScore.Text = "Phishing Hazard Score: " + res.RiskScore + "/100 (" + res.ThreatFlags.Count + " indicators detected)";

            if (res.RiskScore >= 65)
            {
                lblEmailVerdictBadge.ForeColor = Color.FromArgb(255, 82, 82);
            }
            else if (res.RiskScore >= 30)
            {
                lblEmailVerdictBadge.ForeColor = Color.FromArgb(255, 200, 0);
            }
            else
            {
                lblEmailVerdictBadge.ForeColor = Color.FromArgb(0, 230, 118);
            }

            lvEmailIndicators.Items.Clear();
            foreach (var f in res.ThreatFlags)
            {
                var item = new ListViewItem(f);
                item.ForeColor = Color.FromArgb(255, 120, 120);
                lvEmailIndicators.Items.Add(item);
            }

            txtEmailReport.Text = res.AnalysisReport;
            LogLiveEvent("Email Filter analyzed: '" + res.Subject + "' -> " + res.Verdict, (res.RiskScore >= 30) ? Color.FromArgb(255, 82, 82) : Color.LightGreen);
            UpdateSystemHealthStatus();
        }
        #endregion

        #region TAB 5: Real-Time Shields, Whole-PC Watcher & USB Guard
        private readonly ConcurrentDictionary<string, DateTime> rtEventDebounce = new ConcurrentDictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);

        private void BuildRealtimeShieldTab(TabPage tab)
        {
            tab.BackColor = Color.FromArgb(20, 23, 32);

            Panel top = new Panel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(12, 10, 12, 10), BackColor = Color.FromArgb(24, 28, 40) };
            var tlpRt = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, ColumnCount = 1, RowCount = 2, BackColor = Color.Transparent };
            tlpRt.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));

            FlowLayoutPanel flpChecks = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, WrapContents = true, BackColor = Color.Transparent, Margin = new Padding(0, 0, 0, 6) };
            chkEnableRealtime = new CheckBox { Text = "✦ Whole-PC Live Shield (File Created / Renamed / Changed / Deleted + Threats)", UseMnemonic = false, AutoSize = true, Checked = true, Margin = new Padding(0, 4, 16, 4), Font = new Font("Segoe UI", 9.2f, FontStyle.Bold), ForeColor = Color.FromArgb(0, 230, 118) };
            chkEnableUsbShield = new CheckBox { Text = "⚡ USB Insertion Notify Only (Manual Scan in Tab 1)", UseMnemonic = false, AutoSize = true, Checked = false, Margin = new Padding(0, 4, 16, 4), ForeColor = Color.FromArgb(255, 200, 0) };
            chkEnableEmailScan = new CheckBox { Text = "✉ Background .EML Sniffer", UseMnemonic = false, AutoSize = true, Checked = true, Margin = new Padding(0, 4, 16, 4), ForeColor = Color.FromArgb(0, 230, 118) };
            chkShowThreatsOnly = new CheckBox { Text = "⚑ Threats & Alerts Only", UseMnemonic = false, AutoSize = true, Checked = false, Margin = new Padding(0, 4, 0, 4), ForeColor = Color.FromArgb(0, 229, 255) };
            flpChecks.Controls.AddRange(new Control[] { chkEnableRealtime, chkEnableUsbShield, chkEnableEmailScan, chkShowThreatsOnly });

            FlowLayoutPanel flpRtBtns = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, WrapContents = true, BackColor = Color.Transparent, Margin = new Padding(0) };
            Button btnDemoShieldTest = new Button { Text = "⚡ Test Live Shield", Size = new Size(145, 30), Margin = new Padding(0, 0, 8, 4), BackColor = Color.FromArgb(0, 180, 216), ForeColor = Color.Black, Font = new Font("Segoe UI", 8.5f, FontStyle.Bold), FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnClearRealtimeLogs = new Button { Text = "Clear Logs", Size = new Size(110, 30), Margin = new Padding(0, 0, 8, 4), BackColor = Color.FromArgb(35, 45, 68), ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnQuarantineAllRealtime = new Button { Text = "▣ Quarantine Flagged", Size = new Size(160, 30), Margin = new Padding(0, 0, 8, 4), BackColor = Color.Gold, ForeColor = Color.Black, Font = new Font("Segoe UI", 8.5f, FontStyle.Bold), FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnResetShieldStatus = new Button { Text = "✔ Resolve Alerts / Reset Shield", Size = new Size(205, 30), Margin = new Padding(0, 0, 0, 4), BackColor = Color.FromArgb(0, 200, 120), ForeColor = Color.Black, Font = new Font("Segoe UI", 8.5f, FontStyle.Bold), FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnDemoShieldTest.FlatAppearance.BorderSize = 0;
            btnClearRealtimeLogs.FlatAppearance.BorderSize = 0;
            btnQuarantineAllRealtime.FlatAppearance.BorderSize = 0;
            btnResetShieldStatus.FlatAppearance.BorderSize = 0;
            flpRtBtns.Controls.AddRange(new Control[] { btnDemoShieldTest, btnClearRealtimeLogs, btnQuarantineAllRealtime, btnResetShieldStatus });

            btnDemoShieldTest.Click += (s, e) =>
            {
                try
                {
                    if (chkEnableRealtime != null && !chkEnableRealtime.Checked)
                        chkEnableRealtime.Checked = true;
                    if (!Directory.Exists(rtDemoFolder))
                        Directory.CreateDirectory(rtDemoFolder);

                    string demoPath = Path.Combine(rtDemoFolder, "Xylon_Realtime_Demo_Threat.bin");
                    string simPayload =
                        "SIMULATED-REALTIME-SHIELD-DEMO (HARMLESS)\r\n" +
                        "CreateRemoteThread\r\nVirtualAllocEx\r\nWriteProcessMemory\r\nNtCreateThreadEx\r\n" +
                        "cmd.exe /c powershell -nop -exec bypass -WindowStyle Hidden -EncodedCommand\r\n" +
                        "http://192.168.66.100:4444/shellcode.dat\r\n";
                    File.WriteAllText(demoPath, simPayload);
                    LogLiveEvent("⚡ Dropped harmless live-shield test into Temp sandbox (Downloads left clean).", Color.FromArgb(0, 229, 255));
                }
                catch (Exception ex)
                {
                    MessageBox.Show("Demo drop failed: " + ex.Message, "Shield Demo", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
            };

            chkEnableRealtime.CheckedChanged += (s, e) =>
            {
                isRealtimeShieldArmed = chkEnableRealtime.Checked;
                if (rtFileWatcher != null) rtFileWatcher.EnableRaisingEvents = isRealtimeShieldArmed;
                if (rtDesktopWatcher != null) rtDesktopWatcher.EnableRaisingEvents = isRealtimeShieldArmed;
                foreach (var w in wholePcWatchers)
                {
                    try { w.EnableRaisingEvents = isRealtimeShieldArmed; } catch { }
                }
                chkEnableRealtime.ForeColor = isRealtimeShieldArmed ? Color.FromArgb(0, 230, 118) : Color.FromArgb(255, 179, 0);
                UpdateSystemHealthStatus();
                LogLiveEvent(isRealtimeShieldArmed ? "✦ Whole-PC Real-Time Shield armed." : "⚠ Whole-PC Real-Time Shield paused.", isRealtimeShieldArmed ? Color.LightGreen : Color.Orange);
            };

            chkEnableUsbShield.CheckedChanged += (s, e) =>
            {
                chkEnableUsbShield.ForeColor = chkEnableUsbShield.Checked ? Color.FromArgb(0, 230, 118) : Color.FromArgb(255, 200, 0);
                LogLiveEvent(chkEnableUsbShield.Checked ? "⚡ USB plug-in notification enabled (Manual Scan via Tab 1)." : "● USB plug-in alerts muted (Drives remain selectable in Tab 1).", chkEnableUsbShield.Checked ? Color.LightGreen : Color.Gainsboro);
            };

            chkEnableEmailScan.CheckedChanged += (s, e) =>
            {
                chkEnableEmailScan.ForeColor = chkEnableEmailScan.Checked ? Color.FromArgb(0, 230, 118) : Color.FromArgb(255, 179, 0);
                LogLiveEvent(chkEnableEmailScan.Checked ? "✉ Background .EML / Attachment Sniffer armed." : "⚠ Background .EML Sniffer disabled.", chkEnableEmailScan.Checked ? Color.LightGreen : Color.Orange);
            };

            chkShowThreatsOnly.CheckedChanged += (s, e) => RenderRealtimeHistory();

            btnClearRealtimeLogs.Click += (s, e) =>
            {
                realtimeHistory.Clear();
                lvRealtimeDetections.Items.Clear();
                UpdateSystemHealthStatus();
            };

            btnQuarantineAllRealtime.Click += (s, e) =>
            {
                int quarCount = 0;
                foreach (var entry in realtimeHistory.Where(x => x.IsThreat && !x.IsResolved && !x.IsNetworkAlert).ToList())
                {
                    if (!string.IsNullOrEmpty(entry.Path) && File.Exists(entry.Path))
                    {
                        QuarantineFile(entry.Path);
                        entry.IsResolved = true;
                        entry.Classification = "[QUARANTINED] " + entry.Classification;
                        quarCount++;
                    }
                    else
                    {
                        entry.IsResolved = true;
                    }
                }
                RenderRealtimeHistory();
                UpdateSystemHealthStatus();
                if (quarCount > 0)
                    LogLiveEvent("▣ Quarantined " + quarCount + " flagged real-time threat(s). Shield reset to Secure.", Color.FromArgb(0, 230, 118));
            };

            btnResetShieldStatus.Click += (s, e) =>
            {
                try
                {
                    if (Directory.Exists(rtDemoFolder))
                    {
                        foreach (var f in Directory.GetFiles(rtDemoFolder))
                        {
                            try { File.Delete(f); } catch { }
                        }
                    }
                }
                catch { }

                foreach (var entry in realtimeHistory)
                {
                    if (entry.IsThreat && !entry.IsResolved)
                    {
                        entry.IsResolved = true;
                        if (!entry.Classification.StartsWith("["))
                            entry.Classification = "[RESOLVED] " + entry.Classification;
                    }
                }
                RenderRealtimeHistory();
                UpdateSystemHealthStatus();
                LogLiveEvent("✔ Real-time threat alerts resolved. Sidebar shield synchronized.", Color.FromArgb(0, 230, 118));
            };

            tlpRt.Controls.Add(flpChecks, 0, 0);
            tlpRt.Controls.Add(flpRtBtns, 0, 1);
            top.Controls.Add(tlpRt);

            lvRealtimeDetections = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true };
            lvRealtimeDetections.Columns.Add("Timestamp", 110);
            lvRealtimeDetections.Columns.Add("Trigger / Channel", 190);
            lvRealtimeDetections.Columns.Add("Activity / Classification", 290);
            lvRealtimeDetections.Columns.Add("Target Path / Endpoint", 420);
            StyleDarkListView(lvRealtimeDetections);

            tab.Controls.Add(lvRealtimeDetections);
            tab.Controls.Add(top);
        }

        private void AddRealtimeLogEntry(string channel, string classification, string path, bool isThreat, bool isNetworkAlert = false)
        {
            if (IsDisposed) return;
            if (InvokeRequired)
            {
                try
                {
                    if (IsHandleCreated)
                        BeginInvoke(new Action(() => AddRealtimeLogEntry(channel, classification, path, isThreat, isNetworkAlert)));
                }
                catch { }
                return;
            }

            var entry = new RealtimeLogTag
            {
                Timestamp = DateTime.Now.ToString("HH:mm:ss"),
                Channel = channel,
                Classification = classification,
                Path = path,
                IsThreat = isThreat,
                IsResolved = false,
                IsNetworkAlert = isNetworkAlert
            };

            realtimeHistory.Insert(0, entry);
            if (realtimeHistory.Count > 350)
                realtimeHistory.RemoveRange(350, realtimeHistory.Count - 350);

            if (lvRealtimeDetections != null && (chkShowThreatsOnly == null || !chkShowThreatsOnly.Checked || entry.IsThreat))
            {
                var item = CreateRealtimeListViewItem(entry);
                lvRealtimeDetections.Items.Insert(0, item);
                while (lvRealtimeDetections.Items.Count > 250)
                    lvRealtimeDetections.Items.RemoveAt(lvRealtimeDetections.Items.Count - 1);
            }
        }

        private ListViewItem CreateRealtimeListViewItem(RealtimeLogTag entry)
        {
            var item = new ListViewItem(entry.Timestamp);
            item.SubItems.Add(entry.Channel);
            item.SubItems.Add(entry.Classification);
            item.SubItems.Add(entry.Path ?? "");
            item.Tag = entry;

            if (entry.IsThreat && !entry.IsResolved)
            {
                item.BackColor = Color.FromArgb(65, 22, 28);
                item.ForeColor = Color.FromArgb(255, 120, 120);
            }
            else if (entry.IsThreat && entry.IsResolved)
            {
                item.BackColor = Color.FromArgb(28, 38, 28);
                item.ForeColor = Color.FromArgb(140, 220, 150);
            }
            else if (entry.Channel.IndexOf("Download", StringComparison.OrdinalIgnoreCase) >= 0 ||
                     entry.Channel.IndexOf("Renamed", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                item.ForeColor = Color.FromArgb(0, 229, 255);
            }
            else if (entry.Channel.IndexOf("Deleted", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                item.ForeColor = Color.FromArgb(255, 185, 95);
            }
            else
            {
                item.ForeColor = Color.FromArgb(200, 212, 230);
            }
            return item;
        }

        private void RenderRealtimeHistory()
        {
            if (lvRealtimeDetections == null) return;
            bool threatsOnly = chkShowThreatsOnly != null && chkShowThreatsOnly.Checked;
            lvRealtimeDetections.BeginUpdate();
            lvRealtimeDetections.Items.Clear();
            foreach (var entry in realtimeHistory)
            {
                if (threatsOnly && !entry.IsThreat) continue;
                lvRealtimeDetections.Items.Add(CreateRealtimeListViewItem(entry));
            }
            lvRealtimeDetections.EndUpdate();
        }

        private void StopRealTimeWatchers()
        {
            try { if (rtFileWatcher != null) { rtFileWatcher.EnableRaisingEvents = false; rtFileWatcher.Dispose(); rtFileWatcher = null; } } catch { }
            try { if (rtDesktopWatcher != null) { rtDesktopWatcher.EnableRaisingEvents = false; rtDesktopWatcher.Dispose(); rtDesktopWatcher = null; } } catch { }
            foreach (var w in wholePcWatchers)
            {
                try { w.EnableRaisingEvents = false; w.Dispose(); } catch { }
            }
            wholePcWatchers.Clear();
        }

        private void StartRealTimeProtection()
        {
            StopRealTimeWatchers();
            try
            {
                if (!Directory.Exists(rtDemoFolder))
                    Directory.CreateDirectory(rtDemoFolder);

                string downloads = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
                if (Directory.Exists(downloads))
                {
                    rtFileWatcher = CreateSafeWatcher(downloads, "Downloads");
                }

                string desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                if (Directory.Exists(desktop) && !string.Equals(desktop, downloads, StringComparison.OrdinalIgnoreCase))
                {
                    rtDesktopWatcher = CreateSafeWatcher(desktop, "Desktop");
                }

                // Isolated live-shield sandbox demo folder so Downloads doesn't get cluttered
                wholePcWatchers.Add(CreateSafeWatcher(rtDemoFolder, "Demo Sandbox"));

                // Whole-PC background watchers across all ready fixed drives (C:\, D:\, etc.)
                foreach (var d in DriveInfo.GetDrives().Where(dr => dr.IsReady && dr.DriveType == DriveType.Fixed))
                {
                    try
                    {
                        var driveWatcher = new FileSystemWatcher(d.RootDirectory.FullName)
                        {
                            IncludeSubdirectories = true,
                            InternalBufferSize = 65536,
                            NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size
                        };
                        string driveTag = "PC Drive " + d.Name.TrimEnd('\\');
                        driveWatcher.Created += (s, e) =>
                        {
                            if (!IsCoveredByDedicatedWatcher(e.FullPath))
                                HandleRealTimeFileEvent(e.FullPath, driveTag + " (Created)", null, false, false);
                        };
                        driveWatcher.Changed += (s, e) =>
                        {
                            if (!IsCoveredByDedicatedWatcher(e.FullPath))
                                HandleRealTimeFileEvent(e.FullPath, driveTag + " (Modified)", null, false, false);
                        };
                        driveWatcher.Renamed += (s, e) =>
                        {
                            if (!IsCoveredByDedicatedWatcher(e.FullPath))
                                HandleRealTimeFileEvent(e.FullPath, driveTag + " (Renamed / Download)", e.OldFullPath, false, true);
                        };
                        driveWatcher.Deleted += (s, e) =>
                        {
                            if (!IsCoveredByDedicatedWatcher(e.FullPath))
                                HandleRealTimeFileEvent(e.FullPath, driveTag + " (Deleted)", null, true, false);
                        };
                        driveWatcher.EnableRaisingEvents = isRealtimeShieldArmed;
                        wholePcWatchers.Add(driveWatcher);
                    }
                    catch { }
                }

                AddRealtimeLogEntry("Whole-PC Shield", "Armed across Downloads, Desktop & Fixed Drives (File Created / Modified / Renamed / Deleted + Network C2)", Environment.MachineName, false);
            }
            catch { }
        }

        private FileSystemWatcher CreateSafeWatcher(string dirPath, string label)
        {
            var w = new FileSystemWatcher(dirPath)
            {
                IncludeSubdirectories = true,
                InternalBufferSize = 65536,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size
            };
            w.Created += (s, e) => HandleRealTimeFileEvent(e.FullPath, label + " (Created)", null, false, false);
            w.Changed += (s, e) => HandleRealTimeFileEvent(e.FullPath, label + " (Modified)", null, false, false);
            w.Renamed += (s, e) => HandleRealTimeFileEvent(e.FullPath, "Browser Download / Rename (" + label + ")", e.OldFullPath, false, true);
            w.Deleted += (s, e) => HandleRealTimeFileEvent(e.FullPath, label + " (Deleted)", null, true, false);
            w.EnableRaisingEvents = isRealtimeShieldArmed;
            return w;
        }

        private bool IsCoveredByDedicatedWatcher(string fullPath)
        {
            if (string.IsNullOrEmpty(fullPath)) return false;
            string downloads = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
            string desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
            return (!string.IsNullOrEmpty(downloads) && fullPath.StartsWith(downloads, StringComparison.OrdinalIgnoreCase)) ||
                   (!string.IsNullOrEmpty(desktop) && fullPath.StartsWith(desktop, StringComparison.OrdinalIgnoreCase)) ||
                   fullPath.StartsWith(rtDemoFolder, StringComparison.OrdinalIgnoreCase);
        }

        private bool IsExcludedWholePcPath(string path, out string extLower)
        {
            extLower = (Path.GetExtension(path) ?? "").ToLowerInvariant();
            if (string.IsNullOrEmpty(path)) return true;

            // Ignore temporary partial downloads until browser renames them to the finished file
            if (extLower == ".crdownload" || extLower == ".part" || extLower == ".opdownload" ||
                extLower == ".tmp" || extLower == ".etl" || extLower == ".evtx" ||
                extLower == ".log" || extLower == ".pf" || extLower == ".ldb" || extLower == ".wal")
                return true;

            if (path.StartsWith(quarantineFolder, StringComparison.OrdinalIgnoreCase))
                return true;

            string pLower = path.ToLowerInvariant();
            if (pLower.Contains("\\windows\\") ||
                pLower.Contains("\\programdata\\microsoft\\") ||
                pLower.Contains("\\$recycle.bin\\") ||
                pLower.Contains("\\system volume information\\") ||
                (pLower.Contains("\\appdata\\local\\temp\\") && !path.StartsWith(rtDemoFolder, StringComparison.OrdinalIgnoreCase)) ||
                pLower.Contains("\\appdata\\local\\google\\chrome\\user data\\") ||
                pLower.Contains("\\appdata\\local\\microsoft\\edge\\user data\\") ||
                pLower.Contains("\\appdata\\local\\mozilla\\firefox\\profiles\\") ||
                pLower.Contains("\\appdata\\local\\crashdumps\\") ||
                pLower.Contains("\\appdata\\local\\microsoft\\windows\\") ||
                pLower.Contains("\\programdata\\package cache\\"))
                return true;

            return false;
        }

        private void HandleRealTimeFileEvent(string path, string channel, string oldPath = null, bool isDeleted = false, bool isRenamed = false)
        {
            if (chkEnableRealtime != null && !chkEnableRealtime.Checked) return;
            if (string.IsNullOrEmpty(path)) return;

            string lowerExt;
            if (IsExcludedWholePcPath(path, out lowerExt)) return;

            // Throttle noisy repeated Modified bursts for the exact same file while letting Renames/Deletes pass
            string debounceKey = (isDeleted ? "DEL:" : (isRenamed ? "REN:" : "MOD:")) + path;
            DateTime lastSeen;
            if (rtEventDebounce.TryGetValue(debounceKey, out lastSeen) && (DateTime.UtcNow - lastSeen).TotalSeconds < 2)
                return;
            rtEventDebounce[debounceKey] = DateTime.UtcNow;
            if (rtEventDebounce.Count > 1500) rtEventDebounce.Clear();

            if (isDeleted)
            {
                AddRealtimeLogEntry(channel, "File Removed from Disk", path, false);
                if (!IsDisposed && IsHandleCreated)
                {
                    try { BeginInvoke(new Action(UpdateSystemHealthStatus)); } catch { }
                }
                return;
            }

            Task.Delay(450).ContinueWith(t =>
            {
                try
                {
                    if (!File.Exists(path) || IsDisposed) return;

                    bool wasBrowserDownloadFinish = !string.IsNullOrEmpty(oldPath) &&
                        (oldPath.EndsWith(".crdownload", StringComparison.OrdinalIgnoreCase) ||
                         oldPath.EndsWith(".part", StringComparison.OrdinalIgnoreCase) ||
                         oldPath.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase));

                    string activityDesc = wasBrowserDownloadFinish
                        ? "Download Completed (" + Path.GetFileName(oldPath) + " -> " + Path.GetFileName(path) + ")"
                        : (isRenamed && !string.IsNullOrEmpty(oldPath)
                            ? "Renamed: " + Path.GetFileName(oldPath) + " -> " + Path.GetFileName(path)
                            : "File Activity Scanned (Clean)");

                    // Optional .eml / .msg sniffer
                    if ((lowerExt == ".eml" || lowerExt == ".msg") && chkEnableEmailScan != null && chkEnableEmailScan.Checked)
                    {
                        var emlRes = SmartEmailScannerService.ScanEmlFile(path);
                        if (emlRes != null && emlRes.RiskScore >= 40)
                        {
                            AddRealtimeLogEntry("Email Sniffer", emlRes.Verdict + " (Risk " + emlRes.RiskScore + ")", path, true);
                            BeginInvoke(new Action(() =>
                            {
                                UpdateSystemHealthStatus();
                                toastBanner.ShowAlert("Phishing Email Blocked!", Path.GetFileName(path) + " (" + emlRes.Verdict + ")", "Inspect", () => SelectNavTab(4, true));
                            }));
                            return;
                        }
                    }

                    var res = ThreatAnalyzerService.AnalyzeFile(path, false, "CIRCL", "", true);
                    if (res != null && res.ThreatScore >= 40)
                    {
                        AddRealtimeLogEntry(channel, res.ThreatName + " (Score " + res.ThreatScore + ")", path, true);
                        BeginInvoke(new Action(() =>
                        {
                            UpdateSystemHealthStatus();
                            LogLiveEvent("✦ Real-Time Blocked: " + res.ThreatName + " -> " + Path.GetFileName(path), Color.FromArgb(255, 82, 82));

                            toastBanner.ShowAlert("Real-Time Threat Blocked!",
                                res.ThreatName + " detected in " + Path.GetFileName(path),
                                "Quarantine", () =>
                                {
                                    QuarantineFile(path);
                                    UpdateSystemHealthStatus();
                                });
                            try { System.Media.SystemSounds.Hand.Play(); } catch { }
                        }));
                    }
                    else
                    {
                        AddRealtimeLogEntry(channel, activityDesc, path, false);
                    }
                }
                catch { }
            });
        }

        // Windows WM_DEVICECHANGE for Non-Intrusive USB Drive List Updates (NO Auto-Scan!)
        private const int WM_DEVICECHANGE = 0x0219;
        private const int DBT_DEVICEARRIVAL = 0x8000;
        private const int DBT_DEVICEREMOVECOMPLETE = 0x8004;
        private const int DBT_DEVTYP_VOLUME = 0x00000002;

        [StructLayout(LayoutKind.Sequential)]
        private struct DEV_BROADCAST_HDR
        {
            public int dbch_size;
            public int dbch_devicetype;
            public int dbch_reserved;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct DEV_BROADCAST_VOLUME
        {
            public int dbcv_size;
            public int dbcv_devicetype;
            public int dbcv_reserved;
            public int dbcv_unitmask;
            public short dbcv_flags;
        }

        protected override void WndProc(ref Message m)
        {
            base.WndProc(ref m);
            if (m.Msg == WM_DEVICECHANGE)
            {
                int eventType = m.WParam.ToInt32();
                if (eventType == DBT_DEVICEARRIVAL && m.LParam != IntPtr.Zero)
                {
                    try
                    {
                        var hdr = (DEV_BROADCAST_HDR)Marshal.PtrToStructure(m.LParam, typeof(DEV_BROADCAST_HDR));
                        if (hdr.dbch_devicetype == DBT_DEVTYP_VOLUME)
                        {
                            var vol = (DEV_BROADCAST_VOLUME)Marshal.PtrToStructure(m.LParam, typeof(DEV_BROADCAST_VOLUME));
                            string driveRoot = DriveMaskToLetter(vol.dbcv_unitmask);
                            if (!string.IsNullOrEmpty(driveRoot))
                            {
                                PopulateDriveCheckboxes();
                                string note = "USB / Removable Drive connected (" + driveRoot + ") — Select in Scan tab to scan manually";
                                LogLiveEvent("⚡ " + note, Color.Gold);
                                AddRealtimeLogEntry("USB Hardware Event", "Connected (Auto-Scan Disabled)", driveRoot, false);

                                if (chkEnableUsbShield != null && chkEnableUsbShield.Checked && toastBanner != null)
                                {
                                    toastBanner.ShowAlert("USB Drive Connected: " + driveRoot,
                                        "Auto-scan is disabled. Select drives in Threat & Drive Scan to scan.",
                                        "Open Scan Tab", () => SelectNavTab(1, true));
                                }
                            }
                        }
                    }
                    catch { }
                }
                else if (eventType == DBT_DEVICEREMOVECOMPLETE)
                {
                    PopulateDriveCheckboxes();
                }
            }
        }

        private static string DriveMaskToLetter(int unitMask)
        {
            for (int i = 0; i < 26; i++)
            {
                if ((unitMask & (1 << i)) != 0)
                    return ((char)('A' + i)) + ":\\";
            }
            return null;
        }
        #endregion

        #region TAB 6: Dynamic Process Explorer (Xylon.PH Integrated)
        private void BuildProcessExplorerTab(TabPage tab)
        {
            tab.BackColor = Color.FromArgb(20, 23, 32);

            FlowLayoutPanel flpProc = new FlowLayoutPanel
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                WrapContents = true,
                Padding = new Padding(10, 8, 10, 6),
                BackColor = Color.FromArgb(24, 28, 40)
            };

            Label lblSearch = new Label { Text = "Filter:", AutoSize = true, ForeColor = Color.White, Margin = new Padding(0, 6, 6, 4) };
            txtProcessSearch = new TextBox { Width = 195, Margin = new Padding(0, 3, 12, 4), BackColor = Color.FromArgb(14, 17, 25), ForeColor = Color.White, BorderStyle = BorderStyle.FixedSingle };
            txtProcessSearch.TextChanged += (s, e) => FilterProcesses();

            chkAutoRefresh = new CheckBox { Text = "2s Auto-Refresh", AutoSize = true, Checked = true, Margin = new Padding(0, 5, 14, 4), ForeColor = Color.FromArgb(0, 229, 255) };

            btnKillProcess = new Button { Text = "■ Terminate Process", Size = new Size(148, 28), Margin = new Padding(0, 1, 8, 4), BackColor = Color.FromArgb(255, 82, 82), ForeColor = Color.White, Font = new Font("Segoe UI", 8.5f, FontStyle.Bold), FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnInspectProcessPE = new Button { Text = "⌕ Inspect PE", Size = new Size(118, 28), Margin = new Padding(0, 1, 8, 4), BackColor = Color.FromArgb(35, 45, 68), ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnScanProcessMemory = new Button { Text = "❖ Scan Memory", Size = new Size(125, 28), Margin = new Padding(0, 1, 14, 4), BackColor = Color.FromArgb(35, 45, 68), ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            foreach (var b in new[] { btnKillProcess, btnInspectProcessPE, btnScanProcessMemory }) b.FlatAppearance.BorderSize = 0;

            lblProcessStats = new Label { AutoSize = true, Text = "Processes: 0", ForeColor = Color.Gainsboro, Margin = new Padding(0, 6, 0, 4) };

            btnKillProcess.Click += (s, e) => TerminateSelectedProcess();
            btnInspectProcessPE.Click += (s, e) => InspectSelectedProcessPE();
            btnScanProcessMemory.Click += (s, e) => JumpToProcessMemoryScan();

            flpProc.Controls.AddRange(new Control[] { lblSearch, txtProcessSearch, chkAutoRefresh, btnKillProcess, btnInspectProcessPE, btnScanProcessMemory, lblProcessStats });

            lvLiveProcesses = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true };
            lvLiveProcesses.Columns.Add("PID", 70);
            lvLiveProcesses.Columns.Add("Process Name", 220);
            lvLiveProcesses.Columns.Add("Working Set (Memory)", 150);
            lvLiveProcesses.Columns.Add("Threads", 80);
            lvLiveProcesses.Columns.Add("Handles", 90);
            lvLiveProcesses.Columns.Add("Session ID", 90);
            lvLiveProcesses.Columns.Add("Resolved Image Path", 450);
            StyleDarkListView(lvLiveProcesses);

            tab.Controls.Add(lvLiveProcesses);
            tab.Controls.Add(flpProc);
        }

        private void RefreshProcessesDynamically()
        {
            if (isRefreshingProcs) return;
            isRefreshingProcs = true;

            Task.Run(() =>
            {
                try
                {
                    var procs = ProcessHacker.Native.Windows.GetProcesses();
                    var rows = new List<ProcRowDto>(procs.Count);
                    foreach (var kvp in procs.OrderBy(p => p.Key))
                    {
                        int pid = kvp.Key;
                        var p = kvp.Value;
                        string name = string.IsNullOrEmpty(p.Name) ? (pid == 0 ? "System Idle Process" : "[System/Protected]") : p.Name;
                        string fullPath = "";
                        long memKb = 0;
                        try { memKb = Math.Abs(p.Process.VirtualMemoryCounters.WorkingSetSize.ToInt64()) / 1024; } catch { }
                        try
                        {
                            using (var phandle = new ProcessHandle(pid, ProcessAccess.QueryInformation))
                            {
                                try { fullPath = phandle.GetImageFileNameWin32(); }
                                catch { fullPath = phandle.GetImageFileName(); }
                            }
                        }
                        catch { }

                        rows.Add(new ProcRowDto
                        {
                            Pid = pid,
                            Name = name,
                            MemKb = memKb,
                            Threads = p.Process.NumberOfThreads,
                            Handles = p.Process.HandleCount,
                            SessionId = p.Process.SessionId,
                            FullPath = fullPath
                        });
                    }

                    if (IsDisposed || !IsHandleCreated) return;
                    BeginInvoke(new Action(() =>
                    {
                        try
                        {
                            currentProcs = procs;
                            currentProcRows = rows;
                            FilterProcesses();
                            lblProcessStats.Text = "Processes: " + currentProcs.Count;
                            if (lastMemDropdownCount != currentProcs.Count)
                            {
                                lastMemDropdownCount = currentProcs.Count;
                                UpdateMemoryDropdown();
                            }
                        }
                        catch { }
                        finally { isRefreshingProcs = false; }
                    }));
                }
                catch { isRefreshingProcs = false; }
            });
        }

        private void FilterProcesses()
        {
            if (currentProcRows == null) return;
            string filter = txtProcessSearch != null ? txtProcessSearch.Text.Trim().ToLower() : "";

            int selectedPid = -1;
            if (lvLiveProcesses.SelectedIndices.Count > 0)
                int.TryParse(lvLiveProcesses.SelectedItems[0].Text, out selectedPid);

            lvLiveProcesses.BeginUpdate();
            lvLiveProcesses.Items.Clear();

            foreach (var row in currentProcRows)
            {
                if (!string.IsNullOrEmpty(filter) && !row.Name.ToLower().Contains(filter) && !row.Pid.ToString().Contains(filter))
                    continue;

                var item = new ListViewItem(row.Pid.ToString());
                item.SubItems.Add(row.Name);
                item.SubItems.Add(row.MemKb > 0 ? row.MemKb.ToString("N0") + " KB" : "-");
                item.SubItems.Add(row.Threads.ToString());
                item.SubItems.Add(row.Handles.ToString());
                item.SubItems.Add(row.SessionId.ToString());
                item.SubItems.Add(row.FullPath);
                item.Tag = row.Pid;

                if (row.Pid == selectedPid) item.Selected = true;
                lvLiveProcesses.Items.Add(item);
            }
            lvLiveProcesses.EndUpdate();
        }

        private void TerminateSelectedProcess()
        {
            if (lvLiveProcesses.SelectedItems.Count == 0)
            {
                MessageBox.Show("Please select a process from the list.", "Selection Needed", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            int pid = (int)lvLiveProcesses.SelectedItems[0].Tag;
            string procName = lvLiveProcesses.SelectedItems[0].SubItems[1].Text;

            // Safe Permissions Check: Confirms critical status before killing
            if (!SecurityPermissions.RequestProcessKillPermission(procName, pid))
                return;

            try
            {
                using (var handle = new ProcessHandle(pid, ProcessAccess.Terminate))
                {
                    handle.Terminate();
                }
                LogLiveEvent(string.Format("Process '{0}' (PID {1}) was terminated by user.", procName, pid), Color.OrangeRed);
                RefreshProcessesDynamically();
                UpdateDashboardCounters();
            }
            catch (Exception ex)
            {
                MessageBox.Show("Could not terminate process: " + ex.Message, "Access Denied", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void InspectSelectedProcessPE()
        {
            if (lvLiveProcesses.SelectedItems.Count == 0) return;
            string path = lvLiveProcesses.SelectedItems[0].SubItems[6].Text;
            if (File.Exists(path))
            {
                txtPeTarget.Text = path;
                SelectNavTab(7, true);
                AnalyzePeFile(path);
            }
            else
            {
                MessageBox.Show("Executable path could not be resolved or file is protected.", "Path Unavailable", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
        }

        private void JumpToProcessMemoryScan()
        {
            if (lvLiveProcesses.SelectedItems.Count == 0) return;
            int pid = (int)lvLiveProcesses.SelectedItems[0].Tag;
            SelectNavTab(8, true);
            for (int i = 0; i < cbMemProcesses.Items.Count; i++)
            {
                if (cbMemProcesses.Items[i].ToString().Contains("[" + pid + "]"))
                {
                    cbMemProcesses.SelectedIndex = i;
                    break;
                }
            }
        }
        #endregion

        #region TAB 7: PE Header & Binary Detective
        private void BuildPeInspectorTab(TabPage tab)
        {
            tab.BackColor = Color.FromArgb(20, 23, 32);

            Panel top = new Panel { Dock = DockStyle.Top, Height = 50, Padding = new Padding(12, 9, 12, 9), BackColor = Color.FromArgb(24, 28, 40) };
            var tlpPe = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 4, RowCount = 1, BackColor = Color.Transparent };
            tlpPe.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            tlpPe.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
            tlpPe.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            tlpPe.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            tlpPe.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));

            Label lblTarget = new Label { Text = "Target PE File:", AutoSize = true, Anchor = AnchorStyles.Left, ForeColor = Color.White, Margin = new Padding(0, 0, 8, 0) };
            txtPeTarget = new TextBox { Dock = DockStyle.Fill, Margin = new Padding(0, 4, 8, 4), BackColor = Color.FromArgb(14, 17, 25), ForeColor = Color.White, BorderStyle = BorderStyle.FixedSingle };
            btnBrowsePe = new Button { Text = "Browse...", Size = new Size(92, 28), Margin = new Padding(0, 2, 6, 2), BackColor = Color.FromArgb(35, 45, 68), ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnAnalyzePe = new Button { Text = "⌕ Inspect Binary", Size = new Size(138, 28), Margin = new Padding(0, 2, 0, 2), BackColor = Color.FromArgb(0, 229, 255), ForeColor = Color.Black, Font = new Font("Segoe UI", 9f, FontStyle.Bold), FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnBrowsePe.FlatAppearance.BorderSize = 0;
            btnAnalyzePe.FlatAppearance.BorderSize = 0;

            btnBrowsePe.Click += (s, e) =>
            {
                using (OpenFileDialog ofd = new OpenFileDialog { Filter = "Executables (*.exe;*.dll;*.sys)|*.exe;*.dll;*.sys|All Files (*.*)|*.*" })
                    if (ofd.ShowDialog() == DialogResult.OK) txtPeTarget.Text = ofd.FileName;
            };
            btnAnalyzePe.Click += (s, e) => AnalyzePeFile(txtPeTarget.Text.Trim());

            tlpPe.Controls.Add(lblTarget, 0, 0);
            tlpPe.Controls.Add(txtPeTarget, 1, 0);
            tlpPe.Controls.Add(btnBrowsePe, 2, 0);
            tlpPe.Controls.Add(btnAnalyzePe, 3, 0);
            top.Controls.Add(tlpPe);

            txtPeSummary = new TextBox { Dock = DockStyle.Top, Height = 85, Multiline = true, ReadOnly = true, BorderStyle = BorderStyle.None, BackColor = Color.FromArgb(14, 16, 22), ForeColor = Color.Gainsboro, Font = new Font("Consolas", 9f) };

            TabControl peTabs = new TabControl { Dock = DockStyle.Fill };
            TabPage tabSections = new TabPage("Sections & Packer Anomaly") { BackColor = Color.FromArgb(18, 21, 30) };
            TabPage tabImports = new TabPage("Imported DLLs & APIs") { BackColor = Color.FromArgb(18, 21, 30) };
            TabPage tabExports = new TabPage("Exported Functions") { BackColor = Color.FromArgb(18, 21, 30) };

            lvPeSections = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true };
            lvPeSections.Columns.Add("Section Name", 130);
            lvPeSections.Columns.Add("Virtual Address", 140);
            lvPeSections.Columns.Add("Virtual Size", 130);
            lvPeSections.Columns.Add("Raw Size", 130);
            lvPeSections.Columns.Add("Characteristics", 220);
            lvPeSections.Columns.Add("Packer Anomaly", 180);
            StyleDarkListView(lvPeSections);
            tabSections.Controls.Add(lvPeSections);

            lvPeImports = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true };
            lvPeImports.Columns.Add("Module / DLL", 190);
            lvPeImports.Columns.Add("Function Name", 260);
            lvPeImports.Columns.Add("Ordinal / Hint", 120);
            StyleDarkListView(lvPeImports);
            tabImports.Controls.Add(lvPeImports);

            lvPeExports = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true };
            lvPeExports.Columns.Add("Export Name", 260);
            lvPeExports.Columns.Add("Ordinal", 100);
            lvPeExports.Columns.Add("Address (RVA)", 140);
            StyleDarkListView(lvPeExports);
            tabExports.Controls.Add(lvPeExports);

            peTabs.TabPages.Add(tabSections);
            peTabs.TabPages.Add(tabImports);
            peTabs.TabPages.Add(tabExports);

            tab.Controls.Add(peTabs);
            tab.Controls.Add(txtPeSummary);
            tab.Controls.Add(top);
        }

        private unsafe void AnalyzePeFile(string path)
        {
            if (!File.Exists(path))
            {
                MessageBox.Show("Please select a valid binary file.", "File Not Found", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            try
            {
                lvPeSections.Items.Clear();
                lvPeImports.Items.Clear();
                lvPeExports.Items.Clear();

                using (var mapped = new MappedImage(path))
                {
                    bool is64 = mapped.Magic == 0x20b;
                    var fi = new FileInfo(path);
                    var sb = new System.Text.StringBuilder();
                    sb.AppendLine("Architecture: " + (is64 ? "PE64 / 64-bit (x64)" : "PE32 / 32-bit (x86)"));
                    sb.AppendLine("Sections:     " + mapped.NumberOfSections + " | File Size: " + fi.Length.ToString("N0") + " bytes");
                    sb.AppendLine("Checksum:     0x" + mapped.GetChecksum().ToString("X8"));
                    txtPeSummary.Text = sb.ToString();

                    for (int i = 0; i < mapped.NumberOfSections; i++)
                    {
                        var sec = &mapped.Sections[i];
                        string secName = mapped.GetSectionName(sec);
                        var item = new ListViewItem(secName);
                        item.SubItems.Add("0x" + sec->VirtualAddress.ToString("X8"));
                        item.SubItems.Add(sec->Misc.ToString("N0"));
                        item.SubItems.Add(sec->SizeOfRawData.ToString("N0"));
                        item.SubItems.Add("0x" + ((uint)sec->Characteristics).ToString("X8"));

                        bool isPacker = secName.IndexOf("UPX", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                       secName.IndexOf(".vmp", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                       secName.IndexOf(".themida", StringComparison.OrdinalIgnoreCase) >= 0;

                        item.SubItems.Add(isPacker ? "⚠ SUSPICIOUS PACKER SIGNATURE" : "Normal");
                        if (isPacker) { item.BackColor = Color.FromArgb(55, 30, 20); item.ForeColor = Color.Gold; }
                        lvPeSections.Items.Add(item);
                    }

                    if (mapped.Imports != null)
                    {
                        for (int i = 0; i < mapped.Imports.Count; i++)
                        {
                            var dll = mapped.Imports.GetDll(i);
                            for (int j = 0; j < dll.Count; j++)
                            {
                                var entry = dll.GetEntry(j);
                                var item = new ListViewItem(dll.Name);
                                item.SubItems.Add(entry.Name ?? "[By Ordinal]");
                                item.SubItems.Add(entry.Ordinal.ToString());
                                lvPeImports.Items.Add(item);
                            }
                        }
                    }

                    if (mapped.Exports != null)
                    {
                        for (int i = 0; i < mapped.Exports.Count; i++)
                        {
                            var entry = mapped.Exports.GetEntry(i);
                            var item = new ListViewItem(entry.Name ?? "[Unnamed]");
                            item.SubItems.Add(entry.Ordinal.ToString());
                            item.SubItems.Add(i.ToString());
                            lvPeExports.Items.Add(item);
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                txtPeSummary.Text = "Error parsing PE file: " + ex.Message;
            }
        }
        #endregion

        #region TAB 8: Live Memory Scanner
        private void BuildMemoryScannerTab(TabPage tab)
        {
            tab.BackColor = Color.FromArgb(20, 23, 32);

            FlowLayoutPanel flpMem = new FlowLayoutPanel
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                WrapContents = true,
                Padding = new Padding(12, 9, 12, 7),
                BackColor = Color.FromArgb(24, 28, 40)
            };

            Label lblProc = new Label { Text = "Target PID:", AutoSize = true, ForeColor = Color.White, Margin = new Padding(0, 6, 6, 4) };
            cbMemProcesses = new ComboBox { Width = 280, Margin = new Padding(0, 2, 14, 4), DropDownStyle = ComboBoxStyle.DropDownList, BackColor = Color.FromArgb(14, 17, 25), ForeColor = Color.White };

            Label lblPat = new Label { Text = "Pattern / String:", AutoSize = true, ForeColor = Color.White, Margin = new Padding(0, 6, 6, 4) };
            txtMemPattern = new TextBox { Width = 190, Margin = new Padding(0, 3, 14, 4), Text = "http://", BackColor = Color.FromArgb(14, 17, 25), ForeColor = Color.White, BorderStyle = BorderStyle.FixedSingle };

            btnMemScan = new Button { Text = "❖ Scan Virtual Memory", Size = new Size(175, 28), Margin = new Padding(0, 1, 14, 4), BackColor = Color.FromArgb(0, 229, 255), ForeColor = Color.Black, Font = new Font("Segoe UI", 9f, FontStyle.Bold), FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnMemScan.FlatAppearance.BorderSize = 0;
            lblMemStatus = new Label { AutoSize = true, Text = "Ready to scan", ForeColor = Color.Gainsboro, Margin = new Padding(0, 6, 0, 4) };

            btnMemScan.Click += (s, e) => ExecuteMemoryScan();

            flpMem.Controls.AddRange(new Control[] { lblProc, cbMemProcesses, lblPat, txtMemPattern, btnMemScan, lblMemStatus });

            lvMemResults = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true };
            lvMemResults.Columns.Add("Virtual Base Address", 160);
            lvMemResults.Columns.Add("Region Size", 110);
            lvMemResults.Columns.Add("Protection", 140);
            lvMemResults.Columns.Add("Pattern Match Content", 500);
            StyleDarkListView(lvMemResults);

            tab.Controls.Add(lvMemResults);
            tab.Controls.Add(flpMem);
        }

        private void UpdateMemoryDropdown()
        {
            if (cbMemProcesses == null || currentProcs == null) return;
            int sel = cbMemProcesses.SelectedIndex;
            cbMemProcesses.Items.Clear();
            foreach (var kvp in currentProcs.OrderBy(p => p.Key))
            {
                string entry = string.Format("[{0}] {1}", kvp.Key, kvp.Value.Name);
                cbMemProcesses.Items.Add(entry);
            }
            if (sel >= 0 && sel < cbMemProcesses.Items.Count) cbMemProcesses.SelectedIndex = sel;
            else if (cbMemProcesses.Items.Count > 0) cbMemProcesses.SelectedIndex = 0;
        }

        private void ExecuteMemoryScan()
        {
            if (cbMemProcesses.SelectedItem == null) return;
            string selected = cbMemProcesses.SelectedItem.ToString();
            int pid = int.Parse(selected.Substring(1, selected.IndexOf(']') - 1));
            string pattern = txtMemPattern.Text.Trim();

            lvMemResults.Items.Clear();
            lblMemStatus.Text = "Scanning virtual memory pages...";

            Task.Run(() =>
            {
                int matches = 0;
                try
                {
                    using (var handle = new ProcessHandle(pid, ProcessAccess.QueryInformation | ProcessAccess.VmRead))
                    {
                        handle.EnumMemory(info =>
                        {
                            if (info.State == MemoryState.Commit &&
                               (info.Protect == MemoryProtection.ReadWrite || info.Protect == MemoryProtection.ExecuteReadWrite))
                            {
                                int size = Math.Min((int)info.RegionSize.ToInt64(), 64 * 1024);
                                byte[] buf = new byte[size];

                                try
                                {
                                    int bytesRead = handle.ReadMemory(info.BaseAddress, buf, size);
                                    if (bytesRead > 0)
                                    {
                                        string memStr = System.Text.Encoding.ASCII.GetString(buf, 0, bytesRead);
                                        int idx = memStr.IndexOf(pattern, StringComparison.OrdinalIgnoreCase);
                                        if (idx >= 0)
                                        {
                                            matches++;
                                            string snippet = memStr.Substring(idx, Math.Min(60, memStr.Length - idx));
                                            this.BeginInvoke(new Action(() =>
                                            {
                                                var item = new ListViewItem("0x" + info.BaseAddress.ToString("X"));
                                                item.SubItems.Add(info.RegionSize.ToString());
                                                item.SubItems.Add(info.Protect.ToString());
                                                item.SubItems.Add(snippet);
                                                lvMemResults.Items.Add(item);
                                            }));
                                        }
                                    }
                                }
                                catch { }
                            }
                            return true;
                        });
                    }
                }
                catch (Exception ex)
                {
                    this.BeginInvoke(new Action(() => lblMemStatus.Text = "Access Error: " + ex.Message));
                    return;
                }

                this.BeginInvoke(new Action(() => lblMemStatus.Text = "Finished! " + matches + " pattern hits."));
            });
        }
        #endregion

        #region TAB 9: Startup & Persistence Manager
        private void BuildStartupTab(TabPage tab)
        {
            tab.BackColor = Color.FromArgb(20, 23, 32);

            FlowLayoutPanel top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(10, 8, 10, 8), BackColor = Color.FromArgb(24, 28, 40) };
            btnRefreshStartup = new Button { Text = "↻ Refresh Run Keys", Size = new Size(155, 30), Margin = new Padding(0, 0, 8, 0), BackColor = Color.FromArgb(35, 45, 68), ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnDisableStartup = new Button { Text = "✕ Remove Startup Key", Size = new Size(180, 30), Margin = new Padding(0), BackColor = Color.FromArgb(255, 82, 82), ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnRefreshStartup.FlatAppearance.BorderSize = 0;
            btnDisableStartup.FlatAppearance.BorderSize = 0;

            btnRefreshStartup.Click += (s, e) => RefreshStartupItems();
            btnDisableStartup.Click += (s, e) => RemoveSelectedStartupKey();

            top.Controls.Add(btnRefreshStartup);
            top.Controls.Add(btnDisableStartup);

            lvStartupItems = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true };
            lvStartupItems.Columns.Add("Registry Location", 150);
            lvStartupItems.Columns.Add("Entry Name", 180);
            lvStartupItems.Columns.Add("Target Execution Command", 450);
            StyleDarkListView(lvStartupItems);

            tab.Controls.Add(lvStartupItems);
            tab.Controls.Add(top);
        }

        private void RefreshStartupItems()
        {
            lvStartupItems.Items.Clear();
            ReadRegistryRun(Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU Run");
            ReadRegistryRun(Registry.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM Run");
        }

        private void ReadRegistryRun(RegistryKey root, string subKey, string label)
        {
            try
            {
                using (var k = root.OpenSubKey(subKey, false))
                {
                    if (k != null)
                    {
                        foreach (var name in k.GetValueNames())
                        {
                            var item = new ListViewItem(label);
                            item.SubItems.Add(name);
                            item.SubItems.Add(k.GetValue(name).ToString());
                            item.Tag = new string[] { root.Name, subKey, name };
                            lvStartupItems.Items.Add(item);
                        }
                    }
                }
            }
            catch { }
        }

        private void RemoveSelectedStartupKey()
        {
            if (lvStartupItems.SelectedItems.Count == 0) return;
            var data = lvStartupItems.SelectedItems[0].Tag as string[];
            if (data != null)
            {
                if (!SecurityPermissions.RequestStartupRemovalPermission(data[2], lvStartupItems.SelectedItems[0].SubItems[2].Text))
                    return;

                try
                {
                    RegistryKey root = data[0].StartsWith("HKEY_LOCAL_MACHINE") ? Registry.LocalMachine : Registry.CurrentUser;
                    using (var k = root.OpenSubKey(data[1], true))
                    {
                        if (k != null)
                        {
                            k.DeleteValue(data[2], false);
                            MessageBox.Show("Startup autorun entry removed successfully.", "Key Deleted", MessageBoxButtons.OK, MessageBoxIcon.Information);
                            RefreshStartupItems();
                        }
                    }
                }
                catch (Exception ex)
                {
                    MessageBox.Show("Could not remove key: " + ex.Message, "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
        }
        #endregion

        #region TAB 10: Windows Services Inspector
        private void BuildServicesTab(TabPage tab)
        {
            tab.BackColor = Color.FromArgb(20, 23, 32);

            FlowLayoutPanel top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(10, 8, 10, 8), BackColor = Color.FromArgb(24, 28, 40) };
            btnRefreshServices = new Button { Text = "↻ Refresh Services", Size = new Size(155, 30), Margin = new Padding(0, 0, 14, 0), BackColor = Color.FromArgb(35, 45, 68), ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnRefreshServices.FlatAppearance.BorderSize = 0;
            lblServicesCount = new Label { AutoSize = true, Text = "Services: 0", ForeColor = Color.Gainsboro, Margin = new Padding(0, 7, 0, 0) };

            btnRefreshServices.Click += (s, e) => RefreshServicesList();

            top.Controls.Add(btnRefreshServices);
            top.Controls.Add(lblServicesCount);

            lvLiveServices = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true };
            lvLiveServices.Columns.Add("Service Name", 220);
            lvLiveServices.Columns.Add("Display Name", 320);
            lvLiveServices.Columns.Add("Status", 120);
            lvLiveServices.Columns.Add("Service Type", 150);
            StyleDarkListView(lvLiveServices);

            tab.Controls.Add(lvLiveServices);
            tab.Controls.Add(top);
        }

        private void RefreshServicesList()
        {
            if (isRefreshingServices) return;
            isRefreshingServices = true;

            Task.Run(() =>
            {
                try
                {
                    var svcs = System.ServiceProcess.ServiceController.GetServices();
                    var rows = svcs.Select(s => new
                    {
                        s.ServiceName,
                        s.DisplayName,
                        Status = s.Status.ToString(),
                        Running = s.Status == System.ServiceProcess.ServiceControllerStatus.Running,
                        Type = s.ServiceType.ToString()
                    }).ToList();

                    if (IsDisposed || !IsHandleCreated) return;
                    BeginInvoke(new Action(() =>
                    {
                        try
                        {
                            lvLiveServices.BeginUpdate();
                            lvLiveServices.Items.Clear();

                            foreach (var s in rows)
                            {
                                var item = new ListViewItem(s.ServiceName);
                                item.SubItems.Add(s.DisplayName);
                                item.SubItems.Add(s.Status);
                                item.SubItems.Add(s.Type);
                                item.ForeColor = s.Running ? Color.LightGreen : Color.LightGray;
                                lvLiveServices.Items.Add(item);
                            }
                            lvLiveServices.EndUpdate();
                            lblServicesCount.Text = "Services: " + rows.Count;
                        }
                        catch { }
                        finally { isRefreshingServices = false; }
                    }));
                }
                catch { isRefreshingServices = false; }
            });
        }
        #endregion

        #region TAB 11: Quarantine Vault
        private void BuildQuarantineTab(TabPage tab)
        {
            tab.BackColor = Color.FromArgb(20, 23, 32);

            FlowLayoutPanel top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(10, 8, 10, 8), BackColor = Color.FromArgb(24, 28, 40) };
            btnRestoreQuarantine = new Button { Text = "↩ Restore to Original Folder", Size = new Size(195, 30), Margin = new Padding(0, 0, 8, 0), BackColor = Color.FromArgb(35, 45, 68), ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnPurgeQuarantine = new Button { Text = "✕ Permanently Purge Vault", Size = new Size(190, 30), Margin = new Padding(0), BackColor = Color.FromArgb(255, 82, 82), ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            btnRestoreQuarantine.FlatAppearance.BorderSize = 0;
            btnPurgeQuarantine.FlatAppearance.BorderSize = 0;

            btnRestoreQuarantine.Click += (s, e) => RestoreSelectedQuarantineItem();
            btnPurgeQuarantine.Click += (s, e) => PurgeQuarantine();

            top.Controls.Add(btnRestoreQuarantine);
            top.Controls.Add(btnPurgeQuarantine);

            lvQuarantine = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true };
            lvQuarantine.Columns.Add("Threat Classification", 240);
            lvQuarantine.Columns.Add("Original File Name", 190);
            lvQuarantine.Columns.Add("Original Location", 400);
            lvQuarantine.Columns.Add("Quarantined Date", 160);
            StyleDarkListView(lvQuarantine);

            tab.Controls.Add(lvQuarantine);
            tab.Controls.Add(top);
        }

        private void QuarantineFile(string filePath)
        {
            try
            {
                if (!File.Exists(filePath)) return;
                string fName = Path.GetFileName(filePath);
                string id = Guid.NewGuid().ToString("N");
                string isolatedPath = Path.Combine(quarantineFolder, id + ".qdata");
                string metaPath = Path.Combine(quarantineFolder, id + ".qinfo");

                File.Move(filePath, isolatedPath);
                File.WriteAllText(metaPath, string.Format("ORIGINAL_PATH={0}\r\nNAME={1}\r\nDATE={2}\r\n", filePath, fName, DateTime.Now.ToString("s")));

                ResolveRealtimeEntriesForPath(filePath, "QUARANTINED");
                LogLiveEvent("Quarantined: " + fName + " -> Vault", Color.Gold);
                RefreshQuarantineList();
                UpdateDashboardCounters();
                UpdateSystemHealthStatus();
            }
            catch (Exception ex)
            {
                MessageBox.Show("Could not quarantine file: " + ex.Message, "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void RefreshQuarantineList()
        {
            if (lvQuarantine == null || !Directory.Exists(quarantineFolder)) return;
            lvQuarantine.Items.Clear();

            foreach (var meta in Directory.GetFiles(quarantineFolder, "*.qinfo"))
            {
                try
                {
                    string[] lines = File.ReadAllLines(meta);
                    string orig = "";
                    string name = "";
                    string date = "";

                    foreach (var l in lines)
                    {
                        if (l.StartsWith("ORIGINAL_PATH=")) orig = l.Substring(14);
                        if (l.StartsWith("NAME=")) name = l.Substring(5);
                        if (l.StartsWith("DATE=")) date = l.Substring(5);
                    }

                    var item = new ListViewItem("Secured In Vault");
                    item.SubItems.Add(name);
                    item.SubItems.Add(orig);
                    item.SubItems.Add(date);
                    item.Tag = Path.GetFileNameWithoutExtension(meta);
                    lvQuarantine.Items.Add(item);
                }
                catch { }
            }
        }

        private void RestoreSelectedQuarantineItem()
        {
            if (lvQuarantine.SelectedItems.Count == 0) return;
            string id = lvQuarantine.SelectedItems[0].Tag as string;
            string metaPath = Path.Combine(quarantineFolder, id + ".qinfo");
            string qdataPath = Path.Combine(quarantineFolder, id + ".qdata");

            if (File.Exists(metaPath) && File.Exists(qdataPath))
            {
                string[] lines = File.ReadAllLines(metaPath);
                string orig = "";
                foreach (var l in lines)
                    if (l.StartsWith("ORIGINAL_PATH=")) orig = l.Substring(14);

                if (!string.IsNullOrEmpty(orig))
                {
                    try
                    {
                        File.Move(qdataPath, orig);
                        File.Delete(metaPath);
                        MessageBox.Show("File successfully restored to original path:\n" + orig, "Restored", MessageBoxButtons.OK, MessageBoxIcon.Information);
                        RefreshQuarantineList();
                        UpdateDashboardCounters();
                        UpdateSystemHealthStatus();
                    }
                    catch (Exception ex)
                    {
                        MessageBox.Show("Restore failed: " + ex.Message, "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    }
                }
            }
        }

        private void PurgeQuarantine()
        {
            int count = lvQuarantine.Items.Count;
            if (count == 0)
            {
                MessageBox.Show("Quarantine vault is already empty.", "Empty Vault", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            if (!SecurityPermissions.RequestQuarantinePurgePermission(count))
                return;

            try
            {
                foreach (var f in Directory.GetFiles(quarantineFolder, "*.*"))
                    File.Delete(f);
                RefreshQuarantineList();
                UpdateDashboardCounters();
                UpdateSystemHealthStatus();
                MessageBox.Show("Quarantine vault purged successfully.", "Purged", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show("Purge failed: " + ex.Message, "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void QuarantineSelectedItems()
        {
            foreach (ListViewItem itm in lvResults.CheckedItems)
            {
                var r = itm.Tag as ScanItemResult;
                if (r != null && File.Exists(r.FilePath))
                {
                    QuarantineFile(r.FilePath);
                    r.ThreatVerdict = "QUARANTINED";
                    itm.SubItems[0].Text = "QUARANTINED";
                    itm.BackColor = Color.FromArgb(40, 40, 20);
                    itm.Checked = false;
                }
            }
            UpdateSystemHealthStatus();
        }

        private void DeleteSelectedItems()
        {
            foreach (ListViewItem itm in lvResults.CheckedItems)
            {
                var r = itm.Tag as ScanItemResult;
                if (r != null && File.Exists(r.FilePath))
                {
                    if (SecurityPermissions.RequestFileDeletionPermission(r.FilePath, r.ThreatVerdict))
                    {
                        try
                        {
                            File.Delete(r.FilePath);
                            r.ThreatVerdict = "DELETED";
                            itm.SubItems[0].Text = "DELETED";
                            itm.BackColor = Color.FromArgb(40, 20, 20);
                            itm.Checked = false;
                            ResolveRealtimeEntriesForPath(r.FilePath, "DELETED");
                            LogLiveEvent("Deleted file: " + r.FileName, Color.OrangeRed);
                        }
                        catch (Exception ex)
                        {
                            MessageBox.Show("Could not delete file: " + ex.Message, "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                        }
                    }
                }
            }
            UpdateSystemHealthStatus();
        }

        private void KeepSelectedItems()
        {
            foreach (ListViewItem itm in lvResults.CheckedItems)
            {
                var r = itm.Tag as ScanItemResult;
                if (r != null)
                {
                    r.ThreatVerdict = "WHITELISTED";
                    ResolveRealtimeEntriesForPath(r.FilePath, "WHITELISTED");
                }
                itm.SubItems[0].Text = "WHITELISTED";
                itm.BackColor = Color.FromArgb(20, 40, 20);
                itm.Checked = false;
            }
            UpdateSystemHealthStatus();
        }

        private void ResolveRealtimeEntriesForPath(string filePath, string tagStatus)
        {
            if (string.IsNullOrEmpty(filePath)) return;
            bool changed = false;
            foreach (var entry in realtimeHistory)
            {
                if (entry.IsThreat && !entry.IsResolved &&
                    string.Equals(entry.Path, filePath, StringComparison.OrdinalIgnoreCase))
                {
                    entry.IsResolved = true;
                    if (!entry.Classification.StartsWith("["))
                        entry.Classification = "[" + tagStatus + "] " + entry.Classification;
                    changed = true;
                }
            }
            if (changed) RenderRealtimeHistory();
        }
        #endregion
    }
}
