using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Windows.Forms;
using ProcessHacker.Native;
using ProcessHacker.Native.Api;
using ProcessHacker.Native.Image;
using ProcessHacker.Native.Objects;
using ProcessHacker.Native.Security;

namespace Xylon.PH
{
    public partial class Form1 : Form
    {
        private TabControl mainTabs;

        // Process tab
        private ListView processListView;
        private Label lblProcessCount;
        private TextBox txtFilterProcess;

        // PE / Binary Inspector tab
        private TextBox txtFilePath;
        private Button btnBrowse;
        private Button btnAnalyze;
        private ListView lvSections;
        private ListView lvImports;
        private ListView lvExports;
        private TextBox txtPeDetails;

        // Memory Search / Scanner tab
        private ComboBox cbProcesses;
        private TextBox txtSearchString;
        private Button btnScanMemory;
        private ListView lvScanResults;
        private Label lblScanStatus;

        // Services tab
        private ListView lvServices;
        private Label lblServiceCount;

        public Form1()
        {
            InitializeComponent();
            BuildFullProcessHackerUI();
        }

        private void BuildFullProcessHackerUI()
        {
            this.Text = "Xylon.PH - Process Hacker Native Suite (Processes, PE Header Analyzer, Memory Scanner, Services)";
            this.Size = new Size(1000, 680);
            this.StartPosition = FormStartPosition.CenterScreen;

            mainTabs = new TabControl { Dock = DockStyle.Fill };

            TabPage tabProcesses = new TabPage("Processes");
            TabPage tabPeViewer = new TabPage("PE Header / Binary Inspector");
            TabPage tabMemoryScanner = new TabPage("Memory Scanner / Strings");
            TabPage tabServices = new TabPage("Windows Services");

            BuildProcessesTab(tabProcesses);
            BuildPeViewerTab(tabPeViewer);
            BuildMemoryScannerTab(tabMemoryScanner);
            BuildServicesTab(tabServices);

            mainTabs.TabPages.Add(tabProcesses);
            mainTabs.TabPages.Add(tabPeViewer);
            mainTabs.TabPages.Add(tabMemoryScanner);
            mainTabs.TabPages.Add(tabServices);

            this.Controls.Add(mainTabs);

            this.Shown += (s, e) =>
            {
                LoadProcesses();
                LoadServices();
            };
        }

        #region 1. Processes Tab
        private void BuildProcessesTab(TabPage tab)
        {
            Panel top = new Panel { Dock = DockStyle.Top, Height = 45 };
            Button btnRefresh = new Button { Text = "Refresh", Width = 90, Height = 28, Location = new Point(10, 8) };
            btnRefresh.Click += (s, e) => LoadProcesses();

            Label lblFilter = new Label { Text = "Filter:", Location = new Point(115, 14), AutoSize = true };
            txtFilterProcess = new TextBox { Location = new Point(160, 10), Width = 180 };
            txtFilterProcess.TextChanged += (s, e) => FilterProcessList();

            lblProcessCount = new Label { Location = new Point(360, 14), AutoSize = true, Text = "Loading..." };

            top.Controls.Add(btnRefresh);
            top.Controls.Add(lblFilter);
            top.Controls.Add(txtFilterProcess);
            top.Controls.Add(lblProcessCount);

            processListView = new ListView
            {
                Dock = DockStyle.Fill,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true
            };

            processListView.Columns.Add("PID", 75);
            processListView.Columns.Add("Process Name", 260);
            processListView.Columns.Add("Threads", 75);
            processListView.Columns.Add("Handles", 85);
            processListView.Columns.Add("Session", 70);

            tab.Controls.Add(processListView);
            tab.Controls.Add(top);
        }

        private List<ListViewItem> _allProcessItems = new List<ListViewItem>();

        private void LoadProcesses()
        {
            try
            {
                processListView.BeginUpdate();
                processListView.Items.Clear();
                _allProcessItems.Clear();

                var procs = ProcessHacker.Native.Windows.GetProcesses();
                foreach (var kvp in procs.OrderBy(p => p.Key))
                {
                    int pid = kvp.Key;
                    var p = kvp.Value;
                    string name = string.IsNullOrEmpty(p.Name) ? (pid == 0 ? "System Idle Process" : "[System/Unknown]") : p.Name;

                    var item = new ListViewItem(pid.ToString());
                    item.SubItems.Add(name);
                    item.SubItems.Add(p.Process.NumberOfThreads.ToString());
                    item.SubItems.Add(p.Process.HandleCount.ToString());
                    item.SubItems.Add(p.Process.SessionId.ToString());
                    _allProcessItems.Add(item);
                }

                FilterProcessList();
                lblProcessCount.Text = "Total Processes: " + procs.Count;
                PopulateProcessComboBox();
            }
            catch (Exception ex)
            {
                lblProcessCount.Text = "Error: " + ex.Message;
            }
            finally
            {
                processListView.EndUpdate();
            }
        }

        private void FilterProcessList()
        {
            processListView.BeginUpdate();
            processListView.Items.Clear();
            string filter = txtFilterProcess.Text.Trim().ToLower();

            foreach (var item in _allProcessItems)
            {
                if (string.IsNullOrEmpty(filter) || item.SubItems[1].Text.ToLower().Contains(filter) || item.SubItems[0].Text.Contains(filter))
                {
                    processListView.Items.Add(item);
                }
            }
            processListView.EndUpdate();
        }
        #endregion

        #region 2. PE Header / Binary Inspector Tab
        private void BuildPeViewerTab(TabPage tab)
        {
            Panel top = new Panel { Dock = DockStyle.Top, Height = 50 };
            Label lbl = new Label { Text = "Target File (.exe / .dll):", Location = new Point(10, 15), AutoSize = true };
            txtFilePath = new TextBox { Location = new Point(145, 12), Width = 520 };
            btnBrowse = new Button { Text = "Browse...", Location = new Point(675, 10), Width = 90, Height = 28 };
            btnAnalyze = new Button { Text = "Inspect PE Headers", Location = new Point(775, 10), Width = 150, Height = 28, BackColor = Color.LightSteelBlue };

            btnBrowse.Click += (s, e) =>
            {
                using (OpenFileDialog ofd = new OpenFileDialog { Filter = "Executables and DLLs (*.exe;*.dll;*.sys)|*.exe;*.dll;*.sys|All Files (*.*)|*.*" })
                {
                    if (ofd.ShowDialog() == DialogResult.OK)
                    {
                        txtFilePath.Text = ofd.FileName;
                    }
                }
            };

            btnAnalyze.Click += (s, e) => AnalyzePeFile(txtFilePath.Text);

            top.Controls.Add(lbl);
            top.Controls.Add(txtFilePath);
            top.Controls.Add(btnBrowse);
            top.Controls.Add(btnAnalyze);

            TabControl peSubTabs = new TabControl { Dock = DockStyle.Fill };
            TabPage tabSummary = new TabPage("PE Summary");
            TabPage tabSections = new TabPage("Sections (.text, .data, etc)");
            TabPage tabImports = new TabPage("Imported DLLs & Functions");
            TabPage tabExports = new TabPage("Exported Functions");

            txtPeDetails = new TextBox { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Both, Font = new Font("Consolas", 9.5f) };
            tabSummary.Controls.Add(txtPeDetails);

            lvSections = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true };
            lvSections.Columns.Add("Section Name", 120);
            lvSections.Columns.Add("Virtual Address", 140);
            lvSections.Columns.Add("Virtual Size", 130);
            lvSections.Columns.Add("Raw Data Size", 130);
            lvSections.Columns.Add("Characteristics", 200);
            tabSections.Controls.Add(lvSections);

            lvImports = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true };
            lvImports.Columns.Add("Module / DLL", 220);
            lvImports.Columns.Add("Function Name", 320);
            lvImports.Columns.Add("Ordinal", 90);
            tabImports.Controls.Add(lvImports);

            lvExports = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true };
            lvExports.Columns.Add("Index", 70);
            lvExports.Columns.Add("Function Name", 320);
            lvExports.Columns.Add("Ordinal", 90);
            tabExports.Controls.Add(lvExports);

            peSubTabs.TabPages.Add(tabSummary);
            peSubTabs.TabPages.Add(tabSections);
            peSubTabs.TabPages.Add(tabImports);
            peSubTabs.TabPages.Add(tabExports);

            tab.Controls.Add(peSubTabs);
            tab.Controls.Add(top);
        }

        private unsafe void AnalyzePeFile(string path)
        {
            if (string.IsNullOrEmpty(path) || !File.Exists(path))
            {
                MessageBox.Show("Please select a valid executable (.exe or .dll) first.", "File Not Found", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            try
            {
                lvSections.Items.Clear();
                lvImports.Items.Clear();
                lvExports.Items.Clear();

                using (var mapped = new MappedImage(path))
                {
                    bool is64 = mapped.Magic == 0x20b;

                    var fi = new FileInfo(path);
                    string details = "=== PE HEADER ANALYSIS ===" + Environment.NewLine;
                    details += "File: " + path + Environment.NewLine;
                    details += "File Size: " + fi.Length.ToString("N0") + " bytes" + Environment.NewLine;
                    details += "Architecture: " + (is64 ? "PE64 / 64-bit (x64)" : "PE32 / 32-bit (x86)") + Environment.NewLine;
                    details += "Number of Sections: " + mapped.NumberOfSections + Environment.NewLine;
                    details += "Checksum: 0x" + mapped.GetChecksum().ToString("X8") + Environment.NewLine;

                    bool hasSuspiciousSections = false;

                    // Sections
                    for (int i = 0; i < mapped.NumberOfSections; i++)
                    {
                        var sec = &mapped.Sections[i];
                        string secName = mapped.GetSectionName(sec);

                        if (secName.Contains("UPX") || secName.Contains(".vmp") || secName.Contains(".themida"))
                        {
                            hasSuspiciousSections = true;
                        }

                        var item = new ListViewItem(secName);
                        item.SubItems.Add("0x" + sec->VirtualAddress.ToString("X8"));
                        item.SubItems.Add(sec->Misc.ToString("N0") + " bytes");
                        item.SubItems.Add(sec->SizeOfRawData.ToString("N0") + " bytes");
                        item.SubItems.Add("0x" + ((uint)sec->Characteristics).ToString("X8"));
                        lvSections.Items.Add(item);
                    }

                    details += "Packer / Anomaly Flag: " + (hasSuspiciousSections ? "⚠️ Suspicious/Packed sections detected!" : "Clean / Standard sections") + Environment.NewLine;

                    // Imports
                    if (mapped.Imports != null)
                    {
                        details += "Imported DLLs: " + mapped.Imports.Count + Environment.NewLine;
                        for (int i = 0; i < mapped.Imports.Count; i++)
                        {
                            var dll = mapped.Imports.GetDll(i);
                            for (int j = 0; j < dll.Count; j++)
                            {
                                var entry = dll.GetEntry(j);
                                var item = new ListViewItem(dll.Name);
                                item.SubItems.Add(entry.Name ?? "[By Ordinal]");
                                item.SubItems.Add(entry.Ordinal.ToString());
                                lvImports.Items.Add(item);
                            }
                        }
                    }

                    // Exports
                    if (mapped.Exports != null)
                    {
                        details += "Exported Functions: " + mapped.Exports.Count + Environment.NewLine;
                        for (int i = 0; i < mapped.Exports.Count; i++)
                        {
                            var entry = mapped.Exports.GetEntry(i);
                            var item = new ListViewItem(i.ToString());
                            item.SubItems.Add(entry.Name ?? "[Unnamed]");
                            item.SubItems.Add(entry.Ordinal.ToString());
                            lvExports.Items.Add(item);
                        }
                    }

                    txtPeDetails.Text = details;
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show("Failed to parse PE file: " + ex.Message, "PE Analyzer Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }
        #endregion

        #region 3. Memory Scanner / Strings Tab
        private void BuildMemoryScannerTab(TabPage tab)
        {
            Panel top = new Panel { Dock = DockStyle.Top, Height = 50 };
            Label lblProc = new Label { Text = "Process:", Location = new Point(10, 15), AutoSize = true };
            cbProcesses = new ComboBox { Location = new Point(65, 12), Width = 280, DropDownStyle = ComboBoxStyle.DropDownList };

            Label lblStr = new Label { Text = "Search Text:", Location = new Point(360, 15), AutoSize = true };
            txtSearchString = new TextBox { Location = new Point(440, 12), Width = 200, Text = "http" };

            btnScanMemory = new Button { Text = "Scan Memory", Location = new Point(655, 10), Width = 130, Height = 28, BackColor = Color.LightGreen };
            btnScanMemory.Click += (s, e) => ScanProcessMemory();

            lblScanStatus = new Label { Location = new Point(800, 15), AutoSize = true, Text = "Ready" };

            top.Controls.Add(lblProc);
            top.Controls.Add(cbProcesses);
            top.Controls.Add(lblStr);
            top.Controls.Add(txtSearchString);
            top.Controls.Add(btnScanMemory);
            top.Controls.Add(lblScanStatus);

            lvScanResults = new ListView
            {
                Dock = DockStyle.Fill,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true
            };
            lvScanResults.Columns.Add("Address", 150);
            lvScanResults.Columns.Add("Length", 90);
            lvScanResults.Columns.Add("Found Value / String", 500);

            tab.Controls.Add(lvScanResults);
            tab.Controls.Add(top);
        }

        private void PopulateProcessComboBox()
        {
            try
            {
                cbProcesses.Items.Clear();
                foreach (var item in _allProcessItems)
                {
                    cbProcesses.Items.Add(item.SubItems[0].Text + " - " + item.SubItems[1].Text);
                }
                if (cbProcesses.Items.Count > 0)
                    cbProcesses.SelectedIndex = 0;
            }
            catch { }
        }

        private void ScanProcessMemory()
        {
            if (cbProcesses.SelectedItem == null)
            {
                MessageBox.Show("Please select a target process first.", "Notice", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            string selected = cbProcesses.SelectedItem.ToString();
            int pid = int.Parse(selected.Split('-')[0].Trim());
            string query = txtSearchString.Text;

            if (string.IsNullOrEmpty(query))
            {
                MessageBox.Show("Please enter a string pattern to search.", "Notice", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            lblScanStatus.Text = "Scanning memory...";
            lvScanResults.Items.Clear();
            Application.DoEvents();

            try
            {
                int matchesFound = 0;
                using (var procHandle = new ProcessHandle(pid, ProcessAccess.VmRead | ProcessAccess.QueryInformation))
                {
                    byte[] pattern = System.Text.Encoding.ASCII.GetBytes(query);

                    procHandle.EnumMemory((info) =>
                    {
                        if (info.State == MemoryState.Commit)
                        {
                            try
                            {
                                int size = Math.Min(info.RegionSize.ToInt32(), 1024 * 1024 * 2);
                                byte[] buf = new byte[size];
                                int bytesRead = procHandle.ReadMemory(info.BaseAddress, buf, size);

                                if (bytesRead > pattern.Length)
                                {
                                    for (int i = 0; i <= bytesRead - pattern.Length; i++)
                                    {
                                        bool match = true;
                                        for (int j = 0; j < pattern.Length; j++)
                                        {
                                            if (buf[i + j] != pattern[j])
                                            {
                                                match = false;
                                                break;
                                            }
                                        }

                                        if (match)
                                        {
                                            IntPtr matchAddr = new IntPtr(info.BaseAddress.ToInt64() + i);
                                            int snippetLen = Math.Min(60, bytesRead - i);
                                            string snippet = System.Text.Encoding.ASCII.GetString(buf, i, snippetLen);

                                            var item = new ListViewItem("0x" + matchAddr.ToString("X"));
                                            item.SubItems.Add(query.Length.ToString());
                                            item.SubItems.Add(snippet.Replace("\0", " ").Replace("\r", " ").Replace("\n", " "));
                                            lvScanResults.Items.Add(item);

                                            matchesFound++;
                                            if (matchesFound >= 300)
                                                return false;
                                        }
                                    }
                                }
                            }
                            catch { }
                        }
                        return true;
                    });
                }

                lblScanStatus.Text = "Scan Complete: " + matchesFound + " occurrences";
            }
            catch (Exception ex)
            {
                lblScanStatus.Text = "Error: " + ex.Message;
            }
        }
        #endregion

        #region 4. Windows Services Tab
        private void BuildServicesTab(TabPage tab)
        {
            Panel top = new Panel { Dock = DockStyle.Top, Height = 45 };
            Button btnRefresh = new Button { Text = "Refresh Services", Width = 140, Height = 28, Location = new Point(10, 8) };
            btnRefresh.Click += (s, e) => LoadServices();

            lblServiceCount = new Label { Location = new Point(165, 14), AutoSize = true, Text = "Loading services..." };

            top.Controls.Add(btnRefresh);
            top.Controls.Add(lblServiceCount);

            lvServices = new ListView
            {
                Dock = DockStyle.Fill,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true
            };

            lvServices.Columns.Add("Service Name", 190);
            lvServices.Columns.Add("Display Name", 280);
            lvServices.Columns.Add("State", 110);
            lvServices.Columns.Add("PID", 75);
            lvServices.Columns.Add("Type", 140);

            tab.Controls.Add(lvServices);
            tab.Controls.Add(top);
        }

        private void LoadServices()
        {
            try
            {
                lvServices.BeginUpdate();
                lvServices.Items.Clear();

                var services = ProcessHacker.Native.Windows.GetServices();
                foreach (var kvp in services.OrderBy(s => s.Key))
                {
                    var s = kvp.Value;
                    var item = new ListViewItem(s.ServiceName);
                    item.SubItems.Add(s.DisplayName ?? "");
                    item.SubItems.Add(s.ServiceStatusProcess.CurrentState.ToString());
                    item.SubItems.Add(s.ServiceStatusProcess.ProcessID > 0 ? s.ServiceStatusProcess.ProcessID.ToString() : "-");
                    item.SubItems.Add(s.ServiceStatusProcess.ServiceType.ToString());
                    lvServices.Items.Add(item);
                }

                lblServiceCount.Text = "Total Services: " + services.Count;
            }
            catch (Exception ex)
            {
                lblServiceCount.Text = "Error: " + ex.Message;
            }
            finally
            {
                lvServices.EndUpdate();
            }
        }
        #endregion
    }
}
