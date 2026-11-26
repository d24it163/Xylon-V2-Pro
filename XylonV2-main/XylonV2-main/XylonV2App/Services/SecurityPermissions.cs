using System;
using System.Diagnostics;
using System.Windows.Forms;

namespace XylonV2App.Services
{
    public static class SecurityPermissions
    {
        private static readonly string[] CriticalSystemProcesses = new string[]
        {
            "system", "system idle process", "smss", "csrss", "wininit",
            "services", "lsass", "winlogon", "dwm", "explorer"
        };

        public static bool IsSystemCriticalProcess(string processName, int pid)
        {
            if (pid <= 4) return true;
            if (string.IsNullOrEmpty(processName)) return false;
            string p = processName.ToLower().Replace(".exe", "");
            foreach (var crit in CriticalSystemProcesses)
            {
                if (p == crit) return true;
            }
            return false;
        }

        public static bool RequestProcessKillPermission(string processName, int pid)
        {
            bool isCrit = IsSystemCriticalProcess(processName, pid);
            string message;
            string title;
            MessageBoxIcon icon;

            if (isCrit)
            {
                title = "🚨 DANGER: Windows System-Critical Process";
                message = string.Format(
                    "You are attempting to terminate '{0}' (PID: {1}).\n\n" +
                    "WARNING: This is a core Windows operating system component.\n" +
                    "Terminating this process may result in an immediate Blue Screen of Death (BSOD) or system shutdown.\n\n" +
                    "Do you still want to proceed with forced termination?",
                    processName, pid);
                icon = MessageBoxIcon.Stop;
            }
            else
            {
                title = "🛡️ Security Authorization: Terminate Process";
                message = string.Format(
                    "Action: Force terminate active process '{0}' (PID: {1}).\n\n" +
                    "Are you sure you want to stop this process?",
                    processName, pid);
                icon = MessageBoxIcon.Question;
            }

            DialogResult dr = MessageBox.Show(message, title, MessageBoxButtons.YesNo, icon, MessageBoxDefaultButton.Button2);
            return dr == DialogResult.Yes;
        }

        public static bool RequestFileDeletionPermission(string filePath, string threatVerdict)
        {
            string message = string.Format(
                "🛡️ Critical Action: Permanent File Deletion\n\n" +
                "Target File: {0}\n" +
                "Detected Verdict: {1}\n\n" +
                "Permanent deletion cannot be undone.\n" +
                "(Tip: Quarantine is recommended if you wish to safely isolate the file first).\n\n" +
                "Permanently delete this file now?",
                filePath, threatVerdict);

            DialogResult dr = MessageBox.Show(message, "Confirm Threat Deletion", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2);
            return dr == DialogResult.Yes;
        }

        public static bool RequestStartupRemovalPermission(string entryName, string commandPath)
        {
            string message = string.Format(
                "🛡️ Modify Persistence Configuration\n\n" +
                "Target Startup Entry: '{0}'\n" +
                "Command: {1}\n\n" +
                "Are you sure you want to remove this autorun persistence key from the Windows Registry?",
                entryName, commandPath);

            DialogResult dr = MessageBox.Show(message, "Confirm Startup Key Removal", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2);
            return dr == DialogResult.Yes;
        }

        public static bool RequestQuarantinePurgePermission(int count)
        {
            string message = string.Format(
                "🛡️ Vault Operation: Purge Quarantined Objects\n\n" +
                "You are about to permanently delete all {0} quarantined threat file(s) from the secure vault.\n\n" +
                "This action is irreversible. Continue?",
                count);

            DialogResult dr = MessageBox.Show(message, "Confirm Vault Purge", MessageBoxButtons.YesNo, MessageBoxIcon.Exclamation, MessageBoxDefaultButton.Button2);
            return dr == DialogResult.Yes;
        }
    }
}
