using System;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;

// 100% HARMLESS LOOPBACK-ONLY DEMO FOR LIVE MEMORY SCANNER & LIVE NETWORK ALERTS
// - Holds safe ASCII test strings in a committed ReadWrite page for Live Memory Scanner.
// - Opens a loopback-only (127.0.0.1:8888) TCP listener for Live Network & Alerts testing.
// - Accepts no external connections and sends zero network packets.
public static class SafeMemoryAndSocketDemo
{
    public static void Main()
    {
        int pid = Process.GetCurrentProcess().Id;
        Console.WriteLine("=== Xylon V2 Safe Live Memory & Loopback Network Demo ===");
        Console.WriteLine("Process PID: " + pid + "  (Select [" + pid + "] SafeMemoryAndSocketDemo in Xylon)");

        // Allocate committed ReadWrite memory containing harmless test patterns
        string marker = "http://safe-memory-marker.local/xylon_test | XYLON_SAFE_MEMORY_TEST_PATTERN";
        byte[] rwMemBuffer = new byte[4096];
        byte[] markerBytes = Encoding.ASCII.GetBytes(marker);
        Array.Copy(markerBytes, rwMemBuffer, markerBytes.Length);
        GCHandle pinned = GCHandle.Alloc(rwMemBuffer, GCHandleType.Pinned);

        Console.WriteLine("Memory Pattern Active: " + marker);
        Console.WriteLine("In Xylon -> Live Memory Scanner: pick PID [" + pid + "], search 'http://' or 'XYLON_SAFE_MEMORY_TEST_PATTERN'.");

        TcpListener listener = null;
        try
        {
            // Port 8888 on 127.0.0.1 (loopback only, never exposed externally) triggers Xylon's port 8888 alert rule
            listener = new TcpListener(IPAddress.Loopback, 8888);
            listener.Start();
            Console.WriteLine("Loopback Listener Active: 127.0.0.1:8888 (for Live Network & Alerts tab).");
        }
        catch (Exception ex)
        {
            Console.WriteLine("Note: Could not bind 127.0.0.1:8888 (" + ex.Message + ")");
        }

        Console.WriteLine("\nPress ENTER anytime to cleanly close listener and exit...");
        Console.ReadLine();

        try { if (listener != null) listener.Stop(); } catch { }
        if (pinned.IsAllocated) pinned.Free();
    }
}
