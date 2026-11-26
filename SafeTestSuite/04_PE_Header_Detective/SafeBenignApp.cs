using System;
using System.Runtime.InteropServices;

// 100% HARMLESS BENIGN PE SAMPLE FOR PE HEADER DETECTIVE & AV SCANNER
public static class SafeBenignApp
{
    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentProcessId();

    public static void Main()
    {
        Console.WriteLine("Xylon V2 Safe Benign PE Test Sample | PID=" + GetCurrentProcessId());
    }
}
