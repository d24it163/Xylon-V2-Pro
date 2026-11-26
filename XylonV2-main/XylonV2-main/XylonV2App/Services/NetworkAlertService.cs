using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using ProcessHacker.Native.Api;

namespace XylonV2App.Services
{
    public class NetworkConnectionInfo
    {
        public string Protocol { get; set; }
        public string LocalAddress { get; set; }
        public int LocalPort { get; set; }
        public string RemoteAddress { get; set; }
        public int RemotePort { get; set; }
        public string State { get; set; }
        public int Pid { get; set; }
        public string ProcessName { get; set; }
        public bool IsSuspicious { get; set; }
        public string SuspicionReason { get; set; }
        public DateTime FirstSeen { get; set; }

        public NetworkConnectionInfo()
        {
            Protocol = "TCP";
            FirstSeen = DateTime.Now;
        }

        public string Key
        {
            get { return string.Format("{0}:{1}->{2}:{3}#{4}", LocalAddress, LocalPort, RemoteAddress, RemotePort, Pid); }
        }
    }

    public class NetworkThreatAlertEventArgs : EventArgs
    {
        public NetworkConnectionInfo Connection { get; set; }
        public string AlertTitle { get; set; }
        public string AlertDescription { get; set; }
    }

    public static class NetworkAlertService
    {
        private static readonly Dictionary<int, string> HighRiskPorts = new Dictionary<int, string>()
        {
            { 4444, "Metasploit Default C2 Listener" },
            { 1337, "Elite / Backdoor Trojan Port" },
            { 3333, "Stratum Crypto Miner Traffic" },
            { 5555, "ADB / Android Trojan Infiltration" },
            { 6667, "IRC Botnet C2 Control Channel" },
            { 8080, "Non-Standard HTTP Proxy / C2" },
            { 8888, "Alternative HTTP / Reverse Shell" },
            { 9001, "Tor Relay / Anonymizer Port" },
            { 9050, "Tor SOCKS5 Proxy Port" },
            { 4443, "Phishing / Obfuscated HTTPS Reverse Shell" },
            { 31337, "Back Orifice Trojan" },
            { 9999, "Urgent Trojan Infiltration Port" }
        };

        private static HashSet<string> knownConnections = new HashSet<string>();
        private static bool initialized = false;

        public static event EventHandler<NetworkThreatAlertEventArgs> ThreatAlertDetected;

        public static List<NetworkConnectionInfo> ScanConnections()
        {
            var results = new List<NetworkConnectionInfo>();
            try
            {
                var ipProps = IPGlobalProperties.GetIPGlobalProperties();
                var tcpEndpoints = ipProps.GetActiveTcpConnections();

                var procCache = new Dictionary<int, string>();
                try
                {
                    foreach (var p in Process.GetProcesses())
                    {
                        try { procCache[p.Id] = p.ProcessName; }
                        catch { }
                    }
                }
                catch { }

                foreach (var conn in tcpEndpoints)
                {
                    var item = new NetworkConnectionInfo();
                    item.LocalAddress = conn.LocalEndPoint.Address.ToString();
                    item.LocalPort = conn.LocalEndPoint.Port;
                    item.RemoteAddress = conn.RemoteEndPoint.Address.ToString();
                    item.RemotePort = conn.RemoteEndPoint.Port;
                    item.State = conn.State.ToString();
                    item.Pid = 0; // standard IPGlobalProperties doesn't give PID directly, but we map or inspect

                    // Check if high risk
                    string portDesc;
                    if (HighRiskPorts.TryGetValue(item.RemotePort, out portDesc))
                    {
                        item.IsSuspicious = true;
                        item.SuspicionReason = "High-Risk Remote Port: " + item.RemotePort + " (" + portDesc + ")";
                    }
                    else if (HighRiskPorts.TryGetValue(item.LocalPort, out portDesc) && item.State.ToUpper().Contains("LISTEN"))
                    {
                        item.IsSuspicious = true;
                        item.SuspicionReason = "High-Risk Local Listener: " + item.LocalPort + " (" + portDesc + ")";
                    }

                    // Check for raw external IP anomalies (e.g. non-private IPv4 on unexpected ports)
                    if (!item.IsSuspicious && !IsPrivateIp(item.RemoteAddress) && item.RemoteAddress != "0.0.0.0" && item.RemoteAddress != "127.0.0.1")
                    {
                        if (item.RemotePort != 80 && item.RemotePort != 443 && item.RemotePort != 53 && item.RemotePort > 1024)
                        {
                            item.IsSuspicious = true;
                            item.SuspicionReason = "Outbound connection to untrusted external port: " + item.RemotePort;
                        }
                    }

                    results.Add(item);

                    // If not initialized, populate knownConnections
                    if (!initialized)
                    {
                        knownConnections.Add(item.Key);
                    }
                    else
                    {
                        // Check if new suspicious connection
                        if (!knownConnections.Contains(item.Key))
                        {
                            knownConnections.Add(item.Key);
                            if (item.IsSuspicious)
                            {
                                OnThreatAlert(new NetworkThreatAlertEventArgs()
                                {
                                    Connection = item,
                                    AlertTitle = "Intrusion / Malicious Socket Detected!",
                                    AlertDescription = string.Format("New outbound connection to {0}:{1} flagged: {2}",
                                        item.RemoteAddress, item.RemotePort, item.SuspicionReason)
                                });
                            }
                        }
                    }
                }

                initialized = true;
            }
            catch { }

            return results;
        }

        private static bool IsPrivateIp(string ipAddress)
        {
            IPAddress ip;
            if (!IPAddress.TryParse(ipAddress, out ip)) return false;
            byte[] bytes = ip.GetAddressBytes();
            if (bytes.Length == 4)
            {
                // 10.0.0.0/8
                if (bytes[0] == 10) return true;
                // 172.16.0.0/12
                if (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) return true;
                // 192.168.0.0/16
                if (bytes[0] == 192 && bytes[1] == 168) return true;
                // 127.0.0.1
                if (bytes[0] == 127) return true;
            }
            return false;
        }

        private static void OnThreatAlert(NetworkThreatAlertEventArgs args)
        {
            var handler = ThreatAlertDetected;
            if (handler != null)
            {
                try { handler(null, args); }
                catch { }
            }
        }
    }
}
