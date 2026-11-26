using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace XylonV2App.Services
{
    public class UrlScanResult
    {
        public string Url { get; set; }
        public string Domain { get; set; }
        public string Verdict { get; set; } // "SAFE", "SUSPICIOUS", "MALICIOUS PHISHING", "MALWARE DISTRIBUTION"
        public int RiskScore { get; set; } // 0 - 100
        public string Category { get; set; }
        public List<string> Flags { get; set; }
        public string CloudIntelligence { get; set; }
        public string Details { get; set; }

        public UrlScanResult()
        {
            Flags = new List<string>();
            Verdict = "SAFE";
            RiskScore = 0;
            CloudIntelligence = "Not queried";
        }
    }

    public static class UrlScannerService
    {
        private static readonly ConcurrentDictionary<string, string> UrlhausHostCache =
            new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        private static readonly string[] DangerousTlds = new string[]
        {
            ".xyz", ".top", ".buzz", ".club", ".work", ".icu", ".tk", ".ml", ".ga", ".cf", ".gq",
            ".zip", ".mov", ".fit", ".kim", ".stream", ".country", ".download", ".racing", ".monster"
        };

        private static readonly string[] BrandTargets = new string[]
        {
            "paypal", "google", "microsoft", "apple", "amazon", "netflix", "facebook", "instagram",
            "binance", "coinbase", "metamask", "chase", "wellsfargo", "bankofamerica", "steam", "discord", "outlook"
        };

        private static readonly string[] OfficialBrandDomains = new string[]
        {
            "microsoft.com", "microsoftrewards.com", "microsoftonline.com", "office.com", "live.com", "outlook.com", "aka.ms",
            "google.com", "googleusercontent.com", "googleapis.com", "youtube.com",
            "paypal.com", "paypalobjects.com", "apple.com", "icloud.com",
            "amazon.com", "amazonaws.com", "netflix.com", "facebook.com", "fbcdn.net", "instagram.com",
            "steampowered.com", "steamcommunity.com", "discord.com", "discordapp.com"
        };

        private static readonly string[] PhishKeywords = new string[]
        {
            "login", "signin", "verify", "secure", "account-update", "banking", "recovery", "wallet",
            "password", "confirm", "billing", "suspended", "unauthorized", "claim", "airdrop", "free-gift"
        };

        private static bool IsOfficialBrandHost(string host)
        {
            foreach (var d in OfficialBrandDomains)
            {
                if (host.Equals(d, StringComparison.OrdinalIgnoreCase) ||
                    host.EndsWith("." + d, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }

        public static UrlScanResult AnalyzeUrl(string inputUrl, string vtApiKey = null, bool queryCloud = true)
        {
            var res = new UrlScanResult();
            if (string.IsNullOrEmpty(inputUrl))
            {
                res.Verdict = "INVALID";
                res.Details = "Empty URL provided.";
                return res;
            }

            string url = inputUrl.Trim();
            if (!url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
                !url.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                url = "http://" + url;
            }
            res.Url = url;

            Uri uri;
            try
            {
                uri = new Uri(url);
                res.Domain = uri.Host;
            }
            catch (Exception ex)
            {
                res.Verdict = "MALFORMED";
                res.Details = "Malformed URL format: " + ex.Message;
                return res;
            }

            int score = 0;
            string host = uri.Host.ToLower();
            string path = uri.PathAndQuery.ToLower();

            // 1. IP-as-host check
            IPAddress ip;
            if (IPAddress.TryParse(host, out ip))
            {
                score += 35;
                res.Flags.Add("Raw IP address used instead of domain name (" + host + ")");
            }

            // 2. High-risk TLD check
            foreach (var tld in DangerousTlds)
            {
                if (host.EndsWith(tld, StringComparison.OrdinalIgnoreCase))
                {
                    score += 25;
                    res.Flags.Add("High-risk / abuse-prone Top-Level Domain: " + tld);
                    break;
                }
            }

            // 3. Brand Typosquatting / Impersonation check (ignore verified official brand domains)
            if (!IsOfficialBrandHost(host))
            {
                foreach (var brand in BrandTargets)
                {
                    if (host.Contains(brand) && !host.EndsWith("." + brand + ".com") && host != brand + ".com")
                    {
                        score += 40;
                        res.Flags.Add(string.Format("Deceptive brand targeting detected: '{0}' in host '{1}'", brand, host));
                    }
                }
            }

            // 4. Phishing keywords in path or query
            int phishKwMatches = 0;
            foreach (var kw in PhishKeywords)
            {
                if (path.Contains(kw))
                {
                    phishKwMatches++;
                    res.Flags.Add("Phishing vector keyword: '" + kw + "'");
                }
            }
            if (phishKwMatches > 0)
                score += Math.Min(30, phishKwMatches * 15);

            // 5. Port anomaly
            if (uri.Port != 80 && uri.Port != 443 && uri.Port > 0)
            {
                score += 20;
                res.Flags.Add("Non-standard web port: " + uri.Port);
            }

            // 6. Suspicious payload extensions
            if (path.EndsWith(".exe") || path.EndsWith(".scr") || path.EndsWith(".bat") ||
                path.EndsWith(".vbs") || path.EndsWith(".iso") || path.EndsWith(".apk") || path.EndsWith(".msi"))
            {
                score += 50;
                res.Flags.Add("Direct executable/payload file download link detected in path");
            }

            // Query URLhaus / Abuse.ch (Free, automated, cached, strict 1.8s timeout)
            if (queryCloud)
            {
                try
                {
                    string urlhausInfo = QueryUrlhaus(host, url);
                    if (!string.IsNullOrEmpty(urlhausInfo))
                    {
                        res.CloudIntelligence = urlhausInfo;
                        if (urlhausInfo.Contains("ONLINE_MALWARE") || urlhausInfo.Contains("listed in URLhaus"))
                        {
                            score = Math.Max(score, 95);
                            res.Flags.Add("Confirmed threat listed in Abuse.ch URLhaus malware database");
                        }
                    }
                }
                catch { }
            }
            else
            {
                res.CloudIntelligence = "Local heuristic inspection";
            }

            // VirusTotal URL check if API key is provided
            if (!string.IsNullOrEmpty(vtApiKey))
            {
                try
                {
                    string vtResult = QueryVirusTotalUrl(url, vtApiKey);
                    if (!string.IsNullOrEmpty(vtResult))
                    {
                        res.CloudIntelligence += " | VT: " + vtResult;
                    }
                }
                catch { }
            }

            res.RiskScore = Math.Min(100, score);
            if (res.RiskScore >= 70)
            {
                res.Verdict = "MALICIOUS PHISHING / MALWARE";
                res.Category = "High Threat Hazard";
            }
            else if (res.RiskScore >= 35)
            {
                res.Verdict = "SUSPICIOUS";
                res.Category = "Potentially Unwanted / Deceptive";
            }
            else
            {
                res.Verdict = "SAFE";
                res.Category = "No Obvious Threat Detected";
            }

            var sb = new StringBuilder();
            sb.AppendLine("Scanned Target: " + res.Url);
            sb.AppendLine("Resolved Host: " + res.Domain);
            sb.AppendLine("Safety Verdict: " + res.Verdict + " (Risk Score: " + res.RiskScore + "/100)");
            sb.AppendLine("Category: " + res.Category);
            sb.AppendLine("Cloud Threat Intelligence: " + res.CloudIntelligence);
            sb.AppendLine("Detected Indicators (" + res.Flags.Count + "):");
            if (res.Flags.Count == 0)
            {
                sb.AppendLine("  * None. Domain and path exhibit standard patterns.");
            }
            else
            {
                foreach (var f in res.Flags)
                    sb.AppendLine("  - " + f);
            }
            res.Details = sb.ToString();

            return res;
        }

        private static string QueryUrlhaus(string host, string fullUrl)
        {
            string cached;
            if (UrlhausHostCache.TryGetValue(host, out cached))
                return cached;

            try
            {
                ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072; // TLS 1.2
                var req = (HttpWebRequest)WebRequest.Create("https://urlhaus-api.abuse.ch/v1/host/");
                req.Method = "POST";
                req.ContentType = "application/x-www-form-urlencoded";
                req.UserAgent = "XylonV2-Security-Suite/2.4";
                req.Timeout = 1800;
                req.ReadWriteTimeout = 1800;

                byte[] postBytes = Encoding.ASCII.GetBytes("host=" + Uri.EscapeDataString(host));
                req.ContentLength = postBytes.Length;
                using (var s = req.GetRequestStream()) s.Write(postBytes, 0, postBytes.Length);

                using (var resp = (HttpWebResponse)req.GetResponse())
                using (var sr = new StreamReader(resp.GetResponseStream()))
                {
                    string respStr = sr.ReadToEnd();
                    if (respStr.Contains("\"query_status\": \"ok\"") &&
                        (respStr.Contains("\"threat\": \"malware_download\"") || respStr.Contains("\"url_count\":")))
                    {
                        string hit = "Host listed in URLhaus Malware Database (Known payload distributor)";
                        UrlhausHostCache[host] = hit;
                        return hit;
                    }
                }
            }
            catch { }

            string clean = "URLhaus: No active malware host match";
            if (UrlhausHostCache.Count > 2000) UrlhausHostCache.Clear();
            UrlhausHostCache[host] = clean;
            return clean;
        }

        private static string QueryVirusTotalUrl(string url, string apiKey)
        {
            try
            {
                ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072;
                using (var wc = new WebClient())
                {
                    wc.Headers[HttpRequestHeader.ContentType] = "application/x-www-form-urlencoded";
                    string postData = string.Format("apikey={0}&resource={1}", Uri.EscapeDataString(apiKey), Uri.EscapeDataString(url));
                    string json = wc.UploadString("https://www.virustotal.com/vtapi/v2/url/report", postData);
                    var match = Regex.Match(json, @"""positives"":\s*(\d+),\s*""total"":\s*(\d+)");
                    if (match.Success)
                    {
                        return string.Format("{0}/{1} detections", match.Groups[1].Value, match.Groups[2].Value);
                    }
                }
            }
            catch { }
            return null;
        }
    }
}
