using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace XylonV2App.Services
{
    public class EmailScanResult
    {
        public string Subject { get; set; }
        public string FromAddress { get; set; }
        public string ReplyTo { get; set; }
        public string Verdict { get; set; } // "SAFE / LEGITIMATE", "SUSPICIOUS SPAM", "HIGH-RISK PHISHING ATTACK"
        public int RiskScore { get; set; } // 0 - 100
        public List<string> ThreatFlags { get; set; }
        public List<string> FoundLinks { get; set; }
        public List<string> Attachments { get; set; }
        public string AnalysisReport { get; set; }

        public EmailScanResult()
        {
            ThreatFlags = new List<string>();
            FoundLinks = new List<string>();
            Attachments = new List<string>();
            Verdict = "SAFE / LEGITIMATE";
            RiskScore = 0;
        }
    }

    public static class SmartEmailScannerService
    {
        private static readonly string[] PhishingUrgencyKeywords = new string[]
        {
            "account suspended", "action required immediately", "verify your account",
            "unauthorized transaction", "unusual activity", "wire transfer", "tax refund",
            "password expired", "confirm identity within 24 hours", "billing problem",
            "cryptocurrency deposit", "bitcoin payout", "lottery winner", "inheritance fund",
            "security alert", "update payment method", "restricted access", "dear customer"
        };

        private static readonly string[] DangerousAttachmentExts = new string[]
        {
            ".exe", ".scr", ".vbs", ".bat", ".cmd", ".ps1", ".hta", ".iso", ".img", ".vhd",
            ".docm", ".xlsm", ".pptm", ".jar", ".wsf", ".pif", ".cpl", ".msi"
        };

        public static EmailScanResult ScanEmailContent(string rawEmailText)
        {
            var res = new EmailScanResult();
            if (string.IsNullOrEmpty(rawEmailText))
            {
                res.Verdict = "EMPTY";
                res.AnalysisReport = "No email content provided.";
                return res;
            }

            int score = 0;
            string rawNormalized = rawEmailText.Replace("\r\n", "\n");
            // Unfold RFC 5322 folded headers and decode quoted-printable soft breaks / =3D for accurate link & text inspection
            string unfoldedHeaders = Regex.Replace(rawNormalized, @"\n[ \t]+", " ");
            string text = DecodeQuotedPrintableBasic(rawNormalized);

            // 1. Extract Subject
            var subjMatch = Regex.Match(unfoldedHeaders, @"^Subject:\s*(.*)$", RegexOptions.Multiline | RegexOptions.IgnoreCase);
            if (subjMatch.Success) res.Subject = subjMatch.Groups[1].Value.Trim();
            else res.Subject = "(No Subject Header)";

            // 2. Extract From, Reply-To, and Authentication-Results
            var fromMatch = Regex.Match(unfoldedHeaders, @"^From:\s*(.*)$", RegexOptions.Multiline | RegexOptions.IgnoreCase);
            if (fromMatch.Success) res.FromAddress = fromMatch.Groups[1].Value.Trim();
            else res.FromAddress = "(Unknown Sender)";

            var replyMatch = Regex.Match(unfoldedHeaders, @"^Reply-To:\s*(.*)$", RegexOptions.Multiline | RegexOptions.IgnoreCase);
            if (replyMatch.Success) res.ReplyTo = replyMatch.Groups[1].Value.Trim();

            var authMatch = Regex.Match(unfoldedHeaders, @"^Authentication-Results:\s*(.*)$", RegexOptions.Multiline | RegexOptions.IgnoreCase);
            string authResults = authMatch.Success ? authMatch.Groups[1].Value.ToLowerInvariant() : "";
            bool hasStrongAuth = authResults.Contains("dkim=pass") && (authResults.Contains("spf=pass") || authResults.Contains("dmarc=pass"));

            // Check for Sender Spoofing (From header display name vs actual email domain)
            string fromEmailDomain = ExtractEmailDomain(res.FromAddress);
            if (!string.IsNullOrEmpty(res.FromAddress))
            {
                string fromLower = res.FromAddress.ToLower();
                if ((fromLower.Contains("paypal") || fromLower.Contains("microsoft") || fromLower.Contains("apple") ||
                     fromLower.Contains("google") || fromLower.Contains("amazon") || fromLower.Contains("bank")) &&
                    (fromLower.Contains("gmail.com") || fromLower.Contains("yahoo.com") || fromLower.Contains("hotmail.com") || fromLower.Contains(".xyz")))
                {
                    score += 45;
                    res.ThreatFlags.Add("Sender Domain Spoofing: Corporate brand name in display name but originating from public/untrusted domain: " + res.FromAddress);
                }

                // Check From vs Reply-To root domain mismatch
                if (!string.IsNullOrEmpty(res.ReplyTo))
                {
                    string replyDomain = ExtractEmailDomain(res.ReplyTo);
                    if (!string.IsNullOrEmpty(replyDomain) && !string.IsNullOrEmpty(fromEmailDomain) &&
                        !IsSameOrgDomain(fromEmailDomain, replyDomain) && !hasStrongAuth)
                    {
                        score += 25;
                        res.ThreatFlags.Add("Deceptive Reply-To Header: Reply address differs significantly from sender (" + res.ReplyTo + ")");
                    }
                }
            }

            // 3. Phishing Urgency Keywords Analysis (strip headers & HTML markup first)
            int bodySplit = text.IndexOf("\n\n", StringComparison.Ordinal);
            string bodyOnly = bodySplit >= 0 ? text.Substring(bodySplit + 2) : text;
            string plainBodyLower = Regex.Replace(bodyOnly, @"<[^>]+>", " ").ToLowerInvariant();
            int matchedKeywords = 0;
            foreach (var kw in PhishingUrgencyKeywords)
            {
                if (plainBodyLower.Contains(kw))
                {
                    matchedKeywords++;
                    res.ThreatFlags.Add("Urgency / Social Engineering trigger: '" + kw + "'");
                }
            }
            if (matchedKeywords > 0)
            {
                int kwWeight = hasStrongAuth ? 5 : 12;
                int kwCap = hasStrongAuth ? 15 : 40;
                score += Math.Min(kwCap, matchedKeywords * kwWeight);
            }

            // 4. Extract deduplicated URLs and evaluate with fast local heuristics (no per-link blocking web calls)
            var urlMatches = Regex.Matches(text, @"https?://[^\s""'<>]+");
            var seenHostVerdicts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int totalUrlScoreAdded = 0;
            foreach (Match m in urlMatches)
            {
                string u = m.Value.TrimEnd(')', ']', '.', ',', ';');
                if (string.IsNullOrEmpty(u)) continue;
                if (!res.FoundLinks.Contains(u))
                    res.FoundLinks.Add(u);

                if (res.FoundLinks.Count > 60)
                    continue;

                var linkRes = UrlScannerService.AnalyzeUrl(u, null, false);
                if (linkRes.RiskScore >= 40)
                {
                    string hostKey = !string.IsNullOrEmpty(linkRes.Domain) ? linkRes.Domain : u;
                    if (seenHostVerdicts.Add(hostKey) && totalUrlScoreAdded < 45)
                    {
                        int add = hasStrongAuth ? 10 : 25;
                        score += add;
                        totalUrlScoreAdded += add;
                        res.ThreatFlags.Add("Embedded suspicious URL: " + u + " (" + linkRes.Verdict + ")");
                    }
                }
            }

            if (hasStrongAuth && score > 0 && score < 50)
            {
                score = Math.Max(0, score - 15);
            }

            // 5. Attachment inspection (from MIME boundaries or filename mentions)
            var fileMatches = Regex.Matches(text, @"filename\s*=\s*[""']?([^""';\r\n]+)[""']?", RegexOptions.IgnoreCase);
            foreach (Match fm in fileMatches)
            {
                string attName = fm.Groups[1].Value.Trim();
                if (!res.Attachments.Contains(attName))
                {
                    res.Attachments.Add(attName);
                    string ext = Path.GetExtension(attName).ToLower();
                    foreach (var dExt in DangerousAttachmentExts)
                    {
                        if (ext == dExt || attName.ToLower().EndsWith(dExt))
                        {
                            score += 50;
                            res.ThreatFlags.Add("Dangerous / Executable Email Attachment detected: " + attName);
                            break;
                        }
                    }

                    // Double extension check (e.g. invoice.pdf.exe)
                    if (Regex.IsMatch(attName, @"\.(pdf|docx?|xlsx?|jpg|png)\.(exe|scr|vbs|bat|js)$", RegexOptions.IgnoreCase))
                    {
                        score += 60;
                        res.ThreatFlags.Add("Double extension camouflage detected on attachment: " + attName);
                    }
                }
            }

            res.RiskScore = Math.Min(100, score);
            if (res.RiskScore >= 65)
            {
                res.Verdict = "HIGH-RISK PHISHING ATTACK";
            }
            else if (res.RiskScore >= 30)
            {
                res.Verdict = "SUSPICIOUS / POTENTIAL SPAM";
            }
            else
            {
                res.Verdict = "SAFE / LEGITIMATE";
            }

            var sb = new StringBuilder();
            sb.AppendLine("=== SMART EMAIL & PHISHING ANALYSIS REPORT ===");
            sb.AppendLine("Subject: " + res.Subject);
            sb.AppendLine("From: " + res.FromAddress);
            if (!string.IsNullOrEmpty(res.ReplyTo)) sb.AppendLine("Reply-To: " + res.ReplyTo);
            sb.AppendLine("Safety Verdict: " + res.Verdict + " [Risk: " + res.RiskScore + "/100]");
            sb.AppendLine();
            sb.AppendLine("Detected Threat Indicators (" + res.ThreatFlags.Count + "):");
            if (res.ThreatFlags.Count == 0)
            {
                sb.AppendLine("  * No malicious patterns or deceptive headers found.");
            }
            else
            {
                foreach (var f in res.ThreatFlags)
                    sb.AppendLine("  [!] " + f);
            }
            sb.AppendLine();
            sb.AppendLine("Extracted Embedded Hyperlinks (" + res.FoundLinks.Count + "):");
            foreach (var l in res.FoundLinks)
                sb.AppendLine("  - " + l);
            sb.AppendLine();
            sb.AppendLine("Detected Attachments (" + res.Attachments.Count + "):");
            foreach (var a in res.Attachments)
                sb.AppendLine("  - " + a);

            res.AnalysisReport = sb.ToString();
            return res;
        }

        public static EmailScanResult ScanEmlFile(string filePath)
        {
            try
            {
                string text = File.ReadAllText(filePath);
                var res = ScanEmailContent(text);
                return res;
            }
            catch (Exception ex)
            {
                var res = new EmailScanResult();
                res.Verdict = "READ_ERROR";
                res.AnalysisReport = "Could not read file: " + ex.Message;
                return res;
            }
        }

        private static string DecodeQuotedPrintableBasic(string input)
        {
            if (string.IsNullOrEmpty(input)) return "";
            // Remove soft line breaks ("=\n") and decode common hex escapes like "=3D" -> "="
            string joined = Regex.Replace(input, @"=\r?\n", "");
            joined = joined.Replace("=3D", "=").Replace("=3d", "=");
            return joined;
        }

        private static string ExtractEmailDomain(string headerValue)
        {
            if (string.IsNullOrEmpty(headerValue)) return "";
            var m = Regex.Match(headerValue, @"@([A-Za-z0-9.-]+\.[A-Za-z]{2,})");
            return m.Success ? m.Groups[1].Value.Trim().ToLowerInvariant() : "";
        }

        private static bool IsSameOrgDomain(string domainA, string domainB)
        {
            if (string.IsNullOrEmpty(domainA) || string.IsNullOrEmpty(domainB)) return false;
            if (domainA.Equals(domainB, StringComparison.OrdinalIgnoreCase)) return true;
            return domainA.EndsWith("." + domainB, StringComparison.OrdinalIgnoreCase) ||
                   domainB.EndsWith("." + domainA, StringComparison.OrdinalIgnoreCase);
        }
    }
}
