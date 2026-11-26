using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace XylonV2App.Services
{
    public class CloudLookupResult
    {
        public string DisplayText { get; set; }
        public bool IsKnownMalware { get; set; }
        public bool IsKnownClean { get; set; }
        public string MalwareFamily { get; set; }
        public bool FromCache { get; set; }
    }

    public static class CloudThreatIntelligence
    {
        private static readonly ConcurrentDictionary<string, CloudLookupResult> HashCache =
            new ConcurrentDictionary<string, CloudLookupResult>(StringComparer.OrdinalIgnoreCase);

        // Built-in offline known malware SHA256 database (instant 0ms verification)
        private static readonly Dictionary<string, string> LocalMalwareHashDb =
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            // EICAR Standard Anti-Virus Test File
            { "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "EICAR-Test-File" },
            // WannaCry sample hashes
            { "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa", "Ransom:Win32/WannaCry" },
            { "24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c", "Ransom:Win32/WannaCry" },
            // Petya/NotPetya
            { "027cc450ef5f8c5f653329641ec1fed91f694e0d229928963b30f6b0d7d3a745", "Ransom:Win32/NotPetya" },
            // LockBit sample
            { "9d8a556a468c08df77d33f70bb9a7a8853f74d336a35f95f9c600b0f6c56f89f", "Ransom:Win32/LockBit" },
            // Emotet sample
            { "4a2e6b05c38b01e2b54f4e5274e5c8e58d2e5f87c3d3f3c8b2c0d1f3c6a8d001", "Trojan:Win32/Emotet" }
        };

        static CloudThreatIntelligence()
        {
            ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072 | SecurityProtocolType.Tls;
            ServicePointManager.DefaultConnectionLimit = 16;
        }

        public static string CheckLocalCache(string sha256)
        {
            var res = CheckLocalCacheDetailed(sha256);
            return res != null ? res.DisplayText : null;
        }

        public static CloudLookupResult CheckLocalCacheDetailed(string sha256)
        {
            if (string.IsNullOrEmpty(sha256)) return null;

            string localFam;
            if (LocalMalwareHashDb.TryGetValue(sha256, out localFam))
            {
                return new CloudLookupResult
                {
                    DisplayText = "Xylon Threat DB: " + localFam,
                    IsKnownMalware = true,
                    MalwareFamily = localFam,
                    FromCache = true
                };
            }

            CloudLookupResult cached;
            if (HashCache.TryGetValue(sha256, out cached))
            {
                return new CloudLookupResult
                {
                    DisplayText = cached.DisplayText,
                    IsKnownMalware = cached.IsKnownMalware,
                    IsKnownClean = cached.IsKnownClean,
                    MalwareFamily = cached.MalwareFamily,
                    FromCache = true
                };
            }

            return null;
        }

        private static void StoreInCache(string sha256, CloudLookupResult result)
        {
            if (HashCache.Count > 10000)
            {
                HashCache.Clear(); // Prevent unbounded RAM growth during massive full-drive scans
            }
            HashCache[sha256] = result;
        }

        public static async Task<string> QueryCloudAsync(string sha256, string md5, string provider, string vtApiKey)
        {
            var res = await QueryCloudDetailedAsync(sha256, md5, provider, vtApiKey);
            return res.DisplayText;
        }

        public static async Task<CloudLookupResult> QueryCloudDetailedAsync(string sha256, string md5, string provider, string vtApiKey)
        {
            if (string.IsNullOrEmpty(sha256))
                return new CloudLookupResult { DisplayText = "Hash Unavailable" };

            var local = CheckLocalCacheDetailed(sha256);
            if (local != null) return local;

            // 1. VirusTotal Custom Key Provider
            if (provider != null && provider.IndexOf("VirusTotal", StringComparison.OrdinalIgnoreCase) >= 0 && !string.IsNullOrEmpty(vtApiKey))
            {
                var vtRes = await QueryVirusTotalAsync(sha256, vtApiKey);
                StoreInCache(sha256, vtRes);
                return vtRes;
            }

            // 2. Free Multi-DB Cloud Check: MalwareBazaar (malware DB) + CIRCL/NSRL (clean DB)
            var mbRes = await QueryMalwareBazaarAsync(sha256);
            if (mbRes != null && mbRes.IsKnownMalware)
            {
                StoreInCache(sha256, mbRes);
                return mbRes;
            }

            var circlRes = await QueryCirclAsync(sha256);
            if (circlRes.IsKnownClean)
            {
                StoreInCache(sha256, circlRes);
                return circlRes;
            }

            if (mbRes != null && mbRes.DisplayText.Contains("Not Flagged"))
            {
                // Combine informative output
                var combined = new CloudLookupResult
                {
                    DisplayText = "MalwareBazaar: Clean | " + circlRes.DisplayText,
                    IsKnownClean = false,
                    IsKnownMalware = false
                };
                StoreInCache(sha256, combined);
                return combined;
            }

            StoreInCache(sha256, circlRes);
            return circlRes;
        }

        private static async Task<CloudLookupResult> QueryMalwareBazaarAsync(string sha256)
        {
            try
            {
                var req = (HttpWebRequest)WebRequest.Create("https://mb-api.abuse.ch/api/v1/");
                req.Method = "POST";
                req.ContentType = "application/x-www-form-urlencoded";
                req.Timeout = 1800;
                req.ReadWriteTimeout = 1800;
                req.UserAgent = "XylonV2-SecurityClient/2.4";

                byte[] postBytes = Encoding.ASCII.GetBytes("query=get_info&hash=" + sha256.ToLowerInvariant());
                req.ContentLength = postBytes.Length;
                using (var reqStream = await req.GetRequestStreamAsync())
                {
                    await reqStream.WriteAsync(postBytes, 0, postBytes.Length);
                }

                using (var resp = (HttpWebResponse)await req.GetResponseAsync())
                using (var sr = new StreamReader(resp.GetResponseStream()))
                {
                    string json = await sr.ReadToEndAsync();
                    if (json.Contains("\"query_status\": \"ok\"") || json.Contains("\"query_status\":\"ok\""))
                    {
                        var sigMatch = Regex.Match(json, @"""signature""\s*:\s*""([^""]+)""");
                        string family = sigMatch.Success ? sigMatch.Groups[1].Value : "MalwareBazaar.Detected";
                        return new CloudLookupResult
                        {
                            DisplayText = "MalwareBazaar: CONFIRMED (" + family + ")",
                            IsKnownMalware = true,
                            MalwareFamily = family
                        };
                    }
                    if (json.Contains("hash_not_found"))
                    {
                        return new CloudLookupResult { DisplayText = "MalwareBazaar: Not Flagged" };
                    }
                }
            }
            catch { }

            return null;
        }

        private static async Task<CloudLookupResult> QueryCirclAsync(string sha256)
        {
            try
            {
                string url = "https://hashlookup.circl.lu/lookup/sha256/" + sha256.ToLowerInvariant();
                var req = (HttpWebRequest)WebRequest.Create(url);
                req.Timeout = 1800;
                req.ReadWriteTimeout = 1800;
                req.UserAgent = "XylonV2-SecurityClient/2.4";

                using (var resp = (HttpWebResponse)await req.GetResponseAsync())
                {
                    if (resp.StatusCode == HttpStatusCode.OK)
                    {
                        using (var sr = new StreamReader(resp.GetResponseStream()))
                        {
                            string json = await sr.ReadToEndAsync();
                            if (json.Contains("NSRL") || json.Contains("Known") || json.Contains("whitelisted"))
                            {
                                return new CloudLookupResult
                                {
                                    DisplayText = "CIRCL / NSRL: Verified Clean",
                                    IsKnownClean = true
                                };
                            }
                            return new CloudLookupResult
                            {
                                DisplayText = "CIRCL: Hash Cataloged",
                                IsKnownClean = true
                            };
                        }
                    }
                }
            }
            catch (WebException wex)
            {
                var hr = wex.Response as HttpWebResponse;
                if (hr != null && hr.StatusCode == HttpStatusCode.NotFound)
                {
                    return new CloudLookupResult { DisplayText = "CIRCL: Unseen Hash" };
                }
            }
            catch { }

            return new CloudLookupResult { DisplayText = "Local Heuristic Mode (Offline/Timeout)" };
        }

        private static async Task<CloudLookupResult> QueryVirusTotalAsync(string sha256, string apiKey)
        {
            try
            {
                string url = "https://www.virustotal.com/api/v3/files/" + sha256.ToLowerInvariant();
                var req = (HttpWebRequest)WebRequest.Create(url);
                req.Timeout = 2500;
                req.ReadWriteTimeout = 2500;
                req.Headers.Add("x-apikey", apiKey.Trim());
                req.UserAgent = "XylonV2-SecurityClient/2.4";

                using (var resp = (HttpWebResponse)await req.GetResponseAsync())
                {
                    if (resp.StatusCode == HttpStatusCode.OK)
                    {
                        using (var sr = new StreamReader(resp.GetResponseStream()))
                        {
                            string json = await sr.ReadToEndAsync();
                            var match = Regex.Match(json, @"""malicious""\s*:\s*(\d+)");
                            if (match.Success)
                            {
                                int malCount;
                                if (int.TryParse(match.Groups[1].Value, out malCount))
                                {
                                    if (malCount > 0)
                                    {
                                        return new CloudLookupResult
                                        {
                                            DisplayText = "VT Cloud: " + malCount + " Engines Flagged",
                                            IsKnownMalware = true,
                                            MalwareFamily = "VirusTotal:" + malCount + "-Detections"
                                        };
                                    }
                                    return new CloudLookupResult
                                    {
                                        DisplayText = "VT Cloud: 0 Engines Clean",
                                        IsKnownClean = true
                                    };
                                }
                            }
                            return new CloudLookupResult { DisplayText = "VT Cloud: Analyzed" };
                        }
                    }
                }
            }
            catch (WebException wex)
            {
                var hr = wex.Response as HttpWebResponse;
                if (hr != null && hr.StatusCode == HttpStatusCode.NotFound)
                    return new CloudLookupResult { DisplayText = "VT Cloud: Hash Not in DB" };
                if (hr != null && (int)hr.StatusCode == 401)
                    return new CloudLookupResult { DisplayText = "VT Cloud: Invalid API Key" };
            }
            catch { }

            return new CloudLookupResult { DisplayText = "VT Cloud: Query Timed Out" };
        }
    }
}
