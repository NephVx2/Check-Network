# =====================================================================================
# ADVANCED WINDOWS NETWORK CHECK — VERSION 5.10.3
# Compatible with Windows 10/11 — NextDNS, Quad9, DoH/DoT, ISP router, VPN
# =====================================================================================
# History:
#   v1  : Base script
#   v2  : Connectivity fix, active DNS, ports, WinHTTP proxy, ISP IPv6
#   v3  : Full NextDNS, TCP/UDP ports, suspicious processes, sub-scores, HTML redesign
#   v4  : [NEW 01] Gateway (router) latency
#         [NEW 02] Network speed test (Cloudflare download/upload)
#         [NEW 03] Captive portal detection
#         [NEW 04] DNS leak detection
#         [NEW 05] Active outbound connections with owning process
#         [NEW 06] Suspicious root certificate audit
#         [NEW 07] Known Wi-Fi network history
#         [NEW 08] Internet Connection Sharing (ICS) detection
#         [NEW 09] IPv6 leak detection
#         [NEW 10] Comparison with the previous report (JSON)
#         [FIX 01] Removed Safe-Cmd (dead code)
#         [FIX 02] Consolidated Get-LatStat/Get-SC into Get-ColorByScore
#         [FIX 03] -Silent mode for scheduled execution
#         [FIX 04] HTML: new advanced Network & Security section
#   v4.3 : [FIX 05] DNS cache "Blocked": real detection via the resolved IP (0.0.0.0/127.0.0.1)
#                   instead of a non-functional PTR pattern that never matched anything
#         [FIX 06] Tightened DGA heuristic (length >=10, vowel ratio <=15%, excluding
#                   labels with a hyphen) to reduce false positives on legitimate technical names
#         [FIX 07] Expanded DGA whitelist (spotify.com, linkedin.com, brave.com, mozilla.net, etc.)
#         [NEW 11] Known telemetry list aligned with Block-Telemetry_v5: domains that are
#                   deliberately blocked telemetry are no longer wrongly classified as "Potential DGA"
#   v4.4 : [NEW 12] Direct reading of the hosts file (in addition to the DNS cache): counts the
#                   actual number of null-routed domains (0.0.0.0/127.0.0.1), distinguishes the
#                   Block-Telemetry_v5 block from the rest, and shows the coverage rate observed in the cache
#                   — the DNS cache only reflects domains actually queried recently,
#                   not everything configured in the hosts file
#   v5.1 : [NEW 13] -SelfTest: validates the key functions (Get-ColorByScore, Get-ScoreState,
#                   Test-CategoryEnabled, packet loss calculation) without running the full analysis
#         [NEW 14] -Category: filters the optional/expensive sections (Speed, RootCerts,
#                   WiFi, Comparison) for a targeted diagnostic without rerunning everything
#         [NEW 15] -SkipSpeedTest: dedicated shortcut to skip the throughput test (useful in a scheduled task)
#         [NEW 16] -PurgeDays: automatic purge of old CSV/HTML/JSON reports (default 60 days)
#         [NEW 17] Packet loss (%) added to the gateway latency test, alongside avg/min/max
#         [NEW 18] Hosts file freshness: alerts if the Block-Telemetry block hasn't been
#                   updated in a long time (local proxy, no network call to an external source)
#         [NEW 19] SVG sparkline of the global score over the JSON report history (inline in the HTML)
#         [NEW 20] Desktop toast notification at the end of execution (score + errors/warnings)
#         [NEW 21] Live JS filter in the HTML table (text search + filter by status)
#         [FIX 08] Replaced System.Net.WebClient (obsolete, no reliable timeout) with
#                   Invoke-WebRequest -TimeoutSec for the speed test and captive portal detection
#         [FIX 09] -SelfTest: $script:T += failed after the 1st assertion (the initial $null
#                   wasn't cast to an array in this specific context -> op_Addition failed from the 2nd
#                   call onward). Replaced with an explicit List[object], immune to this pitfall.
#         [FIX 10] Desktop toast silently invisible: ToastNotificationManager (WinRT) requires
#                   an AUMID registered via a Start menu shortcut for an unpackaged
#                   script — otherwise it fails silently. Replaced with NotifyIcon.ShowBalloonTip,
#                   which works reliably with no prior configuration.
#   v5.1 : [FIX 11] Removed `#Requires -RunAsAdministrator`: PowerShell refused to even start the script
#                   from a non-elevated session (ScriptRequiresElevation), so the built-in
#                   auto-elevation block below was unreachable. The self-elevation block now works as documented.
#         [NEW 22] Full English translation (console, HTML report, comments, score states and -Category values:
#                   Speed, RootCerts, WiFi, Comparison). JSON/CSV field names are unchanged (Categorie, Element, Valeur, Statut, SousScore).
#         [FIX 12] Locale-independent parsing: netsh wlan (EN/FR labels), adapter LinkSpeed (Gbps / Gbits/s,
#                   decimal comma), culture-neutral ISO dates (yyyy-MM-dd) in the report.
#         [FIX 14] Speed test: Invoke-WebRequest progress bar disabled during the test (it throttled PS 5.1 downloads and
#                   under-reported the throughput) + warm-up request so TLS setup isn't timed.
#         [FIX 15] Routing: a single default route was reported as "Multiple routes" (.Count on a lone CIM object).
#         [FIX 16] Hosts file: Block-Telemetry markers aligned with Block-Telemetry.ps1 (+ legacy FR markers).
#         [FIX 17] Hosts file age is only scored when a Block-Telemetry block exists (no penalty for users without it).
#         [FIX 18] Wi-Fi history no longer runs netsh with key=clear (passwords are never retrieved, only the presence of a key).
#         [NEW 23] Console restyled after Check-Security: framed numbered banners, icon | category │ check : value lines,
#                   wrapped long values, gauge scores, error/warning recap and » report paths.
#         [FIX 13] Removed the stale Authenticode signature block (invalidated by any edit).
#   v5.2 : [FIX 19] Network Stats: discarded packets (Received/OutboundDiscardedPackets) were added to the real packet
#                   errors and the sum was rated ERROR above 0.1%. Discards are NIC receive-queue drops, not corrupted
#                   frames, and they are triggered by traffic bursts (including this script's own speed test), so a healthy
#                   link was reported as an error on every run. Real packet errors and discards are now two separate checks.
#         [NEW 24] Discards are reported as a cumulative figure (since the adapter was last started or reset) PLUS the delta measured during this run and
#                   during the speed test. They stay INFO (no score penalty) unless they reach 10% of the packets seen
#                   during the run (WARNING). Rate denominator now counts all packets (unicast + multicast + broadcast).
#         [FIX 20] HTML summary: the "Errors" box was blank (and the red pill missing in the section header) when exactly one
#                   check was in ERROR: `(... | Where-Object ...).Count` returns $null for a lone PSCustomObject in
#                   Windows PowerShell 5.1. All such counters are now wrapped in @().
#         [NEW 25] -SelfTest: 8 new assertions for the packet error / discard rating functions.
#         [FIX 21] Hosts file: the standard "127.0.0.1 localhost" line was counted as an "other entry outside the block"
#                   (added manually or by another tool). It is a loopback name, not a blocked domain, so it is now ignored.
#   v5.3 : Audit batch A — safe fixes only: no check was added, removed or re-rated, except where stated.
#         [FIX 22] Auto-elevation: `$args` (an automatic variable) replaced by `$ElevArgs`; the relaunch now uses the SAME host (pwsh or
#                   powershell) instead of always powershell.exe; Start-Process is guarded (a UAC refusal no longer throws, exit code 1);
#                   Set-ExecutionPolicy is guarded (a GPO override no longer prints an error).
#         [FIX 23] Main adapter / gateway: the default route is now chosen by EFFECTIVE metric (RouteMetric + InterfaceMetric) and on-link
#                   (0.0.0.0) routes are ignored, so Ethernet + Wi-Fi/VPN no longer select the wrong interface for the gateway tests.
#         [FIX 24] IPv6 state: @() around the binding count (a lone CIM object has no reliable .Count -> wrongly reported as "Disabled").
#         [FIX 25] NetBIOS / adapter type / IPv6 fallback: Get-WmiObject (absent in PowerShell 7) replaced by Get-CimInstance.
#                   TcpipNetbiosOptions 0 (DHCP-controlled) keeps its WARNING but now has its own message, distinct from 1 (enabled).
#         [FIX 26] Wi-Fi authentication: `switch -Regex` without `break` returned two statuses for WPA2/WPA3 ("OK WARNING" = invalid status).
#                   Replaced by Get-WifiAuthStatus (one status, self-tested).
#         [FIX 27] Comparison: "Change ..." lines no longer lower the score a second time (the underlying check is already scored).
#                   They keep their WARNING/ERROR status (Add-Result -NoScore).
#         [FIX 28] Console + HTML: categories "VPN" and "IP/DNS" were missing from the display groups (rows invisible, but still scored).
#         [FIX 29] Purge region moved before the console/CSV/JSON output, so the "Maintenance" row now appears in all four outputs
#                   (it used to exist only in the HTML).
#         [FIX 30] HTML "Total checks" now excludes the Scores rows, like the console.
#         [FIX 31] -Silent: `$ConnLabel` was only defined inside the console block, so the HTML "connection" chip was empty.
#         [FIX 32] Desktop toast: error/warning counters are computed from `$Results` (they were `$null` when the HTML step failed,
#                   which produced "No issues detected" despite errors).
#         [FIX 33] HTML: section headers toggled twice per click (inline onclick + addEventListener), so they never collapsed.
#         [NEW 26] -SelfTest: assertions for Get-WifiAuthStatus and for Add-Result (-NoScore / normal penalty).
#   v5.3.1 : [FIX 34] Root certificates: "SecureTrust CA" (Trustwave/VikingCloud root, present in the Microsoft trusted root list) was reported as
#                   a non-standard certificate because its Subject contains none of the whitelisted names. It is now recognised by its exact
#                   SHA-256 fingerprint (a pin cannot be spoofed by a look-alike name, unlike the name list).
#   v5.4 : Audit batch B — scoring reliability. WHAT IS DETECTED IS UNCHANGED; how it is scored and reported changes.
#         [NEW 27] New status "UNKNOWN" = the check could not be verified (test failed, command unavailable, read error). It costs 3 points on
#                   its sub-score (cap 9 per category), shows as "?" in the console and as an "Unknown" badge / pill / filter in the HTML.
#                   About 35 rows that used to be INFO ("Error: ...", "Could not verify", "Test failed", ...) now use it, so a test that
#                   did not run can no longer leave the score at 100.
#         [NEW 28] Coverage index = share of verdict checks (OK / WARNING / ERROR / UNKNOWN) that were really verified: console line,
#                   "Scores > Coverage" row (CSV / JSON / HTML), HTML chip and "Unverified" counter.
#         [NEW 29] Penalty caps per category: WARNING max 10, ERROR max 30 (rows repeated per interface / connection / entry no longer multiply).
#         [NEW 30] Global score = min(average of the 3 sub-scores, weakest sub-score + 20, coverage). A weak area can no longer be averaged
#                   away and the score cannot exceed the share of checks actually verified. Rounding is now half-up (was banker's rounding).
#         [FIX 35] Add-Result: a status outside OK / INFO / WARNING / ERROR / UNKNOWN is recorded as UNKNOWN (it used to be silently unscored).
#         [FIX 36] WinHTTP proxy: a failed read (or unrecognised netsh output) was reported as "Direct access" = OK; it is now UNKNOWN.
#         [NEW 31] -SelfTest: assertions for UNKNOWN, caps, invalid status and Get-GlobalScore.
#         NOTE   : the Statut column (CSV / JSON) can now contain UNKNOWN; the column names are unchanged.
#   v5.5 : Audit batch C — measurement reliability. Thresholds are unchanged; the numbers they are applied to are now more representative.
#         [NEW 32] Gateway latency: ICMP through System.Net.NetworkInformation.Ping (10 probes) instead of TCP/80 handshakes on the router's web UI
#                   mixed with ICMP; TCP 80/443/53 only as a fallback; median + jitter; same behaviour on PowerShell 7 (Test-Connection's
#                   .ResponseTime does not exist there). If nothing answers, the neighbour (ARP) state tells "probes filtered" (INFO) from
#                   "router unreachable" (ERROR).
#         [NEW 33] Throughput: streaming HttpClient (no Invoke-WebRequest buffering), 5 MB probe then 2 timed runs sized to last ~2 s (8-30 MB down,
#                   4-15 MB up), payload size validated (a proxy / captive-portal page is reported as UNKNOWN), median of the runs. Once 3 earlier
#                   reports of this format exist, the verdict is relative to YOUR median (OK >= 60 %, WARNING >= 30 %) instead of fixed 50 / 10 Mbps.
#         [NEW 34] Single-sample latencies replaced by a median of 3 probes (NextDNS servers, DNS servers on TCP/53 and UDP): one slow packet
#                   can no longer produce an ERROR.
#         [FIX 37] DNS latency: the first Resolve-DnsName call (module load / cold start) was timed (+25-40 ms on the first domain). A warm-up
#                   query now runs first, and -DnsOnly -NoHostsFile keeps LLMNR / NetBIOS / the hosts file out of the measurement.
#         [NEW 35] "DNS uncached latency": 5 random non-existent names always miss the cache, so it measures the real upstream round trip (the
#                   per-domain figures are cache hits). The same probe detects NXDOMAIN hijacking (random names that resolve to an address).
#         [FIX 38] Test-TCPConnect always closes its socket.
#         [NEW 36] -SelfTest: assertions for the new helpers (Get-Median, Get-LatencyStats, Format-Ms, Get-TransferSize, ConvertFrom-SpeedValue,
#                   Get-SpeedHistory, Get-SpeedVerdict).
#         NOTE   : the Valeur text of the Gateway / Speed / latency rows changes (Element names are unchanged); the first 3 runs build the speed baseline.
#   v5.5.1 : [FIX 39] Throughput rows: the list of runs ("runs 965,2 / 922") used the machine's decimal comma while the rest of the line used a
#                   point. Numbers in that list are now formatted with the invariant culture.
#            [FIX 40] Format-Ms: the Ping API reports whole milliseconds, so an average below 1 ms was shown as "<1" next to a median of "1".
#                   Only a value of 0 is shown as "<1" now (an average of 0.6 ms is shown as 0.6).
#   v5.6 : Audit batch D1 — detection: hosts file, root certificates, ARP / gateway, Internet access.
#         [NEW 37] Hosts: every entry is parsed (comments, tabs, several names per line, IPv6). Names redirected to a NON-null IP are reported:
#                   ERROR for critical domains (Microsoft, Google, GitHub, PayPal, NextDNS...), WARNING for any non-null entry inside the
#                   Block-Telemetry block or a public IP, INFO for private / LAN mappings (Docker, NAS). Null-routing of Windows Update / Defender /
#                   revocation domains is a WARNING. A SHA-256 of the file is recorded ("Integrity") and compared with the previous report. Domains
#                   are counted once even if listed for IPv4 and IPv6. The "Last modified" age is information only (an old hosts file is not a defect).
#         [NEW 38] Root certificates: the reference is now MICROSOFT'S OWN trusted-root list (certutil -generateSSTFromWU, thumbprint match) instead of
#                   Subject substrings ("Microsoft", "Google", "E1", "R3"... let look-alike certificates through, and distrusted CAs such as
#                   TrustCor / StartCom / e-Tugra were whitelisted). LocalMachine AND CurrentUser stores are checked; the 5-certificate limit that turned
#                   many suspects into INFO is gone; Microsoft legacy roots (Authenticode, Time Stamping, Windows UEFI CA 2023) are pinned by thumbprint;
#                   GUID-subject certificates are counted instead of being hidden. If the list cannot be downloaded the old name check is used and
#                   reported as UNKNOWN.
#         [NEW 39] ARP: the gateway MAC is recorded ("Gateway MAC") and compared with the previous report for the same gateway IP and network name:
#                   a change is a WARNING (router replaced, or ARP spoofing).
#         [NEW 40] Internet: "Internet accessible" no longer rests on DNS alone (cache / router / hosts can answer while the WAN is down). It now needs
#                   TCP 443 to a well-known IP (1.1.1.1 / 9.9.9.9 / 8.8.8.8, no DNS involved) or the HTTP connectivity test of the captive-portal section.
#         [NEW 41] -SelfTest: assertions for the new helpers (Get-HostsAnalysis, Test-PrivateIp, Get-RootCertVerdict, ConvertFrom-GatewayMac,
#                   Get-GatewayMacVerdict, Get-InternetVerdict).
#         NOTE   : the reports now contain the gateway MAC address and a hash of the hosts file (local data, same sensitivity as the IP addresses).
#   v5.6.1 : [FIX 41] Previous-report lookups under Windows PowerShell 5.1: ConvertFrom-Json returns the whole array as ONE object there, so
#                   @(... | ConvertFrom-Json) was an array of one array; a row lookup then matched the whole report and the gateway MAC could
#                   never be compared ("baseline recorded" on every run). The hosts hash only worked because its pattern was not anchored.
#                   Rows are now enumerated explicitly; -SelfTest checks the lookup against a real JSON file.
#            [NEW 42] Root certificates: optional allowlist for roots you created or accepted on purpose (for example your own self-signed
#                   code-signing certificate): one SHA-1 thumbprint per line in Check-Network.trusted-roots.txt next to the script ("#" starts
#                   a comment). They are reported as INFO ("Locally trusted roots"). Non-standard certificates now show their FULL thumbprint
#                   (to copy into the file) and their key usage (EKU).
#            [FIX 42] DNS cache: Sort-Object Entry -Unique kept an arbitrary record per name (A, AAAA or CNAME), so hosts-blocked names whose
#                   first record was not the 0.0.0.0 one were classified as something else ("Blocked" 118 while 225 hosts domains were in the
#                   cache). A null-routed record is now preferred when a name has several.
#            [FIX 43] Cosmetics: "DNS cache coverage" no longer says "the rest hasn't been queried" at 100 %; "Microsoft legacy roots" counts
#                   distinct roots (the same root exists in the machine and user stores).
#   v5.7 : Audit batch D2 — detection: process identity, NextDNS proof, DNS leak / bypass, IPv6 DNS.
#         [NEW 43] Processes: a name allowlist ("svchost", "chrome", "dns"...) lets any binary with that name through. Every listener reachable from
#                   the network (any non-loopback address, any port - the < 49152 limit is gone) is now identified by the REAL path of its executable
#                   (CIM, works for protected processes) and its Authenticode signature. Windows-signed = ignored, other valid signatures = INFO
#                   (listed with the publisher), unsigned in Program Files = WARNING, unsigned in a user-writable folder = ERROR, a tampered file or
#                   a "svchost.exe" outside System32 = ERROR. Outbound connections get the same check (any port except DNS, no more "first 15 by IP").
#         [NEW 44] NextDNS: "Active DNS" is no longer asserted ("intercepts before the router" was reported OK whatever the situation). test.nextdns.io
#                   is queried through the OS resolver: status, protocol (DoH / DoT / UDP) and a masked profile id. "unconfigured" = ERROR,
#                   unencrypted = WARNING, unreachable = UNKNOWN. "DoH Windows" relies on the same proof.
#         [NEW 45] DNS leak / bypass: the former test (established TCP/53 connections only) almost always said "no leak" because DNS is mostly UDP and
#                   lasts milliseconds. Now: NextDNS proof + DNS connections outside NextDNS on TCP 53 AND 853 (IPv4 + IPv6) + live connections to
#                   public DoH resolvers + browser DoH settings (Chrome / Edge / Brave policy and Local State, Firefox prefs) + LLMNR + smart
#                   multi-homed name resolution. UDP/53 traffic itself is still not captured (the result says so).
#         [NEW 46] IPv6 DNS: no more hard-coded ISP prefixes (a rogue server inside the ISP range was accepted). A server is "Router" when its EUI-64
#                   address matches the gateway MAC, "OnLink" when it is another device of the same /64, "External" otherwise.
#         [NEW 47] -SelfTest: assertions for the new helpers (Get-ProcessTrust, Get-TrustStatut, Get-NextDnsVerdict, Get-DohBypassVerdict,
#                   Get-BrowserDohConfig, Test-KnownDohIp, Test-DnsAddressExpected, ConvertFrom-Eui64Mac, Get-Ipv6DnsClass).
#         NOTE   : the "Processes" rows were renamed ("Exposed on 0.0.0.0" -> "Exposed listeners"); the NextDNS profile id is masked in the reports.
#   v5.7.1 : [FIX 44] test.nextdns.io: Invoke-RestMethod received an XML / HTML document instead of JSON (the endpoint serves a web page to browser-like
#                   clients; curl gets the JSON). The request now presents itself as curl and asks for JSON (Invoke-WebRequest), tolerates JSON inside
#                   markup, retries once, and when the answer is still not JSON the result shows the Content-Type and a short masked excerpt.
#                   The answering NextDNS server (PoP) is shown in the result.
#            [FIX 45] "DNS leak" UNKNOWN row said "test.nextdns.io unreachable" even when it had answered with something unusable: it now repeats
#                   the real reason.
#            [FIX 46] Processes: Windows system processes whose path is hidden by process protection (lsass, services, wininit, csrss...) were listed
#                   as "path unavailable" INFO on every run. A protected system-named process with no readable path is treated as Windows (a
#                   masquerading binary has a readable path and is caught as "Spoofed").
#   v5.8 : Audit batch F — comparison, DNS-cache whitelist, connection risk, Defender processes.
#         [NEW 48] Comparison with the previous report: it compared STATUSES only, so a DNS server, a gateway, a firewall state or a certificate count
#                   that changed while staying "OK" was invisible, a check that disappeared was never reported, and element names containing an
#                   address or a transport label ("Latency to 192.168.1.1", "(TCP/53)" / "(DoH/443)") made the same check look "new". Now:
#                   volatile checks (speed, latencies, counters, outbound list...) are ignored or compared by status only; the others are compared by
#                   VALUE (the note after " — " is ignored); keys are stabilised (addresses / transport labels replaced); REMOVED checks are listed;
#                   the summary breaks down status changes / value changes / removed / new. A partial report (-Category) can no longer be the baseline.
#         [NEW 49] Established connections: the 8 hard-coded "suspicious ports" ERROR flagged any program (a game on 9999, an IRC client). A backdoor-style
#                   port (4444, 1337, 31337, 6666-6669, 9001...) is now an ERROR only when the process is UNTRUSTED (unsigned / tampered / masquerading,
#                   see Get-ProcessTrust); remote-administration protocols (SSH, Telnet, RDP, VNC, WinRM) are listed as INFO (WARNING from an unsigned
#                   process in a user-writable folder).
#         [FIX 47] DNS cache: "LEGITIME" blanket-whitelisted every sub-domain of multi-tenant hosting domains (azurewebsites.net, cloudfront.net,
#                   amazonaws.com, sharepoint.com, azureedge.net, trafficmanager.net, googleusercontent.com), which phishing / C2 use constantly, and
#                   exempted them from the DGA test. They are now a separate "Shared hosting" category (INFO, counted and shown); a phishing-style
#                   label on such a domain (login, verify, secure, paypal...) and tunnel / dynamic-DNS domains (ngrok, trycloudflare, duckdns, no-ip...)
#                   are WARNINGs.
#         [FIX 48] Defender processes (MsMpEng, NisSrv, MpDefenderCoreService, SecurityHealthService, MsSense, audiodg) run protected: their path is
#                   hidden even from an administrator ("executable path unavailable"). They are treated as Windows when the path is hidden, and as
#                   "Spoofed" when it is readable but outside the Windows Defender folders / System32.
#         [NEW 50] -SelfTest: assertions for the new helpers (Compare-Reports, Get-ComparisonMode, Get-ComparisonKey, Format-ComparisonValue,
#                   Get-PreviousReportFile, Get-ConnectionRisk) and the Defender trust rules.
#         NOTE   : the first comparison after this upgrade lists many "new" / "removed" checks (element names and categories changed).
#   v5.8.1 : [FIX 49] PowerShell 7: Export-Csv -NoTypeInformation is obsolete there and printed a warning at the end of every run. Type information is
#                   never written by PowerShell 7, so the parameter is only passed to Windows PowerShell 5.1.
#            [FIX 50] Export encoding: Windows PowerShell 5.1 writes "UTF8" WITH a BOM, PowerShell 7 writes it WITHOUT one, so the CSV opened in Excel
#                   (French Windows) showed "â€”" instead of "—" and "Ã©" for accents when produced by PowerShell 7. All three exports (CSV, JSON,
#                   HTML) now use utf8BOM under PowerShell 7: the files are identical in format whatever the edition.
#            [FIX 51] A failed CSV / JSON export was completely silent (empty catch): it is now reported in the console.
#   v5.8.2 : [FIX 52] Upload test: the median of only 2 runs is their mean, so one slow run moved the result (observed on the same wired link: 200 Mbps
#                   then 305 Mbps six minutes apart, coefficient of variation ~20 % against ~6 % for the download), and 60 % of a noisy median is
#                   close enough to the normal spread to raise false WARNINGs about once in twenty runs. The upload now takes the MEDIAN OF 3 timed
#                   runs (about 15 MB more sent per run) and its verdict is OK from 50 % of your median (WARNING from 25 %, ERROR below). The
#                   download keeps 2 runs and the 60 % / 30 % thresholds.
#   v5.9.1 : Public-release batch 1 — no personal data in the source, nothing specific to one country or provider, safer defaults.
#         [FIX 53] IP / DNS section: the IPv6 DNS rating trusted hard-coded provider prefixes (residential ISP ranges, hosting-provider ranges
#                   and NextDNS), so a DNS server rented in one of those ranges was rated OK. Each IPv6 DNS server is now classified from the machine's
#                   own facts (Get-Ipv6DnsClass: gateway, link-local, unique-local, same /64, NextDNS, external) and an external server is OK only
#                   if it is a well-known public resolver (Get-Ipv6DnsRowStatus). No provider or country list remains in the code.
#         [FIX 54] NextDNS: the profile id was written in clear in the reports (config file / registry rows). It is now masked like the
#                   test.nextdns.io proof (first 2 characters only), and a browser DoH template shown in a bypass warning is reduced to its host
#                   name (a template can carry a profile id or a token in its path).
#         [FIX 55] HTML report: no more Google Fonts request when the report is opened (it leaked the viewer's address to a third party and broke
#                   offline reading). The report uses the system font stacks, including the score gauges (SVG), which still named DM Sans / DM Mono.
#         [FIX 56] -PurgeDays now defaults to 0 (disabled): nothing is deleted unless the user asks for it. The purge no longer recurses into
#                   sub-folders and only matches Network_Report_* files.
#         [FIX 57] Source cleanup: -SelfTest data now uses documentation-only values (RFC 3849 IPv6 prefix 2001:db8::/32, RFC 7042 MAC 00-00-5E-00-53-xx,
#                   neutral network name); stale notes about the author's signing tooling and the old signature block were removed.
#         [NEW 51] -SelfTest: assertions for Hide-NextDnsId, Format-DohTemplate and Get-Ipv6DnsRowStatus (hosting prefixes, ULA, link-local, same /64,
#                   gateway, NextDNS, known resolver in compressed / expanded notation, invalid and IPv4-mapped input).
#         NOTE   : the script is no longer signed. Reports are unchanged in format; the NextDNS profile id rows now show a masked value.
#   v5.10.0 : Batch 2 — reliability of the results, robustness, fewer redundant calls. Only what could be unit-tested was changed.
#         [FIX 58] Format-DohTemplate: a DoH template was cut with a regex, so "https://user:password@host/..." leaked "user:password@host" and the port.
#                   It now uses System.Uri: only http(s) templates are accepted and only the host name is shown (never user info, port, path, query).
#                   A host that carries a NextDNS profile id (<id>.dns.nextdns.io) is masked. Anything else is reported as "(custom template)".
#         [FIX 59] test.nextdns.io: an answer that is not JSON was echoed as a 120-character excerpt (only 5 JSON keys were masked). The report now
#                   gives its type and size only. Fields taken from the external JSON (status, protocol, server, resolver, field names) are kept
#                   only if they are plain tokens, and exception messages are cleaned of control characters and truncated.
#         [FIX 60] IPv6 DNS classification: "same network" was hard-coded to the first 64 bits. The real prefix length of each local address is
#                   now used (bit-by-bit comparison) together with the on-link IPv6 routes, because an address obtained by DHCPv6 usually has a
#                   /128 length that says nothing about its network. Without routes, such an address falls back to /64 (former behaviour).
#         [NEW 52] -OutputDir: folder of the reports. Default: <Desktop>\Maintenance_Reports\Check Network (the real Desktop, not
#                   %USERPROFILE%\Desktop), then %LOCALAPPDATA%\Check-Network\Reports, then %TEMP%\Check-Network. A folder given with -OutputDir
#                   is never silently replaced: if it is unusable the script stops. It is forwarded to the elevated session. -SelfTest no longer
#                   creates the folder.
#         [NEW 53] Machine tag: each report carries a short pseudonymous tag (salted SHA-256 of the Windows MachineGuid, 16 hex characters; no
#                   hardware identifier). The comparison with the previous report, the speed baseline and the score trend ignore reports tagged by
#                   another PC. Reports written before this version have no tag: they are used only when no tagged report of this PC exists, and
#                   the report says so.
#         [NEW 54] Each JSON report is parsed once per run (comparison, speed baseline, trend), the IPv6 addresses / routes are read once, and the
#                   gateway MAC is looked up once. The duplicated creation of the report folder was removed.
#         [NEW 55] -SelfTest: assertions for each of the changes above (see the Machine tag, Output dir, DoH template, IPv6 prefix groups).
#         NOT CHANGED on purpose (cannot be verified without a real Windows session): the administrator elevation and the profile it reads,
#                   an anonymised export mode, a masked NextDNS id beyond the current 2 characters.
#   v5.10.1 : Two defects found by the -SelfTest run on a real Windows PowerShell 5.1 session (not visible on PowerShell 7).
#         [FIX 61] -SelfTest: Join-Path was given an empty report folder, which Windows PowerShell 5.1 rejects (3 errors at start-up). The three
#                   report paths are now left empty when there is no report folder.
#         [FIX 62] Format-DohTemplate: Uri.Host writes an IPv6 literal expanded in .NET Framework and compressed in .NET; the literal is now
#                   normalised with IPAddress, so the same notation is shown on both. One more assertion (expanded literal with a port).
#   v5.10.2 : Found on the first real runs of v5.10.1.
#         [FIX 63] HTML score trend: reports without a machine tag (older format) were dropped as soon as 2 tagged reports existed, so the trend fell
#                   from 10 points to 2. They now complete the list up to 10 points (this PC's tagged reports first, never another PC's), exactly
#                   like the speed baseline; they fade out as tagged reports accumulate.
#   v5.10.3 : Review before the public release (HTML header, reports of other PCs, wording).
#         [FIX 64] HTML report: the header always said "Windows 11". It now shows the system detected at the start of the run (the "System |
#                   Windows Version" row, no second detection), HTML-escaped, with "Windows" as the fallback when the detection failed.
#                   The connection chip is escaped too. He (HTML escaping) moved to the functions region so that it can be unit-tested.
#         [FIX 65] Reports without a machine tag (older format) are no longer attributed to this PC. They used to be used as a fallback (previous
#                   report, speed baseline, trend), which could mix the history of several PCs sharing a folder. They are now ignored, counted,
#                   and the Comparison section says so while this PC has no report of its own to compare with; only the reports tagged by this PC are used. The first run after an upgrade therefore
#                   starts a new history (no comparison, "baseline building"). If the machine tag cannot be read, the run is not compared at all.
#         [FIX 66] Wording: the machine tag is a stable, PSEUDONYMOUS identifier (the same PC always gets the same tag, so its reports can be
#                   linked to each other), not an anonymous one. The MachineGuid itself is never stored, printed or exported.
#         [NEW 56] -SelfTest: assertions for the Windows label of the HTML header, HTML escaping, reports without a tag (folders with only
#                   older-format reports, with several PCs, with a newer report without tag), tag stability and uniqueness.
# =====================================================================================

param(
    [switch]$Silent,            # [FIX 03] Silent mode: generates the files without showing the console
    [switch]$SelfTest,          # [NEW 13] Validates the key functions and exits without running the full analysis
    [string[]]$Category = @("All"),  # [NEW 14] Filters the optional sections: Speed, RootCerts, WiFi, Comparison
    [switch]$SkipSpeedTest,     # [NEW 15] Shortcut to skip the throughput test (equivalent to -Category without Speed)
    [int]$PurgeDays = 0,       # [NEW 16] Purges CSV/HTML/JSON reports older than N days (0 = disabled, the default: nothing is deleted unless you ask)
    [string]$OutputDir = ""     # [NEW 52] Folder of the reports (default: <Desktop>\Maintenance_Reports\Check Network, see Resolve-ReportDir)
)

#region AUTO-ELEVATION

# [NEW 52] Quotes one argument for a Windows command line: backslashes before a quote are doubled, so "C:\Reports\" does not swallow the closing quote
function ConvertTo-CmdArg {
    param([string]$Arg)
    $Q = ([string]$Arg) -replace '(\\*)"', '$1$1\"'
    $Q = $Q -replace '(\\+)$', '$1$1'
    return '"' + $Q + '"'
}

$currentPrincipal = New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent()
)
if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    # [FIX 22] $args is an automatic variable: use a dedicated name, relaunch with the SAME host, and handle a refused UAC prompt
    if (-not $PSCommandPath) {
        Write-Host "  [ERROR] Administrator rights are required and the script path is unknown (not run from a file). Run it from a file." -ForegroundColor Red
        exit 1
    }
    $HostExe  = if ($PSVersionTable.PSEdition -eq "Core") { Join-Path $PSHOME "pwsh.exe" } else { Join-Path $PSHOME "powershell.exe" }
    $ElevArgs = "-ExecutionPolicy Bypass -NoProfile -File `"$PSCommandPath`""
    if ($Silent)       { $ElevArgs += " -Silent" }
    if ($SelfTest)     { $ElevArgs += " -SelfTest" }
    if ($SkipSpeedTest){ $ElevArgs += " -SkipSpeedTest" }
    if ($Category -and $Category.Count -gt 0 -and $Category[0] -ne "All") {
        $ElevArgs += " -Category " + (($Category | ForEach-Object { "`"$_`"" }) -join ",")
    }
    if ($PurgeDays -ne 0) { $ElevArgs += " -PurgeDays $PurgeDays" }
    if ($OutputDir) {
        # [NEW 52] resolved here: a relative path would otherwise be resolved from the elevated session's own working folder
        $ReqFull = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath([Environment]::ExpandEnvironmentVariables($OutputDir))
        $ElevArgs += " -OutputDir " + (ConvertTo-CmdArg $ReqFull)
    }
    try {
        Start-Process -FilePath $HostExe -Verb RunAs -ArgumentList $ElevArgs -ErrorAction Stop
    }
    catch {
        Write-Host "  [ERROR] Elevation was cancelled or refused: $($_.Exception.Message)" -ForegroundColor Red
        exit 1
    }
    exit
}
try { Set-ExecutionPolicy Bypass -Scope Process -Force -ErrorAction Stop } catch { }

#endregion

#region INITIALIZATION

$Results           = @()
$ScoreConnectivity = 100
$ScoreSecurity     = 100
$ScoreDNS          = 100
$PenaltyByCat      = @{}     # [NEW 29] penalty already applied per "Categorie|Statut" (caps)
$InvalidStatusCount = 0      # [FIX 35]
$DnsWarmed          = $false # [FIX 37] first Resolve-DnsName call is a warm-up
$FileEnc            = if ($PSVersionTable.PSEdition -eq "Core") { "utf8BOM" } else { "UTF8" }   # [FIX 50] 5.1 "UTF8" has a BOM, 7 "UTF8" has none
$PrevRowsLoaded     = $false # [NEW 39] lazy cache of the previous JSON report
$PrevRows           = @()
$NcsiTested         = $false # [NEW 40] HTTP connectivity test (captive-portal section)
$NcsiResponded      = $false
$NcsiOK             = $false
$ProcMapLoaded      = $false # [NEW 43] lazy PID -> executable path map (CIM)
$ProcMap            = @{}
$SigCache           = @{}    # Authenticode result per executable path
$NextDnsProof       = $null  # [NEW 44] answer of test.nextdns.io
$ReportRowsCache    = @{}    # [NEW 54] parsed JSON reports: each file is read once per run
$ReportScan         = $null  # [NEW 53] what Get-PreviousReportFile found (reports of another PC ignored, older format)
$V6Cache            = $null  # [NEW 54] IPv6 addresses and on-link routes, read once per run
$GwMacCache         = @{}    # [NEW 54] gateway MAC per gateway address (only a found MAC is kept)

$IsWifi            = $false
$IsEthernet        = $false
$IsVPN             = $false
$MainAdapter       = $null
$NextDNSInstalled  = $false
$GatewayIP         = $null

$Timestamp  = Get-Date -Format "yyyy-MM-dd_HH-mm"

# [NEW 52] A folder is usable when a file can be created in it (probe file, removed right away)
function Test-DirWritable {
    param([string]$Path)
    try {
        if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Path $Path -Force -ErrorAction Stop | Out-Null }
        $Probe = Join-Path $Path (".cn_write_test_" + [guid]::NewGuid().ToString("N"))
        [System.IO.File]::WriteAllText($Probe, "x")
        Remove-Item -LiteralPath $Probe -Force -ErrorAction SilentlyContinue
        return $true
    }
    catch { return $false }
}

# [NEW 52] Folder of the reports. -OutputDir is taken as given (environment variables expanded, relative to the current location, trailing
# separator removed) and is NEVER replaced silently. Without it: the real Desktop (it may be redirected), then LOCALAPPDATA, then TEMP.
function Resolve-ReportDir {
    param([string]$Requested = "", [string]$DesktopPath = $null, [string]$LocalAppData = $null, [string]$TempPath = $null)
    if (-not $PSBoundParameters.ContainsKey("DesktopPath"))  { $DesktopPath  = try { [Environment]::GetFolderPath("Desktop") } catch { "" } }
    if (-not $PSBoundParameters.ContainsKey("LocalAppData")) { $LocalAppData = $env:LOCALAPPDATA }
    if (-not $PSBoundParameters.ContainsKey("TempPath"))     { $TempPath     = [System.IO.Path]::GetTempPath() }
    if (-not [string]::IsNullOrWhiteSpace($Requested)) {
        try {
            $Full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath([Environment]::ExpandEnvironmentVariables($Requested.Trim()))
            $Root = [System.IO.Path]::GetPathRoot($Full)
            if ($Full.Length -gt $Root.Length) { $Full = $Full.TrimEnd([char[]]@([char]92, [char]47)) }
        }
        catch { return [PSCustomObject]@{ Path = $null; Source = ""; Fallback = $false; Error = "the path is not valid: $Requested" } }
        if (Test-DirWritable $Full) { return [PSCustomObject]@{ Path = $Full; Source = "requested"; Fallback = $false; Error = "" } }
        return [PSCustomObject]@{ Path = $null; Source = ""; Fallback = $false; Error = "the folder cannot be created or written: $Full" }
    }
    $Candidates = @()
    if ($DesktopPath)  { $Candidates += [PSCustomObject]@{ Source = "desktop";      Path = (Join-Path (Join-Path $DesktopPath "Maintenance_Reports") "Check Network") } }
    if ($LocalAppData) { $Candidates += [PSCustomObject]@{ Source = "localappdata"; Path = (Join-Path (Join-Path $LocalAppData "Check-Network") "Reports") } }
    if ($TempPath)     { $Candidates += [PSCustomObject]@{ Source = "temp";         Path = (Join-Path $TempPath "Check-Network") } }
    foreach ($C in $Candidates) {
        if (Test-DirWritable $C.Path) { return [PSCustomObject]@{ Path = $C.Path; Source = $C.Source; Fallback = ($C.Source -ne "desktop"); Error = "" } }
    }
    return [PSCustomObject]@{ Path = $null; Source = ""; Fallback = $false; Error = "no usable folder (Desktop, LocalAppData, Temp)" }
}

if ($SelfTest) { $OutputDir = "" }      # -SelfTest has no report and must not create anything
else {
    $ReportDir = Resolve-ReportDir -Requested $OutputDir
    if (-not $ReportDir.Path) {
        Write-Host "  [ERROR] Report folder: $($ReportDir.Error)" -ForegroundColor Red
        exit 1
    }
    $OutputDir = $ReportDir.Path
    if ($ReportDir.Fallback -and -not $Silent) { Write-Host "  [INFO] The Desktop is not usable: the reports go to $OutputDir" -ForegroundColor Yellow }
}
# [FIX 61] Join-Path refuses an empty string in Windows PowerShell 5.1: -SelfTest has no report folder
$CsvPath    = if ($OutputDir) { Join-Path $OutputDir "Network_Report_$Timestamp.csv" }  else { "" }
$HtmlPath   = if ($OutputDir) { Join-Path $OutputDir "Network_Report_$Timestamp.html" } else { "" }
$JsonPath   = if ($OutputDir) { Join-Path $OutputDir "Network_Report_$Timestamp.json" } else { "" }

# [NEW 10] Look for the most recent JSON report in the dedicated folder
$PreviousJson = $null     # [NEW 48] chosen in STARTUP, once Get-PreviousReportFile is defined

#endregion

#region FUNCTIONS

function Add-Result {
    param(
        [string]$Categorie,
        [string]$Element,
        [string]$Valeur,
        [string]$Statut,
        [string]$Sous = "General",
        [switch]$NoScore    # [FIX 27] record the line without touching the score
    )
    # [FIX 35] A status outside the known set is recorded as UNKNOWN instead of being silently ignored by the scoring
    if ($Statut -notin @("OK","INFO","WARNING","ERROR","UNKNOWN")) { $script:InvalidStatusCount++; $Statut = "UNKNOWN" }
    $script:Results += [PSCustomObject]@{
        Categorie = $Categorie
        Element   = $Element
        Valeur    = $Valeur
        Statut    = $Statut
        SousScore = $Sous
    }
    # [NEW 27] UNKNOWN = the check could not be verified (-3).
    $p = switch ($Statut) { "ERROR" { 15 } "WARNING" { 5 } "UNKNOWN" { 3 } default { 0 } }
    if ($p -gt 0 -and -not $NoScore) {
        # [NEW 29] Per-category caps: repeated rows (one per interface, connection, entry...) cannot multiply a penalty
        $CapKey = "$Categorie|$Statut"
        $Cap    = switch ($Statut) { "ERROR" { 30 } "WARNING" { 10 } default { 9 } }
        $Used   = [int]$script:PenaltyByCat[$CapKey]
        $p      = [Math]::Max(0, [Math]::Min($p, $Cap - $Used))
        $script:PenaltyByCat[$CapKey] = $Used + $p
    }
    if ($p -gt 0 -and -not $NoScore) {
        switch ($Sous) {
            "Connectivity" { $script:ScoreConnectivity -= $p }
            "Security"     { $script:ScoreSecurity     -= $p }
            "DNS"          { $script:ScoreDNS          -= $p }
            default {
                $script:ScoreConnectivity -= [Math]::Floor($p / 3)
                $script:ScoreSecurity     -= [Math]::Floor($p / 3)
                $script:ScoreDNS          -= [Math]::Floor($p / 3)
            }
        }
    }
}

function Show-Step {
    param([string]$Text, [int]$Percent)
    if (-not $Silent) {
        Write-Progress -Activity "Windows Network Analysis v5.10.3" -Status $Text -PercentComplete $Percent
    }
}

# [FIX 02] Single color/label function for scores (replaces Get-LatStat + Get-SC)
function Get-ColorByScore {
    param([int]$S)
    if ($S -ge 90) { return "ok" }
    if ($S -ge 60) { return "warn" }
    return "err"
}

function Get-ScoreState {
    param([int]$S)
    if ($S -ge 90) { "EXCELLENT" } elseif ($S -ge 75) { "GOOD" } elseif ($S -ge 50) { "FAIR" } else { "CRITICAL" }
}
function Get-ScoreColor {
    param([int]$S)
    if ($S -ge 90) { "Green" } elseif ($S -ge 75) { "Yellow" } elseif ($S -ge 50) { "DarkYellow" } else { "Red" }
}

# [NEW 30] Global score: a weak area cannot be averaged away, and the score cannot exceed the share of checks actually verified
function Get-GlobalScore {
    param([int]$Connectivity, [int]$Security, [int]$DNS, [int]$Coverage = 100)
    $Avg  = ($Connectivity + $Security + $DNS) / 3
    $Weak = [Math]::Min($Connectivity, [Math]::Min($Security, $DNS))
    $G    = [Math]::Min([Math]::Min($Avg, $Weak + 20), $Coverage)
    return [int][Math]::Round([Math]::Max(0, $G), 0, [MidpointRounding]::AwayFromZero)
}

function Test-TCPConnect {
    param([string]$Target, [int]$Port, [int]$TimeoutMs = 3000)
    $TCP = $null
    try {
        $SW    = [System.Diagnostics.Stopwatch]::StartNew()
        $TCP   = New-Object System.Net.Sockets.TcpClient
        $Async = $TCP.BeginConnect($Target, $Port, $null, $null)
        $Wait  = $Async.AsyncWaitHandle.WaitOne($TimeoutMs, $false)
        $SW.Stop()
        if ($Wait -and $TCP.Connected) {
            try { $TCP.EndConnect($Async) } catch {}
            return [PSCustomObject]@{ Success = $true; LatMs = $SW.ElapsedMilliseconds }
        }
        return [PSCustomObject]@{ Success = $false; LatMs = 0 }
    }
    catch { return [PSCustomObject]@{ Success = $false; LatMs = 0 } }
    finally { if ($TCP) { try { $TCP.Close() } catch {} } }   # [FIX 38] the socket is always released
}

function Resolve-WithLatency {
    param([string]$Name, [string]$Server = "")
    # [FIX 37] The first Resolve-DnsName call of a session loads the module and primes the resolver (+25-40 ms). Do it once, untimed.
    if (-not $script:DnsWarmed) {
        $script:DnsWarmed = $true
        try { $null = Resolve-DnsName -Name "dns.msftncsi.com" -Type A -DnsOnly -NoHostsFile -ErrorAction Stop } catch { }
    }
    try {
        $SW = [System.Diagnostics.Stopwatch]::StartNew()
        # -DnsOnly -NoHostsFile: measure DNS, not LLMNR / NetBIOS / the hosts file
        $R  = if ($Server) {
            Resolve-DnsName -Name $Name -Server $Server -Type A -DnsOnly -NoHostsFile -ErrorAction Stop |
                Where-Object { $_.Type -eq "A" } | Select-Object -First 1
        } else {
            Resolve-DnsName -Name $Name -Type A -DnsOnly -NoHostsFile -ErrorAction Stop |
                Where-Object { $_.Type -eq "A" } | Select-Object -First 1
        }
        $SW.Stop()
        if ($R) { return [PSCustomObject]@{ Success = $true; IP = $R.IPAddress; LatMs = $SW.ElapsedMilliseconds } }
    }
    catch {}
    return [PSCustomObject]@{ Success = $false; IP = ""; LatMs = 0 }
}

# [NEW 32] Statistics helpers shared by the latency / throughput checks
function Get-Median {
    param([double[]]$Values)
    $V = @($Values | Where-Object { $_ -ne $null } | Sort-Object)
    if ($V.Count -eq 0) { return 0 }
    $Mid = [int][Math]::Floor($V.Count / 2)
    if ($V.Count % 2 -eq 1) { return [double]$V[$Mid] }
    return ([double]$V[$Mid - 1] + [double]$V[$Mid]) / 2
}

function Get-LatencyStats {
    param([double[]]$Samples)   # samples in time order (jitter = mean absolute difference between consecutive samples)
    $S = @($Samples | Where-Object { $_ -ne $null })
    if ($S.Count -eq 0) { return $null }
    $Jit = 0.0
    if ($S.Count -gt 1) {
        $Sum = 0.0
        for ($i = 1; $i -lt $S.Count; $i++) { $Sum += [Math]::Abs($S[$i] - $S[$i - 1]) }
        $Jit = $Sum / ($S.Count - 1)
    }
    return [PSCustomObject]@{
        Count  = $S.Count
        Median = (Get-Median $S)
        Avg    = ($S | Measure-Object -Average).Average
        Min    = ($S | Measure-Object -Minimum).Minimum
        Max    = ($S | Measure-Object -Maximum).Maximum
        Jitter = $Jit
    }
}

function Format-Ms {
    param([double]$Ms)
    $R = [Math]::Round($Ms, 1)
    if ($R -le 0) { return "<1" }      # [FIX 40] the Ping API reports whole ms: only 0 means "under 1 ms"
    return [string]$R
}

# [NEW 34] Median of several TCP handshakes (a single sample made one slow packet an ERROR)
function Measure-TcpLatency {
    param([string]$Target, [int]$Port, [int]$Samples = 3, [int]$TimeoutMs = 3000)
    $Lat = @()
    for ($i = 0; $i -lt $Samples; $i++) {
        $R = Test-TCPConnect -Target $Target -Port $Port -TimeoutMs $TimeoutMs
        if ($R.Success) { $Lat += [double]$R.LatMs }
        elseif ($Lat.Count -eq 0) { break }          # a closed port will not open: do not wait for the other probes
        if ($i -lt $Samples - 1) { Start-Sleep -Milliseconds 50 }
    }
    if ($Lat.Count -eq 0) { return [PSCustomObject]@{ Success = $false; Median = 0; Count = 0; Samples = $Samples } }
    return [PSCustomObject]@{ Success = $true; Median = (Get-Median $Lat); Count = $Lat.Count; Samples = $Samples }
}

# [NEW 33] Transfer size so that the timed part lasts about $TargetSec seconds (bounded by MinMB / MaxMB, decimal MB)
function Get-TransferSize {
    param([double]$ProbeMbps, [double]$MinMB, [double]$MaxMB, [double]$TargetSec = 2)
    $Wanted = ($ProbeMbps * 1000000 / 8) * $TargetSec
    return [long][Math]::Round([Math]::Max($MinMB * 1000000, [Math]::Min($MaxMB * 1000000, $Wanted)), 0)
}

# "412.3 Mbps (2 × 25 MB, runs ...)" -> 412.3. Returns $null for the pre-5.5 format ("119 Mbps (4.8 MB in 0.34s)"): the old test is not comparable.
function ConvertFrom-SpeedValue {
    param([string]$Text)
    if ($Text -match '^\s*(\d+(?:[.,]\d+)?)\s*Mbps\s*\(\d+\s*×') {
        return [double]::Parse(($Matches[1] -replace ',', '.'), [Globalization.CultureInfo]::InvariantCulture)
    }
    return $null
}

function Get-SpeedHistory {
    param([string]$Dir, [string]$Element, [int]$Last = 5, $MachineTag = $null)
    # [NEW 53] $MachineTag = $null: no filtering (former behaviour). Otherwise only the reports tagged by THIS PC are used: reports of another PC
    # and reports without a tag (older format, [FIX 65]) are ignored.
    $Out = @()
    try {
        $Files = @(Get-ChildItem -Path $Dir -Filter "Network_Report_*.json" -ErrorAction Stop | Sort-Object Name -Descending)
        $Scanned = 0
        foreach ($F in $Files) {
            if ($Out.Count -ge $Last -or $Scanned -ge 200) { break }
            $Scanned++
            $Info = Read-ReportRows $F
            $M = Get-ReportMachineMatch $Info $MachineTag
            if ($M -ne "same" -and $M -ne "any") { continue }
            $Row = @($Info.Rows | Where-Object { $_.Categorie -eq "Speed" -and $_.Element -eq $Element }) | Select-Object -First 1
            if (-not $Row) { continue }
            $V = ConvertFrom-SpeedValue ([string]$Row.Valeur)
            if ($V -eq $null) { continue }
            $Out += $V
        }
    } catch { }
    return $Out
}

# [FIX 64] HTML escaping of every value that goes into the HTML report (moved here from the export region: a pure function, unit-tested)
function He { param([string]$S)
    if (-not $S) { return "" }
    $S = $S.Replace("&",  "&amp;")
    $S = $S.Replace("<",  "&lt;")
    $S = $S.Replace(">",  "&gt;")
    $S = $S.Replace('"',  "&quot;")
    $S = $S.Replace("'",  "&#39;")
    return $S
}

# [FIX 64] Windows label of the HTML header: the value already detected at the start of the run (row "System | Windows Version"), without
# the "Microsoft " prefix; "Windows" when the detection failed. Raw text: the caller escapes it with He.
function Get-WindowsChipLabel {
    param($Rows)
    $Row = @($Rows | Where-Object { $_.Categorie -eq "System" -and $_.Element -eq "Windows Version" -and $_.Statut -ne "UNKNOWN" }) | Select-Object -First 1
    $V = if ($Row) { ([string]$Row.Valeur).Trim() -replace '^Microsoft\s+', '' } else { "" }
    if (-not $V -or $V -match '^Could not detect') { return "Windows" }
    if ($V -match '^\(Build') { $V = "Windows $V" }                 # empty caption: only the build is known
    if ($V.Length -gt 80) { $V = $V.Substring(0, 80) + "…" }
    return $V
}

# [NEW 53] Short PSEUDONYMOUS tag of this Windows installation: salted SHA-256 of the MachineGuid (a software identifier, readable without
# administrator rights), 16 hex characters. It is stable (the same PC always gets the same tag, so its reports can be linked to each other:
# this is NOT anonymity) and the MachineGuid itself is never stored, printed or exported. Empty when it cannot be read: such a run is not
# tagged and is not compared with any report ([FIX 65]).
function Get-MachineTag {
    param([string]$Guid = "")
    if (-not $PSBoundParameters.ContainsKey("Guid")) {
        try { $Guid = [string](Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Cryptography" -Name MachineGuid -ErrorAction Stop).MachineGuid } catch { $Guid = "" }
    }
    $G = ([string]$Guid).Trim().ToLowerInvariant()
    if ($G.Length -lt 8) { return "" }
    $Sha = [System.Security.Cryptography.SHA256]::Create()
    try { $Hash = $Sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes("Check-Network|v1|" + $G)) } finally { $Sha.Dispose() }
    return (($Hash[0..7] | ForEach-Object { $_.ToString("x2") }) -join "")
}

# [NEW 54] A JSON report is parsed once per run (comparison, speed baseline, trend): the result is cached per file (path, size, date).
# Returns { Ok; Rows; Tag } - Tag = machine tag written by the report ("" for a report of an older format).
function Read-ReportRows {
    param([System.IO.FileInfo]$File)
    $Key = "$($File.FullName)|$($File.Length)|$($File.LastWriteTimeUtc.Ticks)"
    if ($script:ReportRowsCache.ContainsKey($Key)) { return $script:ReportRowsCache[$Key] }
    $Info = [PSCustomObject]@{ Ok = $false; Rows = @(); Tag = "" }
    try {
        $Parsed = Get-Content -Path $File.FullName -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        $Rows   = @($Parsed | ForEach-Object { $_ })          # Windows PowerShell 5.1 emits the array as ONE object
        $Info.Ok = $true; $Info.Rows = $Rows
        $TagRow = @($Rows | Where-Object { $_.Categorie -eq "System" -and $_.Element -eq "Machine ID" }) | Select-Object -First 1
        if ($TagRow) {
            $T = (([string]$TagRow.Valeur -split ' — ')[0]).Trim()
            if ($T -match '^[0-9a-f]{16}$') { $Info.Tag = $T.ToLowerInvariant() }
        }
    } catch { }
    $script:ReportRowsCache[$Key] = $Info
    return $Info
}

# [NEW 53] same | legacy | foreign | unreadable | any ($MachineTag = $null: no filtering)
function Get-ReportMachineMatch {
    param($Info, $MachineTag = $null)
    if (-not $Info -or -not $Info.Ok) { return "unreadable" }
    if ($null -eq $MachineTag) { return "any" }
    if (-not $Info.Tag) { return "legacy" }
    if ($Info.Tag -eq ([string]$MachineTag).ToLowerInvariant()) { return "same" }
    return "foreign"
}

# [NEW 53] Reports (newest first) sorted into this PC's reports, reports without a tag (older format, counted in Legacy: they cannot be
# attributed to this PC) and other PCs' reports; stops once $Need reports of this PC
function Get-ReportsByMachine {
    param([System.IO.FileInfo[]]$Files, $MachineTag = $null, [int]$Need = 8, [int]$MaxScan = 40)
    $R = [PSCustomObject]@{ Same = @(); Legacy = 0; Foreign = 0; Unreadable = 0 }
    $n = 0
    foreach ($F in @($Files)) {
        if ($n -ge $MaxScan -or $R.Same.Count -ge $Need) { break }
        $n++
        switch (Get-ReportMachineMatch (Read-ReportRows $F) $MachineTag) {
            "same"       { $R.Same += $F }
            "any"        { $R.Same += $F }
            "legacy"     { $R.Legacy++ }
            "foreign"    { $R.Foreign++ }
            default      { $R.Unreadable++ }
        }
    }
    return $R
}

# [NEW 19 / NEW 53] Global scores of the last reports of this PC (oldest first), for the trend line of the HTML report
function Get-ScoreTrend {
    param([string]$Dir, $MachineTag = $null, [int]$Last = 10)
    # [FIX 65] only the reports of this PC: reports without a tag (older format) cannot be attributed to it and are not used
    $All = @(Get-ChildItem -Path $Dir -Filter "Network_Report_*.json" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
    $Sel = Get-ReportsByMachine -Files $All -MachineTag $MachineTag -Need $Last
    $Use = @(@($Sel.Same) | Sort-Object LastWriteTime -Descending | Select-Object -First $Last | Sort-Object LastWriteTime)
    $Scores = @()
    foreach ($F in $Use) {
        $Row = @((Read-ReportRows $F).Rows | Where-Object { $_.Categorie -eq "Scores" -and $_.Element -eq "Global score" }) | Select-Object -First 1
        if ($Row -and [string]$Row.Valeur -match "^(\d+)\s*/\s*100") { $Scores += [int]$Matches[1] }
    }
    return $Scores
}

# Verdict: relative to the user's own median once 3 comparable runs exist, fixed thresholds before that
function Get-SpeedVerdict {
    param([double]$Mbps, [double[]]$History, [double]$AbsOk, [double]$AbsWarn, [double]$OkRatio = 0.6, [double]$WarnRatio = 0.3)
    $H = @($History | Where-Object { $_ -ne $null })
    if ($H.Count -ge 3) {
        $Base  = Get-Median $H
        $Ratio = if ($Base -gt 0) { $Mbps / $Base } else { 1 }
        $St    = if ($Ratio -ge $OkRatio) { "OK" } elseif ($Ratio -ge $WarnRatio) { "WARNING" } else { "ERROR" }
        return [PSCustomObject]@{ Statut = $St; Note = "$([Math]::Round($Ratio * 100, 0))% of your median ($([Math]::Round($Base, 0)) Mbps over $($H.Count) runs)" }
    }
    $St = if ($Mbps -ge $AbsOk) { "OK" } elseif ($Mbps -ge $AbsWarn) { "WARNING" } else { "ERROR" }
    return [PSCustomObject]@{ Statut = $St; Note = "baseline building ($($H.Count)/3 earlier runs)" }
}

function Measure-HttpDownload {
    param($Client, [string]$Url, [long]$Expected = 0)
    $Resp = $Client.GetAsync($Url, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
    try {
        $null   = $Resp.EnsureSuccessStatusCode()
        $Stream = $Resp.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
        $Buf    = New-Object byte[] 65536
        $Total  = 0L
        $SW     = [System.Diagnostics.Stopwatch]::StartNew()
        while (($N = $Stream.Read($Buf, 0, $Buf.Length)) -gt 0) { $Total += $N }
        $SW.Stop()
    }
    finally { $Resp.Dispose() }
    if ($Expected -gt 0 -and $Total -ne $Expected) {
        throw "unexpected payload size ($Total of $Expected bytes) — proxy or captive portal answering instead of the speed server?"
    }
    $Secs = [Math]::Max($SW.Elapsed.TotalSeconds, 0.001)
    return [PSCustomObject]@{ Bytes = $Total; Seconds = $Secs; Mbps = [Math]::Round(($Total * 8) / ($Secs * 1000000), 1) }
}

function Measure-HttpUpload {
    param($Client, [string]$Url, [long]$Bytes)
    $Data = New-Object byte[] $Bytes
    $Body = New-Object System.Net.Http.ByteArrayContent -ArgumentList (, $Data)
    $Body.Headers.ContentType = New-Object System.Net.Http.Headers.MediaTypeHeaderValue -ArgumentList "application/octet-stream"
    $SW = [System.Diagnostics.Stopwatch]::StartNew()
    $Resp = $Client.PostAsync($Url, $Body).GetAwaiter().GetResult()
    $SW.Stop()
    try { $null = $Resp.EnsureSuccessStatusCode() } finally { $Resp.Dispose(); $Body.Dispose() }
    $Secs = [Math]::Max($SW.Elapsed.TotalSeconds, 0.001)
    return [PSCustomObject]@{ Bytes = $Bytes; Seconds = $Secs; Mbps = [Math]::Round(($Bytes * 8) / ($Secs * 1000000), 1) }
}

# [NEW 39] One row of the previous JSON report (loaded once); $null when there is no previous report or no such row
function Get-PreviousRow {
    param([string]$Categorie, [string]$Element)
    if (-not $script:PrevRowsLoaded) {
        $script:PrevRowsLoaded = $true
        try {
            if ($PreviousJson -and $PreviousJson.FullName -ne $JsonPath) {
                # [FIX 41] Windows PowerShell 5.1 emits the JSON array as ONE object: enumerate it explicitly (PowerShell 7 already does)
                $Parsed = Get-Content -Path $PreviousJson.FullName -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json
                $script:PrevRows = @($Parsed | ForEach-Object { $_ })
            }
        } catch { $script:PrevRows = @() }
    }
    return (@($script:PrevRows | Where-Object { $_.Categorie -eq $Categorie -and $_.Element -eq $Element }) | Select-Object -First 1)
}

# [NEW 37] Hosts-file helpers
function Test-PrivateIp {
    param([string]$Ip)
    if ($Ip -match '^(10\.|192\.168\.|169\.254\.|127\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)') { return $true }
    if ($Ip -match '^(?i)(fc|fd|fe[89ab])' -or $Ip -eq '::1') { return $true }
    return $false
}

function Test-HostsNullIp {
    param([string]$Ip)
    return ($Ip -in @("0.0.0.0", "::", "::1") -or $Ip -match '^127\.')
}

# Parses the hosts file: null-route entries (counted once per name), redirections to a non-null IP, blocked update / security domains
function Get-HostsAnalysis {
    param([string[]]$Lines, [string[]]$MarkerStarts, [string[]]$MarkerEnds)
    $StdNames   = @("localhost","localhost.localdomain","local","broadcasthost","ip6-localhost","ip6-loopback","ip6-localnet","ip6-mcastprefix","ip6-allnodes","ip6-allrouters","ip6-allhosts")
    $Critical   = @("microsoft.com","microsoftonline.com","windowsupdate.com","live.com","outlook.com","office.com","office365.com","windows.com","msftconnecttest.com","google.com","googleapis.com","apple.com","icloud.com","amazon.com","github.com","gitlab.com","paypal.com","nextdns.io","cloudflare.com","mozilla.org","digicert.com","dropbox.com","proton.me","protonmail.com")
    $SecDomains = @("windowsupdate.com","update.microsoft.com","definitionupdates.microsoft.com","wdcp.microsoft.com","wdcpalt.microsoft.com","crl.microsoft.com")
    $NullSet    = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    $InBlock = 0; $OutBlock = 0; $Found = $false; $Inside = $false
    $Redirects = @(); $BlockedSec = @()
    foreach ($Raw in $Lines) {
        if ($MarkerStarts | Where-Object { $Raw -match [regex]::Escape($_) }) { $Inside = $true;  $Found = $true; continue }
        if ($MarkerEnds   | Where-Object { $Raw -match [regex]::Escape($_) }) { $Inside = $false; continue }
        $L = ($Raw -replace '#.*$', '').Trim()
        if (-not $L) { continue }
        $Tok = @($L -split '\s+')
        if ($Tok.Count -lt 2) { continue }
        $Ip = $Tok[0]
        foreach ($H in $Tok[1..($Tok.Count - 1)]) {
            $Hn = $H.ToLower().TrimEnd('.')
            if (-not $Hn -or $StdNames -contains $Hn) { continue }
            if (Test-HostsNullIp $Ip) {
                if ($NullSet.Add($Hn)) {
                    if ($Inside) { $InBlock++ } else { $OutBlock++ }
                    foreach ($S in $SecDomains) { if ($Hn -eq $S -or $Hn.EndsWith(".$S")) { $BlockedSec += $Hn; break } }
                }
            }
            else {
                $IsCrit = $false
                foreach ($C in $Critical) { if ($Hn -eq $C -or $Hn.EndsWith(".$C")) { $IsCrit = $true; break } }
                $Redirects += [PSCustomObject]@{ Host = $Hn; Ip = $Ip; InBlock = $Inside; Public = (-not (Test-PrivateIp $Ip)); Critical = $IsCrit }
            }
        }
    }
    return [PSCustomObject]@{
        TotalNull = $NullSet.Count; InBlock = $InBlock; OutsideBlock = $OutBlock; BlockFound = $Found
        NullNames = @($NullSet); Redirects = $Redirects; BlockedSecurity = $BlockedSec
    }
}

# [NEW 38] Root-certificate helpers
function Get-LegacyMicrosoftRoots {
    # Microsoft roots that exist in the Windows store but are not in the TLS trust list (code signing, timestamping, Secure Boot).
    # Pinned by full SHA-1 thumbprint. A look-alike certificate cannot reuse them.
    return @{
        "7F88CD7223F3C813818C994614A89C99FA3B5247" = "Microsoft Authenticode(tm) Root Authority"
        "245C97DF7514E7CF2DF8BE72AE957B9E04741E85" = "Microsoft Time Stamping Service Root"
        "45A0FA32604773C82433C3B7D59E7466B3AC0C67" = "Windows UEFI CA 2023"
        "A43489159A520F0D93D032CCAF37E7FE20A8B419" = "Microsoft Root Authority"
        "CDD4EEAE6000AC7F40C3802C171E30148030C072" = "Microsoft Root Certificate Authority"
    }
}

# Microsoft's current trusted-root list (Windows Update, via certutil). Returns a HashSet of SHA-1 thumbprints or $null.
function Get-MicrosoftRootThumbprints {
    $Tmp = Join-Path ([IO.Path]::GetTempPath()) ("cn_roots_" + [guid]::NewGuid().ToString("N") + ".sst")
    try {
        $Pr = Start-Process -FilePath "certutil.exe" -ArgumentList @("-generateSSTFromWU", "`"$Tmp`"") -WindowStyle Hidden -PassThru -ErrorAction Stop
        if (-not $Pr.WaitForExit(45000)) { try { $Pr.Kill() } catch { }; return $null }
        if (-not (Test-Path -LiteralPath $Tmp)) { return $null }
        $Col = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
        $Col.Import($Tmp)
        if ($Col.Count -lt 50) { return $null }          # an implausibly small list is not a reference
        $Set = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($C in $Col) { [void]$Set.Add($C.Thumbprint.ToUpper()) }
        return ,$Set
    }
    catch { return $null }
    finally { Remove-Item -LiteralPath $Tmp -Force -ErrorAction SilentlyContinue }
}

# [NEW 42] Roots the user created or accepted on purpose: one SHA-1 thumbprint per line in Check-Network.trusted-roots.txt (next to the script)
function Get-TrustedRootAllowlist {
    param([string]$Dir)
    $Set = New-Object 'System.Collections.Generic.HashSet[string]'
    try {
        if ($Dir) {
            $F = Join-Path $Dir "Check-Network.trusted-roots.txt"
            if (Test-Path -LiteralPath $F) {
                foreach ($L in @(Get-Content -LiteralPath $F -Encoding UTF8)) {
                    $First = @((($L -replace '#.*$', '').Trim()) -split '\s+')[0]       # first token only: the rest is a comment
                    $T = ([string]$First -replace '[^0-9A-Fa-f]', '').ToUpper()          # tolerates "98:2B:..." notation
                    if ($T.Length -eq 40) { [void]$Set.Add($T) }
                }
            }
        }
    } catch { }
    return ,$Set
}

function Get-CertEku {
    param($Cert)
    try {
        $E = @($Cert.EnhancedKeyUsageList | ForEach-Object { $_.FriendlyName } | Where-Object { $_ })
        if ($E.Count -gt 0) { return ($E -join ", ") }
    } catch { }
    return "any purpose"
}

function Get-RootCertVerdict {
    param($Cert, $MsSet, [hashtable]$LegacyMs)
    $T = ([string]$Cert.Thumbprint).ToUpper()
    if ($MsSet -and $MsSet.Contains($T)) { return "MsList" }
    if ($LegacyMs.ContainsKey($T))       { return "MsLegacy" }
    return "NonStandard"
}

# [NEW 39] Gateway MAC tracking: "192.168.1.1 → 00-00-5E-00-53-01 (network: HomeNet) — note"
function ConvertFrom-GatewayMac {
    param([string]$Text)
    if ($Text -match '^(\S+) → ([0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5}) \(network: (.*?)\)(?: — .*)?$') {
        return [PSCustomObject]@{ Ip = $Matches[1]; Mac = $Matches[2].ToUpper(); Network = $Matches[3] }
    }
    return $null
}

function Get-GatewayMacVerdict {
    param($Current, $Previous)
    if (-not $Previous) { return [PSCustomObject]@{ Statut = "INFO"; Note = "baseline recorded (first observation)" } }
    if ($Previous.Ip -ne $Current.Ip -or $Previous.Network -ne $Current.Network -or [string]::IsNullOrEmpty($Current.Network)) {
        return [PSCustomObject]@{ Statut = "INFO"; Note = "different gateway or network than the previous report: new baseline" }
    }
    if ($Previous.Mac -eq $Current.Mac) { return [PSCustomObject]@{ Statut = "OK"; Note = "same MAC as the previous report" } }
    return [PSCustomObject]@{ Statut = "WARNING"; Note = "gateway MAC CHANGED (was $($Previous.Mac)) — router replaced, or ARP spoofing" }
}

# [NEW 40] Internet verdict from independent evidence (TCP to IP literals, HTTP test) — DNS answers alone are not proof
function Get-InternetVerdict {
    param([string]$TcpProof, [bool]$HttpOk, [bool]$HttpResponded, [bool]$HttpTested, [bool]$DnsEvidence)
    if ($TcpProof -or $HttpOk) {
        $Parts = @(); if ($TcpProof) { $Parts += $TcpProof }; if ($HttpOk) { $Parts += "HTTP connectivity test OK" }
        return [PSCustomObject]@{ Statut = "OK"; Text = "Internet accessible — $($Parts -join '; ')" }
    }
    if ($HttpResponded) {
        return [PSCustomObject]@{ Statut = "WARNING"; Text = "Limited connectivity: HTTP answers are intercepted (captive portal) and outbound TCP 443 to well-known IPs is blocked" }
    }
    if ($HttpTested) {
        $Why = if ($DnsEvidence) { " although DNS answers (cache, router or hosts file can answer while the WAN is down)" } else { "" }
        return [PSCustomObject]@{ Statut = "ERROR"; Text = "No outbound connectivity: TCP 443 to 1.1.1.1 / 9.9.9.9 / 8.8.8.8 and the HTTP test all failed$Why" }
    }
    if ($DnsEvidence) {
        return [PSCustomObject]@{ Statut = "UNKNOWN"; Text = "Only DNS evidence: the HTTP test did not run and TCP 443 to well-known IPs failed — outbound access not proven" }
    }
    return [PSCustomObject]@{ Statut = "ERROR"; Text = "No reachable target" }
}

# ======================= [NEW 43] Process identity (path + Authenticode signature) =======================
# Name-based allowlists ("svchost", "chrome"...) let any binary with that name through. Identity = where the file really lives + who signed it.
function Get-SignatureInfo {
    param([string]$Path)
    if (-not $Path) { return [PSCustomObject]@{ Status = "NoPath"; Signer = "" } }
    if ($script:SigCache.ContainsKey($Path)) { return $script:SigCache[$Path] }
    $R = try {
        $S      = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $Signer = ""
        if ($S.SignerCertificate -and ([string]$S.SignerCertificate.Subject) -match 'CN=(?:"([^"]+)"|([^,]+))') {
            $Signer = if ($Matches[1]) { $Matches[1] } else { $Matches[2] }
        }
        [PSCustomObject]@{ Status = [string]$S.Status; Signer = $Signer.Trim() }
    } catch { [PSCustomObject]@{ Status = "Error"; Signer = "" } }
    $script:SigCache[$Path] = $R
    return $R
}

# Pure classification (testable). Level: Windows | Signed | NoPath | UnsignedProgramFiles | Unsigned | UnsignedRisky | SignedUntrusted | Tampered | Spoofed
function Get-ProcessTrust {
    param([string]$Name, [string]$Path, [string]$SigStatus, [string]$Signer, [string]$WinDir = "C:\Windows")
    $Base = ([string]$Name -replace '\.exe$', '').ToLower()
    if (@("system","idle","registry","memory compression","secure system","system interrupts") -contains $Base) {
        return [PSCustomObject]@{ Level = "Windows"; Reason = "kernel / system pseudo-process" }
    }
    # A Windows system process name must run from System32 / SysWOW64
    $MustBeSystem = @("svchost","lsass","services","wininit","winlogon","csrss","smss","spoolsv","wmiprvse","lsaiso","fontdrvhost")
    # [FIX 48] Defender and audio-graph processes run protected as well (their folder is Windows Defender, or System32)
    $Protected    = @("msmpeng","msmpengcp","nissrv","mpdefendercoreservice","securityhealthservice","sense","mssense","senseir","sensecm","audiodg")
    if (-not $Path) {
        # [FIX 46] Protected processes (PPL) hide their path even from an administrator. A system-named one is expected; a masquerading binary
        # has a readable path and is caught below as "Spoofed".
        if ($MustBeSystem -contains $Base -or $Protected -contains $Base) { return [PSCustomObject]@{ Level = "Windows"; Reason = "Windows system process (path hidden by process protection)" } }
        return [PSCustomObject]@{ Level = "NoPath"; Reason = "executable path unavailable (protected process)" }
    }
    $SysDir = [regex]::Escape($WinDir.TrimEnd('\')) + '\\(System32|SysWOW64)\\'
    if ($MustBeSystem -contains $Base -and $Path -notmatch ('(?i)^' + $SysDir)) {
        return [PSCustomObject]@{ Level = "Spoofed"; Reason = "carries the name of a Windows system process but runs from $Path" }
    }
    if ($Protected -contains $Base -and $Path -notmatch ('(?i)^' + $SysDir) -and $Path -notmatch '(?i)\\(Windows Defender|Microsoft Defender)( Advanced Threat Protection)?\\') {
        return [PSCustomObject]@{ Level = "Spoofed"; Reason = "carries the name of a Windows protected process but runs from $Path" }
    }
    $Risky = $Path -match '(?i)\\(AppData|Temp|Downloads|Users\\Public|ProgramData|Desktop|Documents|\$Recycle\.Bin)\\'
    switch ($SigStatus) {
        "Valid" {
            if ($Signer -match '(?i)^Microsoft') { return [PSCustomObject]@{ Level = "Windows"; Reason = "signed by $Signer" } }
            return [PSCustomObject]@{ Level = "Signed"; Reason = "signed by $Signer" }
        }
        "HashMismatch" { return [PSCustomObject]@{ Level = "Tampered"; Reason = "signature present but the file was modified after signing" } }
        "NotSigned" {
            if ($Risky)                           { return [PSCustomObject]@{ Level = "UnsignedRisky";        Reason = "unsigned, in a user-writable location" } }
            if ($Path -match '(?i)\\Program Files') { return [PSCustomObject]@{ Level = "UnsignedProgramFiles"; Reason = "unsigned, in Program Files" } }
            return [PSCustomObject]@{ Level = "Unsigned"; Reason = "unsigned" }
        }
        default { return [PSCustomObject]@{ Level = "SignedUntrusted"; Reason = "signature not trusted ($SigStatus)" } }
    }
}

# Level -> status. Context "Listener" (reachable from the network) is stricter than "Outbound".
function Get-TrustStatut {
    param([string]$Level, [string]$Context = "Listener")
    switch ($Level) {
        "Windows"              { return "OK" }
        "Signed"               { return "INFO" }
        "NoPath"               { return "INFO" }
        "Tampered"             { return "ERROR" }
        "Spoofed"              { return "ERROR" }
        "UnsignedRisky"        { if ($Context -eq "Listener") { return "ERROR" } else { return "WARNING" } }
        "UnsignedProgramFiles" { if ($Context -eq "Listener") { return "WARNING" } else { return "INFO" } }
        "Unsigned"             { if ($Context -eq "Listener") { return "WARNING" } else { return "INFO" } }
        "SignedUntrusted"      { return "WARNING" }
        default                { return "INFO" }
    }
}

# PID -> identity (path from CIM: works for processes where Get-Process.MainModule is denied)
function Get-ProcInfo {
    param([int]$ProcId)
    if (-not $script:ProcMapLoaded) {
        $script:ProcMapLoaded = $true
        try {
            Get-CimInstance Win32_Process -Property ProcessId, Name, ExecutablePath -ErrorAction Stop |
                ForEach-Object { $script:ProcMap[[int]$_.ProcessId] = [PSCustomObject]@{ Name = [string]$_.Name; Path = [string]$_.ExecutablePath } }
        } catch { }
    }
    $E    = $script:ProcMap[$ProcId]
    $Name = if ($E -and $E.Name) { $E.Name } else { Get-ProcName $ProcId }
    $Path = if ($E -and $E.Path) { $E.Path } else { "" }
    $Sig  = if ($Path) { Get-SignatureInfo $Path } else { [PSCustomObject]@{ Status = "NoPath"; Signer = "" } }
    $T    = Get-ProcessTrust -Name $Name -Path $Path -SigStatus $Sig.Status -Signer $Sig.Signer -WinDir $(if ($env:SystemRoot) { $env:SystemRoot } else { "C:\Windows" })
    return [PSCustomObject]@{ Name = ($Name -replace '\.exe$', ''); Path = $Path; SigStatus = $Sig.Status; Signer = $Sig.Signer; Level = $T.Level; Reason = $T.Reason }
}

# ======================= [NEW 44] NextDNS active proof =======================
# [FIX 54] A NextDNS profile id identifies the user's configuration: reports only show its first 2 characters.
function Hide-NextDnsId {
    param([string]$Id)
    if ([string]::IsNullOrEmpty($Id)) { return "" }
    if ($Id.Length -ge 3) { return ($Id.Substring(0, 2) + "…") }
    return "…"
}

# [FIX 58] A DoH template may carry user info, a profile id or a token (path, query, or even the host name): System.Uri is used and only
# the host name(s) are reported, never the user info, port, path or query; a NextDNS profile id in the host name is masked.
function Format-DohTemplate {
    param([string]$Template)
    $Hosts = New-Object System.Collections.Generic.List[string]
    foreach ($Tok in @(([string]$Template) -split '\s+' | Where-Object { $_ })) {
        $U = $null
        if (-not [Uri]::TryCreate($Tok, [UriKind]::Absolute, [ref]$U)) { continue }
        if ($U.Scheme -ne "https" -and $U.Scheme -ne "http") { continue }
        $H = ([string]$U.Host).TrimEnd('.').ToLowerInvariant()
        if ($H.StartsWith("[") -and $H.EndsWith("]")) {       # [FIX 62] IPv6 literal: same notation in Windows PowerShell 5.1 (expanded) and PowerShell 7 (compressed)
            $Ip6 = $null
            if ([System.Net.IPAddress]::TryParse($H.Substring(1, $H.Length - 2), [ref]$Ip6)) { $H = "[" + $Ip6.ToString().ToLowerInvariant() + "]" }
        }
        if (-not $H -or $H.Length -gt 100 -or $H -notmatch '^[a-z0-9._\-\[\]:]+$') { continue }
        if ($H -match '^.+\.(dns\.nextdns\.io)$') { $H = "…." + $Matches[1] }       # <profile id>.dns.nextdns.io
        if (-not $Hosts.Contains($H)) { [void]$Hosts.Add($H) }
    }
    if ($Hosts.Count -eq 0) { return "(custom template)" }
    return ($Hosts -join ", ")
}

# [FIX 59] Text coming from outside (test.nextdns.io answer, exception messages) is never copied as is into the report.
function ConvertTo-SafeToken {
    param([string]$Value, [int]$Max = 40)
    $V = ([string]$Value).Trim()
    if ($V.Length -ge 1 -and $V.Length -le $Max -and $V -match '^[A-Za-z0-9._:/\-]+$') { return $V }
    return ""
}

function Limit-ReportText {
    param([string]$Text, [int]$Max = 160)
    $T = (([string]$Text) -replace '[\x00-\x1F\x7F]+', ' ').Trim()
    if ($T.Length -gt $Max) { $T = $T.Substring(0, $Max) + "…" }
    return $T
}

# Parses the answer of test.nextdns.io. The endpoint serves a web page to browser-like clients and JSON to curl, so the request below presents
# itself as curl; JSON embedded in markup is tolerated, and an unusable answer is reported by its type and size only.
function ConvertFrom-NextDnsAnswer {
    param([string]$Text, [string]$ContentType = "")
    $Body = [string]$Text
    if ($Body -notmatch '^\s*\{') {
        $M = [regex]::Match($Body, '\{.*\}', [System.Text.RegularExpressions.RegexOptions]::Singleline)
        if ($M.Success) { $Body = $M.Value }
    }
    # [FIX 59] a blank answer is handled here: ConvertFrom-Json does not behave the same on an empty string in Windows PowerShell 5.1 and in PowerShell 7
    $R = $null; $Parsed = $false
    if (-not [string]::IsNullOrWhiteSpace($Body)) { try { $R = $Body | ConvertFrom-Json -ErrorAction Stop; $Parsed = $true } catch { } }
    if (-not $Parsed) {
        # [FIX 59] no excerpt of the answer: only its kind and size
        $CT   = (([string]$ContentType -split ';')[0]).Trim()
        if ($CT -notmatch '^[A-Za-z0-9.+/\-]{1,40}$') { $CT = "unknown" }
        $Kind = if ([string]$Text -match '^\s*<') { "markup" } elseif ([string]::IsNullOrWhiteSpace([string]$Text)) { "empty" } else { "text" }
        return [PSCustomObject]@{ Ok = $false; Status = ""; Protocol = ""; Profile = ""; Resolver = ""; Server = ""; Keys = ""
                                  Error = "the answer is not JSON (Content-Type: $CT, $Kind, $(([string]$Text).Length) characters)" }
    }
    return [PSCustomObject]@{
        Ok = $true; Status = (ConvertTo-SafeToken ([string]$R.status)); Protocol = (ConvertTo-SafeToken ([string]$R.protocol)); Profile = [string]$R.profile
        Resolver = (ConvertTo-SafeToken ([string]$R.resolver) 45); Server = (ConvertTo-SafeToken ([string]$R.server))
        Keys = (@($R.PSObject.Properties.Name | Where-Object { $_ -match '^[A-Za-z0-9_.\-]{1,30}$' }) -join ","); Error = ""
    }
}

function Get-NextDnsProof {
    $Err = ""
    for ($i = 0; $i -lt 2; $i++) {
        try {
            $Resp = Invoke-WebRequest -Uri "https://test.nextdns.io" -UseBasicParsing -TimeoutSec 8 -ErrorAction Stop `
                        -Headers @{ "User-Agent" = "curl/8.4.0"; "Accept" = "application/json" }
            $Text = if ($Resp.Content -is [byte[]]) { [System.Text.Encoding]::UTF8.GetString($Resp.Content) } else { [string]$Resp.Content }
            return (ConvertFrom-NextDnsAnswer -Text $Text -ContentType ([string]$Resp.Headers["Content-Type"]))
        }
        catch { $Err = Limit-ReportText $_.Exception.Message; Start-Sleep -Milliseconds 500 }
    }
    return [PSCustomObject]@{ Ok = $false; Status = ""; Protocol = ""; Profile = ""; Resolver = ""; Server = ""; Keys = ""; Error = $Err }
}

function Get-NextDnsVerdict {
    param($Proof)
    if (-not $Proof -or -not $Proof.Ok) {
        $Why = if ($Proof -and $Proof.Error) { $Proof.Error } else { "no answer" }
        return [PSCustomObject]@{ Statut = "UNKNOWN"; Text = "test.nextdns.io: $Why" }
    }
    # the profile id identifies the NextDNS configuration: it is masked in the reports
    $PM = Hide-NextDnsId ([string]$Proof.Profile)
    $Prof = if ($PM) { " (profile $PM" + $(if ($Proof.Server) { ", server $($Proof.Server)" } else { "" }) + ")" }
            elseif ($Proof.Server) { " (server $($Proof.Server))" } else { "" }
    if ($Proof.Status -eq "ok") {
        if ($Proof.Protocol -match '(?i)^(DOH|DOT|DOQ|DOH3)') {
            return [PSCustomObject]@{ Statut = "OK"; Text = "Verified by test.nextdns.io: system DNS answered by NextDNS over $($Proof.Protocol)$Prof" }
        }
        if ($Proof.Protocol -match '(?i)^(UDP|TCP)') {
            return [PSCustomObject]@{ Statut = "WARNING"; Text = "System DNS reaches NextDNS but UNENCRYPTED ($($Proof.Protocol))$Prof — DNS queries are readable on the network" }
        }
        return [PSCustomObject]@{ Statut = "OK"; Text = "Verified by test.nextdns.io: system DNS answered by NextDNS (protocol not reported)$Prof" }
    }
    if ($Proof.Status -eq "unconfigured") {
        return [PSCustomObject]@{ Statut = "ERROR"; Text = "System DNS does NOT go through NextDNS (test.nextdns.io: unconfigured, answering resolver $($Proof.Resolver))" }
    }
    return [PSCustomObject]@{ Statut = "UNKNOWN"; Text = "test.nextdns.io returned an unexpected answer (status '$($Proof.Status)', fields: $($Proof.Keys))" }
}

# ======================= [NEW 45] DNS leak / bypass helpers =======================
function Test-NextDnsAddress {
    param([string]$Ip)
    return ($Ip -match '^45\.90\.(2[89]|3[01])\.' -or $Ip -match '^(?i)2a07:a8c[01]:')
}

function Test-KnownDohIp {
    param([string]$Ip)
    $A = ([string]$Ip) -replace '^::ffff:', ''
    $Known = @("1.1.1.1","1.0.0.1","1.1.1.2","1.0.0.2","1.1.1.3","1.0.0.3","8.8.8.8","8.8.4.4","9.9.9.9","9.9.9.10","9.9.9.11","149.112.112.112","149.112.112.10",
               "94.140.14.14","94.140.15.15","94.140.14.140","94.140.14.141","208.67.222.222","208.67.220.220","185.228.168.9","185.228.169.9","76.76.2.0","76.76.10.0",
               "194.242.2.2","45.11.45.11","91.239.100.100","2606:4700:4700::1111","2606:4700:4700::1001","2001:4860:4860::8888","2001:4860:4860::8844","2620:fe::fe","2620:fe::9")
    return ($Known -contains $A.ToLower())
}

# An address a DNS client is allowed to talk to without it being a leak: loopback / private / link-local, NextDNS, or a configured server
function Test-DnsAddressExpected {
    param([string]$Ip, [string[]]$Configured)
    $A = ([string]$Ip) -replace '%.*$', '' -replace '^::ffff:', ''
    if (Test-PrivateIp $A) { return $true }
    if (Test-NextDnsAddress $A) { return $true }
    return ($Configured -contains $A)
}

function ConvertFrom-Eui64Mac {
    param([string]$Ip)
    try {
        $B = ([System.Net.IPAddress]::Parse(($Ip -replace '%.*$', ''))).GetAddressBytes()
        if ($B.Length -ne 16 -or $B[11] -ne 0xFF -or $B[12] -ne 0xFE) { return $null }
        $M = @(($B[8] -bxor 0x02), $B[9], $B[10], $B[13], $B[14], $B[15])
        return (($M | ForEach-Object { $_.ToString("X2") }) -join "-")
    } catch { return $null }
}

# [FIX 60] Do the first $Bits bits of two IPv6 addresses (16 bytes each) match?
function Test-Ipv6SamePrefix {
    param([byte[]]$A, [byte[]]$B, [int]$Bits)
    if (-not $A -or -not $B -or $A.Length -ne 16 -or $B.Length -ne 16 -or $Bits -lt 1 -or $Bits -gt 128) { return $false }
    $Full = [int][Math]::Floor($Bits / 8)
    for ($i = 0; $i -lt $Full; $i++) { if ($A[$i] -ne $B[$i]) { return $false } }
    $Rem = $Bits % 8
    if ($Rem -gt 0) {
        $Mask = (0xFF -shl (8 - $Rem)) -band 0xFF
        if (($A[$Full] -band $Mask) -ne ($B[$Full] -band $Mask)) { return $false }
    }
    return $true
}

# [FIX 60] Networks the machine is directly connected to, as "prefix/length" strings: the length of each address when it is usable (< 128),
# plus the on-link IPv6 routes. An address with a /128 length (typical of DHCPv6) tells nothing about its network: the on-link routes do, and
# if none covers it the former /64 assumption is kept. Link-local / loopback addresses, multicast, default and host routes are ignored.
function ConvertTo-OnLinkPrefixList {
    param($Addresses = @(), $Routes = @())
    $Out = New-Object System.Collections.Generic.List[string]
    $RoutePfx = @()
    foreach ($Rt in @($Routes)) {
        if ([string]$Rt.NextHop -ne "::") { continue }                       # on-link only (no gateway)
        $P = ([string]$Rt.DestinationPrefix) -split '/', 2
        $N = 0
        if ($P.Count -ne 2 -or -not [int]::TryParse($P[1], [ref]$N) -or $N -lt 1 -or $N -gt 127) { continue }
        try { $B = ([System.Net.IPAddress]::Parse($P[0])).GetAddressBytes() } catch { continue }
        if ($B.Length -ne 16 -or $B[0] -eq 0xFF -or ($B[0] -eq 0xFE -and ($B[1] -band 0xC0) -eq 0x80)) { continue }
        $RoutePfx += [PSCustomObject]@{ Bytes = $B; Bits = $N; Text = "$($P[0])/$N" }
    }
    foreach ($Ad in @($Addresses)) {
        $Ip = ([string]$Ad.IPAddress) -replace '%.*$', ''
        try { $B = ([System.Net.IPAddress]::Parse($Ip)).GetAddressBytes() } catch { continue }
        if ($B.Length -ne 16 -or $Ip -eq "::1" -or ($B[0] -eq 0xFE -and ($B[1] -band 0xC0) -eq 0x80)) { continue }
        $Len = 0
        if ([int]::TryParse([string]$Ad.PrefixLength, [ref]$Len) -and $Len -ge 1 -and $Len -le 127) { [void]$Out.Add("$Ip/$Len"); continue }
        $Covered = $false
        foreach ($R in $RoutePfx) { if (Test-Ipv6SamePrefix $B $R.Bytes $R.Bits) { $Covered = $true; break } }
        if (-not $Covered) { [void]$Out.Add("$Ip/64") }
    }
    foreach ($R in $RoutePfx) { [void]$Out.Add($R.Text) }
    return @($Out | Select-Object -Unique)
}

# [NEW 54] IPv6 addresses and routes are read once per run, whatever the number of callers (all interfaces, or one InterfaceIndex)
function Get-Ipv6LocalPrefixes {
    param($InterfaceIndex = $null)
    if ($null -eq $script:V6Cache) {
        $Ad = @(); $Rt = @()
        try { $Ad = @(Get-NetIPAddress -AddressFamily IPv6 -ErrorAction Stop) } catch { }
        try { $Rt = @(Get-NetRoute -AddressFamily IPv6 -ErrorAction Stop) } catch { }
        $script:V6Cache = [PSCustomObject]@{ Addresses = $Ad; Routes = $Rt }
    }
    $Ad = @($script:V6Cache.Addresses); $Rt = @($script:V6Cache.Routes)
    if ($null -ne $InterfaceIndex) {
        $Ad = @($Ad | Where-Object { $_.InterfaceIndex -eq $InterfaceIndex })
        $Rt = @($Rt | Where-Object { $_.InterfaceIndex -eq $InterfaceIndex })
    }
    return @(ConvertTo-OnLinkPrefixList -Addresses $Ad -Routes $Rt)
}

# [NEW 54] MAC of the gateway (ARP / neighbour cache). A MAC that was found is kept; an empty answer is not (the entry may appear after a ping).
function Get-GatewayMac {
    param([string]$Ip)
    if (-not $Ip) { return "" }
    if ($script:GwMacCache.ContainsKey($Ip)) { return $script:GwMacCache[$Ip] }
    $Mac = ""
    try {
        $N = Get-NetNeighbor -IPAddress $Ip -AddressFamily IPv4 -ErrorAction Stop |
            Where-Object { $_.LinkLayerAddress -and $_.LinkLayerAddress -ne "00-00-00-00-00-00" } | Select-Object -First 1
        if ($N) { $Mac = ([string]$N.LinkLayerAddress).ToUpper() }
    } catch { }
    if ($Mac) { $script:GwMacCache[$Ip] = $Mac }
    return $Mac
}

# Class of an IPv6 DNS server: NextDns | Router | LinkLocal | Ula | OnLink | External
function Get-Ipv6DnsClass {
    param([string]$Dns, [string[]]$LocalAddrs, [string]$GwMac = "")
    $A = $Dns -replace '%.*$', ''
    if (Test-NextDnsAddress $A) { return "NextDns" }
    try { $Bytes = ([System.Net.IPAddress]::Parse($A)).GetAddressBytes() } catch { return "External" }
    if ($A -eq "::1")                                        { return "LinkLocal" }
    if ($Bytes[0] -eq 0xFE -and ($Bytes[1] -band 0xC0) -eq 0x80) { return "LinkLocal" }
    if ($Bytes[0] -eq 0xFE -and ($Bytes[1] -band 0xC0) -eq 0xC0) { return "LinkLocal" }       # deprecated site-local (fec0::/10)
    if (($Bytes[0] -band 0xFE) -eq 0xFC)                     { return "Ula" }
    if ($GwMac -and (ConvertFrom-Eui64Mac $A) -eq $GwMac.ToUpper()) { return "Router" }
    # [FIX 60] LocalAddrs: "address" (network assumed /64, former behaviour) or "address/length" (real prefix length, 1..128; anything else = /64)
    foreach ($L in $LocalAddrs) {
        try {
            $Parts = ([string]$L) -split '/', 2
            $Bits  = 64
            if ($Parts.Count -eq 2) { $N = 0; if ([int]::TryParse($Parts[1].Trim(), [ref]$N) -and $N -ge 1 -and $N -le 128) { $Bits = $N } }
            $LB = ([System.Net.IPAddress]::Parse(($Parts[0] -replace '%.*$', ''))).GetAddressBytes()
            if (Test-Ipv6SamePrefix $LB $Bytes $Bits) { return "OnLink" }
        } catch { }
    }
    return "External"
}

# [FIX 53] Rating of the IPv6 DNS servers of one adapter (IP / DNS section): local classes are expected; an EXTERNAL server is OK only if it is
# a well-known public resolver. Nothing is trusted because of a provider prefix.
function Get-Ipv6DnsRowStatus {
    param([string[]]$Dns, [string[]]$LocalAddrs = @(), [string]$GwMac = "", [string]$Gateway = "", [string[]]$Known = @())
    $Norm = { param($x) try { ([System.Net.IPAddress]::Parse(([string]$x -replace '%.*$', ''))).ToString() } catch { [string]$x } }
    $KnownN = @($Known | ForEach-Object { & $Norm $_ })
    foreach ($D in @($Dns)) {
        $N = & $Norm $D
        if ($Gateway -and $N -eq (& $Norm $Gateway)) { continue }
        $C = Get-Ipv6DnsClass -Dns ([string]$D) -LocalAddrs $LocalAddrs -GwMac $GwMac
        if ($C -eq "External" -and $N -notin $KnownN) { return "WARNING" }
    }
    return "OK"
}

# Browser DNS-over-HTTPS settings (they bypass the system resolver, hence NextDNS, when they point elsewhere)
function Get-BrowserDohConfig {
    param([string]$LocalAppData = $env:LOCALAPPDATA, [string]$AppData = $env:APPDATA, [switch]$SkipPolicy)
    $Out = @()
    $Chromium = @(
        @{ Name = "Chrome"; State = "Google\Chrome\User Data\Local State";                Policy = "HKLM:\SOFTWARE\Policies\Google\Chrome" },
        @{ Name = "Edge";   State = "Microsoft\Edge\User Data\Local State";                Policy = "HKLM:\SOFTWARE\Policies\Microsoft\Edge" },
        @{ Name = "Brave";  State = "BraveSoftware\Brave-Browser\User Data\Local State";  Policy = "HKLM:\SOFTWARE\Policies\BraveSoftware\Brave" }
    )
    foreach ($B in $Chromium) {
        $Mode = $null; $Tpl = ""; $Src = ""
        if (-not $SkipPolicy) {          # an enterprise / debloat policy wins over the user's own setting
            try {
                $P = Get-ItemProperty -Path $B.Policy -ErrorAction Stop
                if ($P.PSObject.Properties.Name -contains "DnsOverHttpsMode") {
                    $Mode = [string]$P.DnsOverHttpsMode; $Src = "policy"
                    if ($P.PSObject.Properties.Name -contains "DnsOverHttpsTemplates") { $Tpl = [string]$P.DnsOverHttpsTemplates }
                }
            } catch { }
        }
        if (-not $Mode -and $LocalAppData) {
            try {
                $F = Join-Path $LocalAppData $B.State
                if (Test-Path -LiteralPath $F) {
                    $J = Get-Content -LiteralPath $F -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json
                    if ($J.dns_over_https -and $J.dns_over_https.mode) {
                        $Mode = [string]$J.dns_over_https.mode; $Tpl = [string]$J.dns_over_https.templates; $Src = "browser setting"
                    }
                }
            } catch { }
        }
        if ($Mode) { $Out += [PSCustomObject]@{ Browser = $B.Name; Mode = $Mode.ToLower(); Templates = $Tpl; Source = $Src } }
    }
    # Firefox: network.trr.mode 2 (TRR first) / 3 (TRR only) in prefs.js / user.js, network.trr.uri = provider
    try {
        if ($AppData) {
            $Prof = Join-Path $AppData "Mozilla\Firefox\Profiles"
            if (Test-Path -LiteralPath $Prof) {
                foreach ($D in @(Get-ChildItem -LiteralPath $Prof -Directory -ErrorAction SilentlyContinue)) {
                    $FMode = $null; $FUri = ""
                    foreach ($Fn in @("prefs.js", "user.js")) {
                        $FP = Join-Path $D.FullName $Fn
                        if (Test-Path -LiteralPath $FP) {
                            $T = Get-Content -LiteralPath $FP -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
                            if ($T -match 'user_pref\("network\.trr\.mode",\s*(\d+)\)') { $FMode = [int]$Matches[1] }
                            if ($T -match 'user_pref\("network\.trr\.uri",\s*"([^"]*)"\)') { $FUri = $Matches[1] }
                        }
                    }
                    if ($null -ne $FMode) {
                        $Out += [PSCustomObject]@{ Browser = "Firefox"; Mode = $(if ($FMode -in 2, 3) { "secure" } else { "off" }); Templates = $FUri; Source = "prefs ($($D.Name))" }
                    }
                }
            }
        }
    } catch { }
    return $Out
}

# Bypass | Check | Ok
function Get-DohBypassVerdict {
    param($Cfg)
    if ($Cfg.Mode -ne "secure") { return "Ok" }                       # off / automatic: no override of the system resolver
    if (-not $Cfg.Templates)    { return "Check" }                    # secure DNS with a provider picked in the browser UI: provider unknown
    if ($Cfg.Templates -match '(?i)nextdns\.io') { return "Ok" }
    return "Bypass"
}

# ======================= [NEW 48] Report comparison (values, stable keys, removed checks) =======================
# Latest FULL report: a partial run (-Category) is much smaller and must not become the baseline.
function Get-PreviousReportFile {
    param([string]$Dir, [string]$ExcludePath = "", $MachineTag = $null)
    # [NEW 53] $MachineTag = $null: no filtering (former behaviour). Otherwise: the newest full report of THIS PC. Reports of another PC and
    # reports without a tag (older format) are never used ([FIX 65]); $ReportScan counts them so that the report can say so.
    $script:ReportScan = [PSCustomObject]@{ Foreign = 0; Unreadable = 0; Legacy = 0 }
    $All = @(Get-ChildItem -Path $Dir -Filter "Network_Report_*.json" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
    if ($ExcludePath) { $All = @($All | Where-Object { $_.FullName -ne $ExcludePath }) }
    if ($All.Count -eq 0) { return $null }
    if ($null -eq $MachineTag) { $Files = @($All | Select-Object -First 8) }
    else {
        $Sel = Get-ReportsByMachine -Files $All -MachineTag $MachineTag -Need 8 -MaxScan 40
        $script:ReportScan.Foreign = $Sel.Foreign; $script:ReportScan.Unreadable = $Sel.Unreadable; $script:ReportScan.Legacy = $Sel.Legacy
        if ($Sel.Same.Count -eq 0) { return $null }
        $Files = @($Sel.Same)
    }
    $Max = ($Files | Measure-Object -Property Length -Maximum).Maximum
    foreach ($F in $Files) { if ($F.Length -ge (0.6 * $Max)) { return $F } }
    return $Files[0]
}

# Ignore = never compared (volatile by nature) | Status = only the status is compared (the value carries timings, counts, PIDs...) | Value = status AND value
function Get-ComparisonMode {
    param([string]$Categorie, [string]$Element)
    if ($Categorie -in @("Comparison", "Maintenance", "Scores", "Outbound")) { return "Ignore" }
    if ($Categorie -eq "System" -and $Element -eq "Machine ID") { return "Ignore" }                 # [NEW 53] identifies the PC, never a change
    if ($Categorie -in @("Speed", "Gateway", "Network Stats", "Connections", "DNS Cache", "Internet", "Wi-Fi", "Wi-Fi History",
                         "Bypass DNS", "IPv6 Leak", "TCP Ports", "UDP Ports")) { return "Status" }
    if ($Categorie -eq "DNS Leak" -and $Element -eq "DNS leak") { return "Status" }
    if ($Categorie -eq "IP"       -and $Element -match 'IPv6$') { return "Status" }          # privacy addresses rotate
    if ($Categorie -eq "NextDNS"  -and $Element -match '^(Process|Active DNS|Latency )') { return "Status" }
    if ($Categorie -eq "DNS"      -and $Element -match 'resolution$|^DNS uncached latency') { return "Status" }
    if ($Categorie -eq "Hosts File" -and $Element -in @("DNS cache coverage", "Last modified")) { return "Status" }
    if ($Categorie -eq "Certificates" -and $Element -eq "Root reference list") { return "Status" }
    if ($Categorie -eq "Processes" -and $Element -eq "Exposed listeners") { return "Status" }
    if ($Categorie -eq "ARP" -and $Element -eq "ARP entries") { return "Status" }
    return "Value"
}

# Stable key of a check: addresses and transport labels in the element name are replaced, so the same logical check keeps the same key from one run to the next
function Get-ComparisonKey {
    param([string]$Categorie, [string]$Element)
    $E = [string]$Element
    $E = $E -replace '\b\d{1,3}(\.\d{1,3}){3}\b', '<ip>'
    $E = $E -replace '(?i)\b([0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}\b', '<ip>'
    $E = $E -replace '\((TCP/\d+|UDP|DoH/\d+)\)', '(<proto>)'
    return "$Categorie|$E"
}

# Value used for comparison: the explanatory note after " — " is dropped (it often says "unchanged since the previous report" and the like)
function Format-ComparisonValue {
    param([string]$Value)
    $V = (([string]$Value -split ' — ')[0]) -replace '\s+', ' '
    $V = $V.Trim()
    if ($V.Length -gt 100) { $V = $V.Substring(0, 100) + "…" }
    return $V
}

function Compare-Reports {
    param($Previous, $Current)
    $Index = {
        param($Rows)
        $D = @{}
        foreach ($R in @($Rows)) {
            $Mode = Get-ComparisonMode $R.Categorie $R.Element
            if ($Mode -eq "Ignore") { continue }
            $K = Get-ComparisonKey $R.Categorie $R.Element
            if (-not $D.ContainsKey($K)) { $D[$K] = New-Object System.Collections.ArrayList }
            [void]$D[$K].Add([PSCustomObject]@{ Row = $R; Mode = $Mode })
        }
        return $D
    }
    $PI = & $Index $Previous
    $CI = & $Index $Current
    $StatusChanges = @(); $ValueChanges = @(); $New = @(); $Removed = @()
    foreach ($K in ($CI.Keys | Sort-Object)) {
        for ($i = 0; $i -lt $CI[$K].Count; $i++) {
            $Cur  = $CI[$K][$i]
            $Name = "$($Cur.Row.Categorie) > $($Cur.Row.Element)"
            if ($PI.ContainsKey($K) -and $PI[$K].Count -gt $i) {
                $Prev = $PI[$K][$i]
                if ($Prev.Row.Statut -ne $Cur.Row.Statut) {
                    $StatusChanges += [PSCustomObject]@{ Name = $Name; Avant = $Prev.Row.Statut; Apres = $Cur.Row.Statut; Valeur = $Cur.Row.Valeur }
                }
                elseif ($Cur.Mode -eq "Value") {
                    $A = Format-ComparisonValue $Prev.Row.Valeur; $B = Format-ComparisonValue $Cur.Row.Valeur
                    if ($A -ne $B) { $ValueChanges += [PSCustomObject]@{ Name = $Name; Avant = $A; Apres = $B } }
                }
            }
            else { $New += [PSCustomObject]@{ Name = $Name; Statut = $Cur.Row.Statut; Valeur = $Cur.Row.Valeur } }
        }
    }
    foreach ($K in ($PI.Keys | Sort-Object)) {
        $Have = if ($CI.ContainsKey($K)) { $CI[$K].Count } else { 0 }
        for ($i = $Have; $i -lt $PI[$K].Count; $i++) {
            $Old = $PI[$K][$i].Row
            $Removed += [PSCustomObject]@{ Name = "$($Old.Categorie) > $($Old.Element)"; Statut = $Old.Statut }
        }
    }
    return [PSCustomObject]@{ StatusChanges = $StatusChanges; ValueChanges = $ValueChanges; New = $New; Removed = $Removed }
}

# ======================= [NEW 49] Connection risk by port AND process identity =======================
function Get-ConnectionRisk {
    param([int]$Port, [string]$Level)
    $Backdoor  = @(4444, 4445, 1337, 31337, 12345, 54321, 5555, 6666, 6667, 6668, 6669, 6697, 7000, 9001, 9030, 9999, 1234)
    $Admin     = @(22, 23, 3389, 5900, 5901, 5902, 5985, 5986)
    $Untrusted = @("Unsigned", "UnsignedProgramFiles", "UnsignedRisky", "SignedUntrusted", "Tampered", "Spoofed")
    if ($Backdoor -contains $Port) {
        # IRC clients, games and dev tools legitimately use these ports: only an UNTRUSTED executable is reported
        if ($Untrusted -contains $Level) { return [PSCustomObject]@{ Statut = "ERROR"; Kind = "backdoor-style port used by an untrusted executable" } }
        return $null
    }
    if ($Admin -contains $Port) {
        $S = if ($Level -in @("UnsignedRisky", "Tampered", "Spoofed")) { "WARNING" } else { "INFO" }
        return [PSCustomObject]@{ Statut = $S; Kind = "remote-administration protocol" }
    }
    return $null
}

function Test-RiskPort {
    param([int]$Port)
    return ($null -ne (Get-ConnectionRisk -Port $Port -Level "Tampered"))
}

function Get-ProcName {
    param([int]$ProcID)
    try { return (Get-Process -Id $ProcID -ErrorAction Stop).ProcessName }
    catch { return "Unknown" }
}

function Get-ProcPath {
    param([int]$ProcID)
    try { return (Get-Process -Id $ProcID -ErrorAction Stop).MainModule.FileName }
    catch { return "" }
}

# [NEW 14] Optional/expensive sections controllable via -Category ("core" sections always run)
function Test-CategoryEnabled {
    param([string]$Name)
    if (-not $script:Category -or $script:Category.Count -eq 0) { return $true }
    if ($script:Category -contains "All") { return $true }
    return ($script:Category -contains $Name)
}

# [NEW 17] Calculates the packet loss rate from the number of successes / attempts
function Get-PacketLossPct {
    param([int]$Success, [int]$Total)
    if ($Total -le 0) { return 0 }
    return [Math]::Round((($Total - $Success) / $Total) * 100, 0)
}

# [NEW 24] Adapter counters snapshot (cumulative since the driver was loaded). Used to measure what happens DURING the run.
function Get-NicCounters {
    $H = @{}
    try {
        foreach ($S in @(Get-NetAdapterStatistics -ErrorAction Stop)) {
            $RxErr = [long]$S.ReceivedPacketErrors
            $TxErr = [long]$S.OutboundPacketErrors
            $H[$S.Name] = [PSCustomObject]@{
                RxErr = $RxErr
                TxErr = $TxErr
                Err   = $RxErr + $TxErr
                Disc  = [long]$S.ReceivedDiscardedPackets + [long]$S.OutboundDiscardedPackets
                Pkts  = [long]$S.ReceivedUnicastPackets + [long]$S.ReceivedMulticastPackets + [long]$S.ReceivedBroadcastPackets +
                        [long]$S.SentUnicastPackets + [long]$S.SentMulticastPackets + [long]$S.SentBroadcastPackets
            }
        }
    } catch { }
    return $H
}

# [FIX 19] Real packet errors (corrupted frames): any error is a signal, >= 0.1% of the traffic is an ERROR
function Get-NicErrorStatus {
    param([double]$ErrPkts, [double]$TotalPkts)
    if ($ErrPkts -le 0) { return "OK" }
    if ($TotalPkts -gt 0 -and (($ErrPkts / $TotalPkts) * 100) -lt 0.1) { return "WARNING" }
    return "ERROR"
}

# [FIX 19] Discarded packets: informational. Only WARNING when at least $WarnPct % of the packets seen DURING this run
# were discarded (and enough traffic was observed for the ratio to mean something). Never ERROR.
function Get-NicDiscardStatus {
    param([double]$CumDisc, [object]$RunDisc, [object]$RunPkts, [double]$WarnPct = 10)
    if ($CumDisc -le 0) { return "OK" }
    if ($null -ne $RunDisc -and $null -ne $RunPkts -and [double]$RunPkts -ge 500 -and
        (([double]$RunDisc / [double]$RunPkts) * 100) -ge $WarnPct) { return "WARNING" }
    return "INFO"
}

# [FIX 26] One status for a Wi-Fi authentication string. The former `switch -Regex` had no `break`, so "WPA2-Personal"
# matched both "WPA2" and "WPA" and produced two statuses ("OK WARNING").
function Get-WifiAuthStatus {
    param([string]$Auth)
    if ($Auth -match "WPA3")                        { return "OK" }
    if ($Auth -match "WPA2")                        { return "OK" }
    if ($Auth -match "WEP|Open|None|Ouvert|Aucun")  { return "ERROR" }
    if ($Auth -match "WPA")                         { return "WARNING" }
    return "INFO"
}

# [NEW 13] -SelfTest mode: validates the critical functions without running the full network analysis
function Invoke-SelfTest {
    # [FIX 09] $script:T += used to fail: $null + [PSCustomObject] does not turn into an array
    # in this context, so from the 2nd Add onward the real type becomes a single object -> op_Addition fails.
    # A List[object] with .Add() is immune to this pitfall and more efficient.
    $script:SelfTestResults = [System.Collections.Generic.List[object]]::new()
    function Assert-Eq($Name, $Actual, $Expected) {
        $script:SelfTestResults.Add([PSCustomObject]@{ Test = $Name; Pass = ($Actual -eq $Expected); Got = $Actual; Want = $Expected })
    }

    Assert-Eq "Get-ColorByScore(100)"        (Get-ColorByScore 100)        "ok"
    Assert-Eq "Get-ColorByScore(90)"         (Get-ColorByScore 90)         "ok"
    Assert-Eq "Get-ColorByScore(89)"         (Get-ColorByScore 89)         "warn"
    Assert-Eq "Get-ColorByScore(60)"         (Get-ColorByScore 60)         "warn"
    Assert-Eq "Get-ColorByScore(59)"         (Get-ColorByScore 59)         "err"
    Assert-Eq "Get-ScoreState(95)"           (Get-ScoreState 95)           "EXCELLENT"
    Assert-Eq "Get-ScoreState(80)"           (Get-ScoreState 80)           "GOOD"
    Assert-Eq "Get-ScoreState(60)"           (Get-ScoreState 60)           "FAIR"
    Assert-Eq "Get-ScoreState(10)"           (Get-ScoreState 10)           "CRITICAL"
    Assert-Eq "Test-CategoryEnabled(All)"    (Test-CategoryEnabled "Speed") $true
    Assert-Eq "Get-PacketLossPct(4/4)"       (Get-PacketLossPct 4 4)       0
    Assert-Eq "Get-PacketLossPct(2/4)"       (Get-PacketLossPct 2 4)       50
    Assert-Eq "Get-PacketLossPct(0/4)"       (Get-PacketLossPct 0 4)       100

    Assert-Eq "Get-NicErrorStatus(0 err)"        (Get-NicErrorStatus 0 1000)        "OK"
    Assert-Eq "Get-NicErrorStatus(0.01%)"        (Get-NicErrorStatus 1 10000)       "WARNING"
    Assert-Eq "Get-NicErrorStatus(0.1%)"         (Get-NicErrorStatus 1 1000)        "ERROR"
    Assert-Eq "Get-NicDiscardStatus(none)"       (Get-NicDiscardStatus 0 0 0)       "OK"
    Assert-Eq "Get-NicDiscardStatus(history)"    (Get-NicDiscardStatus 500 5 1000)  "INFO"
    Assert-Eq "Get-NicDiscardStatus(3% in run)"  (Get-NicDiscardStatus 500 30 1000) "INFO"
    Assert-Eq "Get-NicDiscardStatus(30% in run)" (Get-NicDiscardStatus 500 300 1000) "WARNING"
    Assert-Eq "Get-NicDiscardStatus(no delta)"   (Get-NicDiscardStatus 500 $null $null) "INFO"

    # [NEW 26] Wi-Fi authentication: exactly one status per string
    Assert-Eq "Get-WifiAuthStatus(WPA3-Personal)"  (Get-WifiAuthStatus "WPA3-Personal")  "OK"
    Assert-Eq "Get-WifiAuthStatus(WPA2-Personal)"  (Get-WifiAuthStatus "WPA2-Personal")  "OK"
    Assert-Eq "Get-WifiAuthStatus(WPA-Personal)"   (Get-WifiAuthStatus "WPA-Personal")   "WARNING"
    Assert-Eq "Get-WifiAuthStatus(Open)"           (Get-WifiAuthStatus "Open")           "ERROR"
    Assert-Eq "Get-WifiAuthStatus(Ouvert)"         (Get-WifiAuthStatus "Ouvert")         "ERROR"
    Assert-Eq "Get-WifiAuthStatus(unknown)"        (Get-WifiAuthStatus "OWE")            "INFO"

    # [NEW 26] Add-Result: -NoScore must not change the score, a normal ERROR costs 15 (state restored afterwards)
    $SavedResults = $script:Results
    $SavedScore   = $script:ScoreConnectivity
    Add-Result "SelfTest" "x" "y" "ERROR" "Connectivity" -NoScore
    Assert-Eq "Add-Result -NoScore keeps the score"   $script:ScoreConnectivity $SavedScore
    Add-Result "SelfTest" "x" "y" "ERROR" "Connectivity"
    Assert-Eq "Add-Result ERROR costs 15 points"      $script:ScoreConnectivity ($SavedScore - 15)
    $script:ScoreConnectivity = $SavedScore
    $script:Results           = $SavedResults

    # [NEW 31] UNKNOWN status, per-category caps, invalid status, global score formula
    $script:PenaltyByCat = @{}
    $SavedResults = $script:Results
    $SavedScore   = $script:ScoreConnectivity
    Add-Result "SelfTestU" "x" "y" "UNKNOWN" "Connectivity"
    Assert-Eq "Add-Result UNKNOWN costs 3 points"       $script:ScoreConnectivity ($SavedScore - 3)
    1..4 | ForEach-Object { Add-Result "SelfTestU" "x" "y" "UNKNOWN" "Connectivity" }
    Assert-Eq "UNKNOWN penalty capped at 9 / category"  $script:ScoreConnectivity ($SavedScore - 9)
    $script:ScoreConnectivity = $SavedScore
    1..3 | ForEach-Object { Add-Result "SelfTestW" "x" "y" "WARNING" "Connectivity" }
    Assert-Eq "WARNING penalty capped at 10 / category" $script:ScoreConnectivity ($SavedScore - 10)
    $script:ScoreConnectivity = $SavedScore
    1..4 | ForEach-Object { Add-Result "SelfTestE" "x" "y" "ERROR" "Connectivity" }
    Assert-Eq "ERROR penalty capped at 30 / category"   $script:ScoreConnectivity ($SavedScore - 30)
    $script:ScoreConnectivity = $SavedScore
    Add-Result "SelfTestI" "x" "y" "BANANA" "Connectivity"
    Assert-Eq "Invalid status recorded as UNKNOWN"      $script:Results[-1].Statut "UNKNOWN"
    $script:ScoreConnectivity = $SavedScore
    $script:Results           = $SavedResults
    $script:PenaltyByCat      = @{}
    $script:InvalidStatusCount = 0
    Assert-Eq "Get-GlobalScore(100,95,100 | cov 100)"   (Get-GlobalScore 100 95 100 100) 98
    Assert-Eq "Get-GlobalScore weak area (100,40,100)"  (Get-GlobalScore 100 40 100 100) 60
    Assert-Eq "Get-GlobalScore capped by coverage 96"   (Get-GlobalScore 100 100 100 96) 96
    Assert-Eq "Get-GlobalScore(50,50,50 | cov 100)"     (Get-GlobalScore 50 50 50 100)  50

    # [NEW 36] Measurement helpers (batch C)
    Assert-Eq "Get-Median(1,3,2)"                        (Get-Median @(1,3,2))     2
    Assert-Eq "Get-Median(1,2,3,4)"                      (Get-Median @(1,2,3,4))   2.5
    Assert-Eq "Get-Median(empty)"                        (Get-Median @())          0
    $LS = Get-LatencyStats @(1,2,3,4)
    Assert-Eq "Get-LatencyStats median"                  $LS.Median 2.5
    Assert-Eq "Get-LatencyStats max"                     $LS.Max    4
    Assert-Eq "Get-LatencyStats jitter"                  $LS.Jitter 1
    Assert-Eq "Format-Ms(0)"                             (Format-Ms 0)    "<1"
    Assert-Eq "Format-Ms(0.6)"                           (Format-Ms 0.6)  "0.6"
    Assert-Eq "Format-Ms(5.5)"                           (Format-Ms 5.5)  "5.5"
    Assert-Eq "Get-TransferSize(100 Mbps)"               (Get-TransferSize 100  8 30 2) 25000000
    Assert-Eq "Get-TransferSize(1000 Mbps, cap)"         (Get-TransferSize 1000 8 30 2) 30000000
    Assert-Eq "Get-TransferSize(10 Mbps, floor)"         (Get-TransferSize 10   8 30 2) 8000000
    Assert-Eq "ConvertFrom-SpeedValue(new format)"       (ConvertFrom-SpeedValue "412.3 Mbps (2 × 25 MB, runs 410.1 / 414.5)") 412.3
    Assert-Eq "ConvertFrom-SpeedValue(decimal comma)"    (ConvertFrom-SpeedValue "412,3 Mbps (2 × 25 MB)") 412.3
    Assert-Eq "ConvertFrom-SpeedValue(old format = null)" ($null -eq (ConvertFrom-SpeedValue "119 Mbps (4.8 MB in 0.34s)")) $true
    Assert-Eq "Get-SpeedVerdict(100 vs 100/110/90)"      (Get-SpeedVerdict 100 @(100,110,90) 50 10).Statut "OK"
    Assert-Eq "Get-SpeedVerdict(50 vs median 100)"       (Get-SpeedVerdict 50  @(100,110,90) 50 10).Statut "WARNING"
    Assert-Eq "Get-SpeedVerdict(20 vs median 100)"       (Get-SpeedVerdict 20  @(100,110,90) 50 10).Statut "ERROR"
    Assert-Eq "Get-SpeedVerdict(no baseline, 40 Mbps)"   (Get-SpeedVerdict 40  @()           50 10).Statut "WARNING"
    Assert-Eq "Get-SpeedVerdict(2 runs only, 80 Mbps)"   (Get-SpeedVerdict 80  @(100,100)    50 10).Statut "OK"
    Assert-Eq "Get-SpeedVerdict(55 %, default thresholds)"      (Get-SpeedVerdict 55 @(100,110,90) 50 10).Statut "WARNING"
    Assert-Eq "Get-SpeedVerdict(55 %, upload thresholds 50/25)" (Get-SpeedVerdict 55 @(100,110,90) 10 2 0.5 0.25).Statut "OK"
    Assert-Eq "Get-SpeedVerdict(45 %, upload thresholds)"       (Get-SpeedVerdict 45 @(100,110,90) 10 2 0.5 0.25).Statut "WARNING"
    Assert-Eq "Get-SpeedVerdict(20 %, upload thresholds)"       (Get-SpeedVerdict 20 @(100,110,90) 10 2 0.5 0.25).Statut "ERROR"
    $HistDir = Join-Path ([IO.Path]::GetTempPath()) ("cn_selftest_" + [guid]::NewGuid().ToString("N"))
    try {
        New-Item -ItemType Directory -Path $HistDir -Force | Out-Null
        $Row = '[{"Categorie":"Speed","Element":"Download (Cloudflare)","Valeur":"VAL","Statut":"OK","SousScore":"Connectivity"}]'
        $Row.Replace("VAL", "119 Mbps (4.8 MB in 0.34s)")               | Set-Content (Join-Path $HistDir "Network_Report_2026-01-01_00-00.json") -Encoding UTF8
        $Row.Replace("VAL", "100 Mbps (2 × 25 MB, runs 99 / 101)")      | Set-Content (Join-Path $HistDir "Network_Report_2026-01-01_00-01.json") -Encoding UTF8
        $Row.Replace("VAL", "200 Mbps (2 × 30 MB, runs 199 / 201)")     | Set-Content (Join-Path $HistDir "Network_Report_2026-01-01_00-02.json") -Encoding UTF8
        '[{"Categorie":"System","Element":"x","Valeur":"y","Statut":"OK","SousScore":"General"}]' | Set-Content (Join-Path $HistDir "Network_Report_2026-01-01_00-03.json") -Encoding UTF8
        $H = @(Get-SpeedHistory -Dir $HistDir -Element "Download (Cloudflare)")
        Assert-Eq "Get-SpeedHistory ignores old format / other rows" $H.Count 2
        Assert-Eq "Get-SpeedHistory newest first"                    $H[0]    200
    }
    finally { Remove-Item -Path $HistDir -Recurse -Force -ErrorAction SilentlyContinue }

    # [NEW 41] Detection helpers (batch D1)
    $HostsSample = @(
        "# comment", "127.0.0.1 localhost", "::1 localhost", "255.255.255.255 broadcasthost",
        "# === TELEMETRY BLOCK - Do not modify manually ===",
        "0.0.0.0 a.example", "0.0.0.0 a.example", "0.0.0.0`tb.example c.example # tab and two names", "::1 d.example",
        "93.184.216.34 inblock.example",
        "# === END TELEMETRY BLOCK ===",
        "0.0.0.0 windowsupdate.com", "0.0.0.0 ctldl.windowsupdate.com",
        "203.0.113.9 www.microsoft.com", "198.51.100.7 shop.example", "192.168.1.50 nas.example", "172.20.5.5 host.docker.internal"
    )
    $HAT = Get-HostsAnalysis -Lines $HostsSample -MarkerStarts @("# === TELEMETRY BLOCK - Do not modify manually ===") -MarkerEnds @("# === END TELEMETRY BLOCK ===")
    Assert-Eq "Hosts: null-routed names counted once"      $HAT.TotalNull 6
    Assert-Eq "Hosts: names inside the block"              $HAT.InBlock 4
    Assert-Eq "Hosts: names outside the block"             $HAT.OutsideBlock 2
    Assert-Eq "Hosts: block marker found"                  $HAT.BlockFound $true
    Assert-Eq "Hosts: redirections found"                  @($HAT.Redirects).Count 5
    Assert-Eq "Hosts: critical redirection"                @($HAT.Redirects | Where-Object { $_.Critical }).Count 1
    Assert-Eq "Hosts: non-null entry inside the block"     @($HAT.Redirects | Where-Object { $_.InBlock -and -not $_.Critical }).Count 1
    Assert-Eq "Hosts: public redirection"                  @($HAT.Redirects | Where-Object { $_.Public -and -not $_.Critical -and -not $_.InBlock }).Count 1
    Assert-Eq "Hosts: private mappings"                    @($HAT.Redirects | Where-Object { -not $_.Public }).Count 2
    Assert-Eq "Hosts: blocked update / security domains"   @($HAT.BlockedSecurity).Count 2
    Assert-Eq "Test-PrivateIp(10.1.2.3)"                   (Test-PrivateIp "10.1.2.3")     $true
    Assert-Eq "Test-PrivateIp(100.64.0.1)"                 (Test-PrivateIp "100.64.0.1")   $true
    Assert-Eq "Test-PrivateIp(100.128.0.1)"                (Test-PrivateIp "100.128.0.1")  $false
    Assert-Eq "Test-PrivateIp(8.8.8.8)"                    (Test-PrivateIp "8.8.8.8")      $false
    Assert-Eq "Test-PrivateIp(fd00::1)"                    (Test-PrivateIp "fd00::1")      $true
    Assert-Eq "Test-PrivateIp(2001:db8::1)"               (Test-PrivateIp "2001:db8::1") $false
    $FakeCert = [PSCustomObject]@{ Thumbprint = "aa11" }
    $MsT = New-Object 'System.Collections.Generic.HashSet[string]'; [void]$MsT.Add("AA11")
    Assert-Eq "Get-RootCertVerdict(in Microsoft list)"     (Get-RootCertVerdict $FakeCert $MsT @{})                 "MsList"
    Assert-Eq "Get-RootCertVerdict(legacy Microsoft root)" (Get-RootCertVerdict $FakeCert (New-Object 'System.Collections.Generic.HashSet[string]') @{ "AA11" = "x" }) "MsLegacy"
    Assert-Eq "Get-RootCertVerdict(unknown root)"          (Get-RootCertVerdict ([PSCustomObject]@{ Thumbprint = "ff00" }) $MsT @{}) "NonStandard"
    Assert-Eq "Legacy Microsoft roots table"               ((Get-LegacyMicrosoftRoots).Count -ge 3) $true
    $GM1 = ConvertFrom-GatewayMac "192.168.1.1 → 00-00-5e-00-53-01 (network: HomeNet) — baseline recorded"
    Assert-Eq "ConvertFrom-GatewayMac(ip)"                 $GM1.Ip      "192.168.1.1"
    Assert-Eq "ConvertFrom-GatewayMac(mac upper-cased)"    $GM1.Mac     "00-00-5E-00-53-01"
    Assert-Eq "ConvertFrom-GatewayMac(network)"            $GM1.Network "HomeNet"
    $GM2 = [PSCustomObject]@{ Ip = "192.168.1.1"; Mac = "AA-BB-CC-DD-EE-FF"; Network = "HomeNet" }
    Assert-Eq "Gateway MAC: unchanged"                     (Get-GatewayMacVerdict $GM1 $GM1).Statut "OK"
    Assert-Eq "Gateway MAC: changed"                       (Get-GatewayMacVerdict $GM2 $GM1).Statut "WARNING"
    Assert-Eq "Gateway MAC: different network = baseline"  (Get-GatewayMacVerdict ([PSCustomObject]@{ Ip = "192.168.1.1"; Mac = "AA-BB-CC-DD-EE-FF"; Network = "Hotel" }) $GM1).Statut "INFO"
    Assert-Eq "Gateway MAC: first observation"             (Get-GatewayMacVerdict $GM2 $null).Statut "INFO"
    Assert-Eq "Internet: TCP proof"                        (Get-InternetVerdict "TCP 443 to 1.1.1.1 in 9 ms" $false $false $true $true).Statut "OK"
    Assert-Eq "Internet: HTTP proof only"                  (Get-InternetVerdict "" $true $true $true $true).Statut "OK"
    Assert-Eq "Internet: DNS answers, no TCP / HTTP"       (Get-InternetVerdict "" $false $false $true $true).Statut "ERROR"
    Assert-Eq "Internet: captive portal"                   (Get-InternetVerdict "" $false $true $true $true).Statut "WARNING"
    Assert-Eq "Internet: HTTP test skipped"                (Get-InternetVerdict "" $false $false $false $true).Statut "UNKNOWN"
    Assert-Eq "Internet: nothing at all"                   (Get-InternetVerdict "" $false $false $false $false).Statut "ERROR"

    # [FIX 41] Previous-report lookup against a REAL json file (this is the test that would have failed on Windows PowerShell 5.1)
    $PrevDir = Join-Path ([IO.Path]::GetTempPath()) ("cn_prev_" + [guid]::NewGuid().ToString("N"))
    $SavedPrev = $script:PreviousJson; $SavedJsonPath = $script:JsonPath; $SavedLoaded = $script:PrevRowsLoaded; $SavedRows = $script:PrevRows
    try {
        New-Item -ItemType Directory -Path $PrevDir -Force | Out-Null
        $PrevFile = Join-Path $PrevDir "Network_Report_2026-01-01_00-00.json"
        @(
            [PSCustomObject]@{ Categorie = "System"; Element = "Windows Version"; Valeur = "Microsoft Windows 11"; Statut = "OK"; SousScore = "General" },
            [PSCustomObject]@{ Categorie = "ARP"; Element = "Gateway MAC"; Valeur = "192.168.1.1 → 00-00-5E-00-53-01 (network: HomeNet) — baseline recorded"; Statut = "INFO"; SousScore = "Security" },
            [PSCustomObject]@{ Categorie = "Hosts File"; Element = "Integrity"; Valeur = "SHA-256 " + ("AB" * 32) + " — x"; Statut = "INFO"; SousScore = "DNS" }
        ) | ConvertTo-Json | Set-Content -Path $PrevFile -Encoding UTF8
        $script:PreviousJson = Get-Item $PrevFile; $script:JsonPath = Join-Path $PrevDir "current.json"
        $script:PrevRowsLoaded = $false; $script:PrevRows = @()
        $PR = Get-PreviousRow "ARP" "Gateway MAC"
        Assert-Eq "Get-PreviousRow returns the right row"      $PR.Element "Gateway MAC"
        Assert-Eq "Get-PreviousRow value parses as gateway MAC" (ConvertFrom-GatewayMac ([string]$PR.Valeur)).Mac "00-00-5E-00-53-01"
        Assert-Eq "Get-PreviousRow(unknown row) = null"        ($null -eq (Get-PreviousRow "ARP" "Nope")) $true
    }
    finally {
        $script:PreviousJson = $SavedPrev; $script:JsonPath = $SavedJsonPath; $script:PrevRowsLoaded = $SavedLoaded; $script:PrevRows = $SavedRows
        Remove-Item -Path $PrevDir -Recurse -Force -ErrorAction SilentlyContinue
    }

    # [NEW 42] Trusted-roots allowlist file
    $AlDir = Join-Path ([IO.Path]::GetTempPath()) ("cn_allow_" + [guid]::NewGuid().ToString("N"))
    try {
        New-Item -ItemType Directory -Path $AlDir -Force | Out-Null
        @("# my roots", ("AB:CD:EF:01:23:45:" + ("AA" * 14) + " # colon notation, comment"), (("bb" * 20) + "  my code signing"), "not a thumbprint", "") |
            Set-Content -Path (Join-Path $AlDir "Check-Network.trusted-roots.txt") -Encoding UTF8
        $AL = Get-TrustedRootAllowlist -Dir $AlDir
        Assert-Eq "Allowlist: entries read (2 of 3 lines valid)" $AL.Count 2
        Assert-Eq "Allowlist: colon notation normalised"        $AL.Contains("ABCDEF012345" + ("AA" * 14)) $true
        Assert-Eq "Allowlist: missing file = empty"             (Get-TrustedRootAllowlist -Dir (Join-Path $AlDir "nope")).Count 0
    }
    finally { Remove-Item -Path $AlDir -Recurse -Force -ErrorAction SilentlyContinue }

    # [NEW 47] Batch D2 helpers
    $W = "C:\Windows"
    Assert-Eq "Trust: svchost from System32, Microsoft-signed"  (Get-ProcessTrust "svchost.exe" "C:\Windows\System32\svchost.exe" "Valid" "Microsoft Windows" $W).Level "Windows"
    Assert-Eq "Trust: svchost from a temp folder = spoofed"      (Get-ProcessTrust "svchost.exe" "C:\Users\x\AppData\Local\Temp\svchost.exe" "NotSigned" "" $W).Level "Spoofed"
    Assert-Eq "Trust: third-party valid signature"               (Get-ProcessTrust "Spotify.exe" "C:\Users\x\AppData\Roaming\Spotify\Spotify.exe" "Valid" "Spotify AB" $W).Level "Signed"
    Assert-Eq "Trust: unsigned in a user-writable folder"        (Get-ProcessTrust "evil.exe" "C:\Users\x\Downloads\evil.exe" "NotSigned" "" $W).Level "UnsignedRisky"
    Assert-Eq "Trust: unsigned in Program Files"                 (Get-ProcessTrust "tool.exe" "C:\Program Files\Tool\tool.exe" "NotSigned" "" $W).Level "UnsignedProgramFiles"
    Assert-Eq "Trust: unsigned elsewhere"                        (Get-ProcessTrust "a.exe" "D:\Tools\a.exe" "NotSigned" "" $W).Level "Unsigned"
    Assert-Eq "Trust: tampered file"                             (Get-ProcessTrust "x.exe" "C:\Windows\System32\x.exe" "HashMismatch" "Microsoft Windows" $W).Level "Tampered"
    Assert-Eq "Trust: self-signed / untrusted chain"             (Get-ProcessTrust "me.exe" "C:\Tools\me.exe" "UnknownError" "Me" $W).Level "SignedUntrusted"
    Assert-Eq "Trust: System pseudo-process"                     (Get-ProcessTrust "System" "" "" "" $W).Level "Windows"
    Assert-Eq "Trust: no path"                                   (Get-ProcessTrust "foo.exe" "" "" "" $W).Level "NoPath"
    Assert-Eq "Trust: protected lsass with hidden path"          (Get-ProcessTrust "lsass.exe" "" "" "" $W).Level "Windows"
    $NA1 = ConvertFrom-NextDnsAnswer '{"status":"ok","protocol":"DOH","profile":"fp123456","client":"1.2.3.4","server":"pop-test-1"}' "application/json"
    Assert-Eq "NextDNS answer: JSON parsed"                      ($NA1.Ok -and $NA1.Status -eq "ok" -and $NA1.Protocol -eq "DOH" -and $NA1.Server -eq "pop-test-1") $true
    Assert-Eq "NextDNS answer: server shown, profile masked"     ((Get-NextDnsVerdict $NA1).Text -match "server pop-test-1" -and (Get-NextDnsVerdict $NA1).Text -notmatch "fp123456") $true
    Assert-Eq "NextDNS answer: JSON inside markup"               (ConvertFrom-NextDnsAnswer '<body>{"status":"unconfigured","resolver":"9.9.9.9"}</body>' "text/xml").Status "unconfigured"
    $NA2 = ConvertFrom-NextDnsAnswer '<html><body>Hello <b>NextDNS</b></body></html>' "text/html"
    Assert-Eq "NextDNS answer: HTML page is reported, not parsed" (-not $NA2.Ok -and $NA2.Error -match "not JSON" -and $NA2.Error -match "text/html") $true
    Assert-Eq "Status: unsigned risky listener"                  (Get-TrustStatut "UnsignedRisky" "Listener") "ERROR"
    Assert-Eq "Status: unsigned risky outbound"                  (Get-TrustStatut "UnsignedRisky" "Outbound") "WARNING"
    Assert-Eq "Status: signed third party"                       (Get-TrustStatut "Signed" "Listener") "INFO"
    Assert-Eq "Status: spoofed"                                  (Get-TrustStatut "Spoofed" "Outbound") "ERROR"
    Assert-Eq "NextDNS proof: ok over DoH"                       (Get-NextDnsVerdict ([PSCustomObject]@{ Ok = $true; Status = "ok"; Protocol = "DOH"; Profile = "abc123"; Resolver = "" })).Statut "OK"
    Assert-Eq "NextDNS proof: profile id masked"                 ((Get-NextDnsVerdict ([PSCustomObject]@{ Ok = $true; Status = "ok"; Protocol = "DOH"; Profile = "abc123"; Resolver = "" })).Text -notmatch "abc123") $true
    Assert-Eq "NextDNS proof: unencrypted UDP"                   (Get-NextDnsVerdict ([PSCustomObject]@{ Ok = $true; Status = "ok"; Protocol = "UDP"; Profile = "abc123"; Resolver = "" })).Statut "WARNING"
    Assert-Eq "NextDNS proof: unconfigured"                      (Get-NextDnsVerdict ([PSCustomObject]@{ Ok = $true; Status = "unconfigured"; Protocol = ""; Profile = ""; Resolver = "9.9.9.9" })).Statut "ERROR"
    Assert-Eq "NextDNS id mask: only 2 characters shown"         (Hide-NextDnsId "fp123456") "fp…"
    Assert-Eq "NextDNS id mask: empty stays empty"               (Hide-NextDnsId "") ""
    Assert-Eq "NextDNS id mask: very short id"                   (Hide-NextDnsId "ab") "…"
    Assert-Eq "DoH template: host only (no profile id / token)"  (Format-DohTemplate "https://dns.nextdns.io/abc123 https://doh.example/dns-query?token=s3cret") "dns.nextdns.io, doh.example"
    Assert-Eq "DoH template: not a URL"                          (Format-DohTemplate "not a url") "(custom template)"
    Assert-Eq "NextDNS proof: unreachable"                       (Get-NextDnsVerdict ([PSCustomObject]@{ Ok = $false })).Statut "UNKNOWN"
    Assert-Eq "Known DoH IP (1.1.1.1)"                           (Test-KnownDohIp "1.1.1.1") $true
    Assert-Eq "Known DoH IP (IPv4-mapped 8.8.8.8)"               (Test-KnownDohIp "::ffff:8.8.8.8") $true
    Assert-Eq "Known DoH IP (random)"                            (Test-KnownDohIp "93.184.216.34") $false
    Assert-Eq "DNS address expected: private"                    (Test-DnsAddressExpected "192.168.1.1" @()) $true
    Assert-Eq "DNS address expected: NextDNS"                    (Test-DnsAddressExpected "45.90.28.5" @()) $true
    Assert-Eq "DNS address expected: configured server"          (Test-DnsAddressExpected "9.9.9.9" @("9.9.9.9")) $true
    Assert-Eq "DNS address NOT expected: foreign resolver"       (Test-DnsAddressExpected "8.8.8.8" @("192.168.1.1")) $false
    Assert-Eq "EUI-64 -> MAC"                                    (ConvertFrom-Eui64Mac "2001:db8:1234:5600:200:5eff:fe00:5301") "00-00-5E-00-53-01"
    Assert-Eq "EUI-64: not an EUI-64 address"                    ($null -eq (ConvertFrom-Eui64Mac "2001:db8::1")) $true
    $LocalV6T = @("2001:db8:1234:5600:ec65:2e85:c903:528")
    Assert-Eq "IPv6 DNS: router (EUI-64 = gateway MAC)"          (Get-Ipv6DnsClass "2001:db8:1234:5600:200:5eff:fe00:5301" $LocalV6T "00-00-5E-00-53-01") "Router"
    Assert-Eq "IPv6 DNS: other device of the same /64"           (Get-Ipv6DnsClass "2001:db8:1234:5600:1111:2222:3333:4444" $LocalV6T "00-00-5E-00-53-01") "OnLink"
    Assert-Eq "IPv6 DNS: link-local"                             (Get-Ipv6DnsClass "fe80::200:5eff:fe00:5301" $LocalV6T "") "LinkLocal"
    Assert-Eq "IPv6 DNS: ULA"                                    (Get-Ipv6DnsClass "fd00::1" $LocalV6T "") "Ula"
    Assert-Eq "IPv6 DNS: NextDNS"                                (Get-Ipv6DnsClass "2a07:a8c0::1234" $LocalV6T "") "NextDns"
    Assert-Eq "IPv6 DNS: external public resolver"               (Get-Ipv6DnsClass "2606:4700:4700::1111" $LocalV6T "") "External"
    Assert-Eq "IPv6 DNS: same site, other /64 = external"      (Get-Ipv6DnsClass "2001:db8:ffff:0::53" $LocalV6T "") "External"
    $KnownV6T = @("2606:4700:4700::1111")
    Assert-Eq "IPv6 row: unlisted global address is NOT trusted" (Get-Ipv6DnsRowStatus -Dns @("2001:db8:aaaa::53") -LocalAddrs $LocalV6T -Known $KnownV6T) "WARNING"
    Assert-Eq "IPv6 row: a rented server is just external"       (Get-Ipv6DnsRowStatus -Dns @("2001:db8:bbbb::53") -LocalAddrs $LocalV6T -Known $KnownV6T) "WARNING"
    Assert-Eq "IPv6 row: any provider prefix is just external"     (Get-Ipv6DnsRowStatus -Dns @("2001:db8:ffff::53") -LocalAddrs $LocalV6T -Known $KnownV6T) "WARNING"
    Assert-Eq "IPv6 row: link-local is expected"                    (Get-Ipv6DnsRowStatus -Dns @("fe80::1") -LocalAddrs $LocalV6T -Known $KnownV6T) "OK"
    Assert-Eq "IPv6 row: unique-local is expected"                  (Get-Ipv6DnsRowStatus -Dns @("fd00::53") -LocalAddrs $LocalV6T -Known $KnownV6T) "OK"
    Assert-Eq "IPv6 row: same /64 is expected"                      (Get-Ipv6DnsRowStatus -Dns @("2001:db8:1234:5600:1111:2222:3333:4444") -LocalAddrs $LocalV6T -Known $KnownV6T) "OK"
    Assert-Eq "IPv6 row: gateway address is expected"               (Get-Ipv6DnsRowStatus -Dns @("2001:db8:ffff::1") -LocalAddrs $LocalV6T -Gateway "2001:db8:ffff::1" -Known $KnownV6T) "OK"
    Assert-Eq "IPv6 row: router by EUI-64 is expected"              (Get-Ipv6DnsRowStatus -Dns @("2001:db8:1234:5600:200:5eff:fe00:5301") -LocalAddrs @("2001:db8:ffff::9") -GwMac "00-00-5E-00-53-01" -Known $KnownV6T) "OK"
    Assert-Eq "IPv6 row: NextDNS is expected"                       (Get-Ipv6DnsRowStatus -Dns @("2a07:a8c0::1234") -LocalAddrs $LocalV6T -Known $KnownV6T) "OK"
    Assert-Eq "IPv6 row: known public resolver"                     (Get-Ipv6DnsRowStatus -Dns @("2606:4700:4700::1111") -LocalAddrs $LocalV6T -Known $KnownV6T) "OK"
    Assert-Eq "IPv6 row: known resolver, expanded notation"         (Get-Ipv6DnsRowStatus -Dns @("2606:4700:4700:0:0:0:0:1111") -LocalAddrs $LocalV6T -Known $KnownV6T) "OK"
    Assert-Eq "IPv6 row: one bad server among good ones"            (Get-Ipv6DnsRowStatus -Dns @("fe80::1", "2001:db8:bbbb::53") -LocalAddrs $LocalV6T -Known $KnownV6T) "WARNING"
    Assert-Eq "IPv6 row: invalid input is not trusted"              (Get-Ipv6DnsRowStatus -Dns @("not-an-ip") -LocalAddrs $LocalV6T -Known $KnownV6T) "WARNING"
    Assert-Eq "IPv6 row: IPv4-mapped input is not trusted"          (Get-Ipv6DnsRowStatus -Dns @("::ffff:192.168.1.1") -LocalAddrs $LocalV6T -Known $KnownV6T) "WARNING"
    $BDir = Join-Path ([IO.Path]::GetTempPath()) ("cn_browser_" + [guid]::NewGuid().ToString("N"))
    try {
        $LA = Join-Path $BDir "Local"; $AP = Join-Path $BDir "Roaming"
        New-Item -ItemType Directory -Path (Join-Path $LA "BraveSoftware\Brave-Browser\User Data") -Force | Out-Null
        New-Item -ItemType Directory -Path (Join-Path $LA "Google\Chrome\User Data") -Force | Out-Null
        New-Item -ItemType Directory -Path (Join-Path $AP "Mozilla\Firefox\Profiles\abc.default") -Force | Out-Null
        '{"dns_over_https":{"mode":"secure","templates":"https://cloudflare-dns.com/dns-query"}}' | Set-Content (Join-Path $LA "BraveSoftware\Brave-Browser\User Data\Local State") -Encoding UTF8
        '{"dns_over_https":{"mode":"automatic","templates":""}}' | Set-Content (Join-Path $LA "Google\Chrome\User Data\Local State") -Encoding UTF8
        @('user_pref("network.trr.mode", 3);', 'user_pref("network.trr.uri", "https://dns.nextdns.io/abc123");') | Set-Content (Join-Path $AP "Mozilla\Firefox\Profiles\abc.default\prefs.js") -Encoding UTF8
        $BC = @(Get-BrowserDohConfig -LocalAppData $LA -AppData $AP -SkipPolicy)
        Assert-Eq "Browser DoH config: 3 browsers read"          $BC.Count 3
        Assert-Eq "Browser DoH: Brave secure DNS elsewhere = bypass"   (Get-DohBypassVerdict ($BC | Where-Object { $_.Browser -eq "Brave" })) "Bypass"
        Assert-Eq "Browser DoH: Chrome automatic = ok"           (Get-DohBypassVerdict ($BC | Where-Object { $_.Browser -eq "Chrome" })) "Ok"
        Assert-Eq "Browser DoH: Firefox on NextDNS = ok"         (Get-DohBypassVerdict ($BC | Where-Object { $_.Browser -eq "Firefox" })) "Ok"
        Assert-Eq "Browser DoH: secure without provider = check" (Get-DohBypassVerdict ([PSCustomObject]@{ Mode = "secure"; Templates = "" })) "Check"
    }
    finally { Remove-Item -Path $BDir -Recurse -Force -ErrorAction SilentlyContinue }

    # [NEW 50] Batch F helpers
    Assert-Eq "Trust: protected Defender engine, hidden path"     (Get-ProcessTrust "MsMpEng.exe" "" "" "" $W).Level "Windows"
    Assert-Eq "Trust: Defender engine from its real folder"       (Get-ProcessTrust "MsMpEng.exe" "C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.1\MsMpEng.exe" "Valid" "Microsoft Corporation" $W).Level "Windows"
    Assert-Eq "Trust: Defender name from a user folder = spoofed" (Get-ProcessTrust "MsMpEng.exe" "C:\Users\x\AppData\Local\Temp\MsMpEng.exe" "NotSigned" "" $W).Level "Spoofed"
    Assert-Eq "Risk: backdoor port, unsigned executable"          (Get-ConnectionRisk 4444 "UnsignedRisky").Statut "ERROR"
    Assert-Eq "Risk: backdoor port, signed program (game / IRC)"  ($null -eq (Get-ConnectionRisk 9999 "Signed")) $true
    Assert-Eq "Risk: backdoor port, Windows process"              ($null -eq (Get-ConnectionRisk 6667 "Windows")) $true
    Assert-Eq "Risk: SSH from a signed client = info"             (Get-ConnectionRisk 22 "Signed").Statut "INFO"
    Assert-Eq "Risk: RDP from an unsigned user-folder process"    (Get-ConnectionRisk 3389 "UnsignedRisky").Statut "WARNING"
    Assert-Eq "Risk: ordinary web port"                           ($null -eq (Get-ConnectionRisk 443 "UnsignedRisky")) $true
    $ExpectedEnc = if ($PSVersionTable.PSEdition -eq "Core") { "utf8BOM" } else { "UTF8" }
    Assert-Eq "Export encoding keeps the BOM on every edition"    $FileEnc $ExpectedEnc
    Assert-Eq "Test-RiskPort: listed / not listed"                ((Test-RiskPort 4444) -and (Test-RiskPort 22) -and -not (Test-RiskPort 443)) $true
    Assert-Eq "Comparison mode: speed = status only"              (Get-ComparisonMode "Speed" "Download (Cloudflare)") "Status"
    Assert-Eq "Comparison mode: DNS server = value"               (Get-ComparisonMode "DNS" "Ethernet - DNS IPv4") "Value"
    Assert-Eq "Comparison mode: domain resolution = status only"  (Get-ComparisonMode "DNS" "google.com resolution") "Status"
    Assert-Eq "Comparison mode: outbound list = ignored"          (Get-ComparisonMode "Outbound" "brave") "Ignore"
    Assert-Eq "Comparison mode: IPv6 address = status only"       (Get-ComparisonMode "IP" "Ethernet - IPv6") "Status"
    Assert-Eq "Comparison key: address replaced"                  (Get-ComparisonKey "Internet" "DNS 192.168.1.1 (UDP)") "Internet|DNS <ip> (<proto>)"
    Assert-Eq "Comparison key: transport label replaced"          (Get-ComparisonKey "NextDNS" "Latency 45.90.28.1 (DoH/443)") "NextDNS|Latency <ip> (<proto>)"
    Assert-Eq "Comparison value: note after the dash is ignored"  (Format-ComparisonValue "SHA-256 AB12 — unchanged since the previous report") "SHA-256 AB12"
    $Rw = { param($c, $e, $v, $s) [PSCustomObject]@{ Categorie = $c; Element = $e; Valeur = $v; Statut = $s } }
    $PrevRows = @(
        (& $Rw "IP" "Ethernet - IPv4" "192.168.1.12 / 24" "OK"), (& $Rw "DNS" "Ethernet - DNS IPv4" "192.168.1.1" "OK"),
        (& $Rw "Speed" "Download (Cloudflare)" "900 Mbps (2 × 30 MB)" "OK"), (& $Rw "Hosts File" "Integrity" "SHA-256 AAAA — baseline recorded" "INFO"),
        (& $Rw "Firewall" "Domain profile" "Active" "OK"), (& $Rw "Outbound" "brave" "1.2.3.4:443" "INFO"),
        (& $Rw "Proxy" "WinINET proxy" "Disabled" "OK"), (& $Rw "ARP" "Gateway MAC" "x" "INFO"),
        (& $Rw "Internet" "DNS 192.168.1.1 (UDP)" "Responds — 10 ms" "OK"), (& $Rw "NextDNS" "Latency 45.90.28.1 (TCP/53)" "9 ms" "OK")
    )
    $CurRows = @(
        (& $Rw "IP" "Ethernet - IPv4" "192.168.1.12 / 24" "OK"), (& $Rw "DNS" "Ethernet - DNS IPv4" "8.8.8.8" "OK"),
        (& $Rw "Speed" "Download (Cloudflare)" "400 Mbps (2 × 30 MB)" "OK"), (& $Rw "Hosts File" "Integrity" "SHA-256 BBBB — CHANGED since the previous report" "INFO"),
        (& $Rw "Firewall" "Domain profile" "Active" "OK"), (& $Rw "Outbound" "chrome" "5.6.7.8:443" "INFO"),
        (& $Rw "ARP" "Gateway MAC" "x" "WARNING"), (& $Rw "Smart" "New check" "v" "OK"),
        (& $Rw "Internet" "DNS 10.0.0.1 (TCP/53)" "9 ms" "OK"), (& $Rw "NextDNS" "Latency 45.90.30.1 (DoH/443)" "11 ms" "OK")
    )
    $CR = Compare-Reports -Previous $PrevRows -Current $CurRows
    Assert-Eq "Compare: value changes (DNS server + hosts hash)"  @($CR.ValueChanges).Count 2
    Assert-Eq "Compare: status changes"                           @($CR.StatusChanges).Count 1
    Assert-Eq "Compare: removed check (proxy)"                    (@($CR.Removed).Count -eq 1 -and $CR.Removed[0].Name -eq "Proxy > WinINET proxy") $true
    Assert-Eq "Compare: new check"                                @($CR.New).Count 1
    Assert-Eq "Compare: volatile / renamed-by-address rows are stable" (@($CR.New | Where-Object { $_.Name -match "Internet|NextDNS|Speed|Outbound" }).Count) 0
    $PRDir = Join-Path ([IO.Path]::GetTempPath()) ("cn_prevfile_" + [guid]::NewGuid().ToString("N"))
    try {
        New-Item -ItemType Directory -Path $PRDir -Force | Out-Null
        $big = "x" * 20000
        Set-Content (Join-Path $PRDir "Network_Report_2026-01-01_01-00.json") $big
        Set-Content (Join-Path $PRDir "Network_Report_2026-01-01_02-00.json") "x"      # partial run, tiny
        (Get-Item (Join-Path $PRDir "Network_Report_2026-01-01_01-00.json")).LastWriteTime = (Get-Date).AddHours(-2)
        (Get-Item (Join-Path $PRDir "Network_Report_2026-01-01_02-00.json")).LastWriteTime = (Get-Date).AddHours(-1)
        Assert-Eq "Previous report: a tiny partial run is skipped"  (Get-PreviousReportFile -Dir $PRDir).Name "Network_Report_2026-01-01_01-00.json"
        Assert-Eq "Previous report: empty folder"                   ($null -eq (Get-PreviousReportFile -Dir (Join-Path $PRDir "nope"))) $true
    }
    finally { Remove-Item -Path $PRDir -Recurse -Force -ErrorAction SilentlyContinue }


    # ---- v5.10.0 [FIX 58] Format-DohTemplate (System.Uri) ----
    Assert-Eq "DoH template: user info is never shown"          (Format-DohTemplate "https://user:S3cret@doh.example/dns-query") "doh.example"
    Assert-Eq "DoH template: port, path and query dropped"      (Format-DohTemplate "https://doh.example:8443/dns-query?token=abc") "doh.example"
    Assert-Eq "DoH template: RFC 6570 variable"                 (Format-DohTemplate "https://doh.example/dns-query{?dns}") "doh.example"
    Assert-Eq "DoH template: IPv6 literal"                      (Format-DohTemplate "https://[2001:db8::1]/dns-query") "[2001:db8::1]"
    Assert-Eq "DoH template: IPv6 literal, expanded notation"   (Format-DohTemplate "https://[2001:0db8:0000:0000:0000:0000:0000:0001]:8443/x") "[2001:db8::1]"
    Assert-Eq "DoH template: host case and trailing dot"        (Format-DohTemplate "HTTPS://DOH.Example./x") "doh.example"
    Assert-Eq "DoH template: scheme-relative is rejected"       (Format-DohTemplate "//dns.example/x") "(custom template)"
    Assert-Eq "DoH template: no scheme is rejected"             (Format-DohTemplate "dns.example/dns-query") "(custom template)"
    Assert-Eq "DoH template: other scheme is rejected"          (Format-DohTemplate "ftp://files.example/x") "(custom template)"
    Assert-Eq "DoH template: empty"                             (Format-DohTemplate "") "(custom template)"
    Assert-Eq "DoH template: several, deduplicated"             (Format-DohTemplate "https://a.example/x https://b.example/y https://A.example/z") "a.example, b.example"
    Assert-Eq "DoH template: profile id in the host name"       (Format-DohTemplate "https://abc123.dns.nextdns.io/dns-query") "….dns.nextdns.io"
    Assert-Eq "DoH template: plain NextDNS host kept"           (Format-DohTemplate "https://dns.nextdns.io/abc123") "dns.nextdns.io"

    # ---- [FIX 59] external text never copied as is ----
    $NA3 = ConvertFrom-NextDnsAnswer '<html>{"profile":"zz9999","note":"secret" <b>token=abc</b></html>' "text/html; charset=utf-8"
    Assert-Eq "NextDNS error: no excerpt of the answer"         (($NA3.Error -notmatch "zz9999|secret|token|abc") -and ($NA3.Error -match "not JSON") -and ($NA3.Error -match "Content-Type: text/html, markup, \d+ characters")) $true
    $NA4 = ConvertFrom-NextDnsAnswer "plain secret text" "text/plain"
    Assert-Eq "NextDNS error: plain text is not echoed"         (($NA4.Error -notmatch "secret") -and ($NA4.Error -match "text, 17 characters")) $true
    $NA5 = ConvertFrom-NextDnsAnswer "" "weird type!!<script>"
    Assert-Eq "NextDNS error: hostile Content-Type is replaced" ($NA5.Error -match "Content-Type: unknown, empty, 0 characters") $true
    $NA6 = ConvertFrom-NextDnsAnswer '{"status":"ok","protocol":"DOH","server":"\u001b[31mevil","resolver":"9.9.9.9","profile":"fp123456","x y":1}' "application/json"
    Assert-Eq "NextDNS answer: unsafe server name is dropped"   $NA6.Server ""
    Assert-Eq "NextDNS answer: safe fields are kept"            ("$($NA6.Status)|$($NA6.Protocol)|$($NA6.Resolver)") "ok|DOH|9.9.9.9"
    Assert-Eq "NextDNS answer: unsafe field names are dropped"  $NA6.Keys "status,protocol,server,resolver,profile"
    Assert-Eq "Limit-ReportText: control characters"            (Limit-ReportText ("x" + [char]10 + "y" + [char]27)) "x y"
    Assert-Eq "Limit-ReportText: truncation"                    (Limit-ReportText ("a" * 30) 10) ("a" * 10 + "…")

    # ---- [FIX 60] IPv6 prefix lengths ----
    Assert-Eq "IPv6 prefix: bare address keeps /64"             (Get-Ipv6DnsClass -Dns "2001:db8:1234:5600::53" -LocalAddrs @("2001:db8:1234:5600::9")) "OnLink"
    Assert-Eq "IPv6 prefix: bare address, other /64"            (Get-Ipv6DnsClass -Dns "2001:db8:1234:5601::53" -LocalAddrs @("2001:db8:1234:5600::9")) "External"
    Assert-Eq "IPv6 prefix /56: inside"                         (Get-Ipv6DnsClass -Dns "2001:db8:1234:56ff::53" -LocalAddrs @("2001:db8:1234:5600::9/56")) "OnLink"
    Assert-Eq "IPv6 prefix /56: outside"                        (Get-Ipv6DnsClass -Dns "2001:db8:1234:5700::53" -LocalAddrs @("2001:db8:1234:5600::9/56")) "External"
    Assert-Eq "IPv6 prefix /60: inside (bit boundary)"          (Get-Ipv6DnsClass -Dns "2001:db8:1234:560f::53" -LocalAddrs @("2001:db8:1234:5600::9/60")) "OnLink"
    Assert-Eq "IPv6 prefix /60: outside (bit boundary)"         (Get-Ipv6DnsClass -Dns "2001:db8:1234:5610::53" -LocalAddrs @("2001:db8:1234:5600::9/60")) "External"
    Assert-Eq "IPv6 prefix /48: inside"                         (Get-Ipv6DnsClass -Dns "2001:db8:1234:ffff::53" -LocalAddrs @("2001:db8:1234:5600::9/48")) "OnLink"
    Assert-Eq "IPv6 prefix /48: outside"                        (Get-Ipv6DnsClass -Dns "2001:db8:1235::53" -LocalAddrs @("2001:db8:1234:5600::9/48")) "External"
    Assert-Eq "IPv6 prefix /63: neighbour /64 is inside"        (Get-Ipv6DnsClass -Dns "2001:db8:1234:5601::53" -LocalAddrs @("2001:db8:1234:5600::9/63")) "OnLink"
    Assert-Eq "IPv6 prefix /65: other half of the /64"          (Get-Ipv6DnsClass -Dns "2001:db8:1234:5600:7fff::53" -LocalAddrs @("2001:db8:1234:5600:8000::1/65")) "External"
    Assert-Eq "IPv6 prefix /65: same half"                      (Get-Ipv6DnsClass -Dns "2001:db8:1234:5600:8001::53" -LocalAddrs @("2001:db8:1234:5600:8000::1/65")) "OnLink"
    Assert-Eq "IPv6 prefix /128: the address itself"            (Get-Ipv6DnsClass -Dns "2001:db8:1234:5600::9" -LocalAddrs @("2001:db8:1234:5600::9/128")) "OnLink"
    Assert-Eq "IPv6 prefix /128: any other address"             (Get-Ipv6DnsClass -Dns "2001:db8:1234:5600::53" -LocalAddrs @("2001:db8:1234:5600::9/128")) "External"
    Assert-Eq "IPv6 prefix: /0 is invalid, never matches all"   (Get-Ipv6DnsClass -Dns "2001:db8:ffff::53" -LocalAddrs @("2001:db8:1234:5600::9/0")) "External"
    Assert-Eq "IPv6 prefix: /129 is invalid, /64 used"          (Get-Ipv6DnsClass -Dns "2001:db8:1234:5600::53" -LocalAddrs @("2001:db8:1234:5600::9/129")) "OnLink"
    Assert-Eq "IPv6 prefix: text length is invalid, /64 used"   (Get-Ipv6DnsClass -Dns "2001:db8:1234:5600::53" -LocalAddrs @("2001:db8:1234:5600::9/abc")) "OnLink"
    Assert-Eq "IPv6 prefix: second entry matches"               (Get-Ipv6DnsClass -Dns "2001:db8:2::53" -LocalAddrs @("2001:db8:1::9/64", "2001:db8:2::9/64")) "OnLink"
    Assert-Eq "Test-Ipv6SamePrefix: 128 bits equal"             (Test-Ipv6SamePrefix ([System.Net.IPAddress]::Parse("2001:db8::1").GetAddressBytes()) ([System.Net.IPAddress]::Parse("2001:db8::1").GetAddressBytes()) 128) $true
    Assert-Eq "Test-Ipv6SamePrefix: last bit differs"           (Test-Ipv6SamePrefix ([System.Net.IPAddress]::Parse("2001:db8::1").GetAddressBytes()) ([System.Net.IPAddress]::Parse("2001:db8::0").GetAddressBytes()) 128) $false
    Assert-Eq "Test-Ipv6SamePrefix: 127 bits ignore the last"   (Test-Ipv6SamePrefix ([System.Net.IPAddress]::Parse("2001:db8::1").GetAddressBytes()) ([System.Net.IPAddress]::Parse("2001:db8::0").GetAddressBytes()) 127) $true
    Assert-Eq "Test-Ipv6SamePrefix: invalid length"             (Test-Ipv6SamePrefix ([System.Net.IPAddress]::Parse("2001:db8::1").GetAddressBytes()) ([System.Net.IPAddress]::Parse("2001:db8::1").GetAddressBytes()) 0) $false
    Assert-Eq "Test-Ipv6SamePrefix: IPv4 bytes are refused"     (Test-Ipv6SamePrefix ([System.Net.IPAddress]::Parse("1.2.3.4").GetAddressBytes()) ([System.Net.IPAddress]::Parse("1.2.3.4").GetAddressBytes()) 24) $false

    $OA64  = [PSCustomObject]@{ IPAddress = "2001:db8:1234:5600:aaaa::1"; PrefixLength = 64 }
    $OA128 = [PSCustomObject]@{ IPAddress = "2001:db8:1234:5600:bbbb::2"; PrefixLength = 128 }
    $OALL  = [PSCustomObject]@{ IPAddress = "fe80::1%12"; PrefixLength = 64 }
    $ORt56 = [PSCustomObject]@{ DestinationPrefix = "2001:db8:1234:5600::/56"; NextHop = "::" }
    Assert-Eq "On-link prefixes: usable address length"         ((ConvertTo-OnLinkPrefixList -Addresses @($OA64) -Routes @()) -join ",") "2001:db8:1234:5600:aaaa::1/64"
    Assert-Eq "On-link prefixes: /128 without route = /64"      ((ConvertTo-OnLinkPrefixList -Addresses @($OA128) -Routes @()) -join ",") "2001:db8:1234:5600:bbbb::2/64"
    Assert-Eq "On-link prefixes: /128 covered by a route"       ((ConvertTo-OnLinkPrefixList -Addresses @($OA128) -Routes @($ORt56)) -join ",") "2001:db8:1234:5600::/56"
    Assert-Eq "On-link prefixes: link-local address ignored"    (@(ConvertTo-OnLinkPrefixList -Addresses @($OALL) -Routes @()).Count) 0
    $ONo = @([PSCustomObject]@{ DestinationPrefix = "::/0"; NextHop = "fe80::1" }, [PSCustomObject]@{ DestinationPrefix = "ff00::/8"; NextHop = "::" },
             [PSCustomObject]@{ DestinationPrefix = "fe80::/64"; NextHop = "::" }, [PSCustomObject]@{ DestinationPrefix = "2001:db8:1::5/128"; NextHop = "::" },
             [PSCustomObject]@{ DestinationPrefix = "2001:db8:ffff::/48"; NextHop = "fe80::1" }, [PSCustomObject]@{ DestinationPrefix = "junk"; NextHop = "::" })
    Assert-Eq "On-link prefixes: default / multicast / link-local / host / via-gateway / junk routes ignored" (@(ConvertTo-OnLinkPrefixList -Addresses @() -Routes $ONo).Count) 0
    Assert-Eq "On-link prefixes: unusable address ignored"      (@(ConvertTo-OnLinkPrefixList -Addresses @([PSCustomObject]@{ IPAddress = "junk"; PrefixLength = 64 }) -Routes @()).Count) 0
    Assert-Eq "On-link prefixes: duplicates removed"            (@(ConvertTo-OnLinkPrefixList -Addresses @($OA64, $OA64) -Routes @()).Count) 1

    # IPv6 / gateway reads happen once, whatever the number of callers (the platform cmdlets are replaced by counters)
    $script:V6Cache = $null; $script:GwMacCache = @{}; $script:MockCalls = 0
    function Get-NetIPAddress { param($AddressFamily, $ErrorAction) $script:MockCalls++; @([PSCustomObject]@{ IPAddress = "2001:db8:1::1"; PrefixLength = 64; InterfaceIndex = 5 }, [PSCustomObject]@{ IPAddress = "2001:db8:2::1"; PrefixLength = 64; InterfaceIndex = 7 }) }
    function Get-NetRoute     { param($AddressFamily, $ErrorAction) $script:MockCalls++; @([PSCustomObject]@{ DestinationPrefix = "2001:db8:3::/64"; NextHop = "::"; InterfaceIndex = 5 }) }
    $PfxA = (Get-Ipv6LocalPrefixes -InterfaceIndex 5) -join ","; $PfxB = (Get-Ipv6LocalPrefixes -InterfaceIndex 7) -join ","; $PfxC = (Get-Ipv6LocalPrefixes) -join ","
    Assert-Eq "IPv6 prefixes: interface 5"                      $PfxA "2001:db8:1::1/64,2001:db8:3::/64"
    Assert-Eq "IPv6 prefixes: interface 7"                      $PfxB "2001:db8:2::1/64"
    Assert-Eq "IPv6 prefixes: all interfaces"                   $PfxC "2001:db8:1::1/64,2001:db8:2::1/64,2001:db8:3::/64"
    Assert-Eq "IPv6 prefixes: addresses and routes read once"   $script:MockCalls 2
    $script:MockCalls = 0
    function Get-NetNeighbor { param($IPAddress, $AddressFamily, $ErrorAction) $script:MockCalls++; if ($IPAddress -eq "192.168.0.1") { [PSCustomObject]@{ LinkLayerAddress = "aa-bb-cc-dd-ee-ff" } } else { throw "no entry" } }
    $GmA = Get-GatewayMac "192.168.0.1"; $GmB = Get-GatewayMac "192.168.0.1"
    Assert-Eq "Gateway MAC: upper case"                         $GmA "AA-BB-CC-DD-EE-FF"
    Assert-Eq "Gateway MAC: looked up once when found"          ($GmB -eq $GmA -and $script:MockCalls -eq 1) $true
    $null = Get-GatewayMac "192.168.0.254"; $null = Get-GatewayMac "192.168.0.254"
    Assert-Eq "Gateway MAC: a miss is not cached (may appear after a ping)" $script:MockCalls 3
    Assert-Eq "Gateway MAC: no address"                         (Get-GatewayMac "") ""
    $script:V6Cache = $null; $script:GwMacCache = @{}

    # ---- [NEW 53] machine tag, reports of other PCs ----
    $TagA = "aaaaaaaaaaaaaaaa"; $TagB = "bbbbbbbbbbbbbbbb"; $TagC = "cccccccccccccccc"
    Assert-Eq "Machine tag: fixed GUID"                         (Get-MachineTag -Guid "0B4D7A9E-1C3F-4E2A-9D6B-5F8A7C1E2D30") "73e5ae3fe3c6ac95"
    Assert-Eq "Machine tag: GUID case does not matter"          (Get-MachineTag -Guid "0b4d7a9e-1c3f-4e2a-9d6b-5f8a7c1e2d30") "73e5ae3fe3c6ac95"
    Assert-Eq "Machine tag: another GUID gives another tag"     ((Get-MachineTag -Guid "ffffffff-1c3f-4e2a-9d6b-5f8a7c1e2d30") -ne "73e5ae3fe3c6ac95") $true
    Assert-Eq "Machine tag: 16 hex characters"                  ((Get-MachineTag -Guid "ffffffff-1c3f-4e2a-9d6b-5f8a7c1e2d30") -match '^[0-9a-f]{16}$') $true
    Assert-Eq "Machine tag: empty GUID = no tag"                (Get-MachineTag -Guid "") ""
    Assert-Eq "Machine tag: the row is never compared"          ((Get-ComparisonMode "System" "Machine ID") + "/" + (Get-ComparisonMode "System" "Windows Version")) "Ignore/Value"
    $MDir = Join-Path ([IO.Path]::GetTempPath()) ("cn_machine_" + [guid]::NewGuid().ToString("N"))
    try {
        New-Item -ItemType Directory -Path $MDir -Force | Out-Null
        function New-TestReport($Name, $Tag, $Speed, $Score, $Hours) {
            $Rows = @([PSCustomObject]@{ Categorie = "System"; Element = "Windows Version"; Valeur = "Windows"; Statut = "OK"; SousScore = "General" },
                      [PSCustomObject]@{ Categorie = "DNS"; Element = "DNS"; Valeur = "ok"; Statut = "OK"; SousScore = "DNS" })
            if ($Tag)   { $Rows += [PSCustomObject]@{ Categorie = "System"; Element = "Machine ID"; Valeur = "$Tag — keeps the reports of different PCs apart"; Statut = "INFO"; SousScore = "General" } }
            if ($Speed) { $Rows += [PSCustomObject]@{ Categorie = "Speed"; Element = "Download (Cloudflare)"; Valeur = "$Speed Mbps (2 × 30 MB, runs $Speed / $Speed)"; Statut = "OK"; SousScore = "Performance" } }
            if ($Score) { $Rows += [PSCustomObject]@{ Categorie = "Scores"; Element = "Global score"; Valeur = "$Score / 100 — GOOD"; Statut = "INFO"; SousScore = "General" } }
            $P = Join-Path $MDir $Name
            ConvertTo-Json -InputObject $Rows -Depth 3 | Set-Content -Path $P -Encoding UTF8
            (Get-Item $P).LastWriteTime = (Get-Date).AddHours(-$Hours)
        }
        New-TestReport "Network_Report_2026-01-01_01-00.json" ""     100 70 5     # older format
        New-TestReport "Network_Report_2026-01-01_02-00.json" $TagA  200 80 4
        New-TestReport "Network_Report_2026-01-01_03-00.json" $TagB  900 99 3
        New-TestReport "Network_Report_2026-01-01_04-00.json" $TagA  210 85 2
        New-TestReport "Network_Report_2026-01-01_05-00.json" $TagB  950 98 1     # newest, but another PC
        $F2 = Get-Item (Join-Path $MDir "Network_Report_2026-01-01_02-00.json")
        $I2 = Read-ReportRows $F2
        Assert-Eq "Report rows: tag is read"                    $I2.Tag $TagA
        Assert-Eq "Report rows: older format has no tag"        (Read-ReportRows (Get-Item (Join-Path $MDir "Network_Report_2026-01-01_01-00.json"))).Tag ""
        Assert-Eq "Report rows: a file is parsed once"          ([object]::ReferenceEquals((Read-ReportRows $F2), $I2)) $true
        Assert-Eq "Report match: same / foreign / legacy / any" ((Get-ReportMachineMatch $I2 $TagA) + "/" + (Get-ReportMachineMatch $I2 $TagB) + "/" + (Get-ReportMachineMatch (Read-ReportRows (Get-Item (Join-Path $MDir "Network_Report_2026-01-01_01-00.json"))) $TagA) + "/" + (Get-ReportMachineMatch $I2 $null)) "same/foreign/legacy/any"

        Assert-Eq "Previous report: newest of THIS PC (skips the newer report of another PC)" (Get-PreviousReportFile -Dir $MDir -MachineTag $TagA).Name "Network_Report_2026-01-01_04-00.json"
        Assert-Eq "Previous report: other PCs and reports without a tag counted"   ($script:ReportScan.Foreign -eq 2 -and $script:ReportScan.Legacy -eq 1) $true
        Assert-Eq "Previous report: the other PC gets its own"          (Get-PreviousReportFile -Dir $MDir -MachineTag $TagB).Name "Network_Report_2026-01-01_05-00.json"
        Assert-Eq "Previous report: a third PC gets none (reports without a tag are not attributed)" ($null -eq (Get-PreviousReportFile -Dir $MDir -MachineTag $TagC)) $true
        Assert-Eq "Previous report: nothing attributed, everything counted"      ($script:ReportScan.Legacy -eq 1 -and $script:ReportScan.Foreign -eq 4) $true
        Assert-Eq "Previous report: unreadable machine id (empty tag) is compared with nothing" ($null -eq (Get-PreviousReportFile -Dir $MDir -MachineTag "")) $true
        Assert-Eq "Previous report: no tag filtering without a tag"     (Get-PreviousReportFile -Dir $MDir).Name "Network_Report_2026-01-01_05-00.json"
        Set-Content -Path (Join-Path $MDir "Network_Report_2026-01-01_06-00.json") -Value "not json at all"
        Assert-Eq "Previous report: an unreadable file is skipped"      (Get-PreviousReportFile -Dir $MDir -MachineTag $TagA).Name "Network_Report_2026-01-01_04-00.json"
        Assert-Eq "Previous report: unreadable file counted"            $script:ReportScan.Unreadable 1
        Remove-Item (Join-Path $MDir "Network_Report_2026-01-01_06-00.json") -Force

        Assert-Eq "Speed history: this PC only (no other PC, no report without a tag)" ((Get-SpeedHistory -Dir $MDir -Element "Download (Cloudflare)" -MachineTag $TagA) -join ",") "210,200"
        Assert-Eq "Speed history: the other PC"                          ((Get-SpeedHistory -Dir $MDir -Element "Download (Cloudflare)" -MachineTag $TagB) -join ",") "950,900"
        Assert-Eq "Speed history: a third PC has none"                   (@(Get-SpeedHistory -Dir $MDir -Element "Download (Cloudflare)" -MachineTag $TagC).Count) 0
        Assert-Eq "Speed history: no filtering without a tag"            ((Get-SpeedHistory -Dir $MDir -Element "Download (Cloudflare)") -join ",") "950,210,900,200,100"
        Assert-Eq "Score trend: this PC only, oldest first"              ((Get-ScoreTrend -Dir $MDir -MachineTag $TagA) -join ",") "80,85"
        Assert-Eq "Score trend: never another PC's score"                ((Get-ScoreTrend -Dir $MDir -MachineTag $TagA) -notcontains 99) $true
        Assert-Eq "Score trend: Last limits the points"                  ((Get-ScoreTrend -Dir $MDir -MachineTag $TagB -Last 1) -join ",") "98"
        Assert-Eq "Score trend: other PC"                                ((Get-ScoreTrend -Dir $MDir -MachineTag $TagB) -join ",") "99,98"
        Assert-Eq "Score trend: a third PC has none"                     (@(Get-ScoreTrend -Dir $MDir -MachineTag $TagC).Count) 0
        Assert-Eq "Score trend: no filtering without a tag"              ((Get-ScoreTrend -Dir $MDir) -join ",") "70,80,99,85,98"
        Assert-Eq "Score trend: empty folder"                            (@(Get-ScoreTrend -Dir (Join-Path $MDir "nope") -MachineTag $TagA).Count) 0
    }
    finally { Remove-Item -Path $MDir -Recurse -Force -ErrorAction SilentlyContinue }

    # ---- [NEW 52] report folder ----
    Assert-Eq "Command line: plain path"                        (ConvertTo-CmdArg 'C:\Reports') '"C:\Reports"'
    Assert-Eq "Command line: trailing backslash is doubled"     (ConvertTo-CmdArg 'C:\My Reports\') '"C:\My Reports\\"'
    Assert-Eq "Command line: drive root"                        (ConvertTo-CmdArg 'D:\') '"D:\\"'
    Assert-Eq "Command line: embedded quote"                    (ConvertTo-CmdArg 'a"b') '"a\"b"'
    Assert-Eq "Command line: backslash before a quote"          (ConvertTo-CmdArg 'a\"b') '"a\\\"b"'
    Assert-Eq "Command line: UNC path"                          (ConvertTo-CmdArg '\\srv\share\x') '"\\srv\share\x"'
    $RD = Join-Path ([IO.Path]::GetTempPath()) ("cn_outdir_" + [guid]::NewGuid().ToString("N"))
    $SepC = [string][IO.Path]::DirectorySeparatorChar
    Push-Location
    try {
        New-Item -ItemType Directory -Path $RD -Force | Out-Null
        $Dk = Join-Path $RD "desk"; $La = Join-Path $RD "la"; $Tp = Join-Path $RD "tmp"
        $R1 = Resolve-ReportDir -Requested (Join-Path $RD "custom reports") -DesktopPath $Dk -LocalAppData $La -TempPath $Tp
        Assert-Eq "Output dir: explicit folder, as given"       ("$($R1.Path)|$($R1.Source)|$($R1.Fallback)") ((Join-Path $RD "custom reports") + "|requested|False")
        Assert-Eq "Output dir: explicit folder is created"      (Test-Path -LiteralPath (Join-Path $RD "custom reports")) $true
        Assert-Eq "Output dir: the Desktop is not touched when a folder is given" (Test-Path -LiteralPath $Dk) $false
        $R2 = Resolve-ReportDir -Requested ((Join-Path $RD "slash") + $SepC) -DesktopPath $Dk -LocalAppData $La -TempPath $Tp
        Assert-Eq "Output dir: trailing separator removed"      $R2.Path (Join-Path $RD "slash")
        Set-Location -LiteralPath $RD
        $R3 = Resolve-ReportDir -Requested "rel" -DesktopPath $Dk -LocalAppData $La -TempPath $Tp
        Assert-Eq "Output dir: relative to the current location" $R3.Path (Join-Path $RD "rel")
        $env:CN_TEST_RD = $RD
        $R4 = Resolve-ReportDir -Requested ("%CN_TEST_RD%" + $SepC + "fromenv") -DesktopPath $Dk -LocalAppData $La -TempPath $Tp
        Assert-Eq "Output dir: environment variable expanded"   $R4.Path (Join-Path $RD "fromenv")
        Remove-Item Env:\CN_TEST_RD -ErrorAction SilentlyContinue
        Set-Content -LiteralPath (Join-Path $RD "afile") -Value "x"
        $Bad = Join-Path (Join-Path $RD "afile") "sub"
        $R5 = Resolve-ReportDir -Requested $Bad -DesktopPath $Dk -LocalAppData $La -TempPath $Tp
        Assert-Eq "Output dir: unusable explicit folder is NOT replaced" ((-not $R5.Path) -and $R5.Error -match "cannot be created or written") $true
        Assert-Eq "Output dir: no fallback folder was created"  (Test-Path -LiteralPath $La) $false
        $R6 = Resolve-ReportDir -DesktopPath $Dk -LocalAppData $La -TempPath $Tp
        Assert-Eq "Output dir: default = Desktop\Maintenance_Reports\Check Network" ("$($R6.Path)|$($R6.Source)|$($R6.Fallback)") ((Join-Path (Join-Path $Dk "Maintenance_Reports") "Check Network") + "|desktop|False")
        $R7 = Resolve-ReportDir -DesktopPath "" -LocalAppData $La -TempPath $Tp
        Assert-Eq "Output dir: no Desktop -> LocalAppData"       ("$($R7.Path)|$($R7.Source)|$($R7.Fallback)") ((Join-Path (Join-Path $La "Check-Network") "Reports") + "|localappdata|True")
        $R8 = Resolve-ReportDir -DesktopPath $Bad -LocalAppData $Bad -TempPath $Tp
        Assert-Eq "Output dir: Desktop and LocalAppData unusable -> Temp" ("$($R8.Path)|$($R8.Source)|$($R8.Fallback)") ((Join-Path $Tp "Check-Network") + "|temp|True")
        $R9 = Resolve-ReportDir -DesktopPath $Bad -LocalAppData $Bad -TempPath $Bad
        Assert-Eq "Output dir: nothing usable"                   ((-not $R9.Path) -and $R9.Error -match "no usable folder") $true
        Assert-Eq "Output dir: the write probe leaves nothing"   (@(Get-ChildItem -LiteralPath (Join-Path $RD "custom reports") -Force).Count) 0
    }
    finally { Pop-Location; Remove-Item -Path $RD -Recurse -Force -ErrorAction SilentlyContinue }


    # ---- v5.10.3 [FIX 64] Windows label of the HTML header, HTML escaping ----
    function New-OsRows($Value, $Status = "OK") { @([PSCustomObject]@{ Categorie = "System"; Element = "Machine ID"; Valeur = "aaaaaaaaaaaaaaaa"; Statut = "INFO" }, [PSCustomObject]@{ Categorie = "System"; Element = "Windows Version"; Valeur = $Value; Statut = $Status }) }
    Assert-Eq "Windows label: Windows 11"                        (Get-WindowsChipLabel -Rows (New-OsRows "Microsoft Windows 11 Famille (Build 26200)")) "Windows 11 Famille (Build 26200)"
    Assert-Eq "Windows label: Windows 10"                        (Get-WindowsChipLabel -Rows (New-OsRows "Microsoft Windows 10 Pro (Build 19045)")) "Windows 10 Pro (Build 19045)"
    Assert-Eq "Windows label: Windows Server"                    (Get-WindowsChipLabel -Rows (New-OsRows "Microsoft Windows Server 2022 Standard (Build 20348)")) "Windows Server 2022 Standard (Build 20348)"
    Assert-Eq "Windows label: detection failed (UNKNOWN row)"    (Get-WindowsChipLabel -Rows (New-OsRows "Could not detect" "UNKNOWN")) "Windows"
    Assert-Eq "Windows label: failure text without the status"   (Get-WindowsChipLabel -Rows (New-OsRows "Could not detect")) "Windows"
    Assert-Eq "Windows label: no row at all"                     (Get-WindowsChipLabel -Rows @([PSCustomObject]@{ Categorie = "DNS"; Element = "DNS"; Valeur = "x"; Statut = "OK" })) "Windows"
    Assert-Eq "Windows label: no rows"                           (Get-WindowsChipLabel -Rows $null) "Windows"
    Assert-Eq "Windows label: empty caption, only the build"     (Get-WindowsChipLabel -Rows (New-OsRows " (Build 22631)")) "Windows (Build 22631)"
    Assert-Eq "Windows label: a row of another category is ignored" (Get-WindowsChipLabel -Rows @([PSCustomObject]@{ Categorie = "Other"; Element = "Windows Version"; Valeur = "Microsoft Windows 99"; Statut = "OK" })) "Windows"
    Assert-Eq "Windows label: very long value is truncated"      ((Get-WindowsChipLabel -Rows (New-OsRows ("Microsoft Windows " + ("x" * 200)))).Length) 81
    Assert-Eq "HTML header: hostile value is escaped"            (He (Get-WindowsChipLabel -Rows (New-OsRows 'Microsoft Windows <b>11</b> & "x" ''y''')))  'Windows &lt;b&gt;11&lt;/b&gt; &amp; &quot;x&quot; &#39;y&#39;'
    Assert-Eq "He: script tag"                                   (He "<script>alert(1)</script>") "&lt;script&gt;alert(1)&lt;/script&gt;"
    Assert-Eq "He: ampersand is escaped first (no double escaping)" (He "a&b&lt;") "a&amp;b&amp;lt;"
    Assert-Eq "He: empty and null"                               ((He "") + "|" + (He $null)) "|"
    $SelfSrc = if ($PSCommandPath -and (Test-Path -LiteralPath $PSCommandPath)) { Get-Content -LiteralPath $PSCommandPath -Raw -Encoding UTF8 } else { $null }
    if ($SelfSrc) {
        Assert-Eq "HTML header: the Windows version is not hard-coded" ($SelfSrc -notmatch '&#128187; Windows 1[01]</span>') $true
        Assert-Eq "HTML header: it comes from the detected row, escaped" ($SelfSrc -match [regex]::Escape('&#128187; $(He (Get-WindowsChipLabel -Rows $Results))</span>')) $true
    }

    # ---- [NEW 53] machine tag: stable, distinct, never the raw GUID ----
    $G1 = "0B4D7A9E-1C3F-4E2A-9D6B-5F8A7C1E2D30"
    Assert-Eq "Machine tag: stable across calls"                 ((Get-MachineTag -Guid $G1) -eq (Get-MachineTag -Guid $G1) -and (Get-MachineTag -Guid $G1) -eq (Get-MachineTag -Guid $G1)) $true
    Assert-Eq "Machine tag: surrounding spaces do not matter"    (Get-MachineTag -Guid ("  " + $G1 + " ")) (Get-MachineTag -Guid $G1)
    Assert-Eq "Machine tag: never contains a part of the GUID"   ((Get-MachineTag -Guid $G1) -notmatch '0b4d7a9e|1c3f|4e2a|9d6b|5f8a7c1e2d30') $true
    $Tags = @(1..200 | ForEach-Object { Get-MachineTag -Guid ([guid]::NewGuid().ToString()) })
    Assert-Eq "Machine tag: 200 different machines, 200 different tags" (@($Tags | Select-Object -Unique).Count) 200

    # ---- [FIX 65] folders where reports cannot be attributed to this PC ----
    $TA = "aaaaaaaaaaaaaaaa"; $TB = "bbbbbbbbbbbbbbbb"
    $LDir = Join-Path ([IO.Path]::GetTempPath()) ("cn_legacy_" + [guid]::NewGuid().ToString("N"))
    try {
        New-Item -ItemType Directory -Path $LDir -Force | Out-Null
        function New-TestReport2($Dir, $Name, $Tag, $Speed, $Score, $Hours) {
            $Rows = @([PSCustomObject]@{ Categorie = "System"; Element = "Windows Version"; Valeur = "Windows"; Statut = "OK"; SousScore = "General" },
                      [PSCustomObject]@{ Categorie = "DNS"; Element = "DNS"; Valeur = "ok"; Statut = "OK"; SousScore = "DNS" })
            if ($Tag)   { $Rows += [PSCustomObject]@{ Categorie = "System"; Element = "Machine ID"; Valeur = "$Tag — pseudonymous PC tag, keeps the reports of different PCs apart"; Statut = "INFO"; SousScore = "General" } }
            if ($Speed) { $Rows += [PSCustomObject]@{ Categorie = "Speed"; Element = "Download (Cloudflare)"; Valeur = "$Speed Mbps (2 × 30 MB, runs $Speed / $Speed)"; Statut = "OK"; SousScore = "Performance" } }
            if ($Score) { $Rows += [PSCustomObject]@{ Categorie = "Scores"; Element = "Global score"; Valeur = "$Score / 100 — GOOD"; Statut = "INFO"; SousScore = "General" } }
            $P = Join-Path $Dir $Name
            ConvertTo-Json -InputObject $Rows -Depth 3 | Set-Content -Path $P -Encoding UTF8
            (Get-Item $P).LastWriteTime = (Get-Date).AddHours(-$Hours)
        }
        # folder 1: only reports without a tag (older format)
        $D1 = Join-Path $LDir "only-old"; New-Item -ItemType Directory -Path $D1 -Force | Out-Null
        New-TestReport2 $D1 "Network_Report_2026-02-01_01-00.json" "" 100 70 3
        New-TestReport2 $D1 "Network_Report_2026-02-01_02-00.json" "" 110 75 2
        New-TestReport2 $D1 "Network_Report_2026-02-01_03-00.json" "" 120 80 1
        Assert-Eq "Only-old folder: no previous report"          ($null -eq (Get-PreviousReportFile -Dir $D1 -MachineTag $TA)) $true
        Assert-Eq "Only-old folder: the 3 reports are counted"   ($script:ReportScan.Legacy -eq 3 -and $script:ReportScan.Foreign -eq 0) $true
        Assert-Eq "Only-old folder: no speed baseline"           (@(Get-SpeedHistory -Dir $D1 -Element "Download (Cloudflare)" -MachineTag $TA).Count) 0
        Assert-Eq "Only-old folder: no trend"                    (@(Get-ScoreTrend -Dir $D1 -MachineTag $TA).Count) 0
        Assert-Eq "Only-old folder: unreadable machine id, none" ($null -eq (Get-PreviousReportFile -Dir $D1 -MachineTag "")) $true
        Assert-Eq "Only-old folder: without a tag, former behaviour kept" (Get-PreviousReportFile -Dir $D1).Name "Network_Report_2026-02-01_03-00.json"
        # folder 2: a newer report without a tag must not hide this PC's own report
        $D2 = Join-Path $LDir "old-newest"; New-Item -ItemType Directory -Path $D2 -Force | Out-Null
        New-TestReport2 $D2 "Network_Report_2026-02-02_01-00.json" ""   100 70 3
        New-TestReport2 $D2 "Network_Report_2026-02-02_02-00.json" $TA  200 85 2
        New-TestReport2 $D2 "Network_Report_2026-02-02_03-00.json" ""   900 99 1
        Assert-Eq "Newest report without a tag is not attributed"  (Get-PreviousReportFile -Dir $D2 -MachineTag $TA).Name "Network_Report_2026-02-02_02-00.json"
        Assert-Eq "Newest report without a tag: counted"           ($script:ReportScan.Legacy -eq 2) $true
        Assert-Eq "Newest report without a tag: speed baseline"    ((Get-SpeedHistory -Dir $D2 -Element "Download (Cloudflare)" -MachineTag $TA) -join ",") "200"
        Assert-Eq "Newest report without a tag: trend"             ((Get-ScoreTrend -Dir $D2 -MachineTag $TA) -join ",") "85"
        # folder 3: two reports of the same PC
        $D3 = Join-Path $LDir "same-pc"; New-Item -ItemType Directory -Path $D3 -Force | Out-Null
        New-TestReport2 $D3 "Network_Report_2026-02-03_01-00.json" $TA 300 90 2
        New-TestReport2 $D3 "Network_Report_2026-02-03_02-00.json" $TA 310 92 1
        Assert-Eq "Same PC: the newest report is the previous one" (Get-PreviousReportFile -Dir $D3 -MachineTag $TA).Name "Network_Report_2026-02-03_02-00.json"
        Assert-Eq "Same PC: nothing ignored"                       ($script:ReportScan.Foreign -eq 0 -and $script:ReportScan.Legacy -eq 0) $true
        Assert-Eq "Same PC: speed baseline and trend"              ((Get-SpeedHistory -Dir $D3 -Element "Download (Cloudflare)" -MachineTag $TA) -join ",") "310,300"
        Assert-Eq "Same PC: trend, oldest first"                   ((Get-ScoreTrend -Dir $D3 -MachineTag $TA) -join ",") "90,92"
        # folder 4: two different PCs only
        $D4 = Join-Path $LDir "two-pcs"; New-Item -ItemType Directory -Path $D4 -Force | Out-Null
        New-TestReport2 $D4 "Network_Report_2026-02-04_01-00.json" $TA 300 90 2
        New-TestReport2 $D4 "Network_Report_2026-02-04_02-00.json" $TB 500 60 1
        Assert-Eq "Two PCs: each one sees only its own previous report" ((Get-PreviousReportFile -Dir $D4 -MachineTag $TA).Name + "|" + (Get-PreviousReportFile -Dir $D4 -MachineTag $TB).Name) "Network_Report_2026-02-04_01-00.json|Network_Report_2026-02-04_02-00.json"
        Assert-Eq "Two PCs: baselines never mix"                   ((Get-SpeedHistory -Dir $D4 -Element "Download (Cloudflare)" -MachineTag $TA) -join ",") "300"
        Assert-Eq "Two PCs: trends never mix"                      ((Get-ScoreTrend -Dir $D4 -MachineTag $TB) -join ",") "60"
    }
    finally { Remove-Item -Path $LDir -Recurse -Force -ErrorAction SilentlyContinue }

    $script:Category = @("Speed")
    Assert-Eq "Test-CategoryEnabled(active filter)" (Test-CategoryEnabled "WiFi") $false
    $script:Category = @("All")

    $T = $script:SelfTestResults

    Write-Host ""
    Write-Host "  === SELFTEST Check-Network v5.10.3 ===" -ForegroundColor Cyan
    foreach ($Item in $T) {
        $Color = if ($Item.Pass) { "Green" } else { "Red" }
        $Mark  = if ($Item.Pass) { "[OK]" } else { "[FAIL]" }
        Write-Host ("  {0,-7} {1,-35} got={2} want={3}" -f $Mark, $Item.Test, $Item.Got, $Item.Want) -ForegroundColor $Color
    }
    $PassCount = @($T | Where-Object { $_.Pass }).Count
    Write-Host ""
    Write-Host "  Result: $PassCount / $($T.Count) assertions passed" -ForegroundColor $(if ($PassCount -eq $T.Count) { "Green" } else { "Red" })
    Write-Host ""
}

if ($SelfTest) {
    Invoke-SelfTest
    exit
}

# [NEW 20] Desktop notification (system balloon) at the end of execution
function Send-NetworkToast {
    param([int]$Score, [int]$Errors, [int]$Warnings, [int]$Unknown = 0)
    # [FIX 10] The WinRT ToastNotificationManager API requires an AUMID registered via a
    # Start menu shortcut to work from an unpackaged PS script — without it, the call
    # fails silently (no error, no notification). NotifyIcon.ShowBalloonTip works
    # reliably from any script, with no prior configuration.
    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        Add-Type -AssemblyName System.Drawing        -ErrorAction Stop

        $StatusLine = if ($Errors -gt 0) { "$Errors error(s), $Warnings warning(s)" }
                      elseif ($Warnings -gt 0) { "$Warnings warning(s)" }
                      elseif ($Unknown -gt 0)  { "No warning or error, but $Unknown check(s) unverified" }
                      else { "No issues detected" }
        if ($Unknown -gt 0 -and ($Errors -gt 0 -or $Warnings -gt 0)) { $StatusLine += ", $Unknown unverified" }

        $IconType = if ($Errors -gt 0) { [System.Windows.Forms.ToolTipIcon]::Error }
                    elseif ($Warnings -gt 0 -or $Unknown -gt 0) { [System.Windows.Forms.ToolTipIcon]::Warning }
                    else { [System.Windows.Forms.ToolTipIcon]::Info }

        $NotifyIcon = New-Object System.Windows.Forms.NotifyIcon
        $NotifyIcon.Icon             = [System.Drawing.SystemIcons]::Information
        $NotifyIcon.Visible          = $true
        $NotifyIcon.BalloonTipTitle  = "Check-Network — Score $Score/100"
        $NotifyIcon.BalloonTipText   = $StatusLine
        $NotifyIcon.BalloonTipIcon   = $IconType
        $NotifyIcon.ShowBalloonTip(6000)

        # The balloon must stay "alive" for a few seconds so it can show before Dispose()
        Start-Sleep -Seconds 4
        $NotifyIcon.Dispose()
    }
    catch {
        # Notifications unavailable (session with no interactive desktop, RDP disconnected, etc.) — non-blocking
    }
}

#endregion

#region STARTUP

# [NEW 48] Latest FULL report (a partial -Category run is not a baseline)
# [NEW 53] Only reports of THIS PC are a baseline (the folder may be shared / synchronised between machines)
$MachineTag   = Get-MachineTag
$PreviousJson = Get-PreviousReportFile -Dir $OutputDir -MachineTag $MachineTag

if (-not $Silent) {
    Clear-Host
    Write-Host ""
    Write-Host ("  ╔" + ("═" * 62) + "╗") -ForegroundColor Cyan
    Write-Host "  ║" -NoNewline -ForegroundColor Cyan
    Write-Host (" ADVANCED WINDOWS NETWORK ANALYSIS  ·  v5.10.3").PadRight(62) -NoNewline -ForegroundColor Cyan
    Write-Host "║" -ForegroundColor Cyan
    Write-Host ("  ╚" + ("═" * 62) + "╝") -ForegroundColor Cyan
    Write-Host ""
}

#endregion

# [NEW 24] Counters at the very start of the run (baseline for the discard delta)
$NicStart = Get-NicCounters

#region WINDOWS VERSION

Show-Step "Detecting system..." 2
try {
    $OS = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    Add-Result "System" "Windows Version" "$($OS.Caption) (Build $($OS.BuildNumber))" "OK" "General"
}
catch { Add-Result "System" "Windows Version" "Could not detect" "UNKNOWN" "General" }
# [NEW 53] pseudonymous tag of this PC: lets later runs recognise their own reports (never compared as a value)
if ($MachineTag) { Add-Result "System" "Machine ID" "$MachineTag — pseudonymous PC tag, keeps the reports of different PCs apart" "INFO" "General" }

#endregion

#region CONNECTION TYPE DETECTION

Show-Step "Detecting connection type..." 4

try {
    $ActiveAdapters = Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq "Up" }
    $VPNAdapters = @(); $WifiAdapters = @(); $EthernetAdapters = @()

    foreach ($A in $ActiveAdapters) {
        if ($A.Name -match "(?i)vpn|tunnel|tap|tun|wireguard|openvpn|nordvpn|expressvpn|proton" -or
            $A.InterfaceDescription -match "(?i)vpn|tunnel|tap|tun|wireguard|openvpn") {
            $VPNAdapters += $A; $script:IsVPN = $true
        }
        elseif ($A.MediaType -match "(?i)802\.11" -or
                $A.Name -match "(?i)wi.fi|wifi|wireless|wlan" -or
                $A.InterfaceDescription -match "(?i)wireless|wi.fi|802\.11") {
            $WifiAdapters += $A; $script:IsWifi = $true
        }
        else { $EthernetAdapters += $A; $script:IsEthernet = $true }
    }

    # [FIX 23] Pick the default route by EFFECTIVE metric (RouteMetric + InterfaceMetric) and ignore on-link (0.0.0.0) routes
    $DefaultRoute = @(Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue |
        Where-Object { $_.NextHop -and $_.NextHop -ne "0.0.0.0" } |
        ForEach-Object {
            $IfMetric = (Get-NetIPInterface -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                Select-Object -First 1).InterfaceMetric
            [PSCustomObject]@{ Route = $_; Effective = ([int]$_.RouteMetric + [int]$IfMetric) }
        } |
        Sort-Object Effective | Select-Object -First 1 -ExpandProperty Route)[0]

    if ($DefaultRoute) {
        $script:MainAdapter = Get-NetAdapter -InterfaceIndex $DefaultRoute.InterfaceIndex -ErrorAction SilentlyContinue
        $script:GatewayIP   = $DefaultRoute.NextHop
    }
    if (-not $script:MainAdapter) { $script:MainAdapter = $ActiveAdapters | Select-Object -First 1 }

    $ConnTypes = @()
    if ($IsEthernet) { $ConnTypes += "Ethernet" }
    if ($IsWifi)     { $ConnTypes += "Wi-Fi" }
    if ($IsVPN)      { $ConnTypes += "VPN" }

    if ($ConnTypes.Count -gt 0) {
        Add-Result "Connection" "Detected type(s)" ($ConnTypes -join " + ") "OK" "Connectivity"
        Add-Result "Connection" "Main interface" $script:MainAdapter.Name "OK" "Connectivity"
    }
    else { Add-Result "Connection" "Detected type" "No active interface" "ERROR" "Connectivity" }

    foreach ($V in $VPNAdapters) {
        Add-Result "VPN" "VPN interface" $V.InterfaceDescription "INFO" "Connectivity"
    }
}
catch { Add-Result "Connection" "Interface detection" "Error: $_" "ERROR" "Connectivity" }

#endregion

#region NETWORK INTERFACES

Show-Step "Analyzing network interfaces..." 6

try {
    foreach ($A in (Get-NetAdapter -ErrorAction Stop)) {
        $Label  = switch ($A.Status) {
            "Up"           { "Connected"    }
            "Disabled"     { "Disabled"     }
            "Disconnected" { "Disconnected" }
            default        { $A.Status }
        }
        $Statut = switch ($A.Status) {
            "Up"           { "OK"   }
            "Disabled"     { "INFO" }
            "Disconnected" { "INFO" }
            default        { "WARNING" }
        }
        Add-Result "Interfaces" $A.Name "$Label | $($A.InterfaceDescription)" $Statut "Connectivity"
    }
}
catch { Add-Result "Interfaces" "Analysis" "Error: $_" "ERROR" "Connectivity" }

#endregion

#region IP ADDRESSES / DNS / GATEWAY

Show-Step "Analyzing IP, DNS, gateway..." 8

try {
    $IPConfigs = Get-NetIPConfiguration -ErrorAction Stop | Where-Object { $_.NetAdapter.Status -eq "Up" }

    foreach ($Cfg in $IPConfigs) {
        $IfName = $Cfg.InterfaceAlias

        foreach ($v4 in $Cfg.IPv4Address) {
            Add-Result "IP" "$IfName - IPv4" "$($v4.IPAddress) / $($v4.PrefixLength)" "OK" "Connectivity"
        }
        foreach ($v6 in $Cfg.IPv6Address) {
            if ($v6.IPAddress -notmatch "^fe80") {
                Add-Result "IP" "$IfName - IPv6" $v6.IPAddress "INFO" "Connectivity"
            }
        }
        if ($Cfg.IPv4DefaultGateway) {
            Add-Result "IP" "$IfName - Gateway" $Cfg.IPv4DefaultGateway.NextHop "OK" "Connectivity"
        }

        $KnownDNSv4 = @("8.8.8.8","8.8.4.4","1.1.1.1","1.0.0.1",
            "208.67.222.222","208.67.220.220","9.9.9.9","149.112.112.112",
            "4.2.2.1","4.2.2.2","168.63.129.16")
        $KnownDNSv6 = @("2001:4860:4860::8888","2001:4860:4860::8844",
            "2606:4700:4700::1111","2606:4700:4700::1001",
            "2620:fe::fe","2620:fe::9","2620:fe::fe:9")

        $DNSv4 = $Cfg.DNSServer | Where-Object { $_.AddressFamily -eq 2  } | Select-Object -ExpandProperty ServerAddresses | Select-Object -Unique
        $DNSv6 = $Cfg.DNSServer | Where-Object { $_.AddressFamily -eq 23 } | Select-Object -ExpandProperty ServerAddresses | Select-Object -Unique

        if ($DNSv4) {
            $AllOK = $true
            foreach ($D in $DNSv4) {
                $Priv      = $D -match "^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|127\.)"
                $IsNextDNS = $D -match "^45\.90\.(2[89]|3[01])\."
                if (-not $Priv -and -not $IsNextDNS -and $D -notin $KnownDNSv4) { $AllOK = $false }
            }
            $DNSv4Stat = if ($AllOK) { "OK" } else { "WARNING" }
            Add-Result "DNS" "$IfName - DNS IPv4" ($DNSv4 -join ", ") $DNSv4Stat "DNS"
        }
        else { Add-Result "DNS" "$IfName - DNS IPv4" "None configured" "WARNING" "DNS" }

        if ($DNSv6) {
            $GW6    = if ($Cfg.IPv6DefaultGateway) { $Cfg.IPv6DefaultGateway.NextHop } else { "" }
            # [FIX 53] Classified from the machine's own facts, never from provider prefixes
            $CfgV6    = @(Get-Ipv6LocalPrefixes -InterfaceIndex $Cfg.InterfaceIndex)      # [FIX 60] real prefix lengths + on-link routes
            $CfgGwMac = if ($Cfg.IPv4DefaultGateway) { Get-GatewayMac ([string]$Cfg.IPv4DefaultGateway.NextHop) } else { "" }
            $DNSv6Stat = Get-Ipv6DnsRowStatus -Dns $DNSv6 -LocalAddrs $CfgV6 -GwMac $CfgGwMac -Gateway ([string]$GW6) -Known $KnownDNSv6
            Add-Result "DNS" "$IfName - DNS IPv6" ($DNSv6 -join ", ") $DNSv6Stat "DNS"
        }
    }
}
catch { Add-Result "IP/DNS" "IP Analysis" "Error: $_" "ERROR" "Connectivity" }

#endregion

#region GATEWAY LATENCY

# [NEW 01] Latency test to the router (first network hop)
# [NEW 32] ICMP through System.Net.NetworkInformation.Ping (10 probes, median + jitter). TCP 80 / 443 / 53 handshakes are only a fallback when
# the router filters ICMP; they measure the router's CPU answering a connection, not the link, so the protocol used is written in the result.
Show-Step "Testing gateway (router) latency..." 10

if ($GatewayIP) {
    try {
        $Probes = 10
        $Proto  = "ICMP"
        $GwLat  = @()
        $Png    = New-Object System.Net.NetworkInformation.Ping
        try {
            for ($i = 0; $i -lt $Probes; $i++) {
                try {
                    $Rp = $Png.Send($GatewayIP, 1000)
                    if ($Rp.Status -eq "Success") { $GwLat += [double]$Rp.RoundtripTime }
                } catch { }
                Start-Sleep -Milliseconds 100
            }
        }
        finally { $Png.Dispose() }

        if ($GwLat.Count -eq 0) {
            # ICMP filtered by the router: fall back to TCP handshakes on the usual management ports
            foreach ($GwPort in @(80, 443, 53)) {
                $Tmp = @()
                for ($i = 0; $i -lt 5; $i++) {
                    $R = Test-TCPConnect -Target $GatewayIP -Port $GwPort -TimeoutMs 1000
                    if ($R.Success) { $Tmp += [double]$R.LatMs }
                    elseif ($Tmp.Count -eq 0) { break }
                    Start-Sleep -Milliseconds 100
                }
                if ($Tmp.Count -gt 0) { $GwLat = $Tmp; $Proto = "TCP/$GwPort"; $Probes = 5; break }
            }
        }

        if ($GwLat.Count -gt 0) {
            $St      = Get-LatencyStats $GwLat
            $LossPct = Get-PacketLossPct -Success $GwLat.Count -Total $Probes

            # Thresholds suited to a typical home / small-office router (adjust for VPN, mobile or satellite links), applied to the MEDIAN (a single slow probe no longer decides)
            $LatStatut = if ($St.Median -le 25)  { "OK" }
                         elseif ($St.Median -le 50) { "WARNING" }
                         else                       { "ERROR" }

            Add-Result "Gateway" "Latency to $GatewayIP" `
                "Median $(Format-Ms $St.Median) ms | Avg $(Format-Ms $St.Avg) ms | Min $(Format-Ms $St.Min) ms | Max $(Format-Ms $St.Max) ms | Jitter $(Format-Ms $St.Jitter) ms ($Proto, $($GwLat.Count)/$Probes probes)" `
                $LatStatut "Connectivity"

            # [NEW 17] Packet loss — an unstable Wi-Fi link can have a correct latency while still losing packets intermittently
            $LossStatut = if ($LossPct -eq 0) { "OK" } elseif ($LossPct -le 25) { "WARNING" } else { "ERROR" }
            Add-Result "Gateway" "Packet loss to $GatewayIP" "$LossPct% ($($GwLat.Count)/$Probes responses, $Proto)" $LossStatut "Connectivity"
        }
        else {
            # Nothing answered ICMP or TCP: the neighbour (ARP) state separates "filters probes" from "unreachable"
            $Neigh = try { (Get-NetNeighbor -IPAddress $GatewayIP -AddressFamily IPv4 -ErrorAction Stop | Select-Object -First 1).State } catch { $null }
            if ("$Neigh" -in @("Reachable","Stale","Delay","Probe","Permanent")) {
                Add-Result "Gateway" "Latency to $GatewayIP" "Router answers ARP (state: $Neigh) but filters ICMP and TCP 80/443/53 — latency cannot be measured" "INFO" "Connectivity"
            }
            elseif ("$Neigh" -in @("Incomplete","Unreachable")) {
                Add-Result "Gateway" "Latency to $GatewayIP" "Router unreachable: no ICMP, no TCP and no ARP answer (state: $Neigh)" "ERROR" "Connectivity"
            }
            else {
                Add-Result "Gateway" "Latency to $GatewayIP" "Router did not respond to tests" "UNKNOWN" "Connectivity"
            }
        }
    }
    catch {
        Add-Result "Gateway" "Gateway latency test" "Error: $_" "UNKNOWN" "Connectivity"
    }
}
else {
    Add-Result "Gateway" "Gateway latency" "Gateway not detected" "UNKNOWN" "Connectivity"
}

#endregion

#region NETWORK SPEED

# [NEW 02] Download / upload throughput via speed.cloudflare.com
# [NEW 33] Streaming HttpClient: a 5 MB probe sizes two timed runs of ~2 s each (a 4.8 MB transfer measured TCP slow-start, not the link).
# The verdict compares with YOUR previous reports (median of the last 5 comparable runs) once 3 exist; fixed thresholds before that.
# [NEW 14/15] Controllable via -Category Speed or -SkipSpeedTest (useful in a scheduled task)
Show-Step "Testing network speed..." 12
$NicPreSpeed  = Get-NicCounters
$NicPostSpeed = $null

if ($SkipSpeedTest -or -not (Test-CategoryEnabled "Speed")) {
    Add-Result "Speed" "Throughput test" "Skipped (-SkipSpeedTest or -Category)" "INFO" "Connectivity"
}
else {
$SpeedBase     = "https://speed.cloudflare.com"
$SavedProgress = $ProgressPreference
$ProgressPreference = "SilentlyContinue"
$SpeedHttp = $null
try {
    Add-Type -AssemblyName System.Net.Http -ErrorAction Stop
    $SpeedHttp = New-Object System.Net.Http.HttpClient
    $SpeedHttp.Timeout = [TimeSpan]::FromSeconds(60)
    $null = $SpeedHttp.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0")
}
catch { $SpeedHttp = $null }

if (-not $SpeedHttp) {
    Add-Result "Speed" "Download" "Test failed: HTTP client unavailable" "UNKNOWN" "Connectivity"
    Add-Result "Speed" "Upload"   "Test failed: HTTP client unavailable" "UNKNOWN" "Connectivity"
}
else {
    # ---- Download ----
    try {
        # Warm-up: open DNS/TCP/TLS first so connection setup is not counted in the timed transfers
        try { $null = Measure-HttpDownload -Client $SpeedHttp -Url "$SpeedBase/__down?bytes=1000" } catch { }
        $Probe  = Measure-HttpDownload -Client $SpeedHttp -Url "$SpeedBase/__down?bytes=5000000" -Expected 5000000
        $DlRuns  = @($Probe)
        $DlBytes = 5000000
        if ($Probe.Mbps -ge 20) {      # slow links keep the single 5 MB probe (two more runs would take too long)
            $DlBytes = Get-TransferSize -ProbeMbps $Probe.Mbps -MinMB 8 -MaxMB 30 -TargetSec 2
            $DlRuns  = @()
            for ($i = 0; $i -lt 2; $i++) {
                $DlRuns += Measure-HttpDownload -Client $SpeedHttp -Url "$SpeedBase/__down?bytes=$DlBytes" -Expected $DlBytes
            }
        }
        $MbpsDL  = [Math]::Round((Get-Median @($DlRuns | ForEach-Object { $_.Mbps })), 1)
        $Verdict = Get-SpeedVerdict -Mbps $MbpsDL -History @(Get-SpeedHistory -Dir $OutputDir -Element "Download (Cloudflare)" -MachineTag $MachineTag) -AbsOk 50 -AbsWarn 10
        Add-Result "Speed" "Download (Cloudflare)" `
            "$MbpsDL Mbps ($($DlRuns.Count) × $([Math]::Round($DlBytes / 1000000, 1)) MB, runs $((@($DlRuns | ForEach-Object { $_.Mbps.ToString([Globalization.CultureInfo]::InvariantCulture) })) -join ' / ')) — $($Verdict.Note)" `
            $Verdict.Statut "Connectivity"
    }
    catch {
        Add-Result "Speed" "Download" "Test failed (network, proxy or firewall): $($_.Exception.Message)" "UNKNOWN" "Connectivity"
    }

    # ---- Upload ----
    try {
        try { $null = Measure-HttpUpload -Client $SpeedHttp -Url "$SpeedBase/__up" -Bytes 1000 } catch { }
        $UpProbe = Measure-HttpUpload -Client $SpeedHttp -Url "$SpeedBase/__up" -Bytes 1000000
        $UlRuns  = @($UpProbe)
        $UlBytes = 1000000
        if ($UpProbe.Mbps -ge 10) {
            $UlBytes = Get-TransferSize -ProbeMbps $UpProbe.Mbps -MinMB 4 -MaxMB 15 -TargetSec 2
            $UlRuns  = @()
            for ($i = 0; $i -lt 3; $i++) {      # [FIX 52] median of 3 (the median of 2 is their mean: one slow run moved the result)
                $UlRuns += Measure-HttpUpload -Client $SpeedHttp -Url "$SpeedBase/__up" -Bytes $UlBytes
            }
        }
        $MbpsUL  = [Math]::Round((Get-Median @($UlRuns | ForEach-Object { $_.Mbps })), 1)
        # [FIX 52] the upload varies ~20 % from run to run on a stable link: OK from 50 % of the user's median, WARNING from 25 %
        $Verdict = Get-SpeedVerdict -Mbps $MbpsUL -History @(Get-SpeedHistory -Dir $OutputDir -Element "Upload (Cloudflare)" -MachineTag $MachineTag) -AbsOk 10 -AbsWarn 2 -OkRatio 0.5 -WarnRatio 0.25
        Add-Result "Speed" "Upload (Cloudflare)" `
            "$MbpsUL Mbps ($($UlRuns.Count) × $([Math]::Round($UlBytes / 1000000, 1)) MB, runs $((@($UlRuns | ForEach-Object { $_.Mbps.ToString([Globalization.CultureInfo]::InvariantCulture) })) -join ' / ')) — $($Verdict.Note)" `
            $Verdict.Statut "Connectivity"
    }
    catch {
        Add-Result "Speed" "Upload" "Test failed: $($_.Exception.Message)" "UNKNOWN" "Connectivity"
    }
    $SpeedHttp.Dispose()
}
$ProgressPreference = $SavedProgress
$NicPostSpeed = Get-NicCounters
}

#endregion

#region CAPTIVE PORTAL

# [NEW 03] Captive portal detection (hotel, cafe, airport networks)
# Windows uses msftconnecttest.com to detect redirects
# [FIX 08] Invoke-WebRequest -TimeoutSec replaces WebClient
Show-Step "Detecting captive portal..." 14

$script:NcsiTested = $true      # [NEW 40] evidence reused by the Internet-connectivity verdict
try {
    $CaptiveURL = "http://www.msftconnecttest.com/connecttest.txt"
    $Resp = Invoke-WebRequest -Uri $CaptiveURL -UseBasicParsing -TimeoutSec 8 -Headers @{ "User-Agent" = "Microsoft NCSI" }
    $script:NcsiResponded = $true

    if ($Resp.Content.Trim() -eq "Microsoft Connect Test") {
        $script:NcsiOK = $true
        Add-Result "Network" "Captive portal" "None — direct connection" "OK" "Security"
    }
    else {
        Add-Result "Network" "Captive portal" "Detected — active redirect (filtered network)" "WARNING" "Security"
    }
}
catch {
    # Timeout or error = possible blocking captive portal
    Add-Result "Network" "Captive portal" "Test failed (possible redirect): $_" "UNKNOWN" "Security"
}

#endregion

#region NEXTDNS

Show-Step "Detecting NextDNS..." 16

try {
    $NextDNSApp  = $null
    $RegPaths    = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*"
    )
    foreach ($Path in $RegPaths) {
        $Found = Get-ItemProperty $Path -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -match "(?i)nextdns" }
        if ($Found) { $NextDNSApp = $Found | Select-Object -First 1; break }
    }

    $NextDNSExePaths = @(
        "$env:ProgramFiles\NextDNS\nextdns.exe",
        "${env:ProgramFiles(x86)}\NextDNS\nextdns.exe",
        "$env:LOCALAPPDATA\NextDNS\nextdns.exe",
        "$env:APPDATA\NextDNS\nextdns.exe"
    )
    $NextDNSExe  = $NextDNSExePaths | Where-Object { Test-Path $_ } | Select-Object -First 1
    $NextDNSSvc  = Get-Service -ErrorAction SilentlyContinue |
        Where-Object { $_.ServiceName -match "(?i)nextdns" -or $_.DisplayName -match "(?i)nextdns" } |
        Select-Object -First 1
    $NextDNSProc = Get-Process -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match "(?i)nextdns" } | Select-Object -First 1

    $script:NextDNSInstalled = $NextDNSApp -or $NextDNSExe -or $NextDNSSvc

    if ($script:NextDNSInstalled) {
        $Version = if ($NextDNSApp) { $NextDNSApp.DisplayVersion } else { "?" }
        Add-Result "NextDNS" "Installation" "Detected v$Version" "OK" "DNS"

        if ($NextDNSSvc) {
            $SvcS = if ($NextDNSSvc.Status -eq "Running") { "OK" } else { "WARNING" }
            Add-Result "NextDNS" "Service" "$($NextDNSSvc.Status) ($($NextDNSSvc.ServiceName))" $SvcS "DNS"
        }
        if ($NextDNSProc) {
            $MemMB = [Math]::Round($NextDNSProc.WorkingSet64 / 1MB, 1)
            Add-Result "NextDNS" "Process" "PID $($NextDNSProc.Id) — $MemMB MB" "OK" "DNS"
        }

        $ConfigPaths = @(
            "$env:ProgramData\NextDNS\config",
            "$env:APPDATA\NextDNS\config",
            "$env:LOCALAPPDATA\NextDNS\config"
        )
        $ConfigContent = $null
        foreach ($P in $ConfigPaths) {
            if (Test-Path $P) {
                try { $ConfigContent = Get-Content $P -Raw -ErrorAction Stop; break }
                catch {}
            }
        }

        if ($ConfigContent) {
            if ($ConfigContent -match "profile[=\s]+([a-zA-Z0-9]+)") {
                Add-Result "NextDNS" "Profile ID" (Hide-NextDnsId $Matches[1]) "OK" "DNS"
            }
            $Mode = "Classic DNS (port 53)"
            if ($ConfigContent -match "(?i)doh|dns-over-https|https")  { $Mode = "DoH (DNS-over-HTTPS port 443)" }
            elseif ($ConfigContent -match "(?i)dot|dns-over-tls|tls")  { $Mode = "DoT (DNS-over-TLS port 853)" }
            Add-Result "NextDNS" "Transport mode" $Mode "OK" "DNS"
        }
        else {
            try {
                $RegConfig = Get-ItemProperty "HKLM:\SOFTWARE\NextDNS" -ErrorAction Stop
                if ($RegConfig.ProfileID) {
                    Add-Result "NextDNS" "Profile ID (registry)" (Hide-NextDnsId ([string]$RegConfig.ProfileID)) "OK" "DNS"
                }
            }
            catch {
                Add-Result "NextDNS" "Configuration" "Config via app UI" "INFO" "DNS"
            }
        }

        # Check DNS servers = NextDNS
        try {
            $ActualDNS = Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop |
                Where-Object { $_.ServerAddresses.Count -gt 0 } |
                ForEach-Object { $_.ServerAddresses } |
                Where-Object { $_ -ne "127.0.0.1" -and $_ -notmatch "^0\." } |
                Sort-Object -Unique

            $IsNextDNSIP   = $ActualDNS | Where-Object { $_ -match "^45\.90\.(2[89]|3[01])\." }
            $IsLocalhost   = $ActualDNS | Where-Object { $_ -match "^(127\.0\.0\.1|::1)$" }

            # [NEW 44] ACTIVE PROOF instead of an assumption: test.nextdns.io is reached through the OS resolver and answers with the protocol
            # and profile NextDNS saw. "NextDNS intercepts before the router" used to be reported OK whatever the real situation.
            $script:NextDnsProof = Get-NextDnsProof
            $NV      = Get-NextDnsVerdict $script:NextDnsProof
            $DnsList = if ($ActualDNS) { " (system DNS: $($ActualDNS -join ', '))" } else { "" }
            if ($script:NextDnsProof.Ok) {
                Add-Result "NextDNS" "Active DNS" "$($NV.Text)$DnsList" $NV.Statut "DNS"
            }
            elseif ($IsNextDNSIP -or $IsLocalhost) {
                Add-Result "NextDNS" "Active DNS" "System DNS points to NextDNS ($($ActualDNS -join ', ')) — configuration only, test.nextdns.io not reachable" "OK" "DNS"
            }
            else {
                Add-Result "NextDNS" "Active DNS" "Not verified: system DNS is $($ActualDNS -join ', ') and test.nextdns.io did not answer ($($script:NextDnsProof.Error))" "UNKNOWN" "DNS"
            }
        }
        catch {
            Add-Result "NextDNS" "DNS check" "Could not verify" "UNKNOWN" "DNS"
        }

        # NextDNS latency test
        foreach ($IP in @("45.90.28.1", "45.90.30.1")) {
            $R = Measure-TcpLatency -Target $IP -Port 53      # [NEW 34] median of 3 probes
            if ($R.Success) {
                $Ms   = [int][Math]::Round($R.Median, 0)
                $LatS = if ($Ms -le 50) {"OK"} elseif ($Ms -le 150) {"WARNING"} else {"ERROR"}
                Add-Result "NextDNS" "Latency $IP (TCP/53)" "$Ms ms (median of $($R.Count)/$($R.Samples))" $LatS "DNS"
            }
            else {
                $R2 = Measure-TcpLatency -Target $IP -Port 443
                if ($R2.Success) {
                    $Ms   = [int][Math]::Round($R2.Median, 0)
                    $LatS = if ($Ms -le 50) {"OK"} elseif ($Ms -le 150) {"WARNING"} else {"ERROR"}
                    Add-Result "NextDNS" "Latency $IP (DoH/443)" "$Ms ms (median of $($R2.Count)/$($R2.Samples))" $LatS "DNS"
                }
                else {
                    Add-Result "NextDNS" "Server $IP" "Not directly reachable (normal if DoH via app)" "INFO" "DNS"
                }
            }
        }
    }
    else {
        Add-Result "NextDNS" "Installation" "Not detected" "INFO" "DNS"
    }
}
catch {
    Add-Result "NextDNS" "NextDNS analysis" "Error: $_" "UNKNOWN" "DNS"
}

#endregion

#region WINDOWS DNS OVER HTTPS

Show-Step "Checking Windows DoH..." 18

try {
    $DoHKey = "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters"
    $DoHReg = Get-ItemProperty -Path $DoHKey -Name "EnableAutoDoh" -ErrorAction Stop
    $DoHMode = switch ($DoHReg.EnableAutoDoh) {
        0 { "Disabled" }
        1 { "Automatic (if server supports it)" }
        2 { "Forced (everything goes through DoH)" }
        default { "Unknown ($($DoHReg.EnableAutoDoh))" }
    }
    $DoHS = if ($DoHReg.EnableAutoDoh -ge 1) { "OK" } else { "INFO" }
    Add-Result "DoH Windows" "Native DNS-over-HTTPS" $DoHMode $DoHS "DNS"
}
catch {
    if ($script:NextDNSInstalled) {
        # [NEW 44] The absence of the Windows registry value used to be reported as "handled by NextDNS": now backed by the proof
        $NP = $script:NextDnsProof
        if ($NP -and $NP.Ok -and $NP.Status -eq "ok" -and $NP.Protocol -match '(?i)^(DOH|DOT|DOQ|DOH3)') {
            Add-Result "DoH Windows" "DNS-over-HTTPS" "Handled by NextDNS (verified: test.nextdns.io reports $($NP.Protocol))" "OK" "DNS"
        }
        else {
            Add-Result "DoH Windows" "DNS-over-HTTPS" "Windows DoH not configured and NextDNS encryption not verified" "INFO" "DNS"
        }
    }
    else {
        Add-Result "DoH Windows" "Native DNS-over-HTTPS" "Not configured (classic unencrypted DNS)" "INFO" "DNS"
    }
}

#endregion

#region INTERNET CONNECTIVITY

Show-Step "Testing Internet connectivity..." 20

$InternetOK       = $false
$DNSProveInternet = $false
$TestDomains      = @("google.com","microsoft.com","cloudflare.com")
$ResolvedCount    = 0
$TotalLatMs       = 0

foreach ($Domain in $TestDomains) {
    $R = Resolve-WithLatency -Name $Domain
    if ($R.Success) { $ResolvedCount++; $TotalLatMs += $R.LatMs }
}

if ($ResolvedCount -ge 2) {
    $InternetOK       = $true
    $DNSProveInternet = $true
    $AvgLat = if ($ResolvedCount -gt 0) { [Math]::Round($TotalLatMs / $ResolvedCount, 0) } else { 0 }
    Add-Result "Internet" "DNS resolution" "$ResolvedCount/$($TestDomains.Count) domains — avg latency $AvgLat ms" "OK" "Connectivity"
}
else {
    Add-Result "Internet" "DNS resolution" "Failed ($ResolvedCount/$($TestDomains.Count))" "WARNING" "Connectivity"
}

try {
    $RealDNS = Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop |
        Where-Object { $_.ServerAddresses.Count -gt 0 } |
        ForEach-Object { $_.ServerAddresses } |
        Where-Object { $_ -notmatch "^(0\.|127\.0\.0\.1)" } |
        Sort-Object -Unique

    foreach ($DNS in $RealDNS) {
        $R = Measure-TcpLatency -Target $DNS -Port 53      # [NEW 34] median of 3 probes
        if ($R.Success) {
            $InternetOK = $true
            $Ms = [int][Math]::Round($R.Median, 0)
            $LS = if ($Ms -le 50) {"OK"} elseif ($Ms -le 150) {"WARNING"} else {"ERROR"}
            Add-Result "Internet" "DNS $DNS (TCP/53)" "$Ms ms (median of $($R.Count)/$($R.Samples))" $LS "Connectivity"
        }
        else {
            $UdpLat = @()
            for ($k = 0; $k -lt 3; $k++) {
                $Q = Resolve-WithLatency -Name "google.com" -Server $DNS
                if ($Q.Success) { $UdpLat += [double]$Q.LatMs }
            }
            if ($UdpLat.Count -gt 0) {
                $InternetOK = $true
                $Ms = [int][Math]::Round((Get-Median $UdpLat), 0)
                $LS = if ($Ms -le 50) {"OK"} elseif ($Ms -le 150) {"WARNING"} else {"ERROR"}
                Add-Result "Internet" "DNS $DNS (UDP)" "Responds — $Ms ms (median of $($UdpLat.Count)/3)" $LS "Connectivity"
            }
            elseif (-not $DNSProveInternet) {
                Add-Result "Internet" "DNS $DNS" "Not responding" "WARNING" "Connectivity"
            }
        }
    }
}
catch {
    Add-Result "Internet" "Active DNS" "Could not read" "UNKNOWN" "Connectivity"
}

# [NEW 40] Independent proof of Internet access. DNS answers alone (local cache, router, hosts file) do not prove it: connect to well-known
# IP literals on 443 (no DNS involved) and reuse the HTTP connectivity test of the captive-portal section.
$TcpProof = ""
foreach ($ProofIP in @("1.1.1.1", "9.9.9.9", "8.8.8.8")) {
    $PR = Test-TCPConnect -Target $ProofIP -Port 443 -TimeoutMs 2000
    if ($PR.Success) { $TcpProof = "TCP 443 to $ProofIP in $($PR.LatMs) ms"; break }
}
$IV = Get-InternetVerdict -TcpProof $TcpProof -HttpOk ([bool]$script:NcsiOK) -HttpResponded ([bool]$script:NcsiResponded) `
        -HttpTested ([bool]$script:NcsiTested) -DnsEvidence ($InternetOK -or $DNSProveInternet)
Add-Result "Internet" "General connectivity" $IV.Text $IV.Statut "Connectivity"

#endregion

#region DNS RESOLUTION

Show-Step "Testing DNS resolution + anti-hijacking..." 23

$KnownIPRanges = @{
    "google.com"     = @("142.250.","142.251.","172.217.","172.253.","216.58.","216.239.","74.125.","66.102.","64.233.")
    "microsoft.com"  = @("20.","13.","40.","104.47.","104.208.","150.171.","131.253.","207.68.","65.52.","23.96.","52.96.")
    "cloudflare.com" = @("104.16.","104.17.","198.41.","162.158.","172.64.","172.65.","172.66.","172.67.","172.68.","172.69.","172.70.","172.71.")
}

foreach ($Domain in @("google.com","microsoft.com","cloudflare.com")) {
    $R = Resolve-WithLatency -Name $Domain
    if ($R.Success) {
        $IPOk = $false
        foreach ($Range in $KnownIPRanges[$Domain]) {
            if ($R.IP.StartsWith($Range)) { $IPOk = $true; break }
        }
        $LS = if ($R.LatMs -le 100) {"OK"} elseif ($R.LatMs -le 200) {"WARNING"} else {"ERROR"}
        if ($IPOk) {
            Add-Result "DNS" "$Domain resolution" "$($R.IP) — $($R.LatMs) ms" $LS "DNS"
        }
        else {
            Add-Result "DNS" "$Domain resolution" "$($R.IP) — unexpected IP (possible hijacking?)" "WARNING" "DNS"
        }
    }
    else {
        Add-Result "DNS" "$Domain resolution" "Failed" "ERROR" "DNS"
    }
}

# [NEW 35] Uncached resolver latency. The per-domain figures above are cache hits (the same names were just resolved in the Internet section);
# random labels under well-known zones always miss the cache, so they measure the real round trip to the upstream resolver.
# The same probe detects NXDOMAIN hijacking: a provider that answers for names that cannot exist.
try {
    $NxZones  = @("google.com","microsoft.com","cloudflare.com","wikipedia.org","example.com")
    $NxLat    = @()
    $NxAnswer = 0
    foreach ($Zone in $NxZones) {
        $Label = "nx" + [guid]::NewGuid().ToString("N").Substring(0, 12)
        $SWn   = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            $Ans = Resolve-DnsName -Name "$Label.$Zone" -Type A -DnsOnly -NoHostsFile -ErrorAction Stop
            $SWn.Stop()
            $NxLat += $SWn.Elapsed.TotalMilliseconds
            if (@($Ans | Where-Object { $_.Type -eq "A" }).Count -gt 0) { $NxAnswer++ }
        }
        catch {
            $SWn.Stop()
            # NXDOMAIN is the EXPECTED answer here (DNS_ERROR_RCODE_NAME_ERROR = 9003); anything else (timeout...) is not a usable sample
            $IsNx = ($_.FullyQualifiedErrorId -match "RCODE_NAME_ERROR") -or
                    ($_.Exception -is [System.ComponentModel.Win32Exception] -and $_.Exception.NativeErrorCode -eq 9003) -or
                    ($_.Exception.Message -match "does not exist|n.existe pas")
            if ($IsNx) { $NxLat += $SWn.Elapsed.TotalMilliseconds }
        }
    }
    if ($NxLat.Count -ge 3) {
        $St  = Get-LatencyStats $NxLat
        $NxS = if ($St.Median -le 100) { "OK" } elseif ($St.Median -le 250) { "WARNING" } else { "ERROR" }
        Add-Result "DNS" "DNS uncached latency" "Median $(Format-Ms $St.Median) ms | Min $(Format-Ms $St.Min) ms | Max $(Format-Ms $St.Max) ms ($($NxLat.Count)/$($NxZones.Count) random non-existent names)" $NxS "DNS"
        if ($NxAnswer -ge 3) {
            Add-Result "DNS" "NXDOMAIN behaviour" "$NxAnswer/$($NxZones.Count) non-existent names resolved to an address — NXDOMAIN hijacking, wildcard sinkhole or ad-redirect by the DNS provider" "WARNING" "DNS"
        }
        else {
            Add-Result "DNS" "NXDOMAIN behaviour" "Non-existent names return NXDOMAIN (no hijacking)" "OK" "DNS"
        }
    }
    else {
        Add-Result "DNS" "DNS uncached latency" "Could not measure ($($NxLat.Count)/$($NxZones.Count) usable answers)" "UNKNOWN" "DNS"
    }
}
catch {
    Add-Result "DNS" "DNS uncached latency" "Error: $_" "UNKNOWN" "DNS"
}

#endregion

#region DNS LEAK

# [NEW 04] DNS leak detection
# [NEW 45] Evidence-based. The former test looked at established TCP/53 connections only (DNS is mostly UDP and lasts milliseconds), so it almost
# always said "no leak". Now: NextDNS proof (NextDNS section), DNS connections outside NextDNS on TCP 53 / 853 (IPv4 + IPv6), and name-resolution
# leak risks (LLMNR, smart multi-homed resolution). UDP/53 traffic itself is NOT captured by this snapshot.
Show-Step "Detecting DNS leak..." 26

# --- name-resolution leak risks (independent of NextDNS) ---
try {
    $DnsPol = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"
    $Llmnr  = try { (Get-ItemProperty -Path $DnsPol -Name "EnableMulticast" -ErrorAction Stop).EnableMulticast } catch { $null }
    if ($Llmnr -eq 0) {
        Add-Result "DNS Leak" "LLMNR" "Disabled by policy" "OK" "DNS"
    }
    else {
        Add-Result "DNS Leak" "LLMNR" "Enabled (default): names that DNS cannot resolve are asked to the whole LAN by multicast — spoofable (Responder-type attacks)" "WARNING" "DNS"
    }

    $UpIdx    = @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq "Up" } | ForEach-Object { $_.ifIndex })
    $MultiDns = @(Get-DnsClientServerAddress -ErrorAction Stop |
                  Where-Object { $_.ServerAddresses.Count -gt 0 -and $UpIdx -contains $_.InterfaceIndex } |
                  ForEach-Object { $_.InterfaceIndex } | Sort-Object -Unique)
    $Smhnr    = try { (Get-ItemProperty -Path $DnsPol -Name "DisableSmartNameResolution" -ErrorAction Stop).DisableSmartNameResolution } catch { $null }
    if ($MultiDns.Count -lt 2) {
        Add-Result "DNS Leak" "Smart multi-homed resolution" "Not exposed: $($MultiDns.Count) active interface(s) with DNS servers" "OK" "DNS"
    }
    elseif ($Smhnr -eq 1) {
        Add-Result "DNS Leak" "Smart multi-homed resolution" "Disabled by policy ($($MultiDns.Count) active interfaces with DNS servers)" "OK" "DNS"
    }
    else {
        Add-Result "DNS Leak" "Smart multi-homed resolution" "$($MultiDns.Count) active interfaces have DNS servers and Windows may query all of them in parallel — queries can leave outside NextDNS" "WARNING" "DNS"
    }
}
catch { Add-Result "DNS Leak" "Name-resolution analysis" "Could not analyze: $_" "UNKNOWN" "DNS" }

# --- NextDNS path + DNS connections outside NextDNS ---
if ($script:NextDNSInstalled) {
    try {
        $ConfiguredDNS = @(Get-DnsClientServerAddress -ErrorAction Stop | ForEach-Object { $_.ServerAddresses } |
            ForEach-Object { ([string]$_) -replace '%.*$', '' } | Sort-Object -Unique)

        $Foreign = @()
        foreach ($Conn in @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object { $_.RemotePort -in @(53, 853) })) {
            if (Test-DnsAddressExpected -Ip ([string]$Conn.RemoteAddress) -Configured $ConfiguredDNS) { continue }
            $Foreign += [PSCustomObject]@{ Proc = (Get-ProcName $Conn.OwningProcess); Addr = [string]$Conn.RemoteAddress; Port = $Conn.RemotePort }
        }
        foreach ($F in $Foreign) {
            Add-Result "DNS Leak" "DNS leak detected" "$($F.Proc) → $($F.Addr):$($F.Port) (outside NextDNS)" "WARNING" "DNS"
        }

        if ($Foreign.Count -eq 0) {
            $NV = Get-NextDnsVerdict $script:NextDnsProof
            if ($NV.Statut -eq "OK") {
                Add-Result "DNS Leak" "DNS leak" "No leak seen — $($NV.Text); no DNS connection (TCP 53 / 853) outside NextDNS. Snapshot: UDP/53 traffic is not captured" "OK" "DNS"
            }
            elseif ($NV.Statut -eq "UNKNOWN") {
                Add-Result "DNS Leak" "DNS leak" "NextDNS path not verified ($($NV.Text)); no DNS connection (TCP 53 / 853) outside NextDNS was seen" "UNKNOWN" "DNS"
            }
            else {
                # the problem is already scored once in NextDNS > Active DNS: not penalised twice
                Add-Result "DNS Leak" "DNS leak" "See NextDNS > Active DNS: $($NV.Text)" "INFO" "DNS"
            }
        }
    }
    catch {
        Add-Result "DNS Leak" "DNS leak analysis" "Could not analyze: $_" "UNKNOWN" "DNS"
    }
}
else {
    Add-Result "DNS Leak" "DNS leak" "NextDNS not installed — analysis not applicable" "INFO" "DNS"
}

#endregion

#region NEXTDNS BYPASS DETECTION

# [NEW 45] The TCP/53 part moved to the DNS LEAK section. Here: encrypted-DNS bypass (live connections to public DoH resolvers and the DoH settings
# of the browsers, which resolve names themselves and never ask the system resolver).
Show-Step "Detecting DNS bypass..." 28

if ($script:NextDNSInstalled) {
    try {
        $Bypass   = @()
        $DohConns = @(Get-NetTCPConnection -State Established -ErrorAction Stop |
            Where-Object { $_.RemotePort -eq 443 -and $_.OwningProcess -ne $PID -and (Test-KnownDohIp ([string]$_.RemoteAddress)) })
        foreach ($C in $DohConns) {
            $Bypass += "$(Get-ProcName $C.OwningProcess) → $($C.RemoteAddress):443 (public DoH resolver)"
        }

        $BrowserCfg = @(Get-BrowserDohConfig)
        foreach ($Cfg in $BrowserCfg) {
            $V = Get-DohBypassVerdict $Cfg
            if ($V -eq "Bypass") {
                $Bypass += "$($Cfg.Browser): secure DNS → $(Format-DohTemplate $Cfg.Templates) ($($Cfg.Source))"
            }
            elseif ($V -eq "Check") {
                Add-Result "Bypass DNS" "$($Cfg.Browser) secure DNS" "Secure DNS enabled with a provider chosen in the browser ($($Cfg.Source)) — check that it is NextDNS" "INFO" "DNS"
            }
        }
        foreach ($B in $Bypass) { Add-Result "Bypass DNS" "NextDNS bypass app" $B "WARNING" "DNS" }

        if ($Bypass.Count -eq 0) {
            $Seen = if ($BrowserCfg.Count -gt 0) { (($BrowserCfg | ForEach-Object { "$($_.Browser): $($_.Mode)" }) -join ", ") } else { "no browser DoH setting found" }
            Add-Result "Bypass DNS" "NextDNS bypass" "No bypass seen: no live connection to a public DoH resolver; browser DoH settings — $Seen" "OK" "DNS"
        }
    }
    catch {
        Add-Result "Bypass DNS" "Bypass analysis" "Could not analyze: $_" "UNKNOWN" "DNS"
    }
}

#endregion

#region IPV6 LEAK

# [NEW 09] IPv6 leak detection
# If IPv6 is active but the IPv6 DNS doesn't go through NextDNS, IPv6 queries may bypass filtering
# [NEW 46] No hard-coded ISP prefixes (a rogue server inside the ISP range used to be accepted): each server is classified from the machine's own facts.
Show-Step "Detecting IPv6 leak..." 30

try {
    $IPv6Adapters = Get-NetAdapterBinding -ComponentID ms_tcpip6 -ErrorAction Stop |
        Where-Object { $_.Enabled }

    if ($IPv6Adapters -and $script:NextDNSInstalled) {

        $IPv6DNS = @(Get-DnsClientServerAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue |
            Where-Object { $_.ServerAddresses.Count -gt 0 } |
            ForEach-Object { $_.ServerAddresses } |
            Sort-Object -Unique)

        $LocalV6 = @(Get-Ipv6LocalPrefixes)                                                   # [FIX 60]

        # MAC of the gateway: an IPv6 DNS server whose EUI-64 address encodes this MAC is the router itself
        $GwMac = Get-GatewayMac ([string]$GatewayIP)

        $Classes = @($IPv6DNS | ForEach-Object { [PSCustomObject]@{ Dns = [string]$_; Class = (Get-Ipv6DnsClass -Dns ([string]$_) -LocalAddrs $LocalV6 -GwMac $GwMac) } })
        $Ext = @($Classes | Where-Object { $_.Class -eq "External" })
        $On  = @($Classes | Where-Object { $_.Class -eq "OnLink" })
        $Nx  = @($Classes | Where-Object { $_.Class -eq "NextDns" })
        $Rt  = @($Classes | Where-Object { $_.Class -eq "Router" })

        if ($Nx.Count -gt 0) {
            Add-Result "IPv6 Leak" "IPv6 DNS" "NextDNS IPv6 active — no leak" "OK" "DNS"
        }
        elseif ($Ext.Count -gt 0) {
            Add-Result "IPv6 Leak" "IPv6 DNS" "IPv6 DNS ($($Ext.Dns -join ', ')) outside NextDNS — possible IPv6 leak" "WARNING" "DNS"
        }
        elseif ($On.Count -gt 0) {
            Add-Result "IPv6 Leak" "IPv6 DNS" "IPv6 DNS ($($On.Dns -join ', ')) is another device on the local network, not the gateway — check that it is yours (Pi-hole...) and not a rogue router advertisement" "INFO" "DNS"
        }
        elseif ($Classes.Count -gt 0) {
            $Why = if ($Rt.Count -gt 0) { "the router itself (its EUI-64 address matches the gateway MAC $GwMac)" } else { "link-local / private addresses only" }
            Add-Result "IPv6 Leak" "IPv6 DNS" "IPv6 DNS is local: $Why — no leak" "OK" "DNS"
        }
        else {
            Add-Result "IPv6 Leak" "IPv6 DNS" "No IPv6 DNS configured — IPv6 not filtered" "INFO" "DNS"
        }
    }
    elseif (-not $IPv6Adapters) {
        Add-Result "IPv6 Leak" "IPv6" "Disabled — no IPv6 leak risk" "OK" "DNS"
    }
    else {
        Add-Result "IPv6 Leak" "IPv6 Leak" "Analysis not applicable (NextDNS absent)" "INFO" "DNS"
    }
}
catch {
    Add-Result "IPv6 Leak" "IPv6 leak analysis" "Error: $_" "UNKNOWN" "DNS"
}

#endregion

#region WINDOWS FIREWALL

Show-Step "Analyzing Windows Firewall..." 32

try {
    foreach ($P in (Get-NetFirewallProfile -ErrorAction Stop)) {
        $FwVal = if ($P.Enabled) { "Active" } else { "INACTIVE" }
        $FwStat = if ($P.Enabled) { "OK" } else { "ERROR" }
        Add-Result "Firewall" "$($P.Name) profile" $FwVal $FwStat "Security"
    }
}
catch { Add-Result "Firewall" "Analysis" "Error: $_" "ERROR" "Security" }

#endregion

#region NETWORK PROFILE

Show-Step "Analyzing network profile..." 34

try {
    foreach ($P in (Get-NetConnectionProfile -ErrorAction Stop)) {
        $Label = switch ($P.NetworkCategory) {
            "Public"              { "Public (most restrictive)" }
            "Private"             { "Private (trusted network)" }
            "DomainAuthenticated" { "Domain (enterprise)" }
            default               { $P.NetworkCategory }
        }
        Add-Result "Network Profile" $P.Name $Label "OK" "Security"
    }
}
catch { Add-Result "Network Profile" "Analysis" "Error: $_" "UNKNOWN" "Security" }

#endregion

#region LISTENING TCP PORTS

Show-Step "Analyzing listening TCP ports..." 36

try {
    $Listeners = Get-NetTCPConnection -State Listen -ErrorAction Stop

    $PortsCritiques = @{
        21=  "FTP (unencrypted)";  22 = "SSH"; 23 = "Telnet (unencrypted)"
        25 = "SMTP"; 110 = "POP3 (unencrypted)"; 143 = "IMAP (unencrypted)"
        1433 = "SQL Server"; 1521 = "Oracle DB"; 3306 = "MySQL"
        5432 = "PostgreSQL"; 27017 = "MongoDB"; 5900 = "VNC"
    }
    $PortsSensibles = @{
        445 = "SMB"; 3389 = "RDP"; 8080 = "HTTP alt"; 8443 = "HTTPS alt"
        8888 = "HTTP dev"; 9090 = "HTTP admin"; 4000 = "Dev port"; 5000 = "Dev port"; 7000 = "Dev port"
    }
    $AlreadyReported = @{}

    foreach ($Conn in $Listeners) {
        $Port    = $Conn.LocalPort
        $LocalIP = $Conn.LocalAddress
        # [NEW 43] "exposed" = reachable from the network: the wildcard address AND any non-loopback address (a service bound to the LAN IP is exposed too)
        $Wild    = ($LocalIP -eq "0.0.0.0" -or $LocalIP -eq "::")
        $Exposed = ($LocalIP -notmatch '^(127\.|::1$)')
        $Key     = "$Port-$LocalIP"
        if ($AlreadyReported.ContainsKey($Key)) { continue }
        $AlreadyReported[$Key] = $true

        $ProcN = Get-ProcName $Conn.OwningProcess
        $ProcP = Get-ProcPath $Conn.OwningProcess
        $ExpL  = if ($Wild) { "EXPOSED on network (0.0.0.0)" } elseif ($Exposed) { "EXPOSED on the LAN ($LocalIP)" } else { "Local ($LocalIP)" }

        if ($PortsCritiques.ContainsKey($Port)) {
            $S = if ($Exposed) { "ERROR" } else { "WARNING" }
            $D = "$($PortsCritiques[$Port]) — $ExpL — $ProcN"
            if ($ProcP) { $D += " ($ProcP)" }
            Add-Result "TCP Ports" "Port $Port" $D $S "Security"
        }
        elseif ($PortsSensibles.ContainsKey($Port)) {
            $S = if ($Exposed) { "WARNING" } else { "INFO" }
            $D = "$($PortsSensibles[$Port]) — $ExpL — $ProcN"
            if ($ProcP) { $D += " ($ProcP)" }
            Add-Result "TCP Ports" "Port $Port" $D $S "Security"
        }
        elseif ($Exposed -and $Port -lt 49152) {
            # [NEW 43] identity (real path + signature) instead of a name list: only unsigned / tampered / masquerading executables are reported here
            $PI = Get-ProcInfo -ProcId $Conn.OwningProcess
            $S  = Get-TrustStatut -Level $PI.Level -Context "Listener"
            if ($S -in @("WARNING", "ERROR")) {
                $D = "Non-standard exposed — $($PI.Name) ($($PI.Reason))"
                if ($PI.Path) { $D += " — $($PI.Path)" }
                Add-Result "TCP Ports" "Port $Port exposed" $D $S "Security"
            }
        }
    }

    Add-Result "TCP Ports" "Total TCP ports" "$(@($Listeners | Select-Object -ExpandProperty LocalPort -Unique).Count) ports listening" "INFO" "Security"
}
catch { Add-Result "TCP Ports" "Analysis" "Error: $_" "UNKNOWN" "Security" }

#endregion

#region UDP PORTS

Show-Step "Analyzing UDP ports..." 39

try {
    $UDPListeners = Get-NetUDPEndpoint -ErrorAction Stop
    $PortsUDPCritiques = @{
        53   = "Local DNS"; 137 = "NetBIOS Name Service"; 138 = "NetBIOS Datagram"
        161  = "SNMP"; 1900 = "SSDP/UPnP"; 5353 = "mDNS"
    }
    $AlreadyUDP = @{}

    foreach ($UDP in $UDPListeners) {
        $Port    = $UDP.LocalPort
        $LocalIP = $UDP.LocalAddress
        if (-not $PortsUDPCritiques.ContainsKey($Port)) { continue }
        $Key = "$Port-$LocalIP"
        if ($AlreadyUDP.ContainsKey($Key)) { continue }
        $AlreadyUDP[$Key] = $true

        $ProcN    = Get-ProcName $UDP.OwningProcess
        $Exposed  = ($LocalIP -notmatch '^(127\.|::1$)')       # [NEW 43] any non-loopback address, not only the wildcard
        $IsWL     = ((Get-ProcInfo -ProcId $UDP.OwningProcess).Level -eq "Windows")
        $S        = if ($Port -eq 161 -and $Exposed) {"ERROR"} elseif ($IsWL) {"INFO"} elseif ($Exposed) {"WARNING"} else {"INFO"}
        $ExpL     = if ($Exposed) {"exposed on network"} else {"local ($LocalIP)"}

        Add-Result "UDP Ports" "UDP/$Port ($ExpL)" "$($PortsUDPCritiques[$Port]) — $ProcN" $S "Security"
    }

    Add-Result "UDP Ports" "Total UDP ports" "$(@($UDPListeners | Select-Object -ExpandProperty LocalPort -Unique).Count) ports" "INFO" "Security"
}
catch { Add-Result "UDP Ports" "UDP Analysis" "Error: $_" "UNKNOWN" "Security" }

#endregion

#region SUSPICIOUS PROCESSES ON 0.0.0.0

# [NEW 43] Identity-based: every listener reachable from the network is checked by the real path of its executable and its Authenticode signature.
# (The former name allowlist - "svchost", "chrome", "dns"... - let any binary carrying one of those names through, and ports >= 49152 were ignored.)
Show-Step "Detecting suspicious listening processes..." 42

try {
    $ExposedListeners = @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object { $_.LocalAddress -notmatch '^(127\.|::1$)' })

    $ByProc = @{}
    foreach ($Conn in $ExposedListeners) {
        $PI = Get-ProcInfo -ProcId $Conn.OwningProcess
        if ($PI.Level -eq "Windows") { continue }
        $Key = "$($PI.Name)|$($PI.Path)"
        if (-not $ByProc.ContainsKey($Key)) { $ByProc[$Key] = [PSCustomObject]@{ Info = $PI; Ports = @() } }
        $ByProc[$Key].Ports += $Conn.LocalPort
    }
    $Verified = @($ExposedListeners | ForEach-Object { $_.OwningProcess } | Sort-Object -Unique).Count

    if ($ByProc.Count -eq 0) {
        Add-Result "Processes" "Exposed listeners" "No non-Windows process listens on the network ($Verified process(es) verified: real path + signature)" "OK" "Security"
    }
    else {
        foreach ($K in ($ByProc.Keys | Sort-Object)) {
            $I = $ByProc[$K].Info
            $S = Get-TrustStatut -Level $I.Level -Context "Listener"
            $D = "Ports: $((($ByProc[$K].Ports | Sort-Object -Unique) -join ', ')) | $($I.Reason)"
            if ($I.Path) { $D += " | $($I.Path)" }
            Add-Result "Processes" "Exposed: $($I.Name)" $D $S "Security"
        }
    }
}
catch { Add-Result "Processes" "Process analysis" "Error: $_" "UNKNOWN" "Security" }

#endregion

#region ESTABLISHED CONNECTIONS

# [NEW 49] The former check flagged ANY program talking to one of 8 hard-coded ports (a game on 9999, an IRC client...). The port is now judged
# together with the identity of the process (path + signature): a backdoor-style port is an ERROR only for an UNTRUSTED executable.
Show-Step "Analyzing established connections..." 45

try {
    $Established = @(Get-NetTCPConnection -State Established -ErrorAction Stop |
        Where-Object { $_.RemoteAddress -notin @("127.0.0.1", "::1") })

    $RiskBad = 0
    foreach ($C in $Established) {
        if ($C.OwningProcess -eq $PID) { continue }                        # the script itself (its own probes)
        if (-not (Test-RiskPort -Port $C.RemotePort)) { continue }         # identity is only resolved for ports that matter
        $PI   = Get-ProcInfo -ProcId $C.OwningProcess
        $Risk = Get-ConnectionRisk -Port $C.RemotePort -Level $PI.Level
        if (-not $Risk) { continue }
        $Label = if ($Risk.Statut -eq "INFO" -or $Risk.Kind -like "remote-admin*") { "Remote administration (port $($C.RemotePort))" } else { "Suspicious port $($C.RemotePort)" }
        $Det   = "$($C.RemoteAddress) via $($PI.Name) — $($Risk.Kind); $($PI.Reason)"
        if ($PI.Path) { $Det += " ($($PI.Path))" }
        if ($Risk.Statut -in @("ERROR", "WARNING")) { $RiskBad++ }
        Add-Result "Connections" $Label $Det $Risk.Statut "Security"
    }

    if ($RiskBad -eq 0) {
        Add-Result "Connections" "Suspicious connections" "None detected (backdoor-style ports are judged with the process identity)" "OK" "Security"
    }
    Add-Result "Connections" "Total connections" "$($Established.Count) established TCP connections" "INFO" "Security"
}
catch { Add-Result "Connections" "Analysis" "Error: $_" "UNKNOWN" "Security" }

#endregion

#region OUTBOUND CONNECTIONS

# [NEW 05] Analysis of active outbound connections with source process
# [NEW 43] Every external connection (any port but DNS) is attributed to a verified process identity; no more "first 15 addresses sorted by IP".
Show-Step "Analyzing outbound connections..." 47

try {
    $ScriptProcID = $PID      # exclude the script itself
    $Outbound = @(Get-NetTCPConnection -State Established -ErrorAction Stop |
        Where-Object {
            -not (Test-PrivateIp ([string]$_.RemoteAddress)) -and
            $_.RemoteAddress -ne "0.0.0.0" -and
            $_.RemotePort -notin @(53, 853) -and
            $_.OwningProcess -ne $ScriptProcID
        })

    if ($Outbound.Count -gt 0) {
        $ByProc = @{}
        foreach ($C in $Outbound) {
            $PI  = Get-ProcInfo -ProcId $C.OwningProcess
            $Key = "$($PI.Name)|$($PI.Path)"
            if (-not $ByProc.ContainsKey($Key)) { $ByProc[$Key] = [PSCustomObject]@{ Info = $PI; Dest = @() } }
            $ByProc[$Key].Dest += "$($C.RemoteAddress):$($C.RemotePort)"
        }
        $OutBad = 0
        foreach ($K in ($ByProc.Keys | Sort-Object)) {
            $I   = $ByProc[$K].Info
            $IPs = (($ByProc[$K].Dest | Select-Object -Unique | Select-Object -First 5) -join ", ")
            $S   = Get-TrustStatut -Level $I.Level -Context "Outbound"
            if ($S -eq "OK") { $S = "INFO" }
            if ($S -in @("WARNING", "ERROR")) { $OutBad++ }
            $Tag = ""
            if ($I.Level -notin @("Windows", "Signed")) { $Tag = " | $($I.Reason)"; if ($I.Path) { $Tag += " | $($I.Path)" } }
            Add-Result "Outbound" $I.Name "$IPs$Tag" $S "Security"
        }
        if ($OutBad -eq 0) {
            Add-Result "Outbound" "Outbound processes" "Every process with an external connection is signed or in a standard location" "OK" "Security"
        }
    }
    else {
        Add-Result "Outbound" "Outbound connections" "No active outbound connection" "INFO" "Security"
    }
}
catch { Add-Result "Outbound" "Outbound analysis" "Error: $_" "UNKNOWN" "Security" }

#endregion

#region ROOT CERTIFICATES

# [NEW 06] Audit of suspicious root certificates in the Windows store
# An unofficial root certificate can allow HTTPS interception
# [NEW 14] Expensive section (enumerates the whole Root store) — controllable via -Category RootCerts
# [NEW 38] Reference = Microsoft's own trusted-root list (thumbprints), LocalMachine AND CurrentUser stores.
Show-Step "Auditing root certificates..." 50

if (-not (Test-CategoryEnabled "RootCerts")) {
    Add-Result "Certificates" "Root audit" "Skipped (-Category)" "INFO" "Security"
}
else {
try {
    $RootCerts = @(Get-ChildItem -Path "Cert:\LocalMachine\Root" -ErrorAction Stop)
    $UserRoots = @(Get-ChildItem -Path "Cert:\CurrentUser\Root" -ErrorAction SilentlyContinue)
    $LegacyMsRoots = Get-LegacyMicrosoftRoots
    $Joined = try { [bool](Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).PartOfDomain } catch { $false }

    $MsSet        = Get-MicrosoftRootThumbprints
    $SuspectCerts = @()
    $LegacySeen   = @()
    $GuidSeen     = 0
    $Allow        = Get-TrustedRootAllowlist -Dir $PSScriptRoot      # [NEW 42]
    $AllowedSeen  = @()

    if ($MsSet) {
        foreach ($Pair in @(@{ Store = "LocalMachine"; Certs = $RootCerts }, @{ Store = "CurrentUser"; Certs = $UserRoots })) {
            foreach ($Cert in $Pair.Certs) {
                $V = Get-RootCertVerdict -Cert $Cert -MsSet $MsSet -LegacyMs $LegacyMsRoots
                if ($V -eq "MsList") { continue }
                if ($V -eq "MsLegacy") { $LegacySeen += $LegacyMsRoots[([string]$Cert.Thumbprint).ToUpper()]; continue }
                if ($Allow.Contains(([string]$Cert.Thumbprint).ToUpper())) { $AllowedSeen += ($Cert.Subject -replace "CN=","" -replace ",.*",""); continue }
                $SubjectClean = $Cert.Subject -replace "CN=","" -replace ",.*",""
                if ($SubjectClean -match "^[{]?[0-9A-Fa-f\-]{30,}[}]?$") { $GuidSeen++; continue }   # counted, not hidden
                $SuspectCerts += [PSCustomObject]@{
                    Subject = $SubjectClean; Expiry = $Cert.NotAfter.ToString("yyyy-MM-dd"); Thumbprint = $Cert.Thumbprint; Store = $Pair.Store; Eku = (Get-CertEku $Cert)
                }
            }
        }
    }
    else {
        # Fallback when Microsoft's list cannot be downloaded: the former name-based check (weaker)
        $TrustedIssuers = @(
            "Microsoft", "DigiCert", "GlobalSign", "Comodo", "Sectigo", "VeriSign",
            "Entrust", "GoDaddy", "Go Daddy", "Thawte", "Symantec", "Baltimore", "USERTrust",
            "ISRG Root", "Let's Encrypt", "QuoVadis", "Certigna", "Certinomis",
            "FNMT", "AC Camerfirma", "SwissSign", "T-TeleSec", "D-TRUST",
            "Buypass", "Certum", "HARICA", "SSL.com", "Amazon", "Apple",
            "Google Trust Services", "Starfield", "Network Solutions",
            "IdenTrust", "Secure Global CA", "AddTrust", "UTN", "ANF",
            "Cybertrust", "ePKI", "SECOM", "JPRS", "Korea", "Government",
            "Actalis", "Izenpe", "ACCVRAIZ", "TrustCor", "Hongkong Post",
            "OU=Go Daddy", "CN=Go Daddy",
            "e-Tugra", "Trustwave", "Chambers of Commerce",
            "TeliaSonera", "TWCA", "TURKTRUST", "StartCom",
            "E1", "E2", "R3", "R4", "X1", "X2", "X3"
        )
        $PinnedRootSha256 = @{
            "F1C1B50AE5A20DD8030EC9F6BC24823DD367B5255759B4E71B61FCE9F7375D73" = "SecureTrust CA"
        }
        $Sha256Engine = [Security.Cryptography.SHA256]::Create()
        foreach ($Pair in @(@{ Store = "LocalMachine"; Certs = $RootCerts }, @{ Store = "CurrentUser"; Certs = $UserRoots })) {
            foreach ($Cert in $Pair.Certs) {
                $Subject   = $Cert.Subject
                $IsTrusted = $false
                foreach ($Issuer in $TrustedIssuers) {
                    if ($Subject -match [regex]::Escape($Issuer)) { $IsTrusted = $true; break }
                }
                if (-not $IsTrusted) {
                    $CertSha256 = (($Sha256Engine.ComputeHash($Cert.RawData) | ForEach-Object { $_.ToString("X2") }) -join "")
                    if ($PinnedRootSha256.ContainsKey($CertSha256)) { $IsTrusted = $true }
                }
                if (-not $IsTrusted -and $LegacyMsRoots.ContainsKey(([string]$Cert.Thumbprint).ToUpper())) { $IsTrusted = $true }
                if (-not $IsTrusted -and $Allow.Contains(([string]$Cert.Thumbprint).ToUpper())) { $AllowedSeen += ($Cert.Subject -replace "CN=","" -replace ",.*",""); $IsTrusted = $true }
                if (-not $IsTrusted) {
                    $SubjectClean = $Subject -replace "CN=","" -replace ",.*",""
                    if ($SubjectClean -match "^[{]?[0-9A-Fa-f\-]{30,}[}]?$") { $GuidSeen++; continue }
                    $SuspectCerts += [PSCustomObject]@{
                        Subject = $SubjectClean; Expiry = $Cert.NotAfter.ToString("yyyy-MM-dd"); Thumbprint = $Cert.Thumbprint; Store = $Pair.Store; Eku = (Get-CertEku $Cert)
                    }
                }
            }
        }
    }

    $UserNote = if ($UserRoots.Count -gt 0) { " (+$($UserRoots.Count) in the current user's store)" } else { "" }
    Add-Result "Certificates" "Total root certificates" "$($RootCerts.Count) certificates in the store$UserNote" "INFO" "Security"

    if ($MsSet) {
        Add-Result "Certificates" "Root reference list" "Microsoft trusted-root list: $($MsSet.Count) certificates (certutil -generateSSTFromWU)" "INFO" "Security"
    }
    else {
        Add-Result "Certificates" "Root reference list" "Microsoft's root list could not be downloaded (offline, blocked or timeout) — weaker name-based check used" "UNKNOWN" "Security"
    }

    if ($SuspectCerts.Count -eq 0) {
        Add-Result "Certificates" "Non-standard certificates" "No suspicious certificate detected" "OK" "Security"
    }
    else {
        foreach ($C in $SuspectCerts) {
            # Enterprise PCs legitimately carry internal CAs in LocalMachine\Root; a user-store root is always worth a look
            $CertStatut = if ($Joined -and $C.Store -eq "LocalMachine") { "INFO" } else { "WARNING" }
            Add-Result "Certificates" "Non-standard cert." "$($C.Subject) (exp. $($C.Expiry), $($C.Store), EKU: $($C.Eku), thumbprint $($C.Thumbprint)) — yours? add the thumbprint to Check-Network.trusted-roots.txt" $CertStatut "Security"
        }
    }
    if ($LegacySeen.Count -gt 0) {
        $LegacyNames = @($LegacySeen | Sort-Object -Unique)
        Add-Result "Certificates" "Microsoft legacy roots" "$($LegacyNames.Count) Microsoft root(s) outside the TLS trust list (code signing / timestamping / Secure Boot): $($LegacyNames -join ', ')" "INFO" "Security"
    }
    if ($AllowedSeen.Count -gt 0) {
        Add-Result "Certificates" "Locally trusted roots" "$($AllowedSeen.Count) certificate(s) allowed by Check-Network.trusted-roots.txt: $((@($AllowedSeen | Sort-Object -Unique)) -join ', ')" "INFO" "Security"
    }
    if ($GuidSeen -gt 0) {
        Add-Result "Certificates" "GUID-subject certificates" "$GuidSeen certificate(s) with a GUID subject outside Microsoft's list (not analysed further)" "INFO" "Security"
    }
}
catch {
    Add-Result "Certificates" "Certificate audit" "Error: $_" "UNKNOWN" "Security"
}
}

#endregion

#region SMB SHARES / SMBV1

Show-Step "Analyzing SMB..." 53

try {
    $Shares = Get-SmbShare -ErrorAction Stop | Where-Object { $_.Name -notmatch '^\w+\$$' }
    if ($Shares) {
    foreach ($S in $Shares) { Add-Result "SMB" "Share '$($S.Name)'" $S.Path "WARNING" "Security" }
    }
    else { Add-Result "SMB" "Network shares" "No non-system share" "OK" "Security" }
}
catch { Add-Result "SMB" "Share analysis" "Error: $_" "UNKNOWN" "Security" }

try {
    if ((Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol) {
        Add-Result "SMB" "SMBv1" "ENABLED — Vulnerable (WannaCry, NotPetya)" "ERROR" "Security"
    }
    else { Add-Result "SMB" "SMBv1" "Disabled" "OK" "Security" }
}
catch { Add-Result "SMB" "SMBv1" "Could not verify" "UNKNOWN" "Security" }

#endregion

#region ICS CONNECTION SHARING

# [NEW 08] Internet Connection Sharing (ICS) detection
# If active, the machine shares its connection and opens additional ports
Show-Step "Detecting ICS connection sharing..." 55

try {
    $ICSService = Get-Service -Name "SharedAccess" -ErrorAction Stop

    if ($ICSService.Status -eq "Running") {
        # Check whether interfaces actually have sharing enabled
        # The EnabledInterfaces key contains the GUIDs of shared interfaces
        $ICSEnabled = $false
        try {
            $ICSFwPolicy = Get-ItemProperty `
                "HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy" `
                -ErrorAction Stop
            # If the FirewallPolicy key exists with non-empty entries = ICS active
            $ICSEnabled = $true
        }
        catch {}

        # Double-check via ICS network connections (virtual interface)
        $ICSAdapter = Get-NetAdapter -ErrorAction SilentlyContinue |
            Where-Object { $_.InterfaceDescription -match "(?i)ICS|Hosted|Virtual|Microsoft Wi-Fi Direct" }

        if ($ICSEnabled -and $ICSAdapter) {
            Add-Result "ICS" "Connection sharing (ICS)" "Active — the machine is sharing its Internet connection" "WARNING" "Security"
        }
        else {
            # Service running but not actually active (default automatic startup)
            Add-Result "ICS" "Connection sharing (ICS)" "Service present — sharing not active" "OK" "Security"
        }
    }
    else {
        Add-Result "ICS" "Connection sharing (ICS)" "Disabled" "OK" "Security"
    }
}
catch { Add-Result "ICS" "ICS analysis" "Could not verify" "UNKNOWN" "Security" }

#endregion

#region PROXY

Show-Step "Analyzing proxy..." 57

try {
    $IEP = Get-ItemProperty `
        -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction Stop
    if ($IEP.ProxyEnable -eq 1) {
        Add-Result "Proxy" "WinINET proxy" "Configured: $($IEP.ProxyServer)" "WARNING" "Security"
    }
    else { Add-Result "Proxy" "WinINET proxy" "Disabled" "OK" "Security" }
}
catch { Add-Result "Proxy" "WinINET proxy" "Could not read" "UNKNOWN" "Security" }

try {
    $WHP = Get-ItemProperty `
        -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue
    if ($WHP -and $WHP.ProxyEnable -eq 1 -and $WHP.ProxyServer) {
        Add-Result "Proxy" "WinHTTP proxy" "Configured: $($WHP.ProxyServer)" "WARNING" "Security"
    }
    else {
        $NetshOut = & netsh winhttp show proxy 2>&1 | Out-String
        if ($NetshOut -match "Direct access|Accès direct|Aucun proxy|no proxy|direct") {
            Add-Result "Proxy" "WinHTTP proxy" "Direct access" "OK" "Security"
        }
        elseif ($NetshOut -match "Proxy Server|Serveur proxy") {
            $Line = ($NetshOut -split "`n" | Where-Object { $_ -match "Proxy|proxy" } | Select-Object -First 1)
            Add-Result "Proxy" "WinHTTP proxy" $Line.Trim() "WARNING" "Security"
        }
        else { Add-Result "Proxy" "WinHTTP proxy" "Could not interpret the netsh output" "UNKNOWN" "Security" }   # [FIX 36]
    }
}
catch { Add-Result "Proxy" "WinHTTP proxy" "Could not read" "UNKNOWN" "Security" }   # [FIX 36]

#endregion

#region IPV6 / NETBIOS

Show-Step "IPv6 and NetBIOS..." 59

try {
    $v6        = Get-NetAdapterBinding -ComponentID ms_tcpip6 -ErrorAction Stop
    $v6Enabled = $v6 | Where-Object { $_.Enabled }
    $n         = @($v6Enabled).Count   # [FIX 24] a lone CIM object has no reliable .Count
    # [FIX] Get-NetAdapterBinding reflects the "IPv6" checkbox in the adapter's
    # properties, not the connection state — a disconnected Wi-Fi card still
    # counts if IPv6 is enabled on it. We clarify how many are actually connected.
    $ActiveAdaptersSafe = if ($ActiveAdapters) { $ActiveAdapters } else { @() }
    $nActive   = @($v6Enabled | Where-Object { $_.Name -in $ActiveAdaptersSafe.Name }).Count
    $IPv6Label = if ($n -gt 0) { "Enabled on $n interface(s) ($nActive connected)" } else { "Disabled" }
    Add-Result "IPv6" "IPv6 state" $IPv6Label "INFO" "Connectivity"
}
catch {
    # WMI fallback if Get-NetAdapterBinding fails
    try {
        $NICs6 = Get-CimInstance Win32_NetworkAdapterConfiguration -ErrorAction Stop |
            Where-Object { $_.IPEnabled -and $_.IPAddress -match ":" }
        $IPv6Label = if ($NICs6) { "Enabled (detected via WMI)" } else { "Disabled" }
        Add-Result "IPv6" "IPv6 state" $IPv6Label "INFO" "Connectivity"
    }
    catch { Add-Result "IPv6" "IPv6 state" "Undetermined" "UNKNOWN" "Connectivity" }
}

try {
    # [FIX 25] Get-CimInstance (Get-WmiObject does not exist in PowerShell 7)
    $NICs = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled = TRUE" -ErrorAction Stop)
    if (@($NICs | Where-Object { $_.TcpipNetbiosOptions -eq 1 }).Count -gt 0) {
        Add-Result "NetBIOS" "NetBIOS over TCP/IP" "Enabled (public network risk)" "WARNING" "Security"
    }
    elseif (@($NICs | Where-Object { $_.TcpipNetbiosOptions -eq 0 }).Count -gt 0) {
        # 0 = "use the DHCP server setting": NetBIOS stays enabled unless the DHCP server turns it off (same rating as before)
        Add-Result "NetBIOS" "NetBIOS over TCP/IP" "Not explicitly disabled (DHCP-controlled: enabled unless the DHCP server disables it)" "WARNING" "Security"
    }
    else { Add-Result "NetBIOS" "NetBIOS over TCP/IP" "Disabled" "OK" "Security" }
}
catch { Add-Result "NetBIOS" "NetBIOS state" "Could not verify" "UNKNOWN" "Security" }

#endregion

#region INTERFACE PERFORMANCE

Show-Step "Interface performance..." 61

try {
    if ($MainAdapter) {
        $Speed     = $MainAdapter.LinkSpeed
        $SpeedMbps = 0
        # LinkSpeed is localized ("1 Gbps" on en-US, "1 Gbits/s" on fr-FR, decimal comma possible)
        if ($Speed -match "(\d+(?:[.,]\d+)?)\s*(G|M|K)(?:bps|bits/s|bit/s)") {
            $SpeedMbps = $SpeedNum = [double]::Parse(($Matches[1] -replace ',', '.'), [Globalization.CultureInfo]::InvariantCulture)
            $SpeedMbps = switch ($Matches[2]) {
                "G" { $SpeedNum*1000 }
                "M" { $SpeedNum }
                "K" { $SpeedNum/1000 }
            }
        }
        $Stat = if ($SpeedMbps -ge 100) {"OK"} elseif ($SpeedMbps -ge 10) {"WARNING"} elseif ($SpeedMbps -gt 0) {"ERROR"} else {"INFO"}
        Add-Result "Performance" "Link speed ($($MainAdapter.Name))" $Speed $Stat "Connectivity"

        try {
            $AWMI = Get-CimInstance Win32_NetworkAdapter -ErrorAction SilentlyContinue |
                Where-Object { $_.NetConnectionID -eq $MainAdapter.Name }
            if ($AWMI -and $AWMI.AdapterType) {
                Add-Result "Performance" "Adapter type" $AWMI.AdapterType "INFO" "Connectivity"
            }
        }
        catch {}
    }
}
catch { Add-Result "Performance" "Speed analysis" "Error: $_" "UNKNOWN" "Connectivity" }

#endregion

#region NETWORK ERROR STATISTICS

# [FIX 19] Two separate checks per adapter:
#   - "Errors <adapter>"            real packet errors (corrupted frames)      -> OK / WARNING / ERROR
#   - "Discarded packets <adapter>" receive/transmit queue drops               -> OK / INFO (WARNING only if >= 10% during the run)
# Discards are counted since the driver was loaded and rise in bursts under load (the speed test of this very script is one),
# so the cumulative figure is shown for context and only the delta measured during the run can raise a WARNING.
Show-Step "Network error statistics..." 63

$DiscardWarnPct = 10

function Format-NicDelta {
    param([object]$Before, [object]$After)
    if (-not $Before -or -not $After) { return $null }
    $D = $After.Disc - $Before.Disc
    $P = $After.Pkts - $Before.Pkts
    if ($D -lt 0 -or $P -lt 0) { return $null }   # counters reset (driver reload)
    $Pct = if ($P -gt 0) { [Math]::Round(($D / $P) * 100, 2) } else { 0 }
    return [PSCustomObject]@{ Disc = $D; Pkts = $P; Pct = $Pct }
}

try {
    $NicNow = Get-NicCounters
    foreach ($A in @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq "Up" })) {
        try {
            $N = $NicNow[$A.Name]
            if (-not $N) { continue }
            if ($N.Pkts -le 0) {
                Add-Result "Network Stats" "Errors $($A.Name)" "No traffic yet" "INFO" "Connectivity"
                continue
            }

            # 1) Real packet errors
            $ErrStat = Get-NicErrorStatus $N.Err $N.Pkts
            $ErrVal  = if ($N.Err -eq 0) { "No packet errors (RX 0 / TX 0)" }
                       else { "Rate: $([Math]::Round(($N.Err / $N.Pkts) * 100, 3))% ($($N.Err)/$($N.Pkts)) — RX $($N.RxErr) / TX $($N.TxErr)" }
            Add-Result "Network Stats" "Errors $($A.Name)" $ErrVal $ErrStat "Connectivity"

            # 2) Discarded packets (cumulative + delta during this run + delta during the speed test)
            $Run   = Format-NicDelta $NicStart[$A.Name] $N
            $Speed = if ($NicPreSpeed -and $NicPostSpeed) { Format-NicDelta $NicPreSpeed[$A.Name] $NicPostSpeed[$A.Name] } else { $null }
            $DiscVal = "$($N.Disc) since adapter start ($([Math]::Round(($N.Disc / $N.Pkts) * 100, 2))% of $($N.Pkts) packets)"
            if ($Run)   { $DiscVal += " | this run: +$($Run.Disc) of $($Run.Pkts) ($($Run.Pct)%)" }
            if ($Speed) { $DiscVal += " | speed test: +$($Speed.Disc) of $($Speed.Pkts) ($($Speed.Pct)%)" }
            if ($N.Disc -gt 0) { $DiscVal += " — receive-queue drops, not corrupted frames" }
            $RunDisc = if ($Run) { $Run.Disc } else { $null }
            $RunPkts = if ($Run) { $Run.Pkts } else { $null }
            $DiscStat = Get-NicDiscardStatus $N.Disc $RunDisc $RunPkts $DiscardWarnPct
            Add-Result "Network Stats" "Discarded packets $($A.Name)" $DiscVal $DiscStat "Connectivity"
        }
        catch {}
    }
}
catch { Add-Result "Network Stats" "Analysis" "Error: $_" "UNKNOWN" "Connectivity" }

#endregion

#region ROUTING TABLE

Show-Step "Routing table..." 65

try {
    $Routes  = Get-NetRoute -AddressFamily IPv4 -ErrorAction Stop
    $Default = @($Routes | Where-Object { $_.DestinationPrefix -eq "0.0.0.0/0" })   # @() : a single CIM object has no reliable .Count
    if ($Default.Count -gt 0) {
        if ($Default.Count -eq 1) {
            Add-Result "Routing" "Default route" "Via $($Default.NextHop) (metric $($Default.RouteMetric))" "OK" "Connectivity"
        }
        else {
            $List = ($Default | ForEach-Object { "$($_.NextHop) [m$($_.RouteMetric)]" }) -join " | "
            Add-Result "Routing" "Multiple routes" $List "WARNING" "Connectivity"
        }
    }
    else { Add-Result "Routing" "Default route" "None" "ERROR" "Connectivity" }
    Add-Result "Routing" "Total IPv4 routes" "$(@($Routes).Count) routes" "INFO" "Connectivity"
}
catch { Add-Result "Routing" "Routing analysis" "Error: $_" "ERROR" "Connectivity" }

#endregion

#region ARP CACHE

Show-Step "ARP cache..." 67

try {
    $ARP = Get-NetNeighbor -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.State -ne "Permanent" }
    $Dup = $ARP | Where-Object { $_.LinkLayerAddress -ne "00-00-00-00-00-00" } |
        Group-Object LinkLayerAddress | Where-Object { $_.Count -gt 1 }
    if ($Dup) {
        foreach ($G in $Dup) {
            Add-Result "ARP" "Duplicate MAC $($G.Name)" "IPs: $(($G.Group | Select-Object -ExpandProperty IPAddress) -join ', ')" "WARNING" "Security"
        }
    }
    else { Add-Result "ARP" "ARP cache" "No duplicate MAC" "OK" "Security" }
    Add-Result "ARP" "ARP entries" "$(@($ARP).Count) entr$(if (@($ARP).Count -eq 1) {"y"} else {"ies"})" "INFO" "Security"

    # [NEW 39] Gateway MAC tracking: the gateway MAC must not change for the same gateway IP on the same network
    # (a replaced router is legitimate; an ARP-spoofing attacker answering for the gateway is not).
    if ($GatewayIP) {
        $GwN = @($ARP | Where-Object { $_.IPAddress -eq $GatewayIP -and $_.State -notin @("Incomplete","Unreachable") -and
                                       $_.LinkLayerAddress -and $_.LinkLayerAddress -ne "00-00-00-00-00-00" }) | Select-Object -First 1
        if ($GwN) {
            $NetName = try { (Get-NetConnectionProfile -InterfaceIndex $GwN.InterfaceIndex -ErrorAction Stop | Select-Object -First 1).Name } catch { "" }
            $CurMac  = [PSCustomObject]@{ Ip = $GatewayIP; Mac = ([string]$GwN.LinkLayerAddress).ToUpper(); Network = [string]$NetName }
            $PrevRow = Get-PreviousRow "ARP" "Gateway MAC"
            $PrevMac = if ($PrevRow) { ConvertFrom-GatewayMac ([string]$PrevRow.Valeur) } else { $null }
            $GV      = Get-GatewayMacVerdict $CurMac $PrevMac
            Add-Result "ARP" "Gateway MAC" "$($CurMac.Ip) → $($CurMac.Mac) (network: $($CurMac.Network)) — $($GV.Note)" $GV.Statut "Security"
        }
        else {
            Add-Result "ARP" "Gateway MAC" "No ARP entry for the gateway $GatewayIP — MAC not recorded" "UNKNOWN" "Security"
        }
    }
}
catch { Add-Result "ARP" "ARP analysis" "Error: $_" "UNKNOWN" "Security" }

#endregion

#region DNS CACHE

Show-Step "Analyzing local DNS cache..." 70

try {
    $DNSCache = Get-DnsClientCache -ErrorAction Stop
    if (-not $DNSCache) { Add-Result "DNS Cache" "Cache" "Empty cache" "INFO" "DNS" }
    else {

        $WL = @(
            "adobe.com","adobe.io","adobe.de","adobe.net","adobelogin.com","adobeereg.com",
            "adobejanus.com","adobegenuine.com","adobestats.io","adobedtm.com","omtrdc.net",
            "demdex.net","licensingstack.com","helpexamples.com","opsource.net",
            "microsoft.com","microsoftonline.com","windows.com","windowsupdate.com",
            "live.com","office.com","office365.com","azure.com",
            "msftconnecttest.com","msftncsi.com","bing.com","msn.com","skype.com",
            "google.com","googleapis.com","gstatic.com","googlevideo.com",
            "youtube.com","ytimg.com","googletagmanager.com","doubleclick.net","chrome.com",
            "apple.com","icloud.com","mzstatic.com","mozilla.org","mozilla.com","firefox.com",
            "akamai.net","akadns.net","akamaiedge.net","edgekey.net","edgesuite.net",
            "cloudflare.com","cloudflare.net","fastly.net",
            "awsstatic.com","verisign.com","verisign.net",
            "thawte.com","digicert.com","letsencrypt.org","sentry.io","wikimedia.org",
            "wikipedia.org","nextdns.io","speed.cloudflare.com","httpbin.org",
            # [FIX 07] Missing legitimate roots — source of DGA false positives
            # as soon as a technical subdomain (e.g. crashdump.spotify.com) shows up in the cache
            "spotify.com","spotifycdn.com","scdn.co",
            "linkedin.com","licdn.com",
            "brave.com","bravesoftware.com",
            "mozilla.net"
        )
        $WLip = @("63.140.","192.150.","209.34.83.","199.7.","199.232.","162.247.242.",
            "13.107.","40.96.","20.","52.114.","23.79.","104.64.","104.16.","104.17.",
            "151.101.","185.199.","140.82.","172.217.","216.58.","142.250.","142.251.",
            "17.","168.63.","45.90.")
        $AWSip = @("3.","13.","15.","18.","23.22.","34.","44.","52.","54.","65.8.","99.","100.")
        $TelDom = @("adobestats.io","omtrdc.net","demdex.net","adobedtm.com","doubleclick.net",
            "googletagmanager.com","scorecardresearch.com","quantserve.com","segment.io",
            "mixpanel.com","amplitude.com","hotjar.com","newrelic.com","datadog.com",
            "sentry.io","bugsnag.com",
            # [NEW 11] Domains aligned with the Block-Telemetry_v5 lists — prevents the
            # endpoints we deliberately block from being reclassified as "Potential DGA"
            "snap.licdn.com","platform.linkedin.com",
            "log.spotify.com","crashdump.spotify.com","audio-ec.spotify.com",
            "heads4-ash2-accesspoint.ap.spotify.com","heads4-accesspoint.ap.spotify.com","cpapi.spotify.com",
            "p3a.brave.com","p2a.brave.com","cr.brave.com","variations.brave.com","star-randsrv.bsg.brave.com",
            "telemetry.mozilla.org","incoming.telemetry.mozilla.org","crash-stats.mozilla.com",
            "normandy.cdn.mozilla.net","normandy-cdn.mozilla.net","experimenter.mozilla.org",
            "firefox.settings.services.mozilla.com","coverage.mozilla.org","mozac.telemetry.mozilla.org")
        # [FIX 47] Multi-tenant hosting: anyone can publish under these domains, so they are NOT "legitimate infrastructure" and are not exempt from checks
        $SharedHosting = @("azurewebsites.net","azureedge.net","trafficmanager.net","cloudfront.net","amazonaws.com","sharepoint.com","googleusercontent.com",
            "blob.core.windows.net","firebaseapp.com","web.app","github.io","pages.dev","workers.dev","herokuapp.com","netlify.app","vercel.app","appspot.com")
        $TunnelDdns    = @("ngrok.io","ngrok-free.app","ngrok.app","trycloudflare.com","loca.lt","serveo.net","duckdns.org","no-ip.com","no-ip.org",
            "ddns.net","hopto.org","zapto.org","myftp.org","servegame.com","dyndns.org")
        $PhishLabel    = "(login|signin|sign-in|verify|secure|account|password|wallet|invoice|paypal|microsoft365|office365|onedrive)"
        $BadTLD  = @(".tk",".ml",".ga",".cf",".gq",".xyz",".top",".click",".download",".stream",".gdn")
        $BadPatt = @("update-required","security-alert","virus-detected","account-suspended","confirm-payment")

        function Get-DnsCategory {
            param([string]$N, $Data)
            $n = $N.ToLower().Trim()

            # [FIX 05] The old rule only matched a reverse PTR query for 0.0.0.0,
            # which never matches a domain name blocked via the hosts file.
            # We now check the IP actually resolved by the cache (classic null route).
            if ($Data) {
                $DataList = @($Data) | ForEach-Object { "$_".Trim() }
                # [FIX 42] IPv6 null routes ("::" / "::1") count too: a hosts-blocked name often has an AAAA record as well
                if ($DataList -contains "0.0.0.0" -or $DataList -contains "127.0.0.1" -or $DataList -contains "::" -or $DataList -contains "::1") { return "BLOQUE" }
            }

            if ($n -match "\.in-addr\.arpa$")              { return "PTR"       }
            if ($n -match "^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$") {
                foreach ($p in $WLip)  { if ($n.StartsWith($p)) { return "IP_OK"  } }
                foreach ($p in $AWSip) { if ($n.StartsWith($p)) { return "IP_AWS" } }
                return "IP_INCONNUE"
            }
            foreach ($p in $BadPatt) { if ($n -match [regex]::Escape($p)) { return "MALWARE"  } }
            foreach ($t in $BadTLD)  { if ($n.EndsWith($t))               { return "TLD_BAD"  } }
            foreach ($d in $TelDom)  { if ($n -eq $d -or $n.EndsWith(".$d")) { return "TELEMETRIE" } }
            foreach ($d in $TunnelDdns) { if ($n -eq $d -or $n.EndsWith(".$d")) { return "TUNNEL" } }
            foreach ($d in $SharedHosting) {
                if ($n -eq $d -or $n.EndsWith(".$d")) {
                    if (($n.Split('.')[0]) -match $PhishLabel) { return "PHISH_HOST" }
                    return "SHARED"
                }
            }
            foreach ($d in $WL)      { if ($n -eq $d -or $n.EndsWith(".$d")) { return "LEGITIME"   } }

            # [FIX 06] Tightened DGA heuristic: a real DGA generates long, pseudo-random
            # strings with almost no vowels. Many legitimate technical names (crashdump,
            # platform, normandy-cdn...) fell into the old threshold (>=8 chars, <=2 vowels).
            # We raise the threshold, reason in ratio rather than absolute count, and exclude
            # labels with a hyphen (very rare in a real DGA, common in human/CDN naming).
            $lbl = $n.Split('.')[0]
            if (-not $lbl.Contains('-')) {
                $vow   = ($lbl -replace '[^aeiou]','').Length
                $ratio = if ($lbl.Length -gt 0) { $vow / $lbl.Length } else { 1 }
                if ($lbl.Length -ge 10 -and $ratio -le 0.15) {
                    $root   = ($n.Split('.')[-2..(-1)] -join '.')
                    $rootOK = $false
                    foreach ($d in $WL) { if ($root -eq $d -or $root.EndsWith(".$d")) { $rootOK = $true; break } }
                    if (-not $rootOK) { return "DGA" }
                }
            }
            return "INCONNU"
        }

        # [FIX 42] One record per name, preferring a null-routed one (Sort-Object Entry -Unique kept an arbitrary A / AAAA / CNAME record)
        $NullData    = @("0.0.0.0", "127.0.0.1", "::", "::1")
        $CacheUnique = @($DNSCache | Group-Object { ([string]$_.Entry).TrimEnd('.').ToLower() } | ForEach-Object {
            $NullRec = $_.Group | Where-Object { $_.Data -in $NullData } | Select-Object -First 1
            if ($NullRec) { $NullRec } else { $_.Group | Select-Object -First 1 }
        })

        $cL=$cT=$cB=$cIk=$cIa=$cIu=$cDGA=$cBTLD=$cMal=$cUnk=$cSH=$cPH=$cTun = 0
        $SharedSamples = @()
        foreach ($E in $CacheUnique) {
            switch (Get-DnsCategory -N $E.Entry -Data $E.Data) {
                "BLOQUE"     { $cB++  }
                "PTR"        { $cL++  }
                "LEGITIME"   { $cL++  }
                "IP_OK"      { $cIk++ }
                "IP_AWS"     { $cIa++ }
                "TELEMETRIE" { $cT++  }
                "IP_INCONNUE"{ $cIu++; Add-Result "DNS Cache" "Unlisted IP" "$($E.Entry)" "WARNING" "DNS" }
                "DGA"        { $cDGA++;  Add-Result "DNS Cache" "Potential DGA"     "$($E.Entry)" "WARNING" "DNS" }
                "TLD_BAD"    { $cBTLD++; Add-Result "DNS Cache" "Dangerous TLD"     "$($E.Entry)" "ERROR"        "DNS" }
                "MALWARE"    { $cMal++;  Add-Result "DNS Cache" "Malicious pattern" "$($E.Entry)" "ERROR"      "DNS" }
                "TUNNEL"     { $cTun++;  Add-Result "DNS Cache" "Tunnel / dynamic-DNS domain" "$($E.Entry)" "WARNING" "DNS" }
                "PHISH_HOST" { $cPH++;   Add-Result "DNS Cache" "Phishing-style hosted domain" "$($E.Entry) — phishing-style name on a domain anyone can use" "WARNING" "DNS" }
                "SHARED"     { $cSH++;   if ($SharedSamples.Count -lt 3) { $SharedSamples += $E.Entry } }
                "INCONNU"    { $cUnk++;  if ($E.TimeToLive -gt 604800) { Add-Result "DNS Cache" "Abnormal TTL" "$($E.Entry)" "WARNING" "DNS" } }
            }
        }

        Add-Result "DNS Cache" "Total (deduplicated)" "$($CacheUnique.Count) entries" "INFO" "DNS"
        if ($cL -gt 0)    { Add-Result "DNS Cache" "Legitimate infrastructure" "$cL entries" "OK" "DNS" }
        if ($cT -gt 0)    { Add-Result "DNS Cache" "Telemetry" "$cT domains — usage collection, not a threat" "INFO" "DNS" }
        if ($cB -gt 0)    { Add-Result "DNS Cache" "Blocked (DNS filter)" "$cB filtered domains — DNS filter active" "OK" "DNS" }
        if ($cIk -gt 0)   { Add-Result "DNS Cache" "Known hosting IPs" "$cIk IPs" "OK" "DNS" }
        if ($cIa -gt 0)   { Add-Result "DNS Cache" "Amazon AWS IPs" "$cIa IPs" "OK" "DNS" }
        if ($cSH -gt 0)   { Add-Result "DNS Cache" "Shared hosting" "$cSH entries on multi-tenant domains (e.g. $($SharedSamples -join ', ')) — not treated as legitimate infrastructure" "INFO" "DNS" }
        if ($cDGA -eq 0 -and $cBTLD -eq 0 -and $cMal -eq 0 -and $cPH -eq 0 -and $cTun -eq 0) {
            Add-Result "DNS Cache" "Threats" "None (DGA, TLD, phishing, tunnel domains)" "OK" "DNS"
        }
        if ($cUnk -gt 0)  { Add-Result "DNS Cache" "Unclassified" "$cUnk entries with no threat indicator" "INFO" "DNS" }
    }
}
catch { Add-Result "DNS Cache" "Analysis" "Error: $_" "UNKNOWN" "DNS" }

#endregion

#region HOSTS FILE

Show-Step "Analyzing hosts file..." 72

try {
    $HostsPath  = "$env:SystemRoot\System32\drivers\etc\hosts"
    $HostsLines = @(Get-Content -Path $HostsPath -Encoding UTF8 -ErrorAction Stop)

    # [NEW 12] The DNS cache (previous section) only reflects domains actually
    # queried since the last startup/flush — not everything that's blocked.
    # So we read the hosts file directly to get the true configured total, and
    # distinguish the block added by Block-Telemetry_v5 from the rest (manual or third-party entries).
    # Markers written by Block-Telemetry.ps1 (must stay identical to $Marker / $MarkerEnd there).
    # Legacy French markers (pre-translation versions) are still recognised.
    $BTMarkers    = @("# === TELEMETRY BLOCK - Do not modify manually ===", "# === BLOC TELEMETRIE - Ne pas modifier manuellement ===")
    $BTMarkerEnds = @("# === END TELEMETRY BLOCK ===", "# === FIN BLOC TELEMETRIE ===")

    # [NEW 37] Full parse (comments, tabs, several names per line, IPv4/IPv6): null-routes AND redirections
    $HA             = Get-HostsAnalysis -Lines $HostsLines -MarkerStarts $BTMarkers -MarkerEnds $BTMarkerEnds
    $TotalNull      = $HA.TotalNull
    $InBTBlock      = $HA.InBlock
    $OutsideBTBlock = $HA.OutsideBlock
    $BTBlockFound   = $HA.BlockFound

    Add-Result "Hosts File" "Configured domains (total)" "$TotalNull null-route entries (0.0.0.0 / 127.0.0.1)" "INFO" "DNS"

    if ($BTBlockFound) {
        Add-Result "Hosts File" "Block-Telemetry block" "$InBTBlock domains in the identified block" "OK" "DNS"
        if ($OutsideBTBlock -gt 0) {
            Add-Result "Hosts File" "Other entries outside block" "$OutsideBTBlock domains (added manually or by another tool)" "INFO" "DNS"
        }
    }
    else {
        Add-Result "Hosts File" "Block-Telemetry block" "Not detected — no active blocking via this script" "INFO" "DNS"
    }

    # [NEW 37] Redirections: a name mapped to a REAL address is the classic hosts-file hijack (phishing / MITM)
    $ListRows = { param($Rows) ((@($Rows) | Select-Object -First 5 | ForEach-Object { "$($_.Host) → $($_.Ip)" }) -join ", ") + $(if (@($Rows).Count -gt 5) { " (+$(@($Rows).Count - 5) more)" } else { "" }) }
    $RedCrit  = @($HA.Redirects | Where-Object { $_.Critical })
    $RedBlock = @($HA.Redirects | Where-Object { -not $_.Critical -and $_.InBlock })
    $RedPub   = @($HA.Redirects | Where-Object { -not $_.Critical -and -not $_.InBlock -and $_.Public })
    $RedLocal = @($HA.Redirects | Where-Object { -not $_.Critical -and -not $_.InBlock -and -not $_.Public })
    if ($RedCrit.Count -gt 0)  { Add-Result "Hosts File" "Redirected critical domains" "$($RedCrit.Count): $(& $ListRows $RedCrit)" "ERROR" "DNS" }
    if ($RedBlock.Count -gt 0) { Add-Result "Hosts File" "Non-null entries inside the Block-Telemetry block" "$($RedBlock.Count): $(& $ListRows $RedBlock)" "WARNING" "DNS" }
    if ($RedPub.Count -gt 0)   { Add-Result "Hosts File" "Domains redirected to a public IP" "$($RedPub.Count): $(& $ListRows $RedPub)" "WARNING" "DNS" }
    if ($RedCrit.Count -eq 0 -and $RedBlock.Count -eq 0 -and $RedPub.Count -eq 0) {
        Add-Result "Hosts File" "Redirections" "None — every entry is a null-route or a standard loopback name" "OK" "DNS"
    }
    if ($RedLocal.Count -gt 0) { Add-Result "Hosts File" "Domains mapped to a local / private IP" "$($RedLocal.Count): $(& $ListRows $RedLocal)" "INFO" "DNS" }

    # [NEW 37] Blocking Windows Update / Defender / revocation domains disables security updates
    $SecBlocked = @($HA.BlockedSecurity | Sort-Object -Unique)
    if ($SecBlocked.Count -gt 0) {
        Add-Result "Hosts File" "Update / security domains" "$($SecBlocked.Count) null-routed: $((@($SecBlocked) | Select-Object -First 5) -join ', ') — Windows Update / Defender / certificate revocation may be affected" "WARNING" "DNS"
    }
    else {
        Add-Result "Hosts File" "Update / security domains" "None blocked (Windows Update, Defender and revocation domains are not null-routed)" "OK" "DNS"
    }

    # [NEW 37] Integrity: SHA-256 of the file, compared with the previous report
    $HostsHash    = (Get-FileHash -Path $HostsPath -Algorithm SHA256 -ErrorAction Stop).Hash
    $PrevHostsRow = Get-PreviousRow "Hosts File" "Integrity"
    $PrevHash     = if ($PrevHostsRow -and ([string]$PrevHostsRow.Valeur) -match 'SHA-256 ([0-9A-Fa-f]{64})') { $Matches[1].ToUpper() } else { $null }
    $IntNote      = if (-not $PrevHash) { "baseline recorded" }
                    elseif ($PrevHash -eq $HostsHash) { "unchanged since the previous report" }
                    else { "CHANGED since the previous report (was $($PrevHash.Substring(0, 12))…)" }
    Add-Result "Hosts File" "Integrity" "SHA-256 $HostsHash — $IntNote" "INFO" "DNS"

    # Comparison with what was actually seen going through the DNS cache (DNS CACHE section):
    # only domains that are in the hosts file are counted
    if ($TotalNull -gt 0 -and $DNSCache) {
        $CacheNames = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
        foreach ($CE in $DNSCache) { [void]$CacheNames.Add(([string]$CE.Entry).TrimEnd('.')) }
        $SeenInCache = @($HA.NullNames | Where-Object { $CacheNames.Contains($_) }).Count
        $CoveragePct = [Math]::Round(($SeenInCache / $TotalNull) * 100, 0)
        $CovTail = if ($SeenInCache -ge $TotalNull) { " — every blocked domain is present in the cache" } else { " — the rest simply hasn't been queried since the last startup/flush" }
        Add-Result "Hosts File" "DNS cache coverage" "$SeenInCache / $TotalNull domains seen in cache ($CoveragePct%)$CovTail" "INFO" "DNS"
    }

    # [NEW 18] Hosts file age — information only [NEW 37]: an old, stable hosts file is not a defect
    $HostsAgeDays = [Math]::Round(((Get-Date) - (Get-Item $HostsPath).LastWriteTime).TotalDays, 0)
    Add-Result "Hosts File" "Last modified" "$HostsAgeDays day(s) ago" "INFO" "DNS"
}
catch {
    Add-Result "Hosts File" "Analysis" "Error (hosts file not found or inaccessible): $_" "UNKNOWN" "DNS"
}

#endregion

#region WI-FI (if detected)

if ($IsWifi -and (Test-CategoryEnabled "WiFi")) {

    Show-Step "Analyzing Wi-Fi..." 74

    try {
        $W = netsh wlan show interfaces 2>&1 | Out-String
        if ($W -match "SSID\s+:\s+(.+)")           { Add-Result "Wi-Fi" "SSID"           $Matches[1].Trim() "OK"   "Connectivity" }
        if ($W -match "(?:Authentication|Authentification)\s+:\s+(.+)") {
            $Auth = $Matches[1].Trim()
            $AS   = Get-WifiAuthStatus $Auth   # [FIX 26] single status (was a switch -Regex without break)
            Add-Result "Wi-Fi" "Authentication" $Auth $AS "Security"
        }
        if ($W -match "Signal\s+:\s+(\d+)%") {
            $Pct = [int]$Matches[1]
            $SS  = if ($Pct -ge 70) {"OK"} elseif ($Pct -ge 40) {"WARNING"} else {"ERROR"}
            Add-Result "Wi-Fi" "Signal" "$Pct%" $SS "Connectivity"
        }
        if ($W -match "(?:Radio type|Type de radio)\s+:\s+(.+)") { Add-Result "Wi-Fi" "Standard" $Matches[1].Trim() "INFO" "Connectivity" }
        if ($W -match "(?:Channel|Canal)\s+:\s+(.+)") { Add-Result "Wi-Fi" "Channel"  $Matches[1].Trim() "INFO" "Connectivity" }
    }
    catch { Add-Result "Wi-Fi" "Analysis" "Error: $_" "UNKNOWN" "Connectivity" }

    # [NEW 07] Known Wi-Fi network history
    Show-Step "Wi-Fi history..." 76

    try {
        $ProfilesOut = netsh wlan show profiles 2>&1 | Out-String
        $Profiles    = [regex]::Matches($ProfilesOut, "(?:All User Profile|User Profile|Profil Tous les utilisateurs|Profil Utilisateur)\s*:\s*(.+)")
        Add-Result "Wi-Fi History" "Saved profiles" "$($Profiles.Count) network(s) remembered" "INFO" "Security"

        foreach ($PM in $Profiles) {
            $PName = $PM.Groups[1].Value.Trim()
            try {
                $PDetail = netsh wlan show profile name="$PName" 2>&1 | Out-String
                $Auth    = "?"
                $KeyType = "?"
                if ($PDetail -match "(?:Authentication|Authentification)\s+:\s+(.+)")  { $Auth    = $Matches[1].Trim() }
                # [FIX 18] No key=clear: only check that a key exists, never retrieve the Wi-Fi password itself
                if ($PDetail -match "(?i)(?:Security key|Cl. de s.curit.)\s*:\s*(?:Present|Pr.sent)") { $KeyType = "Password stored" }
                else                                               { $KeyType = "No key" }
                $AuthS = if ($Auth -match "WPA3|WPA2") {"OK"} elseif ($Auth -match "WEP|Open|None|Ouvert|Aucun") {"ERROR"} else {"INFO"}
                Add-Result "Wi-Fi History" $PName "$Auth — $KeyType" $AuthS "Security"
            }
            catch { Add-Result "Wi-Fi History" $PName "Could not read" "UNKNOWN" "Security" }
        }
    }
    catch { Add-Result "Wi-Fi History" "Wi-Fi profiles" "Error: $_" "UNKNOWN" "Security" }
}

#endregion

#region COMPARISON WITH PREVIOUS REPORT

# [NEW 10] Compares with the last JSON report to detect changes
# [NEW 48] Values (not only statuses), stable keys, removed checks; volatile checks are ignored or compared by status only.
Show-Step "Comparing with previous report..." 80

if (-not (Test-CategoryEnabled "Comparison")) {
    Add-Result "Comparison" "Previous report" "Skipped (-Category)" "INFO" "General"
}
elseif ($PreviousJson -and $PreviousJson.FullName -ne $JsonPath) {
    try {
        $PrevInfo = Read-ReportRows $PreviousJson                 # [NEW 54] already parsed when the machine tag was checked
        if (-not $PrevInfo.Ok) { throw "the file is not a readable report" }
        $PrevData = @($PrevInfo.Rows)
        $PrevDate = $PreviousJson.LastWriteTime.ToString("yyyy-MM-dd HH:mm")

        $Cmp = Compare-Reports -Previous $PrevData -Current $Results
        $Total = $Cmp.StatusChanges.Count + $Cmp.ValueChanges.Count + $Cmp.Removed.Count + $Cmp.New.Count

        if ($Total -eq 0) {
            Add-Result "Comparison" "Previous report ($PrevDate)" "No changes detected" "OK" "General"
        }
        else {
            Add-Result "Comparison" "Previous report ($PrevDate)" "$($Cmp.StatusChanges.Count) status change(s), $($Cmp.ValueChanges.Count) value change(s), $($Cmp.Removed.Count) removed, $($Cmp.New.Count) new" "INFO" "General"

            # a check that became WARNING / ERROR: already scored on its own row, so not penalised twice (-NoScore)
            foreach ($C in @($Cmp.StatusChanges | Where-Object { $_.Apres -in @("ERROR", "WARNING") })) {
                Add-Result "Comparison" "Change $($C.Name)" "Before: $($C.Avant) → After: $($C.Apres)" $C.Apres "General" -NoScore
            }
            # other status changes (OK -> INFO, UNKNOWN -> OK...) and value changes: shown, never scored (first 8 of each)
            foreach ($C in @($Cmp.StatusChanges | Where-Object { $_.Apres -notin @("ERROR", "WARNING") } | Select-Object -First 8)) {
                Add-Result "Comparison" "Status change $($C.Name)" "$($C.Avant) → $($C.Apres)" "INFO" "General"
            }
            foreach ($C in @($Cmp.ValueChanges | Select-Object -First 8)) {
                Add-Result "Comparison" "Changed: $($C.Name)" "$($C.Avant) → $($C.Apres)" "INFO" "General"
            }
            if ($Cmp.ValueChanges.Count -gt 8) { Add-Result "Comparison" "Changed (more)" "+$($Cmp.ValueChanges.Count - 8) other value change(s)" "INFO" "General" }
            if ($Cmp.Removed.Count -gt 0) {
                Add-Result "Comparison" "Removed checks" "$($Cmp.Removed.Count): $((@($Cmp.Removed | Select-Object -First 6 | ForEach-Object { $_.Name })) -join '; ')$(if ($Cmp.Removed.Count -gt 6) { '; …' })" "INFO" "General"
            }
            if ($Cmp.New.Count -gt 0) {
                Add-Result "Comparison" "New checks" "$($Cmp.New.Count): $((@($Cmp.New | Select-Object -First 6 | ForEach-Object { $_.Name })) -join '; ')$(if ($Cmp.New.Count -gt 6) { '; …' })" "INFO" "General"
            }
        }
    }
    catch {
        Add-Result "Comparison" "Previous report" "Could not load: $_" "INFO" "General"
    }
}
else {
    Add-Result "Comparison" "Previous report" "No previous report found in the reports folder" "INFO" "General"
}

# [NEW 53] What the machine check did (only when there is something to say)
if ((Test-CategoryEnabled "Comparison") -and $ReportScan) {
    if ($ReportScan.Foreign -gt 0) {
        Add-Result "Comparison" "Other PC" "$($ReportScan.Foreign) report(s) of another PC in this folder were ignored (comparison, speed baseline, trend)" "INFO" "General"
    }
    if ($ReportScan.Legacy -gt 0 -and -not $PreviousJson) {      # said only while it matters: once a report of this PC exists, the history works
        Add-Result "Comparison" "Machine check" "$($ReportScan.Legacy) report(s) without a machine tag (older format) were not used: they cannot be attributed to this PC. The reports written from now on carry the tag" "INFO" "General"
    }
    if (-not $MachineTag) {
        Add-Result "Comparison" "Machine tag" "The machine tag could not be read: this run is not compared with the reports of the folder" "INFO" "General"
    }
}

#endregion

#region PURGE REPORTS

# [FIX 29] This region now runs BEFORE the score/console/CSV/JSON output so that its "Maintenance" row is present in all outputs.
# [NEW 16] Purge of old CSV/HTML/JSON reports beyond -PurgeDays (0 = disabled, the default). [FIX 56] Only Network_Report_* files directly in the report folder.
if ($PurgeDays -gt 0) {
    try {
        $PurgeLimit = (Get-Date).AddDays(-$PurgeDays)
        $OldFiles = Get-ChildItem -Path (Join-Path $OutputDir "*") -Include "Network_Report_*.csv","Network_Report_*.html","Network_Report_*.json" -File -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -lt $PurgeLimit -and $_.FullName -ne $CsvPath -and $_.FullName -ne $HtmlPath -and $_.FullName -ne $JsonPath }
        if ($OldFiles) {
            $OldFiles | Remove-Item -Force -ErrorAction SilentlyContinue
            Add-Result "Maintenance" "Purge reports" "$($OldFiles.Count) old file(s) deleted (> $PurgeDays days)" "INFO" "General"
        }
        else {
            Add-Result "Maintenance" "Purge reports" "Nothing to purge (> $PurgeDays days)" "INFO" "General"
        }
    }
    catch {
        Add-Result "Maintenance" "Purge reports" "Error: $_" "INFO" "General"
    }
}

#endregion

#region SCORE

Show-Step "Calculating scores..." 95

$ScoreConnectivity = [Math]::Max(0, $ScoreConnectivity)
$ScoreSecurity     = [Math]::Max(0, $ScoreSecurity)
$ScoreDNS          = [Math]::Max(0, $ScoreDNS)

# [NEW 28] Coverage = share of verdict checks (OK / WARNING / ERROR / UNKNOWN) that could actually be verified
$VerdictRows = @($Results | Where-Object { $_.Categorie -notin @("Scores","Comparison","Maintenance") -and $_.Statut -ne "INFO" })
$UnknownRows = @($VerdictRows | Where-Object { $_.Statut -eq "UNKNOWN" })
$Coverage    = if ($VerdictRows.Count -gt 0) { [int][Math]::Floor(100 * ($VerdictRows.Count - $UnknownRows.Count) / $VerdictRows.Count) } else { 100 }
$CovText     = if ($UnknownRows.Count -eq 0) { "100% — every verdict check was verified" }
               else { "$Coverage% — $($UnknownRows.Count) of $($VerdictRows.Count) check(s) could not be verified" }

# [NEW 30] Global score: min(average, weakest sub-score + 20, coverage)
$ScoreGlobal = Get-GlobalScore -Connectivity $ScoreConnectivity -Security $ScoreSecurity -DNS $ScoreDNS -Coverage $Coverage

        Add-Result "Scores" "Connectivity" "$ScoreConnectivity / 100 — $(Get-ScoreState $ScoreConnectivity)" "INFO" "General"
        Add-Result "Scores" "Security"     "$ScoreSecurity / 100 — $(Get-ScoreState $ScoreSecurity)"         "INFO" "General"
        Add-Result "Scores" "DNS"          "$ScoreDNS / 100 — $(Get-ScoreState $ScoreDNS)"                   "INFO" "General"
        Add-Result "Scores" "Global score" "$ScoreGlobal / 100 — $(Get-ScoreState $ScoreGlobal)"             "INFO" "General"
        Add-Result "Scores" "Coverage"     $CovText                                                          "INFO" "General"

#endregion

#region CONSOLE DISPLAY

Show-Step "Finalizing..." 100
if (-not $Silent) { Clear-Host }

# [NEW 23] Console layout aligned with Check-Security: framed banners, one line per check
# (icon | category │ check : value), long values wrapped under the "│", score gauges, » file list.
$BarWidth = 62
$ConWidth = 100
try { if ($Host.UI.RawUI.WindowSize.Width -ge 60) { $ConWidth = [Math]::Min($Host.UI.RawUI.WindowSize.Width, 120) } } catch { }
$CatWidth  = 16
$LogIcons  = @{ "OK" = "✓"; "WARNING" = "!"; "ERROR" = "✗"; "INFO" = "·"; "UNKNOWN" = "?" }
$LogColors = @{ "OK" = "Green"; "WARNING" = "Yellow"; "ERROR" = "Red"; "INFO" = "Cyan"; "UNKNOWN" = "Magenta" }

function Write-Frame {
    param([string]$Text, [string]$BorderColor = "DarkCyan", [string]$TextColor = "Cyan")
    $Padded = (" $Text").PadRight($BarWidth)
    Write-Host ("  ╔" + ("═" * $BarWidth) + "╗") -ForegroundColor $BorderColor
    Write-Host "  ║" -NoNewline -ForegroundColor $BorderColor
    Write-Host $Padded -NoNewline -ForegroundColor $TextColor
    Write-Host "║" -ForegroundColor $BorderColor
    Write-Host ("  ╚" + ("═" * $BarWidth) + "╝") -ForegroundColor $BorderColor
}

function Write-ResultLine {
    param([string]$Category, [string]$Element, [string]$Valeur, [string]$Statut)

    $Icon  = $LogIcons[$Statut];  if (-not $Icon)  { $Icon  = "•" }
    $Color = $LogColors[$Statut]; if (-not $Color) { $Color = "Cyan" }
    $IconCol = $Icon.PadRight(2)
    $CatCol  = $Category.PadRight($CatWidth)
    if ($CatCol.Length -gt $CatWidth) { $CatCol = $CatCol.Substring(0, $CatWidth) }

    $Indent = " " * (3 + 2 + 1 + $CatWidth)
    $Avail  = $ConWidth - $Indent.Length - 3

    if (("$Element : $Valeur").Length -le $Avail) {
        Write-Host "   " -NoNewline
        Write-Host "$IconCol " -NoNewline -ForegroundColor $Color
        Write-Host $CatCol -NoNewline -ForegroundColor DarkCyan
        Write-Host "│ " -NoNewline -ForegroundColor DarkGray
        Write-Host $Element -NoNewline -ForegroundColor Gray
        Write-Host " : " -NoNewline -ForegroundColor DarkGray
        Write-Host $Valeur -ForegroundColor $Color
        return
    }

    # Long value: element on the first line, value wrapped below, aligned under the "│"
    Write-Host "   " -NoNewline
    Write-Host "$IconCol " -NoNewline -ForegroundColor $Color
    Write-Host $CatCol -NoNewline -ForegroundColor DarkCyan
    Write-Host "│ " -NoNewline -ForegroundColor DarkGray
    Write-Host $Element -ForegroundColor Gray

    $Remaining = $Valeur
    $Chunks = @()
    while ($Remaining.Length -gt $Avail) {
        $CutAt = $Avail
        $Best  = [Math]::Max($Remaining.LastIndexOf(" ", $CutAt), $Remaining.LastIndexOf(",", $CutAt))
        if ($Best -gt ($Avail / 2)) { $CutAt = $Best + 1 }
        $Chunks   += $Remaining.Substring(0, $CutAt).TrimEnd()
        $Remaining = $Remaining.Substring($CutAt).TrimStart()
    }
    $Chunks += $Remaining
    foreach ($Chunk in $Chunks) {
        Write-Host $Indent -NoNewline
        Write-Host "│ " -NoNewline -ForegroundColor DarkGray
        Write-Host $Chunk -ForegroundColor $Color
    }
}

function Write-ScoreBar {
    param([string]$Label, [int]$Score, [string]$State)
    $Color  = Get-ScoreColor $Score
    $Filled = [Math]::Round($Score / 5)
    $Bar    = ("█" * $Filled) + ("░" * (20 - $Filled))
    Write-Host ("   {0,-20}" -f $Label) -NoNewline -ForegroundColor Gray
    Write-Host $Bar -NoNewline -ForegroundColor $Color
    Write-Host ("  {0}/100" -f $Score) -NoNewline -ForegroundColor $Color
    Write-Host ("  {0}" -f $State) -ForegroundColor DarkGray
}

# [FIX 31] The connection label is also needed by the HTML report, so it must exist in -Silent mode too
$ConnLabel = @()
if ($IsEthernet) { $ConnLabel += "Ethernet" }
if ($IsWifi)     { $ConnLabel += "Wi-Fi" }
if ($IsVPN)      { $ConnLabel += "VPN" }

if (-not $Silent) {

    Write-Host ""
    Write-Frame "WINDOWS NETWORK ANALYSIS  ·  v5.10.3" "Cyan" "Cyan"
    Write-Host ""

    $OSVal = ($Results | Where-Object { $_.Element -eq "Windows Version" } | Select-Object -ExpandProperty Valeur -First 1)
    Write-Host ("   {0,-20}" -f "Date")       -NoNewline -ForegroundColor Gray; Write-Host (Get-Date -Format "yyyy-MM-dd HH:mm:ss") -ForegroundColor White
    Write-Host ("   {0,-20}" -f "Connection") -NoNewline -ForegroundColor Gray; Write-Host ($ConnLabel -join " + ") -ForegroundColor White
    Write-Host ("   {0,-20}" -f "OS")         -NoNewline -ForegroundColor Gray; Write-Host $OSVal -ForegroundColor White

    $DisplayGroups = [ordered]@{
        "SYSTEM AND CONNECTION"      = @("System","Connection","VPN","Interfaces","IP","IP/DNS","Gateway","Speed","Performance","Network Stats","Routing","IPv6")
        "INTERNET & CAPTIVE PORTAL"  = @("Internet","Network")
        "DNS, NEXTDNS & LEAKS"       = @("DNS","NextDNS","DoH Windows","Bypass DNS","DNS Leak","IPv6 Leak","DNS Cache","Hosts File")
        "NETWORK SECURITY"           = @("Firewall","Network Profile","TCP Ports","UDP Ports","Processes","Connections","Outbound","SMB","Proxy","NetBIOS","ARP","Certificates","ICS")
        "WI-FI & HISTORY"            = @("Wi-Fi","Wi-Fi History")
        "COMPARISON & EVOLUTION"     = @("Comparison","Maintenance")
    }

    $SecNo = 0
    foreach ($GroupName in $DisplayGroups.Keys) {
        $CatList      = $DisplayGroups[$GroupName]
        $GroupResults = @($Results | Where-Object { $_.Categorie -in $CatList })
        if ($GroupResults.Count -eq 0) { continue }

        $SecNo++
        Write-Host ""
        Write-Frame "$SecNo. $GroupName"
        foreach ($R in $GroupResults) {
            Write-ResultLine -Category $R.Categorie -Element $R.Element -Valeur $R.Valeur -Statut $R.Statut
        }
    }

    # ── Summary ─────────────────────────────────────────────────────────────
    $CtAll  = @($Results | Where-Object { $_.Categorie -ne "Scores" }).Count
    $CtOK   = @($Results | Where-Object { $_.Statut -eq "OK" }).Count
    $CtWarn = @($Results | Where-Object { $_.Statut -eq "WARNING" }).Count
    $CtErr  = @($Results | Where-Object { $_.Statut -eq "ERROR" }).Count
    $CtUnk  = @($Results | Where-Object { $_.Statut -eq "UNKNOWN" }).Count

    Write-Host ""
    Write-Frame "✓ ANALYSIS COMPLETE" "Cyan" "Green"
    Write-Host ""

    Write-ScoreBar "Connectivity"   $ScoreConnectivity (Get-ScoreState $ScoreConnectivity)
    Write-ScoreBar "Security"       $ScoreSecurity     (Get-ScoreState $ScoreSecurity)
    Write-ScoreBar "DNS"            $ScoreDNS          (Get-ScoreState $ScoreDNS)
    Write-ScoreBar "Global score"   $ScoreGlobal       (Get-ScoreState $ScoreGlobal)

    Write-Host ("   {0,-20}" -f "Checks") -NoNewline -ForegroundColor Gray
    Write-Host "$CtAll total" -NoNewline -ForegroundColor White
    Write-Host "  ·  " -NoNewline -ForegroundColor DarkGray
    Write-Host "✓ $CtOK OK" -NoNewline -ForegroundColor Green
    Write-Host "  ·  " -NoNewline -ForegroundColor DarkGray
    Write-Host "! $CtWarn WARN" -NoNewline -ForegroundColor Yellow
    Write-Host "  ·  " -NoNewline -ForegroundColor DarkGray
    Write-Host "✗ $CtErr ERROR" -NoNewline -ForegroundColor Red
    Write-Host "  ·  " -NoNewline -ForegroundColor DarkGray
    Write-Host "? $CtUnk UNKNOWN" -ForegroundColor Magenta

    # [NEW 28] Coverage line
    Write-Host ("   {0,-20}" -f "Coverage") -NoNewline -ForegroundColor Gray
    $CovColor = if ($Coverage -ge 100) { "Green" } elseif ($Coverage -ge 90) { "Yellow" } else { "Red" }
    Write-Host $CovText -ForegroundColor $CovColor

    $ErrItems  = @($Results | Where-Object { $_.Statut -eq "ERROR" })
    $WarnItems = @($Results | Where-Object { $_.Statut -eq "WARNING" })
    $UnkItems  = @($Results | Where-Object { $_.Statut -eq "UNKNOWN" })
    $MaxVal    = $ConWidth - 12

    if ($ErrItems.Count -gt 0) {
        Write-Host ""
        Write-Host "   ✗ ERROR" -ForegroundColor Red
        foreach ($P in ($ErrItems | Select-Object -First 5)) {
            $PV = if ($P.Valeur.Length -gt $MaxVal) { $P.Valeur.Substring(0, $MaxVal - 1) + "…" } else { $P.Valeur }
            Write-Host "      • [$($P.Categorie)] $($P.Element): $PV" -ForegroundColor Red
        }
        if ($ErrItems.Count -gt 5) { Write-Host "      ... and $($ErrItems.Count - 5) more" -ForegroundColor DarkRed }
    }
    if ($WarnItems.Count -gt 0) {
        Write-Host ""
        Write-Host "   ! WARNING" -ForegroundColor Yellow
        foreach ($P in ($WarnItems | Select-Object -First 5)) {
            $PV = if ($P.Valeur.Length -gt $MaxVal) { $P.Valeur.Substring(0, $MaxVal - 1) + "…" } else { $P.Valeur }
            Write-Host "      • [$($P.Categorie)] $($P.Element): $PV" -ForegroundColor Yellow
        }
        if ($WarnItems.Count -gt 5) { Write-Host "      ... and $($WarnItems.Count - 5) more" -ForegroundColor DarkYellow }
    }
    if ($UnkItems.Count -gt 0) {
        Write-Host ""
        Write-Host "   ? UNVERIFIED (the check could not run — not a finding)" -ForegroundColor Magenta
        foreach ($P in ($UnkItems | Select-Object -First 5)) {
            $PV = if ($P.Valeur.Length -gt $MaxVal) { $P.Valeur.Substring(0, $MaxVal - 1) + "…" } else { $P.Valeur }
            Write-Host "      • [$($P.Categorie)] $($P.Element): $PV" -ForegroundColor Magenta
        }
        if ($UnkItems.Count -gt 5) { Write-Host "      ... and $($UnkItems.Count - 5) more" -ForegroundColor DarkMagenta }
    }
    if ($ErrItems.Count -eq 0 -and $WarnItems.Count -eq 0) {
        Write-Host ""
        if ($UnkItems.Count -eq 0) { Write-Host "   ✓ No issues detected" -ForegroundColor Green }
        else { Write-Host "   ✓ No warning or error found (see the unverified checks above)" -ForegroundColor Green }
    }
}

#endregion

#region CSV EXPORT

try {
    if ($PSVersionTable.PSEdition -eq "Core") {
        # [FIX 49] PowerShell 7 never writes type information; -NoTypeInformation is obsolete there and prints a warning
        $Results | Export-Csv -Path $CsvPath -Encoding $FileEnc -Force
    }
    else { $Results | Export-Csv -Path $CsvPath -NoTypeInformation -Encoding $FileEnc -Force }
}
catch { if (-not $Silent) { Write-Host "  [ERROR CSV] $($_.Exception.Message)" -ForegroundColor Red } }   # [FIX 51]

#endregion

#region JSON EXPORT

try { $Results | ConvertTo-Json -Depth 3 | Out-File $JsonPath -Encoding $FileEnc -Force }
catch { if (-not $Silent) { Write-Host "  [ERROR JSON] $($_.Exception.Message)" -ForegroundColor Red } }   # [FIX 51]

#endregion

#region HTML EXPORT

try {

$HtmlDate = Get-Date -Format "yyyy-MM-dd HH:mm"
$ConnType = $ConnLabel -join " + "

# ── Helpers ──────────────────────────────────────────────────────────────────
function Get-SC  { param([int]$S)    if ($S -ge 90){"#10b981"} elseif ($S -ge 75){"#f59e0b"} elseif ($S -ge 50){"#f97316"} else {"#ef4444"} }
function Get-SL  { param([int]$S)    if ($S -ge 90){"Excellent"} elseif ($S -ge 75){"Good"} elseif ($S -ge 50){"Fair"} else {"Critical"} }
function Get-DO  { param([int]$S)    [Math]::Round(175.9 - (175.9 * $S / 100), 1) }
function Get-BC  { param([string]$S) switch ($S) {"OK"{"ok"} "WARNING"{"warn"} "ERROR"{"err"} "UNKNOWN"{"unk"} default{"info"}} }
function Get-BT  { param([string]$S) switch ($S) {"OK"{"OK"} "WARNING"{"Warn"} "ERROR"{"Error"} "UNKNOWN"{"Unknown"} default{"Info"}} }

$TotalOK   = @($Results | Where-Object { $_.Statut -eq "OK"      }).Count
$TotalWarn = @($Results | Where-Object { $_.Statut -eq "WARNING" }).Count
$TotalErr  = @($Results | Where-Object { $_.Statut -eq "ERROR"   }).Count
$TotalUnk  = @($Results | Where-Object { $_.Statut -eq "UNKNOWN" }).Count
$TotalAll  = @($Results | Where-Object { $_.Categorie -ne "Scores" }).Count   # [FIX 30] same total as the console
$GColor    = Get-SC $ScoreGlobal
$GLabel    = Get-SL $ScoreGlobal

# ── Donuts ────────────────────────────────────────────────────────────────────
function New-Donut { param([string]$L,[int]$S)
    $c=$( Get-SC $S); $g=$(Get-SL $S); $d=$(Get-DO $S)
    "<div class='di'><svg viewBox='0 0 100 100'><circle cx='50' cy='50' r='28' fill='none' stroke='#1e293b' stroke-width='6'/><circle cx='50' cy='50' r='28' fill='none' stroke='$c' stroke-width='6' stroke-linecap='round' stroke-dasharray='175.9' stroke-dashoffset='$d' transform='rotate(-90 50 50)'/><text x='50' y='46' text-anchor='middle' font-family='ui-monospace,Consolas,monospace' font-size='16' font-weight='700' fill='$c'>$S</text><text x='50' y='58' text-anchor='middle' font-family='system-ui,Segoe UI,sans-serif' font-size='9' fill='#64748b'>/100</text></svg><span class='dl'>$L</span><span class='dg' style='color:$c'>$g</span></div>"
}

$Donuts  = New-Donut "Connectivity" $ScoreConnectivity
$Donuts += New-Donut "Security"     $ScoreSecurity
$Donuts += New-Donut "DNS"          $ScoreDNS
$Donuts += New-Donut "Global"       $ScoreGlobal

# ── Sparkline history [NEW 19] ──────────────────────────────────────────────
# Re-reads the last N JSON reports from the folder to plot the global score trend
$SparklineHtml = ""
try {
    $HistScores = @(Get-ScoreTrend -Dir $OutputDir -MachineTag $MachineTag -Last 10)      # [NEW 53] this PC only, files parsed once
    if ($HistScores.Count -ge 2) {
        $SWdt = 360; $SHt = 50; $Pad = 4
        $StepX = ($SWdt - 2*$Pad) / ($HistScores.Count - 1)
        $Pts = for ($i = 0; $i -lt $HistScores.Count; $i++) {
            $X = $Pad + ($i * $StepX)
            $Y = $SHt - $Pad - (($HistScores[$i] / 100) * ($SHt - 2*$Pad))
            "$([Math]::Round($X,1)),$([Math]::Round($Y,1))"
        }
        $PolyPts = $Pts -join " "
        $LastColor = Get-SC $HistScores[-1]
        $SparklineHtml = "<div class='spark-wrap'><p class='donuts-label'>Global score trend ($($HistScores.Count) last reports)</p><svg viewBox='0 0 $SWdt $SHt' class='spark-svg'><polyline points='$PolyPts' fill='none' stroke='$LastColor' stroke-width='2' stroke-linejoin='round' stroke-linecap='round'/></svg></div>"
    }
}
catch {}

# ── Alerts ───────────────────────────────────────────────────────────────────
$AlertsHtml = ""
$Probs = $Results | Where-Object { $_.Statut -in @("ERROR","WARNING","UNKNOWN") }
if ($Probs) {
    foreach ($P in $Probs) {
        $ac = if ($P.Statut -eq "ERROR") {"ae"} else {"aw"}
        $ic = if ($P.Statut -eq "ERROR") {"&#9888;"} elseif ($P.Statut -eq "UNKNOWN") {"&#63;"} else {"&#9728;"}
        $ul = if ($P.Statut -eq "UNKNOWN") { " (unverified)" } else { "" }
        $AlertsHtml += "<div class='alert $ac'><span class='aico'>$ic</span><div class='atx'><strong>$(He $P.Categorie) &mdash; $(He $P.Element)$ul</strong><span>$(He $P.Valeur)</span></div></div>"
    }
} else {
    $AlertsHtml = "<div class='alert ag'><span class='aico'>&#10003;</span><div class='atx'><strong>No issues detected</strong><span>All checks passed successfully.</span></div></div>"
}

# ── Sections ──────────────────────────────────────────────────────────────────
$SecDefs = [ordered]@{
    "Connection &amp; Speed" = @{
        Ico  = "M13 10V3L4 14h7v7l9-11h-7z"
        Clr  = "#3b82f6"
        Cats = @("System","Connection","VPN","Interfaces","IP","IP/DNS","Gateway","Speed","Performance","Network Stats","Routing","IPv6")
    }
    "Internet" = @{
        Ico  = "M12 2a10 10 0 1 0 0 20A10 10 0 0 0 12 2zm0 0c-1.66 2.5-2.5 5.2-2.5 10s.84 7.5 2.5 10m0-20c1.66 2.5 2.5 5.2 2.5 10s-.84 7.5-2.5 10M2 12h20"
        Clr  = "#06b6d4"
        Cats = @("Internet","Network")
    }
    "DNS &amp; NextDNS" = @{
        Ico  = "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"
        Clr  = "#10b981"
        Cats = @("DNS","NextDNS","DoH Windows","Bypass DNS","DNS Leak","IPv6 Leak","DNS Cache","Hosts File")
    }
    "Network Security" = @{
        Ico  = "M21 2H3v16h5v4l4-4h5l4-4V2zm-11 9H8V7h2v4zm4 0h-2V7h2v4z"
        Clr  = "#f97316"
        Cats = @("Firewall","Network Profile","TCP Ports","UDP Ports","Processes","Connections","Outbound","SMB","Proxy","NetBIOS","ARP","Certificates","ICS")
    }
    "Wi-Fi" = @{
        Ico  = "M5 12.55a11 11 0 0 1 14.08 0M1.42 9a16 16 0 0 1 21.16 0M8.53 16.11a6 6 0 0 1 6.95 0M12 20h.01"
        Clr  = "#8b5cf6"
        Cats = @("Wi-Fi","Wi-Fi History")
    }
    "Evolution" = @{
        Ico  = "M3 3v18h18M18.7 8l-5.1 5.2-2.8-2.7L7 14.3"
        Clr  = "#f59e0b"
        Cats = @("Comparison","Scores","Maintenance")
    }
}

$Cards = ""
foreach ($SN in $SecDefs.Keys) {
    $Def   = $SecDefs[$SN]
    $Clr   = $Def.Clr
    $Path  = $Def.Ico
    $Cats  = $Def.Cats
    $SR    = $Results | Where-Object { $_.Categorie -in $Cats }
    if (-not $SR) { continue }

    $NE  = @($SR | Where-Object { $_.Statut -eq "ERROR" }).Count
    $NW  = @($SR | Where-Object { $_.Statut -eq "WARNING" }).Count
    $NK  = @($SR | Where-Object { $_.Statut -eq "OK" }).Count
    $NI  = @($SR | Where-Object { $_.Statut -eq "INFO" }).Count
    $NU  = @($SR | Where-Object { $_.Statut -eq "UNKNOWN" }).Count

    $Pill = if ($NE -gt 0) {"<span class='pill pill-err'>$NE error$(if($NE-gt 1){'s'})</span>"} `
            elseif ($NW -gt 0) {"<span class='pill pill-warn'>$NW warn.</span>"} `
            elseif ($NU -gt 0) {"<span class='pill pill-unk'>$NU unverified</span>"} `
            else {"<span class='pill pill-ok'>$NK OK</span>"}

    $SubCats = $SR | Select-Object -ExpandProperty Categorie -Unique
    $Rows    = ""

    foreach ($Cat in $SubCats) {
        $CR = $SR | Where-Object { $_.Categorie -eq $Cat }
        $Rows += "<tr class='subhead'><td colspan='3'>$(He $Cat)</td></tr>"
        foreach ($Row in $CR) {
            $bc = Get-BC $Row.Statut
            $bt = Get-BT $Row.Statut
            $SearchText = (He "$($Row.Element) $($Row.Valeur)").ToLower()
            $Rows += "<tr class='drow' data-status='$bc' data-text='$SearchText'><td class='col-el'>$(He $Row.Element)</td><td class='col-vl'>$(He $Row.Valeur)</td><td class='col-bd'><span class='badge bdg-$bc'>$bt</span></td></tr>"
        }
    }

    # Built without a heredoc to avoid any conflict with the data
    $CardHtml  = "<div class=`"section`">"
    $CardHtml += "<div class=`"sec-head`">"   # [FIX 33] toggling is done once, by the addEventListener below (inline onclick removed)
    $CardHtml += "<span class=`"sec-icon`" style=`"--c:$Clr`">"
    $CardHtml += "<svg width=`"14`" height=`"14`" viewBox=`"0 0 24 24`" fill=`"none`" stroke=`"currentColor`" stroke-width=`"2`" stroke-linecap=`"round`" stroke-linejoin=`"round`">"
    $CardHtml += "<path d=`"$Path`"/></svg></span>"
    $CardHtml += "<span class=`"sec-title`">$SN</span>"
    $CardHtml += "<span class=`"sec-meta`">$Pill <span class=`"sec-count`">$($SR.Count) checks</span></span>"
    $CardHtml += "<span class=`"sec-chev`">&#8250;</span></div>"
    $CardHtml += "<div class=`"sec-body`"><table class=`"dtable`"><tbody>$Rows</tbody></table></div>"
    $CardHtml += "</div>"
    $Cards    += $CardHtml
}

# ── HTML ──────────────────────────────────────────────────────────────────────
$Html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Network Report — $HtmlDate</title>
<style>
/* ── Reset & base ─────────────────────────────────────────────────────────── */
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg:    #020617;
  --surf:  #0f172a;
  --surf2: #1e293b;
  --surf3: #334155;
  --t1:    #f1f5f9;
  --t2:    #94a3b8;
  --t3:    #475569;
  --ok:    #10b981;  --ok-a:  rgba(16,185,129,.12);  --ok-b:  rgba(16,185,129,.25);
  --wa:    #f59e0b;  --wa-a:  rgba(245,158,11,.12);   --wa-b:  rgba(245,158,11,.25);
  --er:    #ef4444;  --er-a:  rgba(239,68,68,.12);    --er-b:  rgba(239,68,68,.25);
  --in:    #3b82f6;  --in-a:  rgba(59,130,246,.1);    --in-b:  rgba(59,130,246,.22);
  --r: 10px; --rs: 6px;
  --font: system-ui, -apple-system, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
  --mono: ui-monospace, 'Cascadia Mono', Consolas, Menlo, 'Courier New', monospace;
}

body {
  font-family: var(--font);
  background: var(--bg);
  color: var(--t1);
  font-size: 13.5px;
  line-height: 1.55;
  padding: 36px 20px 64px;
  max-width: 920px;
  margin: 0 auto;
  -webkit-font-smoothing: antialiased;
}

/* Subtle textured background */
body::before {
  content: '';
  position: fixed;
  inset: 0;
  background:
    radial-gradient(ellipse 80% 60% at 10% 0%,  rgba(59,130,246,.06) 0%, transparent 60%),
    radial-gradient(ellipse 60% 40% at 90% 100%, rgba(16,185,129,.04) 0%, transparent 60%);
  pointer-events: none;
  z-index: 0;
}
body > * { position: relative; z-index: 1; }

/* ── Header ───────────────────────────────────────────────────────────────── */
.hdr {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 20px;
  margin-bottom: 32px;
  padding-bottom: 24px;
  border-bottom: 1px solid var(--surf3);
}

.hdr-left { display: flex; flex-direction: column; gap: 10px; }

.eyebrow {
  font-size: 10.5px;
  font-weight: 500;
  letter-spacing: .13em;
  text-transform: uppercase;
  color: var(--t3);
}

.title {
  font-size: 24px;
  font-weight: 600;
  letter-spacing: -.04em;
  line-height: 1.1;
  color: #fff;
}
.title em { font-style: normal; color: var(--in); }

.meta-row { display: flex; flex-wrap: wrap; gap: 6px; }

.chip {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  background: var(--surf);
  border: 1px solid var(--surf3);
  border-radius: 99px;
  padding: 3px 11px;
  font-size: 11px;
  color: var(--t2);
}

.hdr-right { text-align: right; padding-top: 4px; }

.gscore {
  font-family: var(--mono);
  font-size: 38px;
  font-weight: 500;
  line-height: 1;
  letter-spacing: -.04em;
}
.gscore sub { font-size: 14px; font-weight: 400; color: var(--t3); vertical-align: baseline; }
.gscore-lbl { font-size: 10.5px; font-weight: 600; letter-spacing: .1em; text-transform: uppercase; margin-top: 5px; }

/* ── Stat strip ───────────────────────────────────────────────────────────── */
.statstrip {
  display: grid;
  grid-template-columns: repeat(5,1fr);
  gap: 8px;
  margin-bottom: 16px;
}

.stat {
  background: var(--surf);
  border: 1px solid var(--surf2);
  border-radius: var(--rs);
  padding: 12px 14px;
  display: flex;
  flex-direction: column;
  gap: 3px;
  transition: border-color .15s;
}
.stat:hover { border-color: var(--surf3); }

.stat-n {
  font-family: var(--mono);
  font-size: 22px;
  font-weight: 500;
  line-height: 1;
}
.stat-l { font-size: 11px; color: var(--t3); }

/* ── Score donuts ─────────────────────────────────────────────────────────── */
.donuts-wrap {
  background: var(--surf);
  border: 1px solid var(--surf2);
  border-radius: var(--r);
  padding: 20px 24px 16px;
  margin-bottom: 16px;
}

.donuts-label {
  font-size: 10px;
  font-weight: 500;
  letter-spacing: .12em;
  text-transform: uppercase;
  color: var(--t3);
  margin-bottom: 16px;
}

.donuts-row {
  display: flex;
  justify-content: space-around;
  flex-wrap: wrap;
  gap: 8px;
}

.di {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 5px;
  flex: 1;
  min-width: 80px;
}
.di + .di { border-left: 1px solid var(--surf2); }

.di svg { width: 72px; height: 72px; }

.dl {
  font-size: 11px;
  font-weight: 500;
  color: var(--t2);
  white-space: nowrap;
}
.dg {
  font-size: 10px;
  font-weight: 600;
  letter-spacing: .08em;
  text-transform: uppercase;
}

/* ── Alerts ──────────────────────────────────────────────────────────────── */
.alerts { display: flex; flex-direction: column; gap: 6px; margin-bottom: 20px; }

.alert {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 11px 16px;
  border-radius: var(--rs);
  border: 1px solid;
  font-size: 13px;
}

.aico {
  font-size: 14px;
  line-height: 1.4;
  flex-shrink: 0;
  width: 20px;
  text-align: center;
}

.atx { display: flex; flex-direction: column; gap: 1px; line-height: 1.45; }
.atx strong { font-weight: 500; color: var(--t1); font-size: 13px; }
.atx span   { font-size: 12px; color: var(--t2); }

.ag  { background: var(--ok-a); border-color: var(--ok-b); } .ag  .aico { color: var(--ok); }
.aw  { background: var(--wa-a); border-color: var(--wa-b); } .aw  .aico { color: var(--wa); }
.ae  { background: var(--er-a); border-color: var(--er-b); } .ae  .aico { color: var(--er); }

/* ── Sections ─────────────────────────────────────────────────────────────── */
.sections { display: flex; flex-direction: column; gap: 8px; }

.section {
  background: var(--surf);
  border: 1px solid var(--surf2);
  border-radius: var(--r);
  overflow: hidden;
  transition: border-color .15s;
}
.section:hover { border-color: var(--surf3); }

.sec-head {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 12px 18px;
  cursor: pointer;
  user-select: none;
  transition: background .12s;
}
.sec-head:hover { background: rgba(255,255,255,.02); }
.section:not(.collapsed) .sec-head { border-bottom: 1px solid var(--surf2); }

.sec-icon {
  width: 28px;
  height: 28px;
  background: color-mix(in srgb, var(--c) 15%, transparent);
  border: 1px solid color-mix(in srgb, var(--c) 30%, transparent);
  border-radius: var(--rs);
  display: flex;
  align-items: center;
  justify-content: center;
  color: var(--c);
  flex-shrink: 0;
}

.sec-title {
  font-size: 13px;
  font-weight: 500;
  color: var(--t1);
  flex: 1;
}

.sec-meta {
  display: flex;
  align-items: center;
  gap: 7px;
}

.sec-count { font-size: 11px; color: var(--t3); }

.pill {
  font-size: 10px;
  font-weight: 600;
  padding: 1px 7px;
  border-radius: 99px;
  border: 1px solid;
  letter-spacing: .03em;
  text-transform: uppercase;
}
.pill-ok   { background: var(--ok-a); color: var(--ok); border-color: var(--ok-b); }
.pill-warn { background: var(--wa-a); color: var(--wa); border-color: var(--wa-b); }
.pill-unk  { background: transparent; color: var(--t2); border-color: var(--t3); border-style: dashed; }
.pill-err  { background: var(--er-a); color: var(--er); border-color: var(--er-b); }

.sec-chev {
  font-size: 18px;
  color: var(--t3);
  transition: transform .2s;
  transform: rotate(90deg);
  line-height: 1;
}
.section.collapsed .sec-chev { transform: rotate(0deg); }

.sec-body { display: block; }
.section.collapsed .sec-body { display: none; }
.spark-wrap { margin: 0 0 20px 0; }
.spark-svg { width: 100%; height: 50px; display: block; }
.filter-bar { display: flex; gap: 12px; align-items: center; margin: 0 0 16px 0; flex-wrap: wrap; }
.search-input { flex: 1; min-width: 200px; padding: 8px 12px; border-radius: var(--rs); border: 1px solid var(--surf2); background: var(--surf); color: var(--t1); font-family: var(--font); font-size: 13px; }
.filter-pills { display: flex; gap: 6px; }
.fp { padding: 6px 12px; border-radius: 999px; border: 1px solid var(--surf2); background: var(--surf); color: var(--t2); font-size: 12px; cursor: pointer; }
.fp.active { background: var(--in); color: #fff; border-color: var(--in); }
.drow.hidden-row { display: none; }

/* ── Table ────────────────────────────────────────────────────────────────── */
.dtable { width: 100%; border-collapse: collapse; }

.subhead td {
  padding: 7px 18px 4px;
  font-size: 10px;
  font-weight: 600;
  letter-spacing: .1em;
  text-transform: uppercase;
  color: var(--t3);
  background: rgba(0,0,0,.2);
  border-top: 1px solid var(--surf2);
}
.subhead:first-child td { border-top: none; }

.drow { transition: background .1s; }
.drow:hover { background: rgba(255,255,255,.02); }
.drow td { border-bottom: 1px solid rgba(255,255,255,.04); }
.drow:last-child td { border-bottom: none; }

.col-el {
  padding: 9px 10px 9px 18px;
  color: var(--t2);
  font-size: 12px;
  width: 32%;
  vertical-align: top;
}

.col-vl {
  padding: 9px 10px;
  font-family: var(--mono);
  font-size: 11.5px;
  color: var(--t1);
  width: 56%;
  vertical-align: top;
  word-break: break-word;
  line-height: 1.5;
}

.col-bd {
  padding: 9px 18px 9px 6px;
  width: 12%;
  vertical-align: top;
  text-align: right;
  white-space: nowrap;
}

/* ── Badges ───────────────────────────────────────────────────────────────── */
.badge {
  display: inline-flex;
  align-items: center;
  font-size: 10px;
  font-weight: 600;
  padding: 2px 7px;
  border-radius: 5px;
  border: 1px solid;
  white-space: nowrap;
  letter-spacing: .04em;
  text-transform: uppercase;
}
.bdg-ok   { background: var(--ok-a); color: var(--ok); border-color: var(--ok-b); }
.bdg-warn { background: var(--wa-a); color: var(--wa); border-color: var(--wa-b); }
.bdg-err  { background: var(--er-a); color: var(--er); border-color: var(--er-b); }
.bdg-info { background: var(--in-a); color: var(--in); border-color: var(--in-b); }
.bdg-unk  { background: transparent; color: var(--t2); border-color: var(--t3); border-style: dashed; }

/* ── Footer ───────────────────────────────────────────────────────────────── */
.footer {
  margin-top: 48px;
  padding-top: 20px;
  border-top: 1px solid var(--surf2);
  display: flex;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
  font-size: 11px;
  color: var(--t3);
}

/* ── Responsive ───────────────────────────────────────────────────────────── */
 @media (max-width: 600px) {
  .statstrip { grid-template-columns: repeat(2,1fr); }
  .title { font-size: 20px; }
  .gscore { font-size: 28px; }
  .di svg { width: 60px; height: 60px; }
}
</style>
</head>
<body>

<!-- Header -->
<header class="hdr">
  <div class="hdr-left">
    <p class="eyebrow">Network diagnostic · v5.10.3</p>
    <h1 class="title">Windows <em>Network</em> Report</h1>
    <div class="meta-row">
      <span class="chip">&#128279; $(He $ConnType)</span>
      <span class="chip">&#128197; $HtmlDate</span>
      <span class="chip">&#128269; Coverage $Coverage%</span>
      <span class="chip">&#128187; $(He (Get-WindowsChipLabel -Rows $Results))</span>
    </div>
  </div>
  <div class="hdr-right">
    <div class="gscore" style="color:$GColor">$ScoreGlobal<sub>/100</sub></div>
    <div class="gscore-lbl" style="color:$GColor">$GLabel</div>
  </div>
</header>

<!-- Stat strip -->
<div class="statstrip">
  <div class="stat"><span class="stat-n" style="color:var(--ok)">$TotalOK</span><span class="stat-l">Checks OK</span></div>
  <div class="stat"><span class="stat-n" style="color:var(--wa)">$TotalWarn</span><span class="stat-l">Warnings</span></div>
  <div class="stat"><span class="stat-n" style="color:var(--er)">$TotalErr</span><span class="stat-l">Errors</span></div>
  <div class="stat"><span class="stat-n" style="color:var(--t2)">$TotalUnk</span><span class="stat-l">Unverified</span></div>
  <div class="stat"><span class="stat-n" style="color:var(--t2)">$TotalAll</span><span class="stat-l">Total checks</span></div>
</div>

<!-- Donuts -->
<div class="donuts-wrap">
  <p class="donuts-label">Network health scores</p>
  <div class="donuts-row">$Donuts</div>
</div>

$SparklineHtml

<!-- Alertes -->
<div class="alerts">$AlertsHtml</div>

<!-- Filter [NEW 21] -->
<div class="filter-bar">
  <input type="text" id="searchBox" class="search-input" placeholder="Search an item or a value...">
  <div class="filter-pills">
    <button class="fp active" data-filter="all">All</button>
    <button class="fp" data-filter="err">Errors</button>
    <button class="fp" data-filter="warn">Warn.</button>
    <button class="fp" data-filter="ok">OK</button>
    <button class="fp" data-filter="unk">Unverified</button>
  </div>
</div>

<!-- Sections -->
<div class="sections">$Cards</div>

<!-- Footer -->
<footer class="footer">
  <span>Windows Network Report &middot; v5.10.3</span>
  <span>$HtmlDate &mdash; Read-only</span>
</footer>

<script>
// All sections open by default
document.querySelectorAll('.section').forEach(s => {
  s.querySelector('.sec-head').addEventListener('click', () => s.classList.toggle('collapsed'));
});

// [NEW 21] Live filter: text search + status filter
(function() {
  var searchBox = document.getElementById('searchBox');
  var pills = document.querySelectorAll('.fp');
  var activeFilter = 'all';

  function applyFilter() {
    var term = (searchBox ? searchBox.value : '').toLowerCase().trim();
    document.querySelectorAll('.drow').forEach(function(row) {
      var matchesText = !term || (row.getAttribute('data-text') || '').indexOf(term) !== -1;
      var matchesStatus = (activeFilter === 'all') || (row.getAttribute('data-status') === activeFilter);
      row.classList.toggle('hidden-row', !(matchesText && matchesStatus));
    });
    document.querySelectorAll('.section').forEach(function(sec) {
      var visibleRows = sec.querySelectorAll('.drow:not(.hidden-row)').length;
      sec.style.display = (term || activeFilter !== 'all') && visibleRows === 0 ? 'none' : '';
      if (visibleRows > 0 && (term || activeFilter !== 'all')) { sec.classList.remove('collapsed'); }
    });
  }

  if (searchBox) { searchBox.addEventListener('input', applyFilter); }
  pills.forEach(function(p) {
    p.addEventListener('click', function() {
      pills.forEach(function(x) { x.classList.remove('active'); });
      p.classList.add('active');
      activeFilter = p.getAttribute('data-filter');
      applyFilter();
    });
  });
})();
</script>
</body>
</html>
"@

    # Verify that $Html is populated before writing
    if (-not $Html -or $Html.Length -lt 100) {
        throw "Variable $Html is empty or too short ($($Html.Length) chars)"
    }
    # Verify that the folder exists
    $HtmlDir = Split-Path $HtmlPath -Parent
    if (-not (Test-Path $HtmlDir)) {
        New-Item -ItemType Directory -Path $HtmlDir -Force | Out-Null
    }
    $Html | Out-File $HtmlPath -Encoding $FileEnc -Force
    if (Test-Path $HtmlPath) {
        $HtmlSize = (Get-Item $HtmlPath).Length
        if (-not $Silent) { Write-Host "  [OK] HTML : $(Split-Path $HtmlPath -Leaf) ($HtmlSize bytes)" -ForegroundColor Green }
    }
}
catch {
    Write-Host ""
    Write-Host "  [ERROR HTML] $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "  [ERROR HTML] Line: $($_.InvocationInfo.ScriptLineNumber)" -ForegroundColor Red
    Write-Host ""
}

#endregion



#region FIN

# [NEW 20] Desktop toast — even in -Silent mode (useful for a scheduled task)
# [FIX 32] Counters computed here: $TotalErr/$TotalWarn only exist if the HTML step got far enough
$ToastErr  = @($Results | Where-Object { $_.Statut -eq "ERROR"   }).Count
$ToastWarn = @($Results | Where-Object { $_.Statut -eq "WARNING" }).Count
$ToastUnk  = @($Results | Where-Object { $_.Statut -eq "UNKNOWN" }).Count
Send-NetworkToast -Score $ScoreGlobal -Errors $ToastErr -Warnings $ToastWarn -Unknown $ToastUnk

if (-not $Silent) {
    Write-Host ""
    Write-Host "   »  HTML report    " -NoNewline -ForegroundColor DarkGray
    Write-Host "$HtmlPath" -ForegroundColor Cyan
    Write-Host "   »  CSV export     " -NoNewline -ForegroundColor DarkGray
    Write-Host "$CsvPath" -ForegroundColor Cyan
    Write-Host "   »  JSON export    " -NoNewline -ForegroundColor DarkGray
    Write-Host "$JsonPath" -ForegroundColor Cyan
    Write-Host ("─" * ($BarWidth + 2)) -ForegroundColor DarkCyan
    Write-Host ""

    if (Test-Path $HtmlPath) {
        $OuvrirRep = Read-Host "  Open the HTML report in the browser? [Y/n]"
        if ($OuvrirRep -eq '' -or $OuvrirRep -match '^[YyOo]') { Start-Process $HtmlPath }
    }

    Write-Host ""
    $ExitBar  = 51
    Write-Host ("  ╔" + ("═" * $ExitBar) + "╗") -ForegroundColor Cyan
    Write-Host "  ║" -ForegroundColor Cyan -NoNewline
    Write-Host ("  Press ENTER to close this window...").PadRight($ExitBar) -ForegroundColor Yellow -NoNewline
    Write-Host "║" -ForegroundColor Cyan
    Write-Host ("  ╚" + ("═" * $ExitBar) + "╝") -ForegroundColor Cyan
    Read-Host | Out-Null
}
#endregion

# SIG # Begin signature block
# MIIFwgYJKoZIhvcNAQcCoIIFszCCBa8CAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCCpQAUdfonRQsTO
# OJPBLMSt5g0vROxZb8CW3lofiZHuKqCCAygwggMkMIICDKADAgECAhB6X4r8AlBU
# p0MV3JpMuQ6sMA0GCSqGSIb3DQEBCwUAMCoxKDAmBgNVBAMMH05lcGhyZW4gUG93
# ZXJTaGVsbCBDb2RlIFNpZ25pbmcwHhcNMjYwNzA0MDIzMzIwWhcNMzEwNzA0MDI0
# MzIwWjAqMSgwJgYDVQQDDB9OZXBocmVuIFBvd2VyU2hlbGwgQ29kZSBTaWduaW5n
# MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA1JnV5AocUnAMNIG3nYF9
# 5mOQz5NzMYJqc9D6mq3pjRlmuYIgvYEuJL5dvt8eoAiUKd+XHTaY5wl+zt7LUon+
# TmEldVwfrYvROpI+5TDyBRc5BzY4uACsA4JUM4ienjX04BBKT3uH6JwHzBluWqcG
# Xrg16NqzDiae7WNzVrev+BME00mgSvBo3hKp3sHIvFQaAmjGXLyJd+llfnBpmoD9
# JnOxMKO7VFIlhAz5cEUnFu/xDLHgARdBUfXA5odScWKiDvygNZsH1vHo07Oo7pDK
# awR3bT6lcXWRXSUmawgE1mZra+b9qpeNol+5J+86zN83RccBKZBUtQQoyy+cv20x
# VQIDAQABo0YwRDAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwMw
# HQYDVR0OBBYEFNxVaDYoNv8UXQWnbtEy/DTaQHjYMA0GCSqGSIb3DQEBCwUAA4IB
# AQCE4NqZbeximmbNEORyLxvIYiMQwP59B9R95blQQ/zugPSt4wab61yBbgO1E3mH
# mUdN0fCHhN/u0uB7h7ZBYw1w4hnzoiBac4UYzsXH4/D41gBjutbtDllRy6/zs3dl
# /hbbHAmwKXdjNVLG9cPkpWlkvKR1DJLMugU2uj+S6k+U7DfHo76sbAKqiu3biXtd
# mao6PP99EU7JBYZjsJ+BsnYcZ2KcnZ8TKiRuhSXoxAyPman7Z0BVo1H2O+fxd96b
# 4W8VclmpFh7T2CyRAHolwEy5coFYyueisO0PZg+nKwXr66+m1T1CBLQYwh79/SKO
# wGUJyU5RtTryD+hfLwkTQKVCMYIB8DCCAewCAQEwPjAqMSgwJgYDVQQDDB9OZXBo
# cmVuIFBvd2VyU2hlbGwgQ29kZSBTaWduaW5nAhB6X4r8AlBUp0MV3JpMuQ6sMA0G
# CWCGSAFlAwQCAQUAoIGEMBgGCisGAQQBgjcCAQwxCjAIoAKAAKECgAAwGQYJKoZI
# hvcNAQkDMQwGCisGAQQBgjcCAQQwHAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcC
# ARUwLwYJKoZIhvcNAQkEMSIEIDjW+iW7yT81GOo7/Ne9CYxqxp6OhWoN+i9s1Tss
# TNqyMA0GCSqGSIb3DQEBAQUABIIBAGe9s8yTc9b1zcXwubWy6bHl182UwvcV37JB
# GrBUnm1G2Q4rXU71lyj7pgD2gHOoXm6w9y1mVDmhZ+RtEIbp2410pzmWRortSthO
# /livAr9EW6LS88hl8mmVVmh2xEAmQur7Scgzq1FGwgEhjNafQJd+mK/rjdpc9/d5
# l0jeHdNxGpXwvvduhGbElVGXBLHNr/I5ndE070mTIYG2g5UvZQXvSNQmKRNwJ+8x
# FA1K7mWX1DZGG5BsyC8FbsBRWbshPGUF10e6OfrepInQThemMpA1IAJmQNsLg10B
# hiuU+2KOkGVacpJHwvjQa7AGwhLMfysNIZPGGoNE97jMMzg7p8s=
# SIG # End signature block
