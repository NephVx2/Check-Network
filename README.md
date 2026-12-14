# Check-Network

**Read-only network health and security check for Windows 10 / 11.**
One run, one console report, one HTML report: is my connection healthy, is my DNS doing what I think it is, and is anything on my machine exposing or leaking more than it should?

Current version: **v5.10.3**

🇫🇷 [Version française → README_FRENCH.md](README_FRENCH.md)

---

## Table of contents

- [Why this script is useful](#why-this-script-is-useful)
- [Screenshots](#screenshots)
- [What it does (and does not do)](#what-it-does-and-does-not-do)
- [Prerequisites](#prerequisites)
- [First run](#first-run-step-by-step)
- [Desktop shortcut](#desktop-shortcut)
- [Parameters](#parameters)
- [Reading the console output](#reading-the-console-output)
- [What each section checks](#what-each-section-checks)
- [Scores](#scores)
- [Reports](#reports)
- [Optional integrations (NextDNS, Block-Telemetry)](#optional-integrations-nextdns-block-telemetry)
- [Trusted roots allowlist](#trusted-roots-allowlist)
- [Privacy](#privacy)
- [Troubleshooting](#troubleshooting)
- [Changelog](#changelog)

---

## Why this script is useful

Windows gives you many separate places to look at your network: Settings, `ipconfig`, `netstat`, the firewall console, the hosts file, certificate manager, `netsh wlan`… and none of them tells you whether the *whole picture* is fine.

Check-Network runs dozens of checks in one pass and turns the raw data into a **status per line** (OK / WARNING / ERROR / UNKNOWN / INFO), **three scores out of 100** and a **coverage** figure that tells you how much of the analysis could actually be verified. It helps you to:

- **Diagnose a slow or unstable connection**: router latency and jitter (ICMP), packet loss, real download/upload speed compared with *your own* usual speed, link speed, interface error rate, Wi-Fi signal.
- **Verify your DNS setup**: which DNS servers are really used, whether encrypted DNS (DoH/DoT) is *proven* active, whether a DNS leak or an application / browser bypassing your resolver exists, whether your DNS provider hijacks names that do not exist.
- **Spot security exposure**: every program listening on the network is identified by the **real path and digital signature** of its executable (not by its name); SMBv1, open shares, connection sharing (ICS), proxies, NetBIOS and LLMNR, root certificates compared with **Microsoft's own trusted-root list**, hosts-file redirections, a changed gateway MAC address (ARP spoofing).
- **Track changes over time**: each run is compared with the previous JSON report, **value by value**, including checks that disappeared, and a score trend is drawn in the HTML report.

It is designed to be **understood by non-experts**: every line in the console says what was checked, what value was found, and whether it is fine. When a check could not run, it says so (`?`) instead of silently counting as fine.

## Screenshots

<p align="center">
  <img src="https://raw.githubusercontent.com/NephVx2/Check-Network/main/screenshots/01-banner-sysinfo.png" width="49%">
  <img src="https://raw.githubusercontent.com/NephVx2/Check-Network/main/screenshots/04-banner-html.png" width="49%">
</p>

More in [`screenshots/`](https://github.com/NephVx2/Check-Network/tree/main/screenshots): console output section by section, and the full HTML report.

---

## What it does (and does not do)

**It only inspects.** It never changes your DNS, firewall, hosts file, proxy, certificates or network settings.

What it does write, read or send:

| Action | Details |
|---|---|
| Writes reports | A CSV, an HTML and a JSON file, by default in `<your Desktop>\Maintenance_Reports\Check Network` (UTF-8 with BOM, on Windows PowerShell 5.1 and on PowerShell 7). `-OutputDir` chooses another folder, see [Reports](#reports) |
| Deletes old reports | **Nothing by default.** Only if you pass `-PurgeDays <n>`: the `Network_Report_*` files (CSV / HTML / JSON) directly in the report folder (not in sub-folders), older than *n* days |
| Speed test | `speed.cloudflare.com`: download up to about **65 MB** (a 5 MB probe, then 2 runs of 8–30 MB sized to last ~2 s) and upload up to about **46 MB** (a 1 MB probe, then 3 runs of 4–15 MB). Less on slow links. Skip it with `-SkipSpeedTest` on a metered connection |
| Other network traffic | Captive-portal test (`msftconnecttest.com`, plain HTTP); ICMP pings and TCP/UDP probes to your router and DNS servers; a TCP connection (no data sent) to `1.1.1.1` / `9.9.9.9` / `8.8.8.8` on port 443 to prove Internet access; DNS lookups of 3 well-known domains plus 5 random non-existent names (to measure uncached latency and detect NXDOMAIN hijacking); a request to `test.nextdns.io` **only if NextDNS is detected**; `certutil -generateSSTFromWU` downloads Microsoft's current trusted-root list from Windows Update (a temporary file, deleted afterwards) |
| Reads (read-only) | The hosts file, the certificate stores (machine and current user), the list of running processes and the digital signature of their executables, the DoH settings of Chrome / Edge / Brave (`Local State`, policies) and Firefox (`prefs.js`), a few DNS-client registry policies, the Windows machine GUID (only to compute a hash, see [Reports](#reports)), and the optional [allowlist file](#trusted-roots-allowlist) next to the script |
| Session settings | `Set-ExecutionPolicy Bypass` for the current PowerShell session only |
| Notification | A Windows balloon notification with the score at the end |

Nothing from your machine is uploaded: the only data that leaves it is the traffic listed above. Wi-Fi passwords are **never** read (only the presence of a key is checked), and your NextDNS profile identifier is masked in the reports. The HTML report itself makes no request to the Internet when you open it (no external fonts, scripts or images).

## Prerequisites

- Windows 10 or Windows 11.
- PowerShell 5.1 (built into Windows) or PowerShell 7+.
- Administrator rights (the script auto-elevates via a UAC prompt if launched from a non-elevated session; the elevated relaunch uses the **same PowerShell edition** you started it from: `powershell.exe` or `pwsh.exe`; a folder given with `-OutputDir` is passed to it as an absolute path). *Known limitation:* if you elevate with a **different** administrator account than the one you are logged in with, the elevated run reads that account's per-user data (browser settings, current-user certificates, default Desktop). Start the script from an already elevated window of your own account, or use `-OutputDir` to keep the reports where you want them.
- Internet access is needed for the speed test, the captive-portal detection, the Internet-access proof, the NextDNS proof and the download of Microsoft's root-certificate list. Without it, those lines become `UNKNOWN` (or an explicit "no outbound connectivity" error) and the root-certificate check falls back to a weaker name-based test, reported as `UNKNOWN`. Every other check works offline.
- The Wi-Fi sections only appear when a Wi-Fi connection is detected.
- Works on English and French Windows installs: the script's own output is in English, and the `netsh wlan` output it reads is parsed in both languages.
- Optional: the NextDNS desktop client and the Block-Telemetry hosts block. Without them the related lines are informational only (see [Optional integrations](#optional-integrations-nextdns-block-telemetry)).
- If the script is digitally signed (recommended in environments using `-ExecutionPolicy AllSigned`/`RemoteSigned`): the signing certificate must be trusted on the target machine. Any edit of the script invalidates its signature: sign it again after modifying it.

---

## First run (step by step)

1. Copy `Check-Network.ps1` to the target machine.

2. Open PowerShell as Administrator (recommended: the script self-elevates via a UAC prompt anyway, but running it in an already-elevated window keeps the output visible in your window instead of a new one that closes at the end of `-SelfTest`).

   Then go to the folder that contains the script (adjust the path; keep the quotes if it contains spaces):

   ```powershell
   cd "$HOME\Downloads"
   ```

3. **Unblock the script** if you downloaded it from the Internet. Windows flags downloaded files, and PowerShell's execution policy (`RemoteSigned`, for example) refuses to run a flagged script. From the script's folder:

   ```powershell
   Unblock-File .\Check-Network.ps1
   ```

   If PowerShell says instead that running scripts is disabled on this system (the Windows default policy is `Restricted`), allow scripts for the current account first (the change applies to this account only, not to the whole machine):

   ```powershell
   Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
   ```

   Still blocked? See the [step-by-step guide](https://github.com/NephVx2/Script-blocked-Look-at-this).

4. First run the self-test: no network analysis, no report written, no system modification:

   ```powershell
   .\Check-Network.ps1 -SelfTest
   ```

   Executes 338 internal assertions (scoring, penalty caps and global score, packet-loss and discard rating, process-trust rules, hosts-file parsing, report comparison, machine tag, report-folder resolution, NextDNS answer parsing, IPv6 prefix handling, `-Category` filter logic, and more) and prints `Result: 338 / 338 assertions passed` when everything is fine.

5. Run the full analysis:

   ```powershell
   .\Check-Network.ps1
   ```

   It takes a short while depending on your machine and connection (the speed test and the download of Microsoft's root list are the most noticeable steps). Watch the console: the numbered sections appear once the analysis is complete, one line per check with a `✓` / `!` / `✗` / `?` / `·` icon.

6. When it finishes, the console prints an **ANALYSIS COMPLETE** frame with the three scores, the global score, the **coverage**, followed by up to 5 `ERROR`, 5 `WARNING` and 5 unverified (`?`) findings for an immediate read without opening the HTML report.

7. Answer `Y` to open the generated HTML report (the prompt is skipped with `-Silent`). Start with the alerts at the top, then use the search box and the status filter to jump to any specific check.

8. On the **second and subsequent runs**, the **Comparison** section lists what changed since the previous report **of this PC** (status changes, value changes, removed and new checks), the HTML report draws the trend of your global score, and after three comparable reports the speed verdict becomes relative to **your own** usual speed.

9. If a line is unclear or unexpected (an unknown DNS server, an unfamiliar root certificate, an exposed port), don't just trust the label: check it against your router, your ISP or the software's vendor before changing anything. The script only inspects, it never fixes.

---

## Desktop shortcut

For a one-click launch, create a shortcut with one of these targets:

| Shell | Target |
|---|---|
| Windows PowerShell 5.1 (built in) | `powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\Path\To\Check-Network.ps1"` |
| PowerShell 7 | `pwsh.exe -NoProfile -ExecutionPolicy Bypass -File "C:\Path\To\Check-Network.ps1"` |

| Flag | Meaning |
|---|---|
| `-NoProfile` | Starts without loading your PowerShell profile (faster, predictable) |
| `-ExecutionPolicy Bypass` | Allows this script to run regardless of the machine policy, for this session only |
| `-File "…"` | The script to run. Keep the quotes if the path contains spaces |

The script asks for elevation by itself; you do not need to tick "Run as administrator" in the shortcut.

## Parameters

| Parameter | Description |
|---|---|
| `-Silent` | No console output: generates the files and shows the notification only. Useful for scheduled tasks |
| `-SelfTest` | Validates the script's own key functions (scoring, parsing, comparison, trust rules…) and exits, without analysing the network |
| `-Category <list>` | Limits the optional / slower sections. Values: `Speed`, `RootCerts`, `WiFi`, `Comparison`. Default: `All`. Core checks always run |
| `-SkipSpeedTest` | Skips the download/upload test (handy on metered connections or scheduled runs) |
| `-PurgeDays <n>` | Deletes the `Network_Report_*` files older than *n* days in the report folder. Default `0`: **disabled**, nothing is deleted unless you ask |
| `-OutputDir <path>` | Folder of the CSV / HTML / JSON reports, and of the history the comparison reads. Environment variables are expanded and a relative path starts from the current location. The folder is created if needed; if it cannot be created or written, the script **stops with an error** instead of writing somewhere else. Default: see [Reports](#reports) |

Examples:

```powershell
.\Check-Network.ps1                          # full run
.\Check-Network.ps1 -SkipSpeedTest           # no throughput test
.\Check-Network.ps1 -Category Speed,WiFi     # core checks + speed test + Wi-Fi only
.\Check-Network.ps1 -Silent -PurgeDays 90   # scheduled run, delete reports older than 90 days
.\Check-Network.ps1 -OutputDir "D:\Reports\Network"   # reports in another folder
.\Check-Network.ps1 -SelfTest                # validate the script itself
```

A partial run (`-Category`) writes a smaller report: it is never used as the baseline of the next comparison.

Each report folder has **its own history**: with another `-OutputDir`, the comparison, the speed baseline and the score trend start again from zero.

## Reading the console output

The report is split into numbered, framed sections. Each check is one line:

```
   ✓  Gateway         │ Latency to xxx.xxx.x.x
                      │ Median 1 ms | Avg 0.6 ms | Min <1 ms | Max 1 ms | Jitter 0.4 ms (ICMP, 10/10 probes)
   !  DNS Leak        │ LLMNR : Enabled (default): names that DNS cannot resolve are asked to the whole LAN…
   ?  NextDNS         │ Active DNS : Not verified: test.nextdns.io did not answer (…)
   ✗  Speed           │ Download (Cloudflare) : 31 Mbps (2 × 8 MB, runs 30 / 32) — 3% of your median (920 Mbps over 5 runs)
   ·  NextDNS         │ Installation : Not detected
```

Columns: **icon** · **category** · `│` · **check** `:` **value**. Long values wrap onto the next lines under the `│`.

| Icon | Colour | Meaning |
|---|---|---|
| `✓` | Green | **OK**: nothing to do |
| `!` | Yellow | **WARNING**: worth a look, not necessarily a problem (−5 points on the related score) |
| `✗` | Red | **ERROR**: a real problem or a clearly risky value (−15 points) |
| `?` | Magenta | **UNKNOWN**: the check could not run (no Internet, command unavailable, unexpected answer). It is **not a finding**, but it is not "fine" either: −3 points and a lower coverage |
| `·` | Cyan | **INFO**: informational, no impact on the score |

Penalties are capped per category (at most −10 for warnings, −30 for errors and −9 for unknown checks in one category), so a long list of similar lines cannot sink a score on its own; every line stays visible in the report.

At the end, a green **ANALYSIS COMPLETE** frame shows the three scores as gauges (`█████░░░`), the global score, the total number of checks with OK / WARN / ERROR / UNKNOWN counts, the **coverage**, and the first five errors, warnings and unverified checks so you can act without opening the HTML report. The report file paths follow, prefixed with `»`.

## What each section checks

### 1. System and connection
- **System / Connection / Interfaces**: Windows version, connection type (Ethernet, Wi-Fi, VPN), main adapter (chosen by effective route metric), and the state of every network adapter.
- **IP / Gateway**: IPv4 / IPv6 addresses, default gateway, DNS servers per interface. A public DNS server that is not a well-known resolver raises a warning, because it may be your ISP's or an unexpected one.
- **Gateway latency**: 10 ICMP probes to your router, reported as median, average, min, max and jitter. Median ≤ 25 ms OK, ≤ 50 ms warning, above = error. If the router filters ICMP, TCP handshakes on ports 80 / 443 / 53 are used and the protocol is written in the result; if nothing answers, the ARP state tells "the router filters probes" (info) from "router unreachable" (error). **Packet loss** is reported too: 0 % OK, ≤ 25 % warning, above = error. A Wi-Fi link can have a good latency and still lose packets.
- **Speed**: download and upload via Cloudflare, measured with a streaming client over a transfer sized to last about two seconds (a 4.8 MB test only measures the TCP slow start). The size of the received data is checked: a captive portal or proxy answering instead of the speed server gives `UNKNOWN`. Until three earlier reports exist, fixed thresholds apply (download ≥ 50 Mbps OK, ≥ 10 warning; upload ≥ 10 Mbps OK, ≥ 2 warning). Then the verdict is **relative to your own median of the last five runs**: download OK from 60 %, warning from 30 %; upload (noisier, median of three runs) OK from 50 %, warning from 25 %. A fast home line and a 30 Mbps line are both judged against what *they* normally deliver.
- **Performance / Network Stats**: negotiated link speed (≥ 100 Mbps OK), then two separate checks on the main adapter. **Errors** counts real packet errors (corrupted frames): none = OK, below 0.1 % of the traffic = warning, above = error. **Discarded packets** are packets the adapter dropped from its receive/transmit queues. They are shown as information, with the cumulative count, the figure measured during the run and the one measured during the speed test, and only raise a warning if at least 10 % of the packets seen during the run were discarded. They never count as an error.
- **Routing**: default route(s). Several default routes (for example Wi-Fi and Ethernet at once) are flagged as a warning.
- **IPv6**: whether IPv6 is enabled and on how many connected interfaces.

### 2. Internet and captive portal
- **Internet**: DNS resolution of test domains, reachability of your DNS servers, and **general connectivity**, which is *proven* by a TCP connection to well-known public addresses (no DNS involved) or by the HTTP connectivity test. DNS answers alone are not accepted as proof (a router or a cache can answer while the line is down).
- **Network**: captive-portal detection (hotel / café / airport Wi-Fi that redirects you to a login page).

### 3. DNS, NextDNS and leaks
- **DNS**: resolution time of common domains (after a warm-up query, so the first lookup does not inflate the figure), **uncached latency** (random non-existent names that can never be in a cache: the real round trip to your resolver), and a check that the provider does not hijack names that do not exist (**NXDOMAIN behaviour**) or return unexpected addresses.
- **NextDNS / DoH Windows / DNS Leak / Bypass DNS / IPv6 Leak**: see [Optional integrations](#optional-integrations-nextdns-block-telemetry). Without NextDNS the NextDNS lines are simply `INFO`; the name-resolution checks below always run.
  - **LLMNR**: enabled by default in Windows: unresolved names are asked to the whole LAN by multicast and can be spoofed. Disabled by policy = OK, otherwise warning.
  - **Smart multi-homed resolution**: with several active interfaces that each have DNS servers, Windows may query all of them in parallel and let queries leave outside your resolver.
  - **IPv6 DNS**: classified without any provider list: *router itself* (its address encodes the gateway's MAC), *another device on the local network* (info: check it is yours; "the local network" is defined by the real prefix length of your addresses and your on-link routes, not by a fixed /64), *external* (warning), or NextDNS.
- **DNS Cache**: classifies what is currently in the Windows DNS cache: legitimate infrastructure, known telemetry, blocked domains (resolved to `0.0.0.0` / `::`), suspicious names (algorithmically generated domains, dangerous TLDs, malware patterns), **tunnel and dynamic-DNS domains** (`ngrok`, `trycloudflare`, `duckdns`, `no-ip`… = warning), and **shared hosting** (`azurewebsites.net`, `cloudfront.net`, `amazonaws.com`, `sharepoint.com`… = info, counted and illustrated: anyone can publish there, so they are not treated as "legitimate"; a phishing-style name such as `microsoft-login.azurewebsites.net` is a warning). With a DNS filter such as NextDNS, most of the cache is made of your hosts-file entries: the cache only shows what went through the Windows resolver.
- **Hosts File**: every entry is parsed (comments, tabs, several names per line). Null-routed domains are counted once each. **Redirections to a real address are reported**: error for critical domains (Microsoft, Google, GitHub, PayPal, NextDNS…), warning for any non-null entry inside the Block-Telemetry block or any public address, info for private / LAN mappings (Docker, NAS). Null-routing of Windows Update, Defender or certificate-revocation domains is a warning. The file's **SHA-256** is recorded and compared with the previous report, and the coverage line shows how many blocked domains were seen in the DNS cache. The file's age is information only.

### 4. Network security
- **Firewall / Network Profile**: the three firewall profiles (Domain / Private / Public) must be active; the current network category (Public is the most restrictive).
- **TCP Ports / UDP Ports**: ports listening on any non-loopback address (the wildcard address *and* a specific LAN address). Sensitive services (FTP, Telnet, SMB, RDP…) are flagged, with the owning process.
- **Processes**: every program listening on the network (any port) is identified by the **real path** of its executable and its **Authenticode signature**, never by its name. Windows-signed processes are ignored; other valid signatures are listed as info with the publisher; an unsigned program in Program Files is a warning; an unsigned program in a user-writable folder (Downloads, AppData, Temp…), a modified signed file, or a `svchost.exe` running outside `System32` is an error.
- **Connections / Outbound**: established TCP connections and the outbound connections of each process, identified the same way (any port except DNS). A backdoor-style remote port (4444, 1337, 31337, 6666–6669, 9001…) is an error **only when the process is untrusted**; a game or an IRC client with a valid signature is not reported. Remote-administration protocols (SSH, Telnet, RDP, VNC, WinRM) are listed as info (warning from an unsigned program in a user-writable folder).
- **SMB**: non-default shares and whether the obsolete, vulnerable SMBv1 protocol is enabled.
- **Proxy**: WinINET and WinHTTP proxy settings (a proxy you did not configure can intercept traffic). A failed read is reported as `UNKNOWN`, never as "direct access".
- **NetBIOS**: NetBIOS over TCP/IP state (a risk on public networks).
- **ARP**: duplicate MAC addresses in the ARP cache (a classic sign of ARP spoofing) and **gateway MAC tracking**: the router's MAC address is recorded and compared with the previous report for the same gateway and network name; a change is a warning (router replaced, or ARP spoofing).
- **Certificates**: root certificates (machine **and** current-user stores) compared by thumbprint with **Microsoft's own trusted-root list**, downloaded on the fly. Microsoft's legacy roots (code signing, timestamping, Secure Boot) are recognised and listed; roots you accepted on purpose can be declared in an [allowlist](#trusted-roots-allowlist); anything else is a warning (info on a domain-joined PC for the machine store, where internal CAs are normal).
- **ICS**: Windows Internet Connection Sharing, which turns your PC into a router.

### 5. Wi-Fi and history
- **Wi-Fi**: SSID, authentication (WPA3 / WPA2 OK, WPA warning, WEP / Open error), signal (≥ 70 % OK, ≥ 40 % warning), radio standard and channel.
- **Wi-Fi History**: saved Wi-Fi profiles and their authentication type; weak or open networks you once connected to are flagged.

### 6. Comparison and evolution
- **Comparison**: differences with the previous full report **of this PC** (see [Reports](#reports)). Volatile measures (speed, latencies, counters, the outbound list…) are ignored or compared by status only; everything else is compared **by value** (a DNS server, a gateway, a firewall state or a certificate count that changed while staying "OK" is listed). The summary gives the number of status changes, value changes, **removed** checks and new checks. A check that turned WARNING / ERROR is listed without being penalised twice.
- **Maintenance**: number of old reports purged.

## Scores

Every line with a WARNING removes **5 points**, every ERROR **15 points** and every UNKNOWN **3 points** from the score it belongs to (with the per-category caps described [above](#reading-the-console-output)). There are three scores, all starting at 100:

| Score | Covers |
|---|---|
| **Connectivity** | Gateway, speed, interfaces, routing, Wi-Fi signal, IPv6, Internet access |
| **Security** | Firewall, ports, processes, SMB, proxy, certificates, ARP, hosts-independent exposure, Wi-Fi security |
| **DNS** | DNS servers, resolution, NextDNS, leaks, DNS cache, hosts file |

**Coverage** is the share of verdict checks (OK / WARNING / ERROR / UNKNOWN) that could really be verified. The **Global score** is the lowest of three values: the average of the three scores, *the weakest score + 20* (a weak area cannot be averaged away) and the coverage (the score cannot exceed what was verified).

Console state labels: **EXCELLENT** ≥ 90 · **GOOD** ≥ 75 · **FAIR** ≥ 50 · **CRITICAL** below 50. (The HTML report colours: green ≥ 90, amber ≥ 75, orange ≥ 50, red below.)

## Reports

By default the files are saved in `<your Desktop>\Maintenance_Reports\Check Network` (your real Desktop, even if it is redirected, for example to OneDrive). If the Desktop is not usable, the script falls back to `%LOCALAPPDATA%\Check-Network\Reports`, then to `%TEMP%\Check-Network`, and says so. With `-OutputDir`, the folder you give is used as is and is never replaced silently. If your Desktop is synchronised to a cloud service, the reports (which contain network details, see [Privacy](#privacy)) are synchronised too: choose a folder outside it with `-OutputDir` if you do not want that.

| File | Content |
|---|---|
| `Network_Report_<yyyy-MM-dd_HH-mm>.html` | Dark-theme report: score donuts, score trend over previous runs, alerts, collapsible sections, live search and status filter (including an *Unverified* filter and counter) |
| `Network_Report_<yyyy-MM-dd_HH-mm>.csv` | All results, one row per check (`Categorie`, `Element`, `Valeur`, `Statut`, `SousScore`) |
| `Network_Report_<yyyy-MM-dd_HH-mm>.json` | Same data for tooling, and the baseline used by the next run's comparison, speed baseline, gateway MAC and hosts hash tracking |

Keep a few previous JSON reports: the comparison, the speed baseline and the score trend read them.

**Machine tag.** Each report contains a row `System | Machine ID`: 16 characters computed by a hash from the Windows machine GUID (a software identifier, no hardware serial number). It is a **stable, pseudonymous** identifier, not an anonymous one: the same PC always gets the same tag, so two of its reports can be linked to each other (the GUID itself is never stored or shown). It keeps the history correct when a folder is shared or synchronised between several PCs: only the reports **of this PC** are used for the comparison, the speed baseline and the score trend, and the reports of another PC are ignored (the Comparison section says how many). Reports written before v5.10 have no tag and **cannot be attributed to a PC**, so they are never used either: the first run after an upgrade starts a new history (no comparison, `baseline building`), and the Comparison section says how many reports were not used. If the tag cannot be read, the run is not compared with the reports of the folder. The tag row is never reported as a change.

## Optional integrations (NextDNS, Block-Telemetry)

Neither is required. If you do not use them, the related lines show `INFO` and **do not lower your score**.

- **NextDNS** (desktop client): when detected, the script checks the service, the process and the latency to NextDNS servers, then **proves** that your system DNS really goes through NextDNS by querying `test.nextdns.io` the way `curl` does: the answer reports the status (`ok` / `unconfigured`), the transport (DoH / DoT / unencrypted UDP) and the NextDNS server that answered. `unconfigured` is an error, unencrypted transport a warning, an unreachable test is `UNKNOWN`. Your profile identifier is **masked** wherever it appears in the reports (`fp…`), and an answer that is not the expected JSON is described by its type and size, never copied. It also looks for DNS leaks (DNS connections on TCP 53 / 853, IPv4 and IPv6, that bypass NextDNS), live connections to public DoH resolvers, and **browser DoH settings** that point somewhere else than NextDNS (shown by host name only: never credentials, port, path or query). UDP/53 traffic itself is not captured by this snapshot, and the result says so.
- **Block-Telemetry** (companion script): when its block is found in the hosts file, Check-Network counts the domains it contains and reports any non-null entry inside it. Without that block, nothing is flagged: the file is analysed the same way and its age is shown as information only.

## Trusted roots allowlist

If you created or knowingly accepted a root certificate (for example a **self-signed code-signing certificate** used to sign your scripts), the script cannot know it is yours and reports it as a non-standard certificate. Declare it in a text file named `Check-Network.trusted-roots.txt` **next to the script**: one SHA-1 thumbprint per line, `#` starts a comment, colons or case do not matter.

```
AB12CD34EF56AB12CD34EF56AB12CD34EF56AB12  # my code-signing certificate
```

The warning line shows the full thumbprint and the key usage (EKU) to copy. Allowlisted roots are then reported as info ("Locally trusted roots"). Matching is by **exact thumbprint**: a look-alike certificate with the same name is still reported. This file is personal: do not publish it.

## Privacy

The report contains information about **your machine**: adapter names, IP addresses, the MAC address of your gateway, the names of **every saved Wi-Fi profile** (the Wi-Fi History check lists them), process names with their file paths and ports, the names of non-standard certificates, the name of the NextDNS server that answered, a hash of your hosts file and the machine tag. It is generated locally and never sent anywhere; the HTML report makes no request to the Internet. Before sharing a screenshot or a report publicly, hide those details, and keep your reports and `Check-Network.trusted-roots.txt` out of any Git repository. Add to your `.gitignore`:

```
Network_Report_*
Maintenance_Reports/
Check-Network.trusted-roots.txt
```

## Troubleshooting

<details>
<summary>The window opens and closes immediately</summary>

Run it from an already open PowerShell window (`.\Check-Network.ps1`) to see any error message, and check that the UAC prompt was accepted.
</details>

<details>
<summary>A check shows <code>?</code> (UNKNOWN)</summary>

The check could not run: no Internet access, a Windows command unavailable, a service answering with something unexpected. The line says why. It costs 3 points and lowers the coverage so that a test that did not run can never look like a perfect score. Fix the cause (for example reconnect to the Internet) and run again.
</details>

<details>
<summary>"Active DNS" or "DNS leak" shows <code>?</code> while NextDNS is installed</summary>

The proof request to `test.nextdns.io` did not return the expected JSON (blocked, timeout, proxy). The line shows the reason: for an answer that is not JSON, its type and size (its content is never copied into the report); for unexpected JSON, the names of the fields received. You can check by hand with `curl.exe -sL https://test.nextdns.io` (hide the `profile` value, your public IP and device name before sharing the output).
</details>

<details>
<summary>Speed shows a very low value, or "baseline building"</summary>

The first three runs after installing the script have no history yet, so fixed thresholds apply ("baseline building (n/3 earlier runs)"). After that the verdict is relative to your own median. If a result looks wrong, run it again with nothing else using the connection: the upload in particular varies by about 20 % from one run to the next on the same line, which is why it takes the median of three runs and tolerates more than the download. A very low value with an "unexpected payload size" message means a proxy or captive portal answered instead of the speed server.
</details>

<details>
<summary>"Discarded packets" shows a non-zero count</summary>

A few discarded packets are only informational and do not affect your score. The counter is cumulative since the adapter (or its driver) was last started or reset, and it can rise in bursts under heavy traffic, including the script's own speed test. Read the *this run* and *speed test* figures rather than the total. Real corrupted frames are reported separately on the **Errors** line.

If the discard figure is high (warning), or keeps climbing with almost no traffic, check the network driver: a recently updated driver, especially one installed by a third-party driver updater, can change how a network card behaves. Rolling back to the previous version and measuring again confirms it. A faulty cable would normally show up as packet **errors** and a link negotiated below 1 Gbps instead.
</details>

<details>
<summary>"Unknown public DNS" warning</summary>

The script only knows the most common public resolvers. If the address is your ISP's or one you chose deliberately, the warning is informational.
</details>

<details>
<summary>"LLMNR" is reported as a warning</summary>

LLMNR is enabled by default in Windows. It is a name-resolution fallback that can be spoofed on a shared network. If you do not need it, disable it with the "Turn off multicast name resolution" policy (registry value `EnableMulticast = 0` under `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`); the check then reports "Disabled by policy".
</details>

<details>
<summary>A root certificate is reported ("Non-standard cert.")</summary>

The root is not in Microsoft's trusted-root list and not one of Microsoft's legacy roots. Corporate, school and some security software install their own roots, and developers create self-signed ones. Check the issuer and the thumbprint shown on the line; if the certificate is yours, add its thumbprint to the [allowlist](#trusted-roots-allowlist). It is only a problem if you do not recognise it.
</details>

<details>
<summary>A program appears under "Exposed" or in the outbound list</summary>

Signed third-party programs that listen on the network (a music player, a game launcher, a remote-desktop tool) are listed as info with their publisher: it is a view of what is reachable, not an alert. An alert means the executable is unsigned or modified, or lives in a user-writable folder.
</details>

<details>
<summary>PowerShell 7: the CSV shows strange characters in Excel</summary>

Update to the current script: the exports are written as UTF-8 **with** BOM on both PowerShell editions. Older versions wrote them without a BOM under PowerShell 7, which Excel on Windows misreads.
</details>

<details>
<summary>"No previous report found" or "baseline building" although it is not the first run</summary>

The history is read **per report folder**. You probably used another `-OutputDir` (or the default folder moved because the Desktop was not usable), or the folder was emptied, or its reports come from another PC or were written before v5.10 (without a machine tag): they are not used, and the Comparison section says how many.
</details>

<details>
<summary>"N report(s) without a machine tag (older format) were not used"</summary>

Expected on the first run after upgrading from a version before v5.10: the older reports carry no machine tag and cannot be attributed to this PC, so they are not used. Reports written from now on carry the tag, and once this PC has a report of its own the line no longer appears. Older reports can stay in the folder or be deleted: they are simply ignored.
</details>

<details>
<summary>"Report folder: the folder cannot be created or written"</summary>

The path given with `-OutputDir` is invalid, read-only, or you have no right to write there. The script stops instead of writing the reports somewhere else. Check the path (quotes around a path with spaces) and its permissions.
</details>

<details>
<summary>Symbols display as squares or the frames are misaligned</summary>

Use Windows Terminal, or a console font that supports box-drawing characters (Consolas, Cascadia Mono).
</details>

---

## Changelog

The full history, with every fix and addition, is in the header of `Check-Network.ps1`. Summary:

| Version | Highlights |
|---|---|
| **5.10.3** | `-OutputDir`; machine tag (pseudonymous) so that the reports of another PC, or without a tag, are never compared; the HTML header shows the detected Windows version; DoH addresses reduced to their host name; non-JSON NextDNS answers never copied; IPv6 "same network" uses real prefix lengths and on-link routes; purge disabled by default; HTML report with no external request; no personal data in the source |
| **5.8.2** | Upload test: median of 3 runs and a wider tolerance (OK from 50 % of your median) |
| **5.8.1** | PowerShell 7: no more `-NoTypeInformation` warning; CSV / JSON / HTML exported as UTF-8 with BOM on both editions; a failed export is now reported |
| **5.8** | Comparison by value with stable keys, removed checks listed, partial reports never used as baseline; shared-hosting and tunnel domains in the DNS cache; backdoor-style ports judged with the process identity; Defender processes handled |
| **5.7 / 5.7.1** | Process identity (real path + Authenticode signature); active NextDNS proof through `test.nextdns.io`; real DNS leak / bypass analysis (TCP 53 / 853, public DoH resolvers, browser DoH settings, LLMNR); IPv6 DNS classified without provider lists |
| **5.6 / 5.6.1** | Hosts-file redirections and integrity hash; root certificates checked against Microsoft's trusted-root list (both stores) with a thumbprint allowlist; gateway MAC tracking; Internet access proven without DNS; fixes for Windows PowerShell 5.1 |
| **5.5 / 5.5.1** | Gateway latency in ICMP with jitter; realistic streaming speed test with a baseline relative to your own median; median-based latency measures; uncached DNS latency and NXDOMAIN-hijack detection |
| **5.4** | New `UNKNOWN` status, coverage index, per-category penalty caps, global score that cannot hide a weak area |
| **5.3 / 5.3.1** | Reliability fixes: elevation, default-route selection, Wi-Fi authentication status, double-counted comparison lines, `-Silent` HTML, desktop toast; full set of new self-tests |
| **5.2** | First version described by the previous README |
