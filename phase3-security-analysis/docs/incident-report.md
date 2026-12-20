# Incident Report: Fake Authenticator Page Leading to PowerShell Malware and C2 Beaconing

| | |
|---|---|
| Analyst | Dominic Isley |
| Date of analysis | December 2026 |
| Source of capture | Public training exercise "2025-01-22 Traffic analysis exercise: download from fake software site" on malware-traffic-analysis.net (pcap not re-hosted) |
| Capture | 39,427 packets, 2025-01-22 19:44:56 to 20:38:18 UTC (53 min 22 s) |
| Tools | Wireshark 5.0.0 (time column in UTC), tshark, Microsoft Defender (sandbox), VirusTotal and AbuseIPDB lookups |
| Environment | Disposable Windows sandbox on AWS: no IAM role, RDP restricted to my IP, only the pcap downloaded, nothing from the capture executed |
| Severity (my assessment) | High. The host contacted lookalike authenticator domains, then downloaded PowerShell scripts, reported a PowerShell process started, reported a startup shortcut created, and beaconed for the rest of the capture. |

## 1. Summary
At the start of the capture, the workstation `desktop-l8c5gsj` (10.1.17.215, user `shutchenson`) contacted two lookalike "authenticator" domains within about a second of each other: `google-authenticator[.]burleson-appliance[.]net` and `authenticatoor[.]org`. About 21 seconds later it began requesting files from a bare IP address, `5[.]252[.]153[.]241`, over plain HTTP with no User-Agent header. Over the next 53 minutes it downloaded two PowerShell scripts and files whose names suggest the TeamViewer remote access tool, reported a startup shortcut created, and reported a PowerShell process started three times. It polled the same server about every 5 seconds until the capture ended, and it contacted an address owned by TeamViewer Germany GmbH and at least two other addresses that the exercise lists as C2. The server's first substantial reply, which I read in Wireshark, is a readable PowerShell script that downloads the TeamViewer files and creates a Startup-folder shortcut for TeamViewer.exe. A copy of one exported script was flagged by Microsoft Defender as a severe trojan. I recommend isolating the host, blocking the indicators below, checking for an unauthorized TeamViewer installation, and resetting the user's credentials.

## 2. Scope and scenario
Scenario from the exercise: I am a SOC analyst who retrieved a pcap of suspected infection traffic and must identify the infected client and write an incident report. The LAN is 10.1.17.0/24 and the domain is `bluemoontuesday[.]com`. Questions: infected client's IP, MAC, host name, user account, the likely fake Google Authenticator domain, and the C2 server addresses.

## 3. Affected host
| Item | Value | How I found it |
|---|---|---|
| IP address | 10.1.17.215 | Source of the Kerberos, DNS, and HTTP traffic below. Filter: `kerberos.CNameString && ip.src == 10.1.17.215` |
| MAC address | 00:d0:b7:26:4a:74 (shown by Wireshark as Intel_26:4a:74) | Ethernet II source on packets from 10.1.17.215, matched to the DHCP Request client MAC |
| Host name | desktop-l8c5gsj (computer account `desktop-l8c5gsj$`) | DHCP Request option 12 and Kerberos CNameString (packets 15709, 15717, 16075, 16087) |
| User account | shutchenson | Kerberos CNameString without `$` (packets 250, 258, 16894, 16902). Filter: `kerberos.CNameString && !(kerberos.CNameString contains "$") && ip.src == 10.1.17.215` |
| Domain (realm) | bluemoontuesday[.]com | Kerberos realm field |
| Operating system | Windows (Kerberos, PowerShell references) | Inferred from traffic, not confirmed |

The DHCP host name, MAC address, and Kerberos computer account all matched the same host. DHCP Request packet: 3.

## 4. Timeline (UTC, 2025-01-22)
| Time | Packet | Event |
|---|---|---|
| 19:44:56 | 1 | Capture begins |
| 19:45:34.720 | 2321 | 10.1.17.215 looks up `google-authenticator[.]burleson-appliance[.]net` |
| 19:45:34.841 | 2342 | TLS Client Hello to `104[.]21[.]64[.]1` naming that domain (about 41 ms after the DNS answer at 19:45:34.800, packet 2330) |
| 19:45:35.393 | 2364 | Lookup of `authenticatoor[.]org` (about 0.7 s after the first lookup) |
| 19:45:36.086 | 2381 | TLS Client Hello to `82[.]221[.]136[.]26` naming `authenticatoor[.]org` |
| 19:45:56.828 | 5031 | First GET to `5[.]252[.]153[.]241`: `/api/file/get-file/264872` (reply 5033, 200, 417 bytes), about 20.7 s after packet 2381 |
| 19:45:58.676 | 5063 | GET `/api/file/get-file/29842.ps1` (reply 5071, 200, **1,512 bytes**) |
| 19:45:58.896 | 5073 | First beacon: GET `/1517096937` (reply 404, 9 bytes) |
| 19:46:04 onward | 7279 onward | Beacon repeats about every 5 seconds |
| 19:47:01.489 | 8000 | First substantial reply to the beacon (2,761 bytes): a readable PowerShell script that downloads files and creates a Startup shortcut (see 5.2a) |
| 19:47:04.986 | 12888 | `/api/file/get-file/TeamViewer`, 200, 4,380,968 bytes |
| 19:47:05.357 | 13641 | `/api/file/get-file/Teamviewer_Resource_fr`, 200, 668,968 bytes |
| 19:47:05.513 | 13669 | `/api/file/get-file/TV`, 200, 12,920 bytes |
| 19:47:05.679 | 13675 | `/api/file/get-file/pas.ps1`, 200, **1,553 bytes** |
| 19:47:05.740 | 13677 | Client reports in its request: `message = startup shortcut created; status = success` |
| 19:53:36 to 19:55:07 | 15440 to 15967 | About 91 seconds with no requests to this server (cause not determined) |
| 19:59:38.143 | 19290 | 354,353-byte reply to the beacon |
| 19:59:38.419 | 19292 | Client reports `script: RunRH, status: OK, message: PS process started` |
| 20:25:09.760 | 28332 | 354,353-byte reply; PS-started report at 28335 |
| 20:27:54.074 | 33354 | 354,301-byte reply; PS-started report at 33356 |
| 20:38:18 | 39424 / 39426 | Last beacon; capture ends |

## 5. Findings
### 5.1 Delivery: two lookalike authenticator domains
Two lookalike domains were looked up and connected to within about a second of each other, about 21 seconds before the first download:

| Domain | Lookup | Connection | Server |
|---|---|---|---|
| `google-authenticator[.]burleson-appliance[.]net` | packet 2321, 19:45:34.720 | packet 2342, 19:45:34.841 | `104[.]21[.]64[.]1` |
| `authenticatoor[.]org` | packet 2364, 19:45:35.393 | packet 2381, 19:45:36.086 | `82[.]221[.]136[.]26` |

The exercise's published answer names `authenticatoor[.]org` as the fake Google Authenticator page. I identified the burleson domain first, because it contains the correctly spelled word "authenticator" that my keyword filter searched for. I found `authenticatoor[.]org` only after comparing with the published answers (section 10). The capture cannot show how the two domains are related (a redirect, an embedded element, or separate lures), and both page contents were encrypted, so I cannot say what the user saw or how the user reached either page.

Reputation of the burleson domain (VirusTotal, looked up 2026-12-16; last analysis about 29 days earlier): flagged by 5 of 92 vendors, labeled phishing. The registered domain `burleson-appliance[.]net` was registered through NameCheap on 2025-01-20, about two days before the capture. VirusTotal's DNS records listed the same seven addresses seen in the capture (`104[.]21[.]16[.]1` through `104[.]21[.]112[.]1` in steps of 16). These belong to Cloudflare, a content delivery network. VirusTotal flagged `104[.]21[.]64[.]1` (4 of 92) and AbuseIPDB lists 1,295 reports for it, but those figures describe all sites sharing the address and not this domain. Blocking the Cloudflare addresses would be a weak response, so the domain is the indicator to block. `82[.]221[.]136[.]26` (the server for `authenticatoor[.]org`) was looked up on 2026-12-18: VirusTotal 3 of 92, labeled phishing, Iceland, Icenetworks Ltd; AbuseIPDB 2% confidence, 238 reports, data center/web hosting. `authenticatoor[.]org` was looked up on 2026-12-18: VirusTotal 6 of 92, labeled phishing, country shown as US, created 2025-01-21 (IANA registrar ID 2487). The two lookalike domains were therefore registered within a day of each other, one to two days before the capture, which fits infrastructure set up shortly before use, although the capture does not show who registered them.

A separate lookup of `clients2[.]googleusercontent[.]com` (packet 22406) was ruled out as a legitimate Google domain.

### 5.2 Payload downloads
The server `5[.]252[.]153[.]241` was addressed by IP only: the Host header was the IP itself, no User-Agent was sent, and no DNS name for it appears in the capture. Items downloaded over plain HTTP on port 80:

| Path | Size | Packet |
|---|---|---|
| `/api/file/get-file/264872` | 417 B | 5033 |
| `/api/file/get-file/29842.ps1` | 1,512 B | 5071 |
| `/api/file/get-file/TeamViewer` | 4,380,968 B | 12888 |
| `/api/file/get-file/Teamviewer_Resource_fr` | 668,968 B | 13641 |
| `/api/file/get-file/TV` | 12,920 B | 13669 |
| `/api/file/get-file/pas.ps1` | 1,553 B | 13675 |

The names suggest the TeamViewer remote access tool; I did not extract or run these files; the script that told the client to fetch them is described in 5.2a. Reputation of the server (looked up 2026-12-16): VirusTotal flagged it by 5 of 92 vendors with labels phishing, malicious, and malware; located in Panama, hosting provider; AbuseIPDB shows 0% confidence and 0 reports (data-center/web-hosting usage). The two sources disagree, so I rely on the traffic behavior, not the score. Two exported scripts were handled as described in 5.6.

### 5.2a What the 2,761-byte reply says
I read the reply at packet 8000 on screen in Wireshark with Follow TCP Stream, without exporting or running it (`p3-07b-script-content.png`). It is readable PowerShell text and is not obfuscated. In the part I reviewed:
- One function downloads a list of files from links with `System.Net.WebClient` into a folder, creating the folder first if it is missing, and returns an error message if a download fails.
- A second function creates a shortcut through the Windows scripting object `WScript.Shell`.
- A third function calls the download function and then creates a shortcut named `TeamViewer.lnk` in the current user's Startup folder, pointing to `C:\ProgramData\huo\TeamViewer.exe`.

This matches the timeline: within seconds of the reply, the client requested `TeamViewer`, `Teamviewer_Resource_fr`, `TV`, and `pas.ps1`, and it then reported `startup shortcut created; status = success`. The script is the likely source of those requests, which is my reading of the timing and not something the capture proves. The capture cannot show that the script ran on the host, only that the client says so. The Defender detection (5.6) was for the file exported as `pas.ps1.txt` (see 5.6), not for this reply, so it does not describe this script.

### 5.3 Command-and-control beaconing
`GET /1517096937` repeats about every 5 seconds from 19:45:58 to 20:38:18, almost always answered with a 9-byte 404 (read here as "no task"). A filter for the beacon path matched 1,168 packets, which I read as about 584 requests plus their replies. Four replies carried content (2,761, 354,353, 354,353, and 354,301 bytes). After the later three, the client's next request carried a status string: `script: RunRH, status: OK, message: PS process started`. After the `pas.ps1` download the client reported `startup shortcut created; status = success`. These are the malware's own self-reports. The capture cannot show what the scripts did on the host, but the reports indicate PowerShell was started and a startup shortcut was created (consistent with the shortcut step in the script described in 5.2a).

### 5.4 Other outside connections after the first download
Counts of new connections from 10.1.17.215 after packet 5063 (excluding LAN and multicast), with reputation looked up on 2026-12-16 where noted:

| Address | Port | Connections | Assessment |
|---|---|---|---|
| 23[.]207[.]166[.]9 | 443 | 25 | Unfamiliar, no name seen, not looked up |
| 204[.]79[.]197[.]203 | 443 | 12 | Unfamiliar, no name seen, not looked up |
| 13[.]107[.]246[.]57 | 443 | 11 | Burst (about 1.6 s), probably routine, not looked up |
| 185[.]188[.]32[.]26 | **80** | 10 | Owned by TeamViewer Germany GmbH (VirusTotal 0 of 92, clean; AbuseIPDB 0%, commercial). A legitimate service, but contact is consistent with TeamViewer running on the host. Not on the exercise's C2 list. |
| 45[.]125[.]66[.]32 | **2917** | 9 | **C2 (listed in the published answers).** My label was "possible C2". VirusTotal 5 of 92, labeled phishing, malicious, suspicious; hosted in Lithuania; AbuseIPDB 765 reports. Behavior in the capture not examined. |
| 45[.]125[.]66[.]252 | 443 | 3 | **C2 (listed in the published answers).** I labeled it "unfamiliar" and did not examine it, although it sits in the same /24 as the address above. Looked up 2026-12-18: AbuseIPDB 0%, 14 reports, HostBaltic (Lithuania), data center/web hosting; VirusTotal shows the registry (APNIC) as owner and its detection count was not recorded. |
| Remaining addresses (13.107.x, 20.x, 40.x, 52.x, 204.79.x, and others) | 443 | 2 to 7 each | Unfamiliar, not looked up |

### 5.5 Reputation notes
- Lookups were made on 2026-12-16, almost two years after the capture, so they show today's view of these addresses, not what an analyst would have seen in January 2025.
- The registration dates shown for IP addresses (for example 2019 and 2014) are dates for the network blocks held by the registry, not the age of the servers.
- VirusTotal and AbuseIPDB disagreed on `5[.]252[.]153[.]241` and `45[.]125[.]66[.]32`. A clean score on one site does not clear an address, and a content-delivery address carries the reports of every site on it.

### 5.6 Endpoint detection (sandbox)
When I exported one of the server's scripts from the capture in my sandbox and saved it with a `.txt` extension, Microsoft Defender quarantined it: threat name `Trojan:PowerShell/Obfuse.RPB!MTB` (as shown in Protection history), alert level Severe, category Trojan, detected at about 2026-12-15 04:31 (instance clock, probably UTC). Defender flagged it despite the renamed extension, so it judged the contents. The Protection history entry lists the affected file as `C:\Phase3\exported\pas.ps1.txt`, so the detection was for my export of `pas.ps1`. Two other Severe quarantine entries (about 4:29 and 4:19 AM) were not expanded, so I did not record what they were. No hash was obtained, so I cannot confirm the exported file matches the 1,553-byte reply. The detection occurred in my analysis environment and is not part of the attack timeline.

## 6. Indicators of Compromise
All indicators are defanged. Do not visit them. Lookups: VirusTotal and AbuseIPDB, 2026-12-16, where noted.

| Type | Indicator | Context | Reputation lookup |
|---|---|---|---|
| Domain | `authenticatoor[.]org` | Fake Google Authenticator page per the published answer; lookup packet 2364, TLS packet 2381 | VirusTotal 6/92, phishing, US; created 2025-01-21, IANA registrar ID 2487 (2026-12-18) |
| IP | `82[.]221[.]136[.]26` | Server contacted for `authenticatoor[.]org` | VirusTotal 3/92, phishing, Iceland (Icenetworks Ltd); AbuseIPDB 2%, 238 reports, data center/web hosting (2026-12-18) |
| Domain | `google-authenticator[.]burleson-appliance[.]net` | Second lookalike, packets 2321 and 2342 | VirusTotal 5/92, phishing; registered domain created 2025-01-20 (NameCheap) |
| IP | `104[.]21[.]64[.]1` | Connected to by the host for the burleson domain | Cloudflare CDN. VirusTotal 4/92 malicious; AbuseIPDB 0%, 1,295 reports (shared address) |
| IP | `104[.]21[.]16[.]1`, `104[.]21[.]32[.]1`, `104[.]21[.]48[.]1`, `104[.]21[.]80[.]1`, `104[.]21[.]96[.]1`, `104[.]21[.]112[.]1` | Returned in the DNS answer, no connection seen | Same Cloudflare range; not individually looked up |
| IP | `5[.]252[.]153[.]241` (port 80) | Payload host and beacon server, plain HTTP, no User-Agent | VirusTotal 5/92 (phishing, malicious, malware), Panama hosting; AbuseIPDB 0%, 0 reports |
| URL | `hxxp://5[.]252[.]153[.]241/1517096937` | Beacon path | Not separately looked up |
| URL | `hxxp://5[.]252[.]153[.]241/api/file/get-file/29842[.]ps1` | PowerShell script, 1,512 B | Not separately looked up |
| URL | `hxxp://5[.]252[.]153[.]241/api/file/get-file/pas[.]ps1` | PowerShell script, 1,553 B | Not separately looked up |
| URL | `hxxp://5[.]252[.]153[.]241/api/file/get-file/TeamViewer`, `.../Teamviewer_Resource_fr`, `.../TV`, `.../264872` | Other downloads | Not separately looked up |
| IP:port | `45[.]125[.]66[.]32:2917` | C2 per the published answer | VirusTotal 5/92 (phishing, malicious, suspicious), Lithuania; AbuseIPDB 765 reports |
| IP:port | `45[.]125[.]66[.]252:443` | C2 per the published answer; 3 connections | AbuseIPDB 0%, 14 reports, HostBaltic (Lithuania), data center/web hosting; VirusTotal detection count not recorded (2026-12-18) |
| IP:port | `185[.]188[.]32[.]26:80` | Contact consistent with TeamViewer running | TeamViewer Germany GmbH; VirusTotal 0/92 clean; AbuseIPDB 0%, 0 reports |
| Detection | `Trojan:PowerShell/Obfuse.RPB!MTB`, Severe | Defender, sandbox export | n/a |
| Behavior | HTTP requests with no User-Agent, about 5 s beacon, client status strings in the query | Network pattern | n/a |
| Host path | `C:\ProgramData\huo\TeamViewer.exe` | Target of the Startup shortcut in the script (read from the capture; not confirmed on a host) | n/a |
| Host path | `TeamViewer.lnk` in the user's Startup folder | Shortcut the script creates (read from the capture; not confirmed on a host) | n/a |

No file hash was obtained, because the exported file was quarantined.

## 7. MITRE ATT&CK mapping
| Tactic | Technique | Evidence |
|---|---|---|
| Command and Control | T1071.001, Web Protocols | HTTP beaconing about every 5 s |
| Command and Control | T1105, Ingress Tool Transfer | Scripts and large files downloaded from the server |
| Execution | T1059.001, PowerShell | `.ps1` downloads, a readable PowerShell script in the reply at packet 8000, and the client report "PS process started" |
| Persistence | T1547.001, Startup Folder | The script creates `TeamViewer.lnk` in the Startup folder, and the client reports "startup shortcut created" (host not examined) |
| Command and Control | T1219, Remote Access Software | TeamViewer-named downloads, a script that sets `TeamViewer.exe` to start at login, and contact with TeamViewer's address; the TeamViewer files themselves were not inspected |

IDs should be checked at attack.mitre.org before publishing.

## 8. Assessment and confidence
- **Confirmed by the packets:** the host's identity; lookups of and TLS connections to both lookalike domains at the start of the capture; the downloads from the server; the 5-second beacon from 19:45 to 20:38; the client's own status messages; connections to the addresses listed as C2 and to TeamViewer's address.
- **Likely but not proven:** that the lookalike pages led to the infection (about 21 seconds separate the connections from the first download, but both page contents were encrypted); that the scripts ran and the shortcut was created (the script and the client's own reports say so, but the host was not examined); that TeamViewer was installed and running.
- **Unknown:** how the two lookalike domains relate to each other; what the 354 KB replies contained, and what the parts of the scripts I did not review do; what `45[.]125[.]66[.]32` and `45[.]125[.]66[.]252` carried; whether credentials were stolen; what the TeamViewer files did.

## 9. Recommendations
- **Immediate:** isolate 10.1.17.215; block `authenticatoor[.]org` and the burleson domain at DNS and the web proxy (blocking the shared Cloudflare addresses is not advised); block `82[.]221[.]136[.]26`, `5[.]252[.]153[.]241`, `45[.]125[.]66[.]32`, and `45[.]125[.]66[.]252`; reset the password for `shutchenson` and review recent sign-ins; check the host for `TeamViewer.lnk` in the Startup folder, files under `C:\ProgramData\huo`, an unauthorized TeamViewer installation, and PowerShell activity; search proxy and DNS logs for other hosts contacting these indicators. Do not block TeamViewer's address on reputation alone, since it is a legitimate service; decide based on whether TeamViewer is approved.
- **Short term:** web and DNS filtering for newly registered and lookalike domains (including misspellings of well-known brands); PowerShell logging and endpoint detection; restrict direct-to-IP HTTP traffic.
- **Longer term:** user awareness on fake authenticator and software download pages; software download controls and an approved list of remote access tools; alerting on HTTP requests with no User-Agent and on regular beaconing.

## 10. Validation against the published answers
| Question | My answer | Published answer | Match? | Why I missed it (if I did) |
|---|---|---|---|---|
| Infected client IP | 10.1.17.215 | 10.1.17.215 | Yes | |
| MAC address | 00:d0:b7:26:4a:74 (Wireshark: Intel_26:4a:74) | 00:d0:b7:26:4a:74 | Yes | |
| Host name | desktop-l8c5gsj | Desktop_L8C5GSJ | Yes | |
| User account | shutchenson | Shutchenson | Yes | |
| Fake Authenticator domain | `google-authenticator[.]burleson-appliance[.]net` | `authenticatoor[.]org` | No | My keyword filter searched for the correct spelling "authenticator", but the fake page's domain misspells it ("authenticatoor"), so the filter never matched it. I settled on the first lookalike that did match and did not review every name the host looked up before the first download. |
| C2 server IPs | `5[.]252[.]153[.]241` (likely), `45[.]125[.]66[.]32` (possible) | `5[.]252[.]153[.]241`, `45[.]125[.]66[.]32`, `45[.]125[.]66[.]252` | Partial (2 of 3) | I listed `45[.]125[.]66[.]252` as "unfamiliar" (3 connections on port 443, same /24 as the other address) and did not look it up or examine it. When one address in a range looks suspicious, I should check its neighbors. |

After the comparison, I went back to the capture and confirmed the lookup (packet 2364) and TLS connection (packet 2381) for `authenticatoor[.]org`, and added both to the timeline.

## 11. Limitations
A training capture from a lab, one network segment, and no endpoint logs. The lookalike visits were encrypted. The exported script was quarantined before it could be hashed, so no hash was obtained. I reviewed the 2,761-byte reply on screen in Wireshark, but the downloaded TeamViewer files, the other scripts, and the 354 KB replies were not inspected. Reputation lookups reflect December 2026, not January 2025, and the lookups for `authenticatoor[.]org`, `82[.]221[.]136[.]26`, and `45[.]125[.]66[.]252` were made on 2026-12-18. Detections by one tool are indicators, not proof. `45[.]125[.]66[.]32` and several other outside addresses were not examined in detail in the capture. My findings on the fake domain and one C2 address were corrected using the published answers.

## 12. Lessons learned and what I would do differently in a real environment
- Read domains from the right, since "google" on the left proves nothing.
- Do not rely on keyword searches for brand names. Attackers misspell them on purpose, so I now review the full list of names a host looked up before the first suspicious download, in time order.
- When one outside address looks suspicious, check the neighbors in the same range. I missed `45[.]125[.]66[.]252` by labeling it "unfamiliar" without looking.
- A tool saying "failed" is not a diagnosis; the packets separate a refusal from a timeout, and a download from a beacon.
- Pair each reply with its request by packet number, and take sizes, times, and file names from tool output rather than memory. I had two scripts with different sizes and had to correct my first pairing.
- My first pass labeled the script server a payload host only. Listing every request with tshark showed the regular beacon, so I now check for polling on any server that delivers files.
- Read what the server sends. The 2,761-byte reply to the beacon, read with Follow TCP Stream, explained the later downloads and the startup shortcut report, which I had first treated as separate findings.
- Reputation sources disagree, a clean score does not clear an address, and a CDN address carries the reports of every site on it. The domain and the behavior are stronger indicators than any single score.
- In a real environment I would pull the file hash from endpoint telemetry or proxy logs, look up every indicator, check other hosts for the same indicators, preserve the original capture and its hash, and escalate with this report and the packet references.

## Appendix A: Reputation lookup log (2026-12-16)
| Indicator | VirusTotal | AbuseIPDB |
|---|---|---|
| `google-authenticator.burleson-appliance.net` | 5/92, phishing; NameCheap; created 2025-01-20; last analysis about 29 days earlier | not applicable |
| 5.252.153.241 | 5/92; phishing, malicious, malware; Panama; RIR LACNIC; last analysis 3 hours earlier | 0%, 0 reports, Venture I S.A. (confirm spelling), Panama, data center/web hosting/transit |
| 104.21.64.1 | 4/92; malicious; US; Cloudflare; last analysis 15 minutes earlier | 0%, 1,295 reports, Cloudflare, US, content delivery network |
| 45.125.66.32 | 5/92; phishing, malicious, suspicious; Lithuania; owner shown as APNIC (registry); last analysis 1 day earlier | 0% (recheck: unusual next to 765 reports), 765 reports, Host Baltic, Lithuania, data center/web hosting/transit |
| 185.188.32.26 | 0/92, clean; 5 detected files communicate with it; Germany; TeamViewer Germany GmbH; last analysis 13 hours earlier | 0%, 0 reports, TeamViewer Germany GmbH, Germany, commercial |
| 82.221.136.26 (looked up 2026-12-18) | 3/92; phishing; Iceland; Icenetworks Ltd; network block created 2014-08-19 | 2% (caution), 238 reports, Iceland Networks Ltd, Iceland, data center/web hosting/transit |
| 45.125.66.252 (looked up 2026-12-18) | Owner shown as APNIC (registry); network block created 2014-09-05; detection count, labels, and country not recorded | 0%, 14 reports, HostBaltic, Lithuania, data center/web hosting/transit |
| `authenticatoor.org` (looked up 2026-12-18) | 6/92; phishing; country shown as US; created 2025-01-21; IANA registrar ID 2487 | not applicable |

## Appendix B: Evidence index
| Screenshot | Shows |
|---|---|
| p3-01-pcap-loaded | Capture loaded, Time column in UTC |
| p3-02-conversations | Conversations view used to find the busiest hosts |
| p3-03-dhcp-hostname-mac | DHCP host name and MAC address |
| p3-04-user-account | Kerberos AS-REQ packets from 10.1.17.215. The selected packet 15709 shows the computer account desktop-l8c5gsj$. The user account shutchenson is in packets 250, 258, 16894 and 16902 (see section 3) |
| p3-05-timeline-filter | Timeline filter applied |
| p3-06-fake-domain | Packet 2321, DNS query for the lookalike domain |
| p3-07b-script-content | Follow TCP Stream of the 2,761-byte reply: readable PowerShell script text |
| p3-08-defender-detection | Defender detection details (sandbox export) |
| p3-09-c2-candidates | Outside addresses contacted after the first download |
| p3-09-c2-beaconing | Beacon requests with Time delta |

