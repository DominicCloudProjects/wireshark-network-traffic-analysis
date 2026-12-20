# Wireshark Network Traffic Analysis

A five-phase packet-analysis portfolio project by **Dominic Isley**, built for an entry-level SOC analyst role. It uses Wireshark 5.0.0 to cover the tool's main uses: baselining, troubleshooting, security investigation, performance monitoring, and protocol development.

The scenario company, **SecureCloud Financial Services**, is fictional. Every capture was taken on my own computer and network, or comes from a public training exercise (Phase 3, described below).

## Recruiter questions, answered

| Question | Answer |
|---|---|
| **Scenario** | I am the analyst at SecureCloud Financial Services. Over five phases I baseline normal traffic, diagnose connectivity faults, investigate a suspected infection, measure a slow-download complaint, and verify a custom internal protocol. |
| **Business problem** | A security team needs to tell normal traffic from abnormal, find the cause of "the network is broken" tickets quickly, investigate suspicious hosts with evidence, and check that internal software sends what its specification says. |
| **Risk** | Without a baseline, abnormal traffic cannot be recognized. Misread faults waste help-desk time. A missed infection lets an attacker keep remote access. An unverified protocol can leak or malfunction without anyone noticing. |
| **What I built / reviewed** | A baseline report, a troubleshooting runbook (5 cases), an incident report on a malware pcap, a performance comparison, and a custom protocol with client, server, Wireshark Lua dissector and a tshark export script. Plus a filter cheat sheet. |
| **Evidence** | Screenshots and written reports in every phase folder, each with an evidence index. Raw captures are not published (see Privacy). |
| **Recommendation** | See each report. For the Phase 3 incident: isolate the host, block the listed indicators, check for an unauthorized remote-access tool, and reset the user's credentials. |
| **Lessons learned** | See "What I would do differently" below and the same section in each report. |

## The five phases

| Phase | Use case | What I did | Report |
|---|---|---|---|
| 1 | Baseline and learning | Captured a 6-minute browsing baseline (181,957 packets), then used Protocol Hierarchy and Conversations to describe normal traffic. Practiced DNS, ICMP, TCP handshake, HTTP versus TLS, and capture versus display filters. | [Baseline report](phase1-baseline/docs/baseline-report.md), [Filter cheat sheet](phase1-baseline/docs/wireshark-filter-cheatsheet.md) |
| 2 | Network troubleshooting | Reproduced five faults on my own network and wrote each up as a help-desk ticket: nonexistent DNS name, unresponsive DNS server, refused connection, connection timeout, and a health check of the baseline. | [Troubleshooting runbook](phase2-troubleshooting/docs/troubleshooting-runbook.md) |
| 3 | Security analysis and incident response | Investigated a public training pcap of a fake-authenticator page leading to PowerShell downloads, a startup shortcut and 53 minutes of 5-second beaconing. Identified the host, user, lookalike domains, payload files and indicators, mapped them to MITRE ATT&CK, and compared my answers to the published ones. | [Incident report](phase3-security-analysis/docs/incident-report.md) |
| 4 | Performance monitoring | Compared a 100 MB download on an idle connection with the same download under deliberate load, using ping, curl timing, Conversations, throughput graphs and TCP analysis flags. | [Performance report](phase4-performance/docs/performance-report.md) |
| 5 | Protocol and software development | Designed a small text protocol, wrote a PowerShell client and server, captured the traffic on loopback, verified it against the specification, wrote a Lua dissector, and automated field extraction with tshark. | [Protocol write-up](phase5-protocol-scripts/docs/phase5-write-up.md) |

## Key results

- **Phase 1:** TLS carried the large majority of bytes, and IPv6 carried 79.5% of packets, so the IPv4 tab alone would have hidden the biggest conversations. DNS used TCP port 53 for about 7.9% of the capture, which is unusual on a home network; the cause was not determined.
- **Phase 2:** The packets distinguish faults that look identical to the user. A refused connection gets a reset within milliseconds. A dropped one gets silence and repeated SYNs with growing gaps.
- **Phase 3:** I correctly identified the infected host's IP, MAC, host name and user account, and 2 of the 3 published C2 addresses. **I missed the fake authenticator domain at first**, because my keyword search used the correct spelling and the real lookalike misspells it. The report documents the miss and the lesson.
- **Phase 4:** Under load, the download was not slower and ping did not change, but retransmissions rose from 0.1% to 2.9% and out-of-order segments from 0.8% to 3.6%. Speed alone would have missed the stress on the connection. I treat the speed result as inconclusive, because identical idle runs differed by 16% to 19%.
- **Phase 5:** All 14 data packets matched the specification. The dissector fixed a case where Wireshark mislabeled a packet as a different protocol, and a script turned the capture into a CSV.

## What I would do differently

- Capture at both ends of a path, or at a switch port, instead of one computer.
- Repeat each test several times and report the spread, not a single run.
- In investigations, review every name the host looked up before the first download instead of relying on a keyword filter, and check the neighbors of any suspicious address.
- Label each command's output with the capture it belongs to.
- Keep a long-term baseline instead of one afternoon of browsing.

## Privacy and safety

- All lab captures are from my own machine and network. I did not capture anyone else's traffic.
- **Raw captures (`.pcap`, `.pcapng`), DNS name lists, exported objects and keys are not published.** They contain real browsing activity and network details.
- My IP addresses, MAC addresses, IPv6 address, interface IDs and account names are covered with black boxes in every published screenshot.
- **Phase 3 uses a public training exercise** ("2025-01-22 Traffic analysis exercise: download from fake software site" on malware-traffic-analysis.net). The pcap is not re-hosted here. It was analyzed in a disposable, locked-down Windows sandbox on AWS. Nothing exported from the capture was ever run, and no indicator was browsed to. Indicators are written defanged, for example `example[.]com`.

## Tools

Wireshark 5.0.0, tshark, Npcap loopback capture, Lua, PowerShell, curl, VirusTotal and AbuseIPDB (reputation lookups), Microsoft Defender (sandbox), MITRE ATT&CK.

## Skills demonstrated

Packet analysis, display and capture filters, DNS/TCP/TLS/HTTP/ICMP troubleshooting, malware traffic investigation, indicator extraction and defanging, MITRE ATT&CK mapping, incident reporting, baseline and performance analysis, protocol dissector development, and scripting for automation.
