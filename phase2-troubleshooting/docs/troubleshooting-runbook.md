# Network Troubleshooting Runbook

## Purpose
A practical guide for diagnosing common connectivity complaints from packet captures. Each case below was reproduced in a lab on my own workstation and network, captured in Wireshark, and written up as a help-desk style ticket: symptom, evidence, conclusion, and next step.

## Environment
- Wireshark 5.0.0, Windows 11, Wi-Fi interface, profile: SOC-Analyst (UTC time, custom columns, coloring rules)
- All faults were created on my own machine and home network. Addresses are shown as placeholders (`<workstation>`, `<gateway>`). `192.0.2.1` is a reserved documentation address that never belongs to a real host, so it is a safe target for "nothing answers" tests.
- Captures: `p2-01` to `p2-04` (one per fault) plus the Phase 1 baseline `p1-baseline-5min.pcapng` for the health check.

## Quick reference
| Symptom reported | Filter | What the packets show | Likely cause | Next step |
|---|---|---|---|---|
| "Server not found" | `dns.flags.rcode != 0` | DNS reply in milliseconds, Reply code 3 (No such name) | The name does not exist or is misspelled | Check the exact query name, including any DNS suffix added by the client |
| "Everything is slow, then fails" | `dns.response_missing` or `ip.addr == <dns server>` | Same query repeated about every 2 s, no replies | DNS server down, unreachable, or wrong address configured | Test another DNS server, check the path to this one |
| "The app can't connect" | `ip.addr == <host> && tcp.port == <port>` | SYN answered by RST/ACK within milliseconds (the client retried a few times) | Host reachable, port refused (service not listening, or a firewall rejecting) | Confirm the service and port, check firewall reject rules |
| "It just hangs" | `ip.addr == <host>` plus `tcp.analysis.retransmission` | Repeated SYNs with doubling gaps, no reply of any kind | Packets dropped or no route (host down, firewall drop, routing) | `tracert`, firewall rules, confirm the host is up |
| "The network feels flaky" | Analyze > Expert Information | Retransmission, duplicate ACK and out-of-order counts | Compare against a baseline before concluding anything | Find which conversations hold the problems |

## Triage order
1. **Does the name resolve?** If not, work in DNS (Cases 1 and 2).
2. **Is the host reachable?** Ping and traceroute, then look for ICMP errors.
3. **Does the port answer?** RST means refused (Case 3), silence means dropped (Case 4).
4. **Is it slow or lossy once connected?** Use Expert Information and retransmission counts, and compare to a baseline (Case 5).

Command-line tools only say "failed" for both a refusal and a timeout. The packets are what tell them apart.

---

## Case 1: DNS name does not exist
- **Ticket:** "The site says server not found."
- **Reproduce:** `ipconfig /flushdns`, then `nslookup nonexistent-host.invalid` and `Resolve-DnsName nonexistent-host.invalid`. The `.invalid` name is reserved and guaranteed not to exist.
- **Filter:** `dns.flags.rcode != 0`
- **Evidence:** Response flags `0x8183`, Reply code **No such name (3)**, zero answers. Replies arrived in about 2 to 3 ms for the versions with the router's domain suffix appended and about 12 ms for the plain name. Both runs returned the same result.
- **Observation:** The client tried the name with a DNS suffix from the network settings added (for example `nonexistent-host.invalid.<isp suffix>`) as well as the plain name. When a captured name looks wrong, check whether the suffix search changed it before blaming the user or the site.
- **Observation:** The longer reply carried an authority record naming root-server infrastructure, which suggests the negative answer came from upstream DNS and was not generated locally. This was not verified.
- **Conclusion:** DNS is working. The server answered, and the answer was "no such name."
- **Next step:** Check the spelling and confirm the name exists.
- **Evidence:** `p2-01-dns-nxdomain.png`

## Case 2: DNS server not responding
- **Ticket:** "Everything is slow and then fails to load."
- **Reproduce:** `nslookup example.com 192.0.2.1`
- **Filter:** `ip.addr == 192.0.2.1`, or `dns.response_missing` to list unanswered queries.
- **Evidence:** 5 queries, 0 responses, about 2 seconds apart (the client's retry interval). Wireshark's Expert Info warning **"DNS response missing"** on each query. `nslookup` printed five "DNS request timed out" lines, `Server: UnKnown` (it could not even look up the server's own name), and finally "Request to UnKnown timed-out." Total wait for the user was about 10 seconds. No ICMP error came back, so the failure was silent.
- **Conclusion:** The DNS server is not answering (down, unreachable, or the wrong address configured). The problem is the server, not the name.
- **Next step:** Query a different DNS server (for example the router), then check the path to the failing one.
- **Evidence:** `p2-02-dns-no-response.png`

### Case 1 vs. Case 2
| | Case 1: NXDOMAIN | Case 2: no response |
|---|---|---|
| Server reply | Yes, within milliseconds | None |
| Time to failure | Under 20 ms | About 10 s |
| Meaning | DNS works, the name is wrong | DNS server unreachable or not answering |

## Case 3: Connection refused
- **Ticket:** "The application can't connect to the server."
- **Reproduce:** `Test-NetConnection <gateway> -Port 9999`
- **Filter:** `ip.addr == <gateway> && tcp.port == 9999`
- **Evidence:** A SYN (`0x002`) answered by **RST, ACK** (`0x014`) 15.4 ms later. The same SYN was sent five times in total, about 0.5 s apart on the same source port, and each was reset within 15 to 23 ms (10 packets shown). Wireshark marked the conversation Incomplete (no SYN-ACK, data or FIN). Ping to the same host succeeded in 14 ms, so the refusal came back at about the same speed as a normal round trip. PowerShell reported `TcpTestSucceeded: False`. The client retried four times after the first refusal and got the same answer each time.
- **Conclusion:** The host is reachable and actively refused the port. A RST does not say why. Either nothing is listening on that port, or a firewall is configured to reject (not silently drop) the connection.
- **Next step:** Confirm the service is running on the expected port, then check firewall reject rules.
- **Evidence:** `p2-03-tcp-refused-or-blocked.png`

## Case 4: Connection timeout
- **Ticket:** "It just hangs."
- **Reproduce:** `curl.exe -v --connect-timeout 10 http://192.0.2.1`
- **Filter:** `ip.addr == 192.0.2.1`
- **Evidence:** 4 SYN packets at about 0, 1, 3 and 7 seconds (gaps of 1, 2 and 4 seconds, which is exponential backoff). Wireshark flagged 3 of them as retransmissions. No SYN-ACK, RST or ICMP reply ever arrived. `curl` reported "Connection timed out after 10008 milliseconds."
- **Conclusion:** Nothing answered. The host may be down, there may be no route, or a firewall may be silently dropping the traffic. The capture cannot tell these apart.
- **Next step:** `tracert -d <host>` to see where the path stops, review firewall rules, confirm the host is up.
- **Evidence:** `p2-04-tcp-syn-timeout.png`

### Case 3 vs. Case 4
| What you see | Meaning | Lab result |
|---|---|---|
| SYN, SYN-ACK, ACK | Connection works | Phase 1 |
| SYN, then RST | Reachable, port refused | Case 3: 15 ms |
| SYN, repeated SYNs, silence | Dropped or unreachable | Case 4: about 10 s |

---

## Case 5: Health check of the baseline capture
Source: `p1-baseline-5min.pcapng`, 181,957 packets over about 6 minutes of browsing news and weather sites.

### TCP problem counts
| Wireshark analysis flag | Count | Share of packets |
|---|---|---|
| Retransmissions (includes fast retransmissions) | 833 | 0.46% |
| of which fast retransmissions | 241 | 0.13% |
| Zero window | 0 | 0% |
| Previous segment not captured | 145 | 0.08% |
| Out-of-order segments | 1,802 | about 1.0% |
| Duplicate ACKs | 6,417 | about 3.5% |
| D-SACK | 1,045 | about 0.6% |

### Where the retransmissions were
| Conversation | Retransmitted packets | Conversation size | Rate |
|---|---|---|---|
| Local router (DNS over TCP) | 263 | 14,513 packets | about 1.8% |
| www.wpc.ncep.noaa.gov (NOAA) | 94 | 47,619 | about 0.2% |
| a.espncdn.com | 82 | 18,337 | about 0.45% |
| radar.weather.gov | 80 | 17,320 | about 0.46% |

### Expert Information summary
- **0 Error-level entries.** Ten kinds of Warning entries, mostly TCP sequencing flags (out-of-order, D-SACK, previous segment not captured, connection reset).
- **QUIC "Failed to decrypt handshake" (658):** expected, because Wireshark has no keys for encrypted QUIC traffic. It is a visibility limit, not a network fault.
- **mDNS and LLMNR "response missing" and "query retransmission" (about 90 to 100 each):** multicast name queries from devices on the local network that got no answer. Normal discovery chatter on a home network. LLMNR is also a known credential-capture risk in enterprise environments.
- **ICMP "Type indicates an error" (56):** ICMP error messages present in the capture. Not investigated further in this phase.
- **Connection lifecycle:** about 2,020 SYNs and 2,060 SYN-ACKs against about 3,940 FINs, so most connections opened and closed normally. Only 9 resets were attributed to a side (3 by servers, 6 by the client).
- **"Packet length exceeds MSS" (about 50,000):** Wireshark notes this is common with segment offload, where the network adapter hands over combined packets. Packet counts and sizes in this capture may therefore differ from what is on the wire.

### Conclusion
Retransmissions at 0.46% and zero zero-window events are within a normal range for a Wi-Fi workstation during heavy downloads. The largest downloads retransmitted at or below the overall rate, in proportion to their volume. The local router's DNS-over-TCP traffic had the highest rate, about four times the overall figure. The cause was not determined. Out-of-order and duplicate-ACK counts are higher than the retransmission count, which fits reordering on a wireless link as much as loss.

These are Wireshark analysis flags, not confirmed packet loss. The "previous segment not captured" count can include connections that were already open when the capture started, so it should not be read as network loss on its own.

- **Evidence:** `p2-05-expert-info.png`

---

## Limitations
- Faults were simulated. Real networks add NAT, load balancers, proxies, and encrypted traffic that hide detail.
- Captures were taken on one host. Packets dropped elsewhere on the path are not visible, only their absence.
- Wireshark's expert flags are heuristics and can misclassify reordering as retransmission.
- Server ownership and the cause of the router's DNS-over-TCP behavior were not determined.

## What I would do differently in a real environment
- Capture at both ends of the connection (client and server, or either side of a firewall) to see where packets stop.
- Correlate captures with firewall, DNS server and application logs before concluding.
- Record the ticket, time window, affected hosts, and the resolution so recurring problems stand out.
- Keep a current baseline so normal levels of retransmission and background traffic are known in advance.
- Escalate with the capture file, the filter used, and the specific packet numbers that support the conclusion.

## Evidence
Screenshots are in `phase2-troubleshooting/screenshots` (`p2-01` to `p2-05`). Raw captures stay in the working folder only and are not published. Own addresses and MAC addresses are masked in published images.
