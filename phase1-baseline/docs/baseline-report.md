# Baseline Traffic Report

## Purpose
Establish what normal traffic from one workstation looks like, so abnormal traffic can be recognized in later phases of this project. Without a baseline, there is nothing to compare suspicious activity against.

## Environment
- Wireshark 5.0.0, Windows 11, Wi-Fi interface
- Wireshark profile: SOC-Analyst (UTC time display, custom columns and coloring rules)
- Capture file: `p1-baseline-5min.pcapng`
- Capture window: 2026-12-10, 17:45:31 to 17:51:53 UTC (6 min 21 s)
- No capture filter; 0 packets dropped
- Activity during capture: browsing espn.com and weather.gov in a private window, not signed in to any account

## Capture summary
| Measure | Value |
|---|---|
| Packets | 181,957 |
| Bytes | about 181 MB |
| Average rate | about 477 packets/s, about 3.8 Mbit/s |
| Average packet size | 994 bytes (consistent with bulk downloads) |
| IPv6 share of packets | 79.5% |
| IPv4 share of packets | 20.4% |
| TCP share of packets | about 92.6% |
| QUIC share | about 6.5% of packets, under 5% of bytes |
| Encrypted web traffic (TLS) | the large majority of bytes |
| Cleartext HTTP | 2 packets |

Note: Wireshark's Protocol Hierarchy counts bytes per protocol layer, and its TLS byte figure can run high because of how reassembled data is counted. The report therefore states TLS as "the large majority of bytes" and does not quote a precise percentage.

## Top conversations by bytes
| Rank | Server name | Bytes | Packets |
|---|---|---|---|
| 1 | www.wpc.ncep.noaa.gov | 56 MB | 47,619 |
| 2 | a.espncdn.com | 24 MB | 18,337 |
| 3 | radar.weather.gov | 21 MB | 17,320 |
| 4 | cmp-espn.media.dssott.com | 21 MB | 16,700 |
| 5 | www.wpc.ncep.noaa.gov (second server address) | 10 MB | 8,174 |

- The top 5 conversations were about 73% of all bytes, almost entirely inbound (downloads).
- About 87 MB of the top-5 traffic was NOAA weather content and about 45 MB was ESPN content.
- Server names were identified by matching each server's IPv6 address to its DNS answer in the capture (`dns.aaaa` filter). The name shows which site the traffic was for. It does not show who owns the server, which was not determined.
- The IPv4 conversations were small by comparison (largest about 2.3 MB), so the IPv6 tab was needed to find the bulk of the traffic.

## DNS
- 307 unique names were queried in about 6 minutes.
- Most were third-party ad, tracking, analytics, and content-delivery domains, plus ESPN and weather.gov hosts, mapping services, and some Windows background lookups.
- Long random-looking subdomains of known ad-tech companies (for example under googlesyndication.com and imrworldwide.com) were normal in this baseline. In later phases, judge such names by their parent domain, not by how random the left side looks.
- All DNS went through the local router. About 14,400 packets (7.9% of the capture) were TCP port 53 traffic with the router.
- DNS over TCP is unusual on a home network, where UDP is normal. The cause was not determined.

## Other observations
- About 2,000 separate TCP connections were opened during one browsing session.
- Other devices on the local network produced discovery traffic (SSDP, mDNS, LLMNR, NetBIOS and the SMB browser protocol, IGMP). This is normal on a home network. In an enterprise network, LLMNR and NetBIOS are worth watching because they can be abused to capture credentials.
- Background traffic not caused by browsing was captured (Windows notification and telemetry lookups, and other app lookups).

## Limitations
- Single host, about 6 minutes, one network.
- Encrypted traffic hides content; only metadata (addresses, sizes, timing, and some names) is visible.
- The session was heavier than idle use because of large map and media downloads, so this is a "busy browsing" baseline, not a quiet one.
- Server ownership (who runs each address) was not verified.

## How this will be used
This is the reference point for Phase 2 (troubleshooting), Phase 3 (security analysis), and Phase 4 (performance monitoring).

## Evidence
Screenshots are in `phase1-baseline/screenshots`. Raw captures and the DNS name list stay in the working folder only and are not published, because they contain real browsing activity and network details. Own IP addresses, MAC addresses and interface IDs are redacted (black boxes) in every published screenshot.

| File | What it shows |
|---|---|
| `p1-01-wireshark-version-interfaces.png` | Wireshark version and the capture interface list |
| `p1-02-profile-columns-coloring.png` | The SOC-Analyst profile: custom columns and coloring rules |
| `p1-03-capture-filter-port53.png` | Packets captured with the capture filter for port 53 (DNS) |
| `p1-03b-capture-options-port53.png` | Capture Options window with the port 53 capture filter set |
| `p1-04-dns-query-response.png` | A DNS query and its response for example.com (type A, no error) |
| `p1-05-icmp-echo.png` | ICMP echo requests and replies to 8.8.8.8 |
| `p1-06-icmp-ttl-exceeded.png` | The `icmp.type == 11` filter (TTL exceeded) returns no packets, so no TTL-exceeded messages were present in this capture |
| `p1-07-tcp-handshake.png` | TCP SYN packets from the `tcp.flags.syn == 1` filter, with the TCP handshake details |
| `p1-08-http-follow-stream.png` | Follow TCP Stream on an unencrypted HTTP request to neverssl.com |
| `p1-09-tls-client-hello-sni.png` | TLS Client Hello showing the server name (SNI) in clear text |
| `p1-10a-capture-file-properties.png` | Capture File Properties of the HTTP/HTTPS practice capture |
| `p1-10-protocol-hierarchy.png` | Protocol Hierarchy of the practice capture |
| `p1-11-conversations.png` | Conversations window for the practice capture |
| `p1-12-baseline-hierarchy.png` | Protocol Hierarchy of the 5-minute baseline capture (181,957 packets) |
| `p1-13-baseline-conversations.png` | Baseline Conversations, IPv4 tab |
| `p1-13b-baseline-conversations-ipv6.png` | Baseline Conversations, IPv6 tab |
| `p1-14-dns-over-tcp-router.png` | DNS carried over TCP port 53 between this computer and the router |
