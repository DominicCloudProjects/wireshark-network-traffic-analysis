# Wireshark Filter Cheat Sheet

Built during Phase 1 of the Wireshark Network Traffic Analysis project. Wireshark 5.0.0.

## Capture filters vs. display filters
| | Capture filter | Display filter |
|---|---|---|
| When it applies | Before packets are saved | After capture, on what is already saved |
| Where to set it | Capture > Options > Input tab, Capture Filter cell | Display filter bar above the packet list |
| Syntax | BPF (example: `port 53`) | Wireshark syntax (example: `dns`) |
| Effect | Packets filtered out are gone | Packets are only hidden, nothing is lost |

Notes:
- Wireshark remembers the last capture filter. Clear it before starting a new capture, or the capture will be limited to the old filter.
- The display filter bar turns green when valid, red when there is a typo.

## Display filters used in this project
| Goal | Filter |
|---|---|
| All DNS | `dns` |
| DNS queries only | `dns.flags.response == 0` |
| DNS errors | `dns.flags.rcode != 0` |
| DNS answers for one IPv6 address | `dns.aaaa == <ipv6 address>` |
| DNS answers truncated (client retries over TCP) | `dns.flags.truncated == 1` |
| DNS over TCP | `tcp.port == 53` |
| All traffic for one IPv4 host | `ip.addr == x.x.x.x` |
| All traffic for one IPv6 host | `ipv6.addr == <ipv6 address>` |
| Host plus port | `ip.addr == <gateway> && tcp.port == 53` |
| ICMP (ping and traceroute) | `icmp` |
| ICMP time exceeded (traceroute hops) | `icmp.type == 11` |
| TCP connection starts | `tcp.flags.syn == 1 && tcp.flags.ack == 0` |
| TCP problems | `tcp.analysis.flags` |
| Cleartext HTTP requests | `http.request` |
| Cleartext web traffic by port | `tcp.port == 80` |
| TLS Client Hello | `tls.handshake.type == 1` |
| TLS server name | `tls.handshake.extensions_server_name` |
| Encrypted TLS data records | `tls.app_data` |

## Capture filter used
| Goal | Filter |
|---|---|
| Only DNS traffic on port 53 | `port 53` |

## Coloring rules in the SOC-Analyst profile
| Name | Filter |
|---|---|
| DNS errors | `dns.flags.rcode != 0` |
| Cleartext HTTP request | `http.request` |
| TLS Client Hello | `tls.handshake.type == 1` |
| SYN with no ACK | `tcp.flags.syn == 1 && tcp.flags.ack == 0` |

## Useful menus
| Task | Menu |
|---|---|
| Capture options and capture filter | Capture > Options (Ctrl+K) |
| File details, packet count, capture filter used | Statistics > Capture File Properties |
| Protocol percentages | Statistics > Protocol Hierarchy |
| Who talked to whom (sort by Bytes) | Statistics > Conversations |
| Read a full TCP conversation | Right-click a packet > Follow > TCP Stream |
| Add a field as a column | Click the field in the Packet Details pane > Ctrl+Shift+I |
| Time in UTC | View > Time Display Format > UTC Date and Time of Day |

## tshark (command line)
Example path on Windows: `C:\Program Files\Wireshark\tshark.exe`

| Goal | Command |
|---|---|
| Unique DNS names queried | `tshark -r file.pcapng -Y "dns.flags.response == 0" -T fields -e dns.qry.name \| Sort-Object -Unique` |
| IPv4 conversations | `tshark -r file.pcapng -q -z conv,ip` |
| IPv6 conversations | `tshark -r file.pcapng -q -z conv,ipv6` |

## Gotchas learned
1. **Conversations sort order:** click the Bytes header until the largest value is on top, then scroll to the top of the list. Check the Ethernet, IPv4, IPv6, TCP, and UDP tabs, because the bulk of traffic may be in a different tab than expected (here it was IPv6).
2. **tshark `conv,ip` covers IPv4 only.** Use `conv,ipv6` as well.
3. **Promiscuous mode:** not needed for capturing a machine's own traffic and may not work on Wi-Fi adapters.
4. **A narrow capture filter looks empty at first** because matching packets can be sparse. Wait and generate matching traffic.
5. **Flush the DNS cache** (`ipconfig /flushdns`) before testing DNS captures, or Windows may answer from cache and send nothing.
6. **Tab labels show conversation counts**, not bytes (for example "IPv4 · 222").
7. **Protocol Hierarchy byte percentages** count each layer's own bytes, so use packet percentages for IPv4 vs. IPv6 and treat TLS byte share as approximate.
8. **ICMP type vs. TTL:** type 8 is an echo request, type 0 is an echo reply. TTL is a separate field in the IP header.
