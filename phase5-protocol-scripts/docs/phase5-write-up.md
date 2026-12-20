# Protocol and Software Development: a Custom Protocol Captured and Decoded in Wireshark

| | |
|---|---|
| Analyst | Dominic Isley |
| Date | 2026-12-19 to 2026-12-20 |
| Capture | `p5-01-scfs-loopback.pcapng` (lab traffic on my own computer; not published) |
| Tools | PowerShell, Wireshark 5.0.0 with Npcap loopback capture, tshark, Lua |

## 1. Purpose
Show the development side of packet analysis: design a small protocol, write a client and server, capture the traffic, confirm what is on the wire matches the design, teach Wireshark to decode it, and automate field extraction with tshark.

## 2. Scenario
A development team at SecureCloud Financial Services has built a small internal text protocol. I am asked to confirm that the client and server send what the specification says and to give the team a way to read the traffic.

## 3. Protocol specification (SCFS, lab protocol)
- **Transport:** TCP on 127.0.0.1, port 9000, ASCII text.
- **Message format:** `COMMAND` or `COMMAND argument`, ended by one line feed (0x0A). One message per line.

| Client sends | Server replies | Meaning |
|---|---|---|
| `HELLO name` | `WELCOME name` | Greeting |
| `PING n` | `PONG n` | Liveness check, echoes the number |
| `STATUS` | `OK time=<UTC time>` | Server time |
| `BYE` | `GOODBYE` | End of session; server closes the connection |
| anything else | `ERROR unknown-command` | Unrecognized command |

This is an invented lab protocol and is not a real standard.

## 4. Implementation
- `scfs-server.ps1`: listens on 127.0.0.1:9000, reads one line at a time, and replies per the table.
- `scfs-client.ps1`: connects, sends `HELLO analyst`, three `PING`s, `STATUS`, an unknown command (`FOO bar`) to test the error path, and `BYE`, printing each reply and pausing half a second between messages.
- Both are PowerShell using .NET sockets, so nothing extra needs installing.

## 5. Capture method
Wireshark captured on the "Adapter for loopback traffic capture" interface with the capture filter `tcp port 9000`. The server ran in one PowerShell window and the client in another. The capture holds 35 packets, 14 of which carry data (7 client messages and 7 server replies).

## 6. Verifying the wire against the specification
Filter `tcp.len > 0` showed 14 data packets. Each frame length equals the message length plus 44 bytes of headers (loopback, IP, and TCP).

| Packet No. | Direction | Bytes on the wire (ASCII) | Matches spec? |
|---|---|---|---|
| 4 | client to server | `HELLO analyst` + line feed (Len 14) | Yes, a valid HELLO |
| 6 | server to client | `WELCOME analyst` + line feed | Yes, the specified reply to HELLO |
| 20 | client to server | `STATUS` + line feed | Yes, a valid STATUS command (sent after PONG 3) |
| 26 | server to client | `ERROR unknown-command` + line feed | Yes, the specified reply to an unknown command |
| 30 | server to client | `GOODBYE` + line feed | Yes, the specified reply to BYE |

Findings:
- There were 14 data packets, one per message and reply, as designed.
- Packet 4 carried 14 bytes, which equals the 13 characters of `HELLO analyst` plus one line feed.
- Each reply followed its request by about 1 to 2 milliseconds, and the client's messages were about half a second apart, which matches the client's 500 ms pause.
- The unknown command (`FOO bar`) returned `ERROR unknown-command`, and the server's `GOODBYE` followed `BYE`, as specified.
- Before the dissector, Wireshark labeled the `BYE` packet (No. 28) as TPKT, a different protocol, because it guessed from the bytes.

## 7. Lua dissector
`scfs.lua` registers on TCP port 9000 and splits each message into `scfs.cmd` and `scfs.arg` fields, shows "SCFS" in the Protocol column, and puts the message text in the Info column.

- **Before:** the Protocol column showed TCP (and TPKT for `BYE`), and the details pane showed only "Data (14 bytes)".
- **After:** all 14 data packets show SCFS in the Protocol column, and the details pane has an "SCFS message" section with Command and Argument (for example Command `HELLO`, Argument `analyst`). The `BYE` packet (No. 28), which Wireshark had mislabeled as TPKT, changed to SCFS only after the dissector was in place, at the same time the TCP-labeled packets changed to SCFS.
- **Filter checks:** `scfs` showed 14 packets, `scfs.cmd == "PING"` showed 3, and `scfs.cmd == "HELLO"` showed 1, as expected.

## 8. Automation with tshark
`Export-PcapFields.ps1` runs tshark against a capture and writes chosen fields to a CSV, adding a UTC time column. Run for this capture:

```
.\Export-PcapFields.ps1 -Pcap <capture> -Out <csv> -Filter "tcp.len > 0" -Fields "frame.number","frame.time_epoch","ip.src","ip.dst","tcp.srcport","tcp.dstport","tcp.len","scfs.cmd","scfs.arg"
```

Result: 14 rows, one per message, with columns for frame number, epoch time, addresses, ports, length, SCFS command, SCFS argument, and a readable UTC time. For example, the first row is frame 4, `2026-12-20 03:56:42.750` UTC, port 60636 to 9000, command `HELLO`, argument `analyst`. The `scfs.cmd` and `scfs.arg` fields worked in tshark, which shows tshark loaded the same Lua dissector. The script works on any capture with a different `-Filter` and `-Fields`, for example to list DNS queries or TLS server names.

## 9. Findings
The client and server followed the specification on the wire for every message I checked, including the error case and the close. A custom dissector turned raw bytes into labeled, filterable fields and fixed Wireshark's wrong guess for the `BYE` packet. One short script then turned the capture into a CSV that lists each message with its time, ports, command, and argument, which is easier to review and share than screenshots.

## 10. Limitations
- A lab protocol over loopback on one computer, not a real network.
- Messages are plain text with no encryption or authentication, so anyone who could capture the traffic could read it.
- The dissector assumes one message per TCP segment and does not reassemble messages that span packets.
- The scripts have little error handling and handle one client at a time.
- I verified five of the 14 data packets by name, and checked the rest by length and by the dissector and CSV output.

## 11. What I would do differently in a real environment
- Specify the protocol formally (message lengths, versions, error codes) before coding.
- Encrypt and authenticate the traffic, for example with TLS, and test that Wireshark shows only encrypted data.
- Handle TCP segmentation and multiple messages per packet in the dissector.
- Add automated tests that compare captured traffic with the specification.
- Keep captures and extracted data out of source control.

## 12. Evidence index
| Screenshot | Shows |
|---|---|
| p5-01-loopback-interface | Capture Options with the loopback adapter and capture filter |
| p5-02-server-client-output | Server and client PowerShell windows |
| p5-03-data-packets | Filter `tcp.len > 0` showing the 14 data packets |
| p5-04-follow-stream | Follow TCP Stream: messages as sent |
| p5-05-packet-bytes | Packet bytes showing the message and its line feed |
| p5-06-lua-dissector | Details pane and columns decoded by the dissector |
| p5-07-csv-output | The table produced from the tshark CSV |

*Confirm each file exists in `phase5-protocol-scripts\screenshots` and remove any row without a file.*
