# Performance Report: Baseline vs. Congested Download

| | |
|---|---|
| Analyst | Dominic Isley |
| Date | 2026-12-19 |
| Captures | `p4-01-baseline-download.pcapng`, `p4-02-loaded-download.pcapng` (raw captures are not published) |
| Tools | Wireshark 5.0.0, curl, PowerShell ping |

## 1. Purpose
Show how to tell normal network performance from degraded performance using packet captures, so a SOC or network analyst can answer "is the network slow, and why?" with evidence.

## 2. Scenario
Users at SecureCloud Financial Services report that large downloads are slow at some times. I measured a normal download first (baseline), then repeated it while the network was deliberately busy, and compared the two.

## 3. Environment and method
- One Windows computer on home Wi-Fi, Wireshark 5.0.0, capture filter `tcp port 443` (only the measured HTTPS download is captured).
- **Measured download:** a 100 MB (104,857,600 byte) public test file over HTTPS from `fsn1-speed.hetzner.com`, fetched with `curl.exe -4`. Both captured runs connected to the same server address.
- **Baseline:** the measured download alone on an otherwise idle connection.
- **Congested run:** the same download while 8 parallel downloads of a 1 GB public test file from `speedtest.tele2.net` ran in the background over HTTP (port 80, not captured), each for up to 150 seconds.
- **Latency:** `ping -n 10 8.8.8.8` before the baseline and during the load.
- **The congestion was created on purpose** to simulate a busy network. It is not a real fault.

## 4. Results
| Measure | Where it comes from | Baseline | Congested | Change |
|---|---|---|---|---|
| Download time | curl `time_s` | 12.38 s | 11.27 s | about 8.9% shorter |
| Average speed | curl `speed_Bps` x 8 / 1,000,000 | 67.8 Mbit/s | 74.4 Mbit/s | about 9.8% higher |
| Ping minimum / average / maximum | PowerShell `ping` (10 packets, 0% loss in both) | 8 / 9 / 12 ms | 7 / 9 / 13 ms | no meaningful change |
| Flow duration | Wireshark Conversations, TCP | 12.48 s | 11.38 s | agrees with curl within about 0.1 s |
| Flow rate, server to client | Conversations, Bits/s B to A | 69 Mbit/s | 78 Mbit/s | slightly above curl's figure (see note) |
| Flow size | Conversations | 109 MB | 113 MB | about 4 MB more |
| Total packets in capture | Capture File Properties | 78,917 | 83,898 | about 6% more |
| Packets from the client (almost all acknowledgements) | Throughput graph status line | 6,915 | 9,687 | about 40% more |
| Retransmissions | `tcp.analysis.retransmission` | 81 (0.1%) | 2,434 (2.9%) | about 30 times more |
| Fast retransmissions | `tcp.analysis.fast_retransmission` | 63 (0.1%) | 229 (0.3%) | about 3.6 times more |
| Duplicate ACKs | `tcp.analysis.duplicate_ack` | 3,111 (3.9%) | 3,575 (4.3%) | small rise |
| Out-of-order segments | `tcp.analysis.out_of_order` | 666 (0.8%) | 3,037 (3.6%) | about 4.6 times more |
| Zero window events | `tcp.analysis.zero_window` | 0 (0%) | 0 (0%) | none |

**Note on speed figures.** curl measures the file payload, while Wireshark's rate counts every byte in the flow, including headers and any retransmitted data, so it comes out a little higher. The gap is larger in the congested run (78 against 74.4 Mbit/s, compared with 69 against 67.8), which is consistent with its extra retransmitted data.

**Run-to-run variation.** An earlier, uncaptured test run of the same download took 10.38 s (80.8 Mbit/s), about 16% faster than the captured baseline. Identical runs on an idle connection therefore differ by more than the gap between my baseline and congested run.

## 5. Graph evidence
Both are TCP throughput graphs in the server-to-client direction. The yellow line (Average Throughput, right axis) is the speed. The blue dots (Segment Length, left axis) are the size of each packet and are not a speed. Levels were read by eye.

- **Baseline** (`p4-03-baseline-throughput.png`, transfer of about 12.5 s): climbs quickly to a peak of about 110 Mbps at around 2 s, falls to about 60 Mbps, dips to about 30 Mbps near 6 s, then recovers to a fairly steady 75 to 85 Mbps until the end.
- **Congested** (`p4-04-loaded-throughput.png`, transfer of about 11.4 s): climbs to about 68 Mbps at around 2 s, falls to between about 17 and 40 Mbps from roughly 3 s to 5 s, then climbs to about 100 to 115 Mbps by about 6 s and holds there to the end.

## 6. Findings
1. Under load the download was not slower. It finished about 8.9% sooner (12.38 s against 11.27 s) at a higher average speed (74.4 against 67.8 Mbit/s). With one run of each, and with idle runs differing by about 16% on their own, I treat the speed result as inconclusive.
2. Ping stayed at 9 ms on average with no lost packets, so small packets were not delayed. The link was not saturated enough to show added latency.
3. The TCP health indicators did get worse under load. Retransmissions rose from 0.1% to 2.9% of packets (about 30 times), out-of-order segments from 0.8% to 3.6%, and fast retransmissions from 63 to 229. Duplicate ACKs were already 3.9% in the baseline and rose only to 4.3%. No zero-window events occurred, so the receiving computer was never the bottleneck.
4. The flow carried about 4 MB more data under load. About 2,400 extra retransmissions at roughly 1,500 bytes each would be about 3.6 MB, which is consistent with the extra bytes. The client also sent about 40% more packets back.
5. The congested graph had a lower and choppier early phase (down to roughly 17 to 40 Mbps for a couple of seconds), then reached a higher level than the baseline's steady stretch.

## 7. Interpretation
Eight parallel background downloads did not reduce this download's speed or raise latency, but they stressed the connection at the packet level, with many more retransmitted and out-of-order segments. This is consistent with a path that still had spare capacity but was beginning to drop or reorder packets under competing traffic. The practical lesson is that retransmission and out-of-order rates can reveal congestion before users or a speed test notice a slowdown, so an analyst should check packet-level counts as well as speed and ping. A retransmission rate of 2.9% against a 0.1% baseline would be worth investigating on a production network.

## 8. Limitations
- One computer, one network, one test server, one captured run of each condition.
- Idle runs of the same download differed by about 16%, which is larger than the speed difference between my two captured runs, so I make no claim about speed.
- The congestion was artificial and may not look like real user congestion.
- The capture was taken on the receiving computer, so round-trip time from the TCP graphs is not meaningful for a download. Latency came from ping instead.
- Retransmission, duplicate ACK, and out-of-order counts are Wireshark analysis flags, not confirmed packet loss.
- Graph levels were read by eye.
- Test servers, time of day, and Wi-Fi conditions affect the results.
- I did not repeat the congested run with more parallel downloads, so I do not know whether heavier load would have slowed the download or raised latency.

## 9. What I would do differently in a real environment
- Capture at both ends of the path, or at a switch port, to separate local congestion from loss elsewhere.
- Repeat each condition several times and report the average and spread, so small differences can be told from noise.
- Label each command's output with the capture it belongs to. During this project I briefly paired the wrong baseline curl line with the capture, and I caught it because the graph's length disagreed with it.
- Compare against a long-term baseline instead of one afternoon.
- Correlate with interface utilization and device logs.
- Repeat at several times of day and from a wired connection to separate Wi-Fi effects.

## 10. Evidence index
| Screenshot | Shows |
|---|---|
| p4-01-baseline-conversation | Baseline Conversations row (duration, bytes, rate) |
| p4-02-loaded-conversation | Congested Conversations row |
| p4-03-baseline-throughput | Baseline throughput graph |
| p4-04-loaded-throughput | Congested throughput graph |
| p4-05-powershell-output | PowerShell output of the baseline run (ping and curl) |
| p4-06-powershell-loaded | PowerShell output of the congested run (ping and curl) |

*Confirm each file exists in `phase4-performance\screenshots` and that the names match. Mask or crop your private IP address in the graph title and title bar before publishing.*
