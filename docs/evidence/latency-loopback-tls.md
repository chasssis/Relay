# Performance evidence — send-to-DELIVERED latency, loopback TLS

One controlled run of `tools/measure_latency.py`, as the plan requires
(performance evidence is collected manually under controlled conditions, not
as a pass/fail CI gate). The raw per-sample data is
`latency-loopback-tls.csv` in this directory; every row carries the settings
and provenance below, stamped by the tool itself.

## Conditions

- Command: `python tools/measure_latency.py --samples 200 --warmup 20 --csv …`
- Topology: in-process loopback server started by the tool, TCP+TLS,
  `127.0.0.1` (no `--host`, so sender and recipient share the machine)
- Machine: Windows-11-10.0.22631-SP0, Python 3.13.2, otherwise idle
  (no concurrent test suites or browsers)
- Commit: `63228685cfa94eb6f3f4a2004fe68d0fc534ee5d`
  (client and server identical, worktree clean)
- Measured: 2026-08-01T08:08:25Z

## Results (200 samples after 20 warmup)

| Statistic | Value |
|---|---|
| median | 0.175 ms |
| min | 0.129 ms |
| p95 | 0.317 ms |
| max | 0.401 ms |

## Reading the numbers

The measured quantity is application-level send-to-`DM_OUTCOME/DELIVERED`
latency: one framed DM through TLS decode, directional validation, router
locking, store retention, the recipient's transport write, and the outcome
write back to the sender. Loopback TLS on an idle machine is the controlled
floor, not a network claim: it demonstrates the protocol and router overhead
is sub-millisecond at the median, so any latency observed in deployment is
dominated by the network path, not by Relay's message handling.
