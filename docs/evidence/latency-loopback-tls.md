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

> **Commit hashes and the 2026-08-04 history rewrite.** The commit above is
> the one that existed when this measurement was taken, and the tool stamped
> it into every row of `latency-loopback-tls.csv`. The repository history was
> later rewritten to remove co-author trailers from commit messages, changing
> every commit hash while leaving every tree byte-identical; the commit
> recorded here is now `a21d367e5b0df4d08dacaa76b8c8eff980a368e8`. Neither
> this file nor the CSV was edited to match: the CSV is raw tool output, and
> rewriting 200 stamped provenance values to say something the tool never
> wrote would corrupt the record it exists to be.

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
