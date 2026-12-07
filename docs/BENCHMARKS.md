# Latency benchmarks

Measures the overhead the broker adds to one `tools/call` round trip.

- `direct/<size>`: a `tools/call` frame written to an in-process fake child (`io.Pipe`, the same helper the broker tests use) and the response read back. No broker.
- `broker/<size>`: the same call sent to a running `Broker.Serve` (io.Pipe in and out) that routes it to the same kind of fake child. It includes strict frame decoding, the policy check (path/URL/secret scanning of the arguments), routing, the lockfile generation check, the audit write (to `io.Discard`) and re-encoding of the response.

The payload is a pseudo-random alphanumeric string of the stated size in `arguments.note`; the fake child echoes the arguments, so the response has about the same size. `b.SetBytes` is the payload size, so the MB/s column is payload throughput, not wire throughput.

Source: `internal/broker/bench_test.go`.

```
go test -run XXX -bench . -benchmem -count=3 ./internal/broker
```

## Machine

| | |
|---|---|
| CPU | 12th Gen Intel Core i5-12450H (12 threads) |
| RAM | 16 GB |
| OS | Windows 11 Pro, amd64 |
| Go | go1.27.4 |
| Date | 2026-12-07 |

## Results (median of 3 runs)

| payload | direct ns/op | broker ns/op | overhead | direct B/op | broker B/op | direct allocs | broker allocs |
|---|---|---|---|---|---|---|---|
| 1 KiB | 140,578 | 279,749 | +139 us (2.0x) | 59,791 | 133,395 | 346 | 811 |
| 4 KiB | 167,679 | 443,497 | +276 us (2.6x) | 209,660 | 463,808 | 361 | 845 |
| 16 KiB | 478,564 | 1,591,444 | +1.11 ms (3.3x) | 816,280 | 1,808,055 | 382 | 904 |
| 64 KiB | 1,834,028 | 5,082,550 | +3.25 ms (2.8x) | 3,329,778 | 7,381,671 | 411 | 981 |

Raw runs (ns/op): direct 1 KiB 140578/169287/121248, broker 1 KiB 293294/279749/213676; direct 64 KiB 1834028/1703772/1903455, broker 64 KiB 4943117/5082550/6017131. Run-to-run spread on this laptop is about +/-20%, so treat the table as an order of magnitude.

## Reading the numbers

- The fixed cost for small calls is roughly 0.15-0.3 ms; it grows with payload (roughly 50 us per KiB on this machine) because every payload byte is validated (UTF-8, NUL, depth, duplicate keys), scanned by policy, and re-encoded.
- Real MCP calls are dominated by the server itself (spawning a process, file I/O or network: milliseconds to seconds), so a few hundred microseconds is small next to them. Frames are capped at 1 MiB, so the worst case is bounded.
- The fake child is in-process and does no work, which makes this an upper bound on relative overhead (the ratio) and a realistic estimate of absolute overhead. Pipes on Windows are slower than on Linux; expect lower numbers on Linux.
- Allocation volume (about 2.2x the direct path) is the clearest candidate for optimisation (decode, policy scan and encode each copy the payload). No optimisation was attempted here.
