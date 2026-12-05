# Measurements

2026-12-05, one Apple silicon Mac mini, macOS. [warp](https://github.com/minio/warp)
1.3.1, 16 concurrent requests, over loopback, client and server on the same
machine, run with `tools/bench.py`. Short runs on one machine: read them as a
rough picture, not a ranking.

## Not a full comparison

The runs were made inside a sandbox that forbids `sendfile` and binding Unix
sockets. Under it Versity GW 1.11.0 sent empty bodies for objects above 4 KiB,
and SeaweedFS 4.56 did not start. So reads are compared at 4 KiB only and
SeaweedFS not at all. Neither is a fault of those servers.

## External disk (about 39 MiB/s sequential, flushed)

Two rounds of 15 seconds; both are given. These runs used Girnel before hardware
SHA-256 was turned on (see below). "Flushes" means data is flushed to stable
storage before a write is answered: Girnel always does, Versity GW with
`--fsync`.

| writes, objects/s | Girnel | Versity GW `--fsync` | Versity GW, not flushing |
|---|---|---|---|
| 4 KiB | 40, 41 | 33, 33 | 1213, 1304 |
| 1 MiB | 20.0, 19.7 | 16.7, 15.8 | 3.7, 0.8 |
| 64 MiB | 0.3, 0.3 | 0.3, 0.3 | 0.3, 0.3 |

Large writes are bound by this disk. Why writing 1 MiB objects without flushing
stalled for seconds was not looked into.

| reads, 4 KiB (from the page cache) | Girnel | Versity GW `--fsync` |
|---|---|---|
| objects/s | 32356, 32348 | 12260, 12258 |
| p99 | 1.3 ms | 3.1 ms |

Girnel alone read 1 MiB objects at 2.8 GiB/s and 64 MiB objects at 3.0 GiB/s.

## Internal SSD

One round of 10 seconds, writes, Girnel before the SHA-256 change.

| objects/s | Girnel | Versity GW `--fsync` | Versity GW, not flushing |
|---|---|---|---|
| 4 KiB | 164 | 165 | 6156 |
| 1 MiB | 128 | 168 | 1469 |

Flushing costs most of the write speed on macOS. Girnel is behind on 1 MiB
writes here.

## Memory

Idle for a minute, peak: Girnel 3 MiB, Versity GW 34 MiB. Largest peak during
the runs on the external disk: Girnel 134 MiB, Versity GW 176 MiB.

## What it changed: hardware SHA-256

Girnel used much more processor time than expected: the `sha2` crate does not use
the SHA instructions of 64-bit ARM unless its `asm` feature is on. Girnel alone,
1 MiB objects, internal SSD, one round of 10 seconds each:

| | before | after |
|---|---|---|
| reads (checked against SHA-256) | 2856 MiB/s | 7767 MiB/s |
| writes | 131 MiB/s | 132 MiB/s |
| processor time of the write run | 24.3 s | 14.9 s |

## Open

- Writes of small objects stay near the rate of single flushes. Sharing one
  flush among concurrent requests may help; not yet tried.
- Not measured: Linux, a network between client and server, many objects,
  listing, long runs, power loss.
