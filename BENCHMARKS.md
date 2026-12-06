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

Flushing costs most of the write speed on macOS. Girnel was behind on 1 MiB
writes here; see shared flushes below.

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

## What it changed: shared flushes (macOS)

On macOS the full flush (`F_FULLFSYNC`) that Girnel asks for empties the whole
cache of the drive. Requests that arrive together now share one: each hands its
file to the drive with `fsync`, then waits for a full flush begun after that.
fcntl(2) states that data `fsync`ed before on the same device is persisted when
the call returns. This was not, and here could not be, tested by cutting power.

Writes, 16 concurrent requests, two rounds of 15 seconds, objects/s. Versity GW
ran once, in the same session.

| external disk | before | after | Versity GW `--fsync` |
|---|---|---|---|
| 4 KiB | 42, 40 | 134, 147 | 33 |
| 1 MiB | 17.5, 18.8 | 27.3, 29.8 | 16.3 |

| internal SSD | before | after | Versity GW `--fsync` |
|---|---|---|---|
| 4 KiB | 166, 168 | 312, 318 | 175 |
| 1 MiB | 132, 131 | 211, 188 | 171 |

A single request at a time still pays one flush for its file and one for the
directory. Linux is unchanged: there `fsync` is left to the file system.

## Many objects

2026-12-06, internal SSD. A million objects of 100 bytes in one bucket, one
version each, keys of 12 bytes, written straight into the data directory by
`tools/scale-test.py`. One machine, single runs.

Two things changed after the first look. The index made room for four versions
of every key, now for one. And the server read the object files one after
another at start, now with 16 threads.

| a million objects | before | after |
|---|---|---|
| until the server listens | 345 s, 297 s | 39 s, 21 s |
| resident memory | 730 MiB | 257 MiB |

The first time of "before" followed the writing of the files. The others were
runs over the same data in turn: after, before, after. None followed a restart
of the machine.

With the changes, listing all of it with the AWS SDK for Python took 1000 pages
and 40 s (median 38 ms a page, most of it likely the client reading XML);
rolling it up into 1000 prefixes with a delimiter 5 ms; a single put afterwards
12.6 ms at the median; and a scrub, which reads one file at a time, 423 s.
With 100,000 objects, single gets and puts beside a full listing were no slower
than without it.

## Open

- Renames happen one at a time under one lock. A small program outside Girnel
  suggested this limited small writes on the internal SSD; moving the rename out
  of the lock in an experimental build gained nothing (4 KiB, 16 concurrent:
  307 objects/s before, 298 and 294 after), so it stays.
- A 10 second sample of the server under 1 MiB writes (internal SSD, 16
  concurrent, 189 objects/s) found about 3.3 s of MD5 (needed for the ETag) and
  1.7 s of SHA-256 across all threads. Most other samples were threads waiting
  or in system calls. The `md-5` crate has no assembly for 64-bit ARM.
- Not measured: Linux, a network between client and server, long runs, power
  loss, the start on many objects after a restart of the machine.
