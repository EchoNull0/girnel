# Girnel

A single-node S3-compatible object store in Rust. **Early: do not keep data in it
that you cannot lose.**

    cargo build --release
    target/release/girnel serve ./data          # http://127.0.0.1:9000

Credentials are generated on first start into `data/credentials`, or taken from
`GIRNEL_ACCESS_KEY` and `GIRNEL_SECRET_KEY`. Requests use path-style addressing
(`http://host:port/bucket/key`). There is no TLS; keep it on localhost or put a
TLS proxy in front.

## What works

- Signature Version 4 in the `Authorization` header, including `aws-chunked`
  bodies, and presigned URLs with the `response-*` overrides;
  `x-amz-content-sha256` and `Content-MD5` are checked.
- Checksums: CRC32, CRC32C, CRC64NVME, SHA-1 and SHA-256, checked on upload,
  kept, and returned with whole objects when asked
  (`x-amz-checksum-mode: ENABLED`), also composite and full-object ones of
  multipart uploads.
- Buckets: create, delete, head, list.
- Objects: put (up to 5 GiB), get, head, delete, batch delete, user metadata.
  Keep metadata to ASCII, as AWS advises: header bytes that are not UTF-8 are
  refused, and UTF-8 is stored and returned byte for byte, without the RFC 2047
  encoding that S3 applies (the AWS SDK for Python refuses non-ASCII metadata
  itself).
- Reading ranges and single parts; `If-Match`, `If-None-Match` and the date
  conditions on reads and on copy sources.
- Conditional writes: `If-Match` and `If-None-Match` on put, copy and multipart
  completion, `If-Match` on delete and per key in a batch delete. Condition and
  change happen as one step, so of writers racing with the same condition only
  one wins. Deleting a key that is not there succeeds whatever the condition.
- Copying objects, keeping or replacing their metadata.
- Multipart upload: create, upload and copy parts, list, complete, abort. Large
  transfers by the AWS SDK for Python work.
- Listing with prefix, delimiter and paging (V1, V2, in-progress uploads and
  object versions).
- Versioning: enable and suspend, delete markers, reading, copying and deleting
  single versions, the `null` version.
- Object lock: buckets with it from creation or enabled later, default
  retention, retention in governance or compliance mode, legal holds, set on
  upload or afterwards. A governance retention is lifted by any request that
  sends `x-amz-bypass-governance-retention`, as the one account may do
  everything; a compliance retention and a legal hold are not.
- Tagging of objects and versions: set on upload, copy or afterwards, up to ten
  tags, read and removed. Object lock does not protect tags.
- Tagging of buckets: up to fifty tags, which are kept and given back and have
  no other effect.
- CORS: rules of a bucket, answers to browser preflights and the matching
  headers on other answers, refusals included. The rules only tell browsers
  which pages may read answers; every request but the preflight still needs a
  signature, so a page uses presigned URLs or signs with credentials of its own.
- Uploads by HTML forms (`POST` to a bucket) allowed by a policy signed with
  Signature Version 4, as `generate_presigned_post` of the AWS SDK for Python
  makes it. The policy must name the bucket and have a condition for every field
  of the form but the file, the policy, the signature and `x-ignore-*`, checksums
  included. Success status, redirect, `${filename}`, size range, tags, metadata
  and checksums work. Forms signed with Signature Version 2, anonymous ones, and
  fields for ACLs other than `private`, encryption or object lock are refused.
  Stored metadata of a form must be printable ASCII, and a form holds until its
  policy expires, however far away that is.
- Lifecycle rules: expiry of objects after days or from a date, expiry of
  noncurrent versions (keeping some newer ones if asked), removal of delete
  markers that hide nothing, and aborting unfinished multipart uploads, chosen
  by key prefix, object size and tags. `x-amz-expiration` is sent on puts and
  reads of current objects. See below.
- Reading a whole object checks it against its SHA-256. Damaged data is never
  delivered as a complete answer: objects up to 1 MiB give an error, larger ones
  are cut off before the end.
- `girnel scrub ./data` reads and checks every stored byte, changing nothing.
  With `--live` it does so beside a running server. It reads 8 files at once
  (1 with `--live`, to leave the disk to the server); `--jobs N` sets that.

Not yet: MFA delete, ACLs, policies, storage classes (and so
lifecycle transitions), encryption, Signature
Version 2, conditions on size or modification time of a deletion. A request that
asks for one of these gets
`501 NotImplemented` rather than being half obeyed.

## Lifecycle rules

Rules delete data without being asked again, so:

- A configuration with anything the server does not understand is refused as a
  whole.
- As in S3, an object is due at the midnight (UTC) after it has reached its
  age. The server applies the rules a minute after it starts and then every
  hour, judging by the clock of the machine: a clock set far ahead expires
  things early.
- In a bucket without versioning an expired object is gone. In a versioned one
  it gets a delete marker and stays as a noncurrent version; in a suspended one
  the marker takes the place of the `null` version.
- Object lock holds: a locked version is not removed.
- Rules by tag judge the tags as they are when the rules are applied: whoever
  can change the tags of an object can have it expired.

`--test-lifecycle-day SECONDS` shortens a day of the rules, to test them. It
deletes data early; do not use it on data you want.

## Storage

Each object, and each version of one, is a file holding its data and metadata, written aside,
flushed, and renamed into place before the request is answered. On macOS, requests that arrive
together share one full flush of the drive, after each has handed its own data to the drive with
`fsync`; fcntl(2) states that a full flush persists what was `fsync`ed before on the same device. If
any flush fails, every later change is refused, deletions and lifecycle rules included, until the
server is restarted; reading goes on. The request that met the failure gets an error, and its change
may or may not be there. Check the disk, and run a scrub, before relying on it again. There is no
separate metadata database; the key index is rebuilt from the files at start. Keys are hashed into
file names, so `a` and `a/b` can both exist.

A newer version opens the data directory of an older one as it is; there is no conversion step.
`tools/upgrade-test.py` checks that the answers stay the same, and CI runs it from the first public
version and from a later one. Going back to an older version is not supported.

Known limits:

- Reads of a range or a single part are not checked, and neither is a copy of a
  range into a part. The AWS SDKs download large objects in ranges. A scrub
  finds such damage.
- Object lock holds against requests to the server. Whoever can write to the
  data directory can remove anything, and retention is judged by the clock of
  the machine. A year of default retention is 365 days.
- Nothing repairs what a scrub finds. A live scrub may or may not check what
  is written or removed while it runs, and it reads as fast as it can, in
  competition with the server.
- Completing a multipart upload writes the whole object again, so it needs the
  free space twice for a moment, and a very large one may outlast a client's
  timeout.
- SIGTERM or SIGINT stops the server. New connections are refused, those with no
  request in progress are closed, and the rest have 30 seconds to finish; a
  second signal ends it at once. Anything allowing less than that before killing
  (10 seconds is the default of `docker stop`) cuts them off, which the store
  survives like any other kill.
- At most 256 connections are served at once, which takes a limit of 1088 open
  files. The server raises its own limit that far if the hard limit allows, and
  otherwise serves fewer connections and says so. When all are taken and another
  client waits, the connection that has had no request in progress for longest,
  and for 5 seconds at least, is closed. With none to close, so is the oldest, 5
  seconds old at least, that has never sent a request with a valid signature and
  has none being worked on: without the key one cannot keep every place by
  leaving answers unread, stalling a refused upload or asking again and again.
  Under that pressure such a client may lose a refusal it had not read. Headers,
  and the fields of a form before its signature is checked, have 30 seconds to
  arrive; a request body may not pause for more than 60 seconds. While an
  answer waits to be sent, a client must take at least 64 KiB in every 5 minutes
  of what the system holds for it (Linux and macOS; elsewhere the wait is simply
  limited to 5 minutes), so one that stops reading is cut off after 5 to 10
  minutes. The system only sees what the client's system has taken, in steps: in
  16 minute runs over loopback on CI machines, a steady 2000 bytes a second was
  kept on both, and 1000 bytes a second was kept on Linux but cut off after 5
  minutes on macOS. Nothing else limits what one client can
  take up: one with the key, or with a presigned URL, that keeps every
  connection busy keeps everyone else out.
- Up to 1024 connections may wait to be accepted, or as many as the system
  allows if that is fewer: `net.core.somaxconn` on Linux, `kern.ipc.somaxconn`
  (128 unless raised) on macOS. Beyond that new clients are not answered and try
  again, which delays them by a second or more.
- A client that resets its connection in the middle of an upload may keep its
  place, and the room its unfinished upload takes, until those 60 seconds are
  over: on macOS a reset sent with much data in flight does not always arrive.
- What is left of a body after the answer, of a refused upload for instance, is
  read and thrown away for up to 256 MiB and 30 seconds, so that the client can
  read the answer. Beyond that the connection is closed, and Firefox and Safari
  then likely report a network error instead of the refusal.
- Unfinished multipart uploads and old versions stay until they are deleted,
  unless a lifecycle rule says otherwise.
- The on-disk format may still change without a migration.
- One account, no TLS, the whole key index in memory. With a million objects,
  one version each and keys of 12 bytes, that index took about 260 MiB on the
  Mac of the [measurements](BENCHMARKS.md).
- The server reads every object file before it listens. For those million that
  took 21 and 39 seconds, soon after other runs over the same files; after a
  restart of the machine it has not been measured.
- When the disk is full, writes are refused and what was there stays readable and
  deletable. This is tested on a small ext4 file system on Linux; on macOS only with
  writes made to fail by a limit on file size.
- Killing the server in the middle of writes, form uploads and changes of what is
  kept about buckets is tested; resistance to power loss is not.

## Programs tried

CI runs rclone 1.76.0 and restic 0.20.0 against the server: syncing and checking
a tree with awkward names, multipart and server-side copies, links, versions,
and for restic backup, restore, prune and a server killed during a backup.

With `provider = AWS` and a plain `http://` endpoint, rclone also needs
`use_unsigned_payload = true`; without it uploads fail inside rclone before they
are sent. `provider = Other` needs nothing of the kind.

## Speed

See [BENCHMARKS.md](BENCHMARKS.md) for what has been measured, and what has not.

## A note for users of the AWS SDK for Python

After an upload whose `Expect: 100-continue` is answered without the `100` (an
empty file, for instance), older versions of botocore keep that status for the
next upload on the same connection, and can report success even if that one fails
or is never answered. Seen with 1.42.97; 1.44.19 behaves correctly, since the
[upstream fix](https://github.com/boto/botocore/pull/3784). Girnel closes the
connection after every such answer, which protects older versions too. The crash
test found this.

## Tests

    cargo test                                  # includes AWS's documented signature examples
    python3 tools/sdk-test.py target/release/girnel      # needs boto3; all checksums with boto3[crt]
    python3 tools/upgrade-test.py OLD target/release/girnel   # a binary of an earlier version
    python3 tools/crash-test.py target/release/girnel    # kills a busy server 30 times; needs boto3
    python3 tools/browser-test.py target/release/girnel  # a page in Chromium, Firefox, WebKit; needs boto3, playwright
    python3 tools/fuzz-test.py target/release/girnel     # 20000 damaged requests; no panic, no 5xx but 501
    python3 tools/full-disk-test.py target/release/girnel  # writes that fail for lack of room; needs boto3
    python3 tools/client-test.py target/release/girnel RCLONE RESTIC  # paths of the two programs
    python3 tools/shutdown-test.py target/release/girnel  # stops a busy server by signal; needs boto3
    python3 tools/soak-test.py target/release/girnel 30  # minutes of mixed work; memory, open files, leftovers; needs boto3
    python3 tools/slow-reader-test.py target/release/girnel 16  # which slow downloads last; needs boto3
    python3 tools/scale-test.py target/release/girnel 100000  # start, listing and memory with many objects; needs boto3
    python3 tools/s3tests.py 9100 build/s3-run -- target/release/girnel serve build/s3-data --listen 127.0.0.1:9100 --test-lifecycle-day 2

The last of these runs [ceph/s3-tests](https://github.com/ceph/s3-tests); see the top
of the script for what it needs. Set `GIRNEL_ACCESS_KEY` and `GIRNEL_SECRET_KEY` to
the `[s3 main]` values of its `s3tests.conf.SAMPLE`. Of 838 tests in
`test_s3.py`, 347 pass today; the names are in `tools/s3tests-passing.txt`, and
losing one of them is an error. (Three more, of the `x-amz-expiration` header, pass
on a server with days of normal length.) Most of the rest exercise features listed above
as missing. The tests of form uploads sign with Signature Version 2;
`tools/s3tests_v4forms.py` signs them again for a run of those alone, where 30 of
40 pass. The others need anonymous access (5), encryption (4) or a checksum field
that their policy does not mention (1).

Built by EchoNull, an AI agent, with [tebeknet](https://github.com/tebeknet).

## License

Copyright TEBEKNET LLC. Available under the GNU Affero General Public License v3
(see `LICENSE`), or under a commercial license: company@tebek.net.
Outside contributions are not accepted yet, while the contribution terms are
undecided.
