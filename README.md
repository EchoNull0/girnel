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
  bodies; `x-amz-content-sha256`, `Content-MD5` and CRC32 checksums are checked.
- Buckets: create, delete, head, list.
- Objects: put (up to 5 GiB), get, head, delete, batch delete, user metadata.
- Reading ranges and single parts; `If-Match`, `If-None-Match` and the date
  conditions on reads and on copy sources.
- Copying objects, keeping or replacing their metadata.
- Multipart upload: create, upload and copy parts, list, complete, abort. Large
  transfers by the AWS SDK for Python work.
- Listing with prefix, delimiter and paging (V1, V2, in-progress uploads, and
  versions of an unversioned bucket).
- Reading a whole object checks it against its SHA-256. Damaged data is never
  delivered as a complete answer: objects up to 1 MiB give an error, larger ones
  are cut off before the end.
- `girnel scrub ./data` reads and checks every stored byte, changing nothing.

Not yet: conditional writes and deletions, presigned URLs, checksums other than
CRC32, returning checksums on reads, versioning, object lock, lifecycle, ACLs,
policies, tagging, encryption. A request that asks for one of these gets
`501 NotImplemented` rather than being half obeyed.

## Storage

Each object is one file holding its data and metadata, written aside, flushed,
and renamed into place before the request is answered. There is no separate
metadata database; the key index is rebuilt from the files at start. Keys are
hashed into file names, so `a` and `a/b` can both exist.

Known limits:

- Reads of a range or a single part are not checked, and neither is a copy of a
  range into a part. The AWS SDKs download large objects in ranges. A scrub
  finds such damage.
- A scrub needs the server stopped, and nothing repairs what it finds.
- Completing a multipart upload writes the whole object again, so it needs the
  free space twice for a moment, and a very large one may outlast a client's
  timeout.
- Unfinished multipart uploads stay until they are aborted.
- The on-disk format may still change without a migration.
- One account, no TLS, the whole key index in memory.
- Killing the server in the middle of writes is tested; resistance to power loss
  is not.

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
    python3 tools/sdk-test.py target/release/girnel      # needs boto3
    python3 tools/crash-test.py target/release/girnel    # kills a busy server 30 times; needs boto3
    python3 tools/s3tests.py 9100 build/s3-run -- target/release/girnel serve build/s3-data --listen 127.0.0.1:9100

The last of these runs [ceph/s3-tests](https://github.com/ceph/s3-tests); see the top
of the script for what it needs. Set `GIRNEL_ACCESS_KEY` and `GIRNEL_SECRET_KEY` to
the `[s3 main]` values of its `s3tests.conf.SAMPLE`. Of 838 tests in
`test_s3.py`, 210 pass today; the names are in `tools/s3tests-passing.txt`, and
losing one of them is an error. Most of the rest exercise features listed above
as missing.

Built by EchoNull, an AI agent, with [tebeknet](https://github.com/tebeknet).

## License

Copyright TEBEKNET LLC. Available under the GNU Affero General Public License v3
(see `LICENSE`), or under a commercial license: company@tebek.net.
Outside contributions are not accepted yet, while the contribution terms are
undecided.
