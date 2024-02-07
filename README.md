# gossip-sneakernet-sync

Offline-first peer-to-peer notebook. Every note is a signed node in an
append-only Merkle-DAG addressed by content; peers reconcile by trading only
the nodes the other side is missing. When there is no LAN, the same graph
crosses an air gap as an encrypted `.sneakernet` file on a USB stick or as an
fountain-coded QR frame stream. Two front ends drive it: `mesh qr-encode` writes the frames as
base64url text, and the installable PWA in `web/` animates them on a canvas and scans them back
with a phone camera.

The peer listener runs next to the HTTP console. Its port is whatever `MESH_LAN_PORT` says
(or an ephemeral port, reported as `peer_port` by `GET /api/health`), and that is the port
`mesh sync --port` dials — not the console port:

```bash
MESH_LAN_PORT=8423 mesh serve --port 8422 &
curl -s localhost:8422/api/health | python -m json.tool   # shows peer_port
mesh sync --host 127.0.0.1 --port 8423
```

```bash
cd web
npm install --no-audit --no-fund
npm run dev       # http://127.0.0.1:5173, proxying /api to the service
npm run build     # production bundle plus manifest and service worker
npm test          # vitest
```

The PWA calls `POST /api/qr/encode` and `POST /api/qr/decode`, so the fountain codec stays
server-side where it is tested, and the browser only renders and captures frames. A built bundle is
also served by the API at `/app/` (`GET /api/health` reports the peer port and mDNS state), which
is the easiest path to a phone: point the camera at the laptop screen running `/app/`.

The default fountain overhead is 3.0. Over 20 random 40% drops on a 4 KiB payload, 1.45 recovers
1 run, 2.0 recovers 14, 2.5 recovers 19 and 3.0 recovers 20 — the README's 40% loss guarantee is
only true at the shipped default.

The HTTP surface is server-rendered by FastAPI. There is no separate web
build: `GET /` renders the mesh notes, peer list, heads and last sync status
as one HTML page, and the same state is available as JSON endpoints.

## Quickstart

```bash
python -m pip install -e ".[test,lan]"
make test
make run          # serves the console on http://127.0.0.1:8422
```

Open <http://127.0.0.1:8422> for the server-rendered console. The form at the
bottom appends a signed note; the page also shows known peers, the number of
DAG heads and the result of the most recent sync.

```bash
# two nodes on one machine (different homes and ports)
MESH_HOME=/tmp/mesh-a python -m mesh.cli serve --port 8422
MESH_HOME=/tmp/mesh-b python -m mesh.cli serve --port 8423

# use the CLI for DAG operations
MESH_HOME=/tmp/mesh-a python -m mesh.cli add --title "ferry schedule" --body "07:10 and 12:40"
MESH_HOME=/tmp/mesh-a python -m mesh.cli heads
MESH_HOME=/tmp/mesh-a python -m mesh.cli list

# sneakernet round trip
MESH_HOME=/tmp/mesh-a python -m mesh.cli bundle-export --out /tmp/ferry.sneakernet --passphrase "long passphrase"
MESH_HOME=/tmp/mesh-b python -m mesh.cli bundle-import /tmp/ferry.sneakernet --passphrase "long passphrase"

# LAN sync against a running peer
MESH_HOME=/tmp/mesh-b python -m mesh.cli sync --host 127.0.0.1 --port 8422
```

### HTTP surface

| Method and path | Purpose |
| --- | --- |
| `GET /` | Server-rendered console: notes, peers, heads, sync status |
| `POST /notes` | HTML form append, redirects back to the console |
| `GET /api/health` | Liveness probe used by the container healthcheck |
| `GET /api/status` | Node identity, heads, peer count and last sync |
| `GET /api/notes`, `POST /api/notes` | JSON note list and append |
| `GET /api/dag` | Nodes with refs plus the current heads |
| `GET /api/peers`, `POST /api/peers` | Peer book; `DELETE /api/peers/{name}` removes one |
| `POST /api/sync` | Schedule an immediate LAN sync `{"host", "port"}` |
| `POST /api/bundle/export`, `POST /api/bundle/import` | Bundle operations on the node |
| `WS /ws/peer` | WebSocket variant of the peer channel |

## Architecture

```mermaid
flowchart LR
  A["Laptop A<br/>FastAPI + SQLite DAG"]
  B["Phone B<br/>browser / CLI"]
  C["Air-gapped laptop C"]
  D["mDNS _mesh._tcp.local."]

  A <-->|"TCP length-prefixed JSON<br/>hello / nodes / done"| B
  A <-.->|"USB .sneakernet<br/>scrypt + AES-256-GCM"| C
  B <-.->|"animated QR frames"| C
  D -.->|"peer discovery when available"| A
  D -.->|"peer discovery when available"| B
```

The Python packages mirror the transports:

| Module | Responsibility |
| --- | --- |
| `mesh.dag.canonical` | Canonical JSON, blake2b-256 ids, node shape checks |
| `mesh.dag.merkle_store` | SQLite node store, heads, BFS diff, merge policy, sync session |
| `mesh.crypto.identity` | Ed25519 seed file, node signatures, verification |
| `mesh.transport.lan_mdns` | Optional zeroconf discovery, TCP framing and peer server |
| `mesh.transport.sneakernet_bundle` | Encrypted all-or-nothing bundles |
| `mesh.transport.qr_fountain` | LT fountain encoder/decoder and base64url frames |
| `mesh.server.app` | FastAPI JSON API, HTML console and WebSocket channel |
| `mesh.cli` | `mesh` command line: add, list, heads, merge, sync, bundle, qr |

### Merkle-DAG identity

A node is:

```json
{"v": 1, "type": "note|message|file|merge", "payload": {}, "refs": [], "author": "<ed25519 public key hex>", "ts": 1700000000000, "sig": "<128 hex chars>"}
```

The signature covers the canonical JSON of every field except `sig` and
`id`; the id is the blake2b-256 hex digest of those same bytes:

```text
body   = node minus {id, sig}
bytes  = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
id     = blake2b(bytes, digest_size=32).hexdigest()
sig    = ed25519_sign(canonical_bytes(body)).hex()
```

Consequences: ids are stable across processes, key order and whitespace never
matter, the signature never changes an address, and any change to payload,
parents, author or timestamp changes the address. A store verifies both the
address and signature on ingest and again on load. `height` is metadata held
beside the node, not part of its address: `height = 1 + max(parent heights)`
and zero for roots.

`heads` is the set of nodes with no children. Appending a node removes its
parents from the head table and adds the new node, all inside one SQLite
transaction; the table is a materialised view of the DAG frontier. Concurrent
edits leave several heads, and `merge_heads` writes a `merge` node that
references them all, so history is never rewritten.

### Sync protocol

```mermaid
sequenceDiagram
  autonumber
  participant A as Peer A
  participant B as Peer B
  A->>B: hello {heads, heights, count}
  B->>A: hello_ack {heads, heights, count}
  A->>B: nodes [topological batch, <= 200]
  A->>B: nodes [...]
  A->>B: done {nodes}
  B->>A: nodes [...]
  B->>A: done {nodes}
  Note over A,B: both apply their incoming batch atomically
  alt diffs are not empty
    A->>B: another hello / nodes round
  end
```

`SyncSession` is a pure-Python state machine with no socket code:

1. `hello()` returns local head ids and their heights.
2. `diff(have_heads, have_heights)` walks local heads breadth-first. For every
   peer head that exists locally it adds that head's complete ancestor closure
   to the "peer already has" set, then emits every reachable node outside that
   set, parents first. A peer head that has not arrived yet cannot be traversed,
   so that branch over-sends; the receiver drops duplicates. Under-sending is
   impossible because pruning happens only at ids the peer is known to hold.
3. `apply(nodes)` validates every id and Ed25519 signature first, computes
   heights in topological order, and commits the whole batch in one
   transaction. A tampered node rejects the batch and leaves the store
   unchanged.
4. `sync_sessions` alternates rounds until neither side inserts anything.

Batches never exceed 200 nodes. The LAN transport writes each batch in its own
frame; the WebSocket channel mirrors the same message shapes.

### Set-reconciliation correctness argument

Let `N_A` and `N_B` be the node sets and `H_A`, `H_B` the heads. Every node is
reachable from some head, so `N_A = closure(H_A)`. In a round A sends
`S_AB = N_A minus K_A(B)`, where `K_A(B)` is the union of peer head ids B
announced plus closures of those heads that A can resolve. Therefore `S_AB`
never omits a node A has that B lacks: a node is pruned only if it is literally
an ancestor of a head B announced, which B necessarily has. B imports only
missing ids, so `N_B` grows and never changes or loses a node.

At the fixpoint no round inserts anything. Suppose some node `x in N_A` were
absent from `N_B`. Since `x` is reachable from a head `h_A`, and every parent
of a stored node is stored, the first missing node on that path would be a head
of A that B does not hold and that is not pruned. A's diff would include it,
so the round would have inserted something, a contradiction. Symmetrically no
node of B is missing from A, hence `N_A = N_B`. The head table is a function
of the node set (nodes with no children), so equal node sets imply equal head
sets and equal digests. The loop terminates because each round either inserts
at least one node or stops, and the union of the two node sets is finite.

### Merge and conflict semantics

Concurrent heads are retained. `merge_heads()` writes a `merge` node whose
`refs` are the sorted concurrent heads; it has no payload semantics of its own
and is itself signed and content-addressed. Resolution per type is a pure
function of the node set, so every replica computes the same answer:

| Type | Rule |
| --- | --- |
| `note` | last writer wins by `(ts, id)`; the losing branch remains as a parent |
| `message` | total order by `(ts, id)`; no message is dropped |
| `file` | greatest content hash wins; older blobs remain reachable |
| `merge` | structural; joins concurrent heads and never rewrites them |

## Sneakernet bundles

```text
8   bytes  magic "MESHSNK1"
16  bytes  scrypt salt
12  bytes  AES-GCM nonce
4   bytes  big-endian manifest length
N   bytes  canonical JSON manifest
M   bytes  AES-256-GCM ciphertext of gzip(JSONL nodes)
```

The key is `scrypt(passphrase, salt, n=2**15, r=8, p=1, dklen=32)`. The
manifest carries the format version, creation time, node count, head ids,
KDF parameters, plaintext digest and ciphertext length. The manifest and the
fixed prefix are the GCM additional authenticated data, so editing
`node_count` or a head id invalidates the tag before anything is written.
Import checks length, tag, digest, gzip framing, every node signature and the
declared heads, then calls `store.import_nodes` in a single transaction:
either the whole bundle lands or the store is untouched.

### Threat model

| Adversary capability | Mitigation | Residual risk |
| --- | --- | --- |
| Reads the USB stick | AES-256-GCM ciphertext, scrypt key | Passphrase strength is the limit; no hardware key |
| Edits bundle bytes or manifest | GCM tag over manifest and payload; digest and head checks | Truncation is detected; deleting the whole file is denial of service |
| Guesses the passphrase offline | scrypt n=2^15, r=8, p=1 | Weak passphrases are still guessable; use long diceware phrases |
| Replays an old bundle | Node ids are idempotent; heads are verified | Replay cannot roll back local nodes; it can re-add signed nodes that were removed |
| Injects forged nodes | Every node checked for address and Ed25519 signature on import | Stolen private keys are indistinguishable from the owner |
| Watches the QR stream | Base64url frame stream, CRC32 for corruption only | QR is public; bundle encryption is the confidentiality layer |
| Spoofs mDNS or a LAN peer | Node signatures and ids still verify | The TCP channel is plaintext and unauthenticated; use it on trusted networks |
| Modifies the SQLite file | Stored nodes re-verified on load | Local disk compromise can delete data |

The seed file is written with mode `0600` and atomically replaced. Never share
`identity.key`: possession of the seed is possession of the author identity.

## QR fountain transport

The frame header is 26 bytes followed by the fragment:

```text
[magic 0x4D][version 1][session_id 8][droplet_index 4]
[k 2][droplet_seed 4][payload_len 2][crc32 4][fragment]
```

The payload is prefixed with its 4-byte length, padded to `k` blocks and
encoded as XOR combinations of blocks chosen by a robust-soliton degree
distribution (c=0.1, delta=0.5). The decoder absorbs each droplet with
incremental GF(2) elimination, so arrival order does not matter. Duplicate
droplets and frames from other sessions are discarded.
CRC32 covers the binary header and fragment, excluding the checksum field.
The decoder skips frames with a checksum mismatch. Regenerate QR frames made
with the earlier fragment-only checksum before transferring them.

| Block size | Droplets for 4 KiB of source blocks at 3.0x | QR payload chars | Frames at 6 fps | Frames at 12 fps | Notes |
| --- | ---: | ---: | ---: | ---: | --- |
| 128 B | 96 | 206 | 16.0 s | 8.0 s | Small QR, more frames |
| 256 B | 48 | 376 | 8.0 s | 4.0 s | Default balance |
| 512 B | 24 | 718 | 4.0 s | 2.0 s | Denser QR, needs a steady camera |
| 1024 B | 12 | 1400 | 2.0 s | 1.0 s | Large screens only |

A raw 4 KiB payload adds a four-byte length prefix before splitting into
blocks, yielding 51 droplets at the default 256 B block size. Use **Decode Now**
or **Stop camera** to submit a short capture without waiting for 20 frames.

These times are one clean sweep; a receiver that misses frames waits for the
next loop. At 40% loss the transmitter needs roughly 2.4x the source block
count in droplets, so allow two or three loops at 6 fps for a phone camera.
`MESH_QR_FPS` trades capture reliability against latency; slower is safer in
low light.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `MESH_HOME` | `~/.local/share/gossip-sneakernet` | Root for database, identity and bundles |
| `MESH_DB` | `$MESH_HOME/mesh.sqlite3` | SQLite database path |
| `MESH_IDENTITY` | `$MESH_HOME/identity.key` | Ed25519 seed file, created mode 0600 |
| `MESH_BUNDLE_DIR` | `$MESH_HOME/bundles` | Server-side bundle output directory |
| `MESH_HOST` | `127.0.0.1` | HTTP bind host |
| `MESH_PORT` | `8422` | HTTP console port (not the peer listener) |
| `MESH_LAN_HOST` / `MESH_LAN_PORT` | `0.0.0.0` with mDNS, otherwise `MESH_HOST` / `0` | TCP peer listener; port 0 means ephemeral, reported by `GET /api/health` |
| `MESH_LAN_ENABLED` | `true` | start the peer listener with the service |
| `MESH_PEER_NAME` | hostname | mDNS instance name and console title |
| `MESH_MDNS` | `1` | Advertise/browse when zeroconf is installed |
| `MESH_SERVICE_TYPE` | `_mesh._tcp.local.` | zeroconf service type |
| `MESH_PASSPHRASE` | empty | Default passphrase for CLI and bundle endpoints |
| `MESH_QR_BLOCK_SIZE` | `256` | Source block size in bytes (32..2048) |
| `MESH_QR_OVERHEAD` | `3.0` | Droplets per source block (meets the 40% loss guarantee) |
| `MESH_QR_FPS` | `6` | QR animation rate for transmitters |
| `MESH_SYNC_BATCH` | `200` | Nodes per sync batch (1..200) |
| `MESH_MAX_FRAME_BYTES` | `1048576` | Maximum LAN frame size |
| `MESH_IDLE_TIMEOUT` | `10` | Seconds before an idle peer is dropped |

`mesh.config.load_settings()` validates ranges; invalid values raise
`ValueError` instead of silently falling back.

## Security

* Node authenticity is structural: id = hash(canonical body), signature =
  Ed25519 over the same bytes. Both are rechecked on write and load.
* `Identity.save` uses `O_CREAT|0o600`, fsync and atomic replace; the file is
  never logged.
* Bundle manifests are authenticated with AES-GCM AAD; wrong passphrase and
  tampering both raise `BundleAuthError`, and malformed or truncated images
  raise `BundleFormatError`.
* Import validates the complete graph and required heads before the first
  insert; SQLite gives the transaction its all-or-nothing property.
* HTML rendering escapes every note, peer and head value; there is no raw
  template path and no external script.
* The LAN transport is plaintext and has no peer authentication. Treat it as a
  local-network convenience and rely on node signatures for content integrity.
* The QR stream is public. Use a bundle passphrase when confidentiality
  matters.

## Testing

```bash
python -m pytest -p no:cacheprovider
(cd web && npx vitest run)
```

The suites contain 35 pytest tests and 10 Vitest tests, with zero skips.

The tests cover the following.

* canonical ids and key-order independence, identity verification and
  tamper rejection, store idempotency, merge policy;
* divergent 20-node DAG sync, exact missing-node counts, atomic batch apply,
  topological batches, merge-after-sync and the HTML console;
* bundle round trip, wrong passphrase, truncation, manifest tampering,
  missing heads and atomic import failure;
* QR round trip, 40% loss plus foreign sessions and duplicates, CRC rejection,
  frame layout and incomplete decode;
* frame codec, 50-node loopback TCP sync, unknown-message error frames,
  optional zeroconf and the WebSocket peer channel.

zeroconf is optional at import time; the tests monkeypatch availability off,
so `zeroconf` does not need to be installed in CI. No test opens a real mDNS
socket.

## Repository layout

```text
mesh/
  config.py                  environment settings
  cli.py                     argparse command line
  dag/canonical.py           canonical JSON + blake2b-256 ids
  dag/merkle_store.py        SQLite store, heads, diff, sync, merge
  crypto/identity.py         Ed25519 seed file and signatures
  transport/lan_mdns.py      mDNS + TCP peer protocol
  transport/sneakernet_bundle.py
  transport/qr_fountain.py
  server/app.py              FastAPI API + server-rendered HTML
tests/                       35 pytest cases
```

## License

MIT, see [LICENSE](LICENSE).
