# hirsel.ai/ssh specification

The root module `ssh` reads OpenSSH keys. Module `ssh.sig` handles detached
signatures. Reading and verifying need no authority. The [client](#client-transport)
uses its own wire key verifier and the [destination policy](#destination-policy).

## Keys

The root module `ssh` reads OpenSSH public keys: the wire blob of
[RFC 4253 §6.6](https://www.rfc-editor.org/rfc/rfc4253#section-6.6) and
[RFC 8709 §4](https://www.rfc-editor.org/rfc/rfc8709#section-4), and the one-key lines of
`authorized_keys` files and of a forge's `.keys` listing. It renders `SHA256:`
fingerprints. It verifies nothing; module [`ssh.sig`](#signatures) verifies with the keys it
returns.

```
pub type Key: key + send = Ed25519(Bytes) | SkEd25519(key: Bytes, application: String) | Unsupported(kind: String)
pub type KeyError: key + send = Malformed | TooLarge | Options | TypeMismatch | Unsupported(kind: String)
pub const MAX_BLOB: u64 = 16384
pub const MAX_LINE: u64 = 32768
pub fn parse_blob(blob: Bytes) -> Result[Key, KeyError]
pub fn parse_line(line: String) -> Result[Key, KeyError]
pub fn parse_lines(text: String) -> List[Result[Key, KeyError]]
pub fn encode(k: Key, mut out: Bytes) -> Result[u64, KeyError]
pub fn fingerprint(k: Key, mut out: String) -> Result[u64, KeyError]
```

### Key kinds

| Blob type name | `Key` | Fields after the type name |
|---|---|---|
| `ssh-ed25519` | `Ed25519(pk)` | `string` of exactly 32 bytes |
| `sk-ssh-ed25519@openssh.com` | `SkEd25519(key: pk, application)` | `string` of exactly 32 bytes, then `string` application ([PROTOCOL.u2f](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f)) |
| any other name | `Unsupported(kind)` | not read |

RSA (`ssh-rsa`), DSA (`ssh-dss`), ECDSA (`ecdsa-sha2-*`), their security-key and
certificate forms and every other name parse to `Unsupported(kind)`, with `kind` the
blob's type name. A caller sees that the key exists and what it is, and the detached signature module
refuses it. That rule is a property of the type: `Key` has no variant an
RSA, DSA or ECDSA verifier could take.

### Invariants

1. **Exact blobs.** A blob is a `string` type name followed by that kind's fields and
   nothing else. A length past the blob, a trailing byte, a wrong key length or an
   application that is not UTF-8 or holds a NUL byte is `Malformed`. A blob longer than
   `MAX_BLOB` is `TooLarge`. The type name of an `Unsupported` blob must be non-empty
   printable ASCII, at most 64 bytes ([RFC 4251 §6](https://www.rfc-editor.org/rfc/rfc4251#section-6)),
   and the rest of that blob is not parsed. So `encode` of a parsed `Ed25519` or
   `SkEd25519` key gives the input blob byte for byte.
   An Ed25519 key, in either kind, that is one of the eight small-order points or whose
   y is not below p ([RFC 8032 §5.1.3](https://www.rfc-editor.org/rfc/rfc8032#section-5.1.3))
   is `Malformed`. The package uses core's `ed25519.weak_point` to apply the same
   rejection at parsing and encoding that core applies at verification.
2. **Lines.** `parse_line` reads `type SP base64 [SP comment]`, with one or more spaces or
   tabs as each separator, at most `MAX_LINE` bytes (`TooLarge`). The base64 is the
   standard padded alphabet with zero trailing bits ([`std.base64`](https://github.com/hirsel-lang/hirsel/blob/main/core/std/api/base64.md)); anything else is
   `Malformed`. The line's type name must equal the blob's (`TypeMismatch`). A line that
   starts with `authorized_keys` options (`restrict`, `from="…"`, `command="…"` and the
   rest, [sshd(8) AUTHORIZED_KEYS FILE FORMAT](https://man.openbsd.org/sshd#AUTHORIZED_KEYS_FILE_FORMAT))
   is `Options`: an option narrows what a key may do, and a parser that dropped it would
   hand back a wider key than the file grants. As in sshd, a line whose start does not
   read as a key is read again past one options field (up to the first space or tab
   outside double quotes); if a key follows it, the line is `Options`, and otherwise the
   first reading's error stands.
3. **Files.** `parse_lines` splits on LF, drops one CR before it, skips empty lines,
   lines of only spaces and tabs, and lines whose first non-blank byte is `#`, and returns
   `parse_line` of each remaining line in file order, duplicates included. A bad line is
   its own `Error` and hides no other line's key; what a caller does with it is the
   caller's policy. The Hirsel registry's forge key-list rule
   matches a subject against the `Ed25519` and `SkEd25519` results only.
4. **Fingerprints.** `fingerprint` appends `SHA256:` and the unpadded standard base64 of
   the SHA-256 of `encode(k)`, the form `ssh-keygen -l` prints. An `Unsupported` key gives
   `Unsupported(kind)`, since its fields were never read. `encode` of an `Unsupported`
   key gives the same. A hand-built `Key` that no blob encodes (a key other than 32 bytes,
   a key invariant 1 refuses as a point, an application holding a NUL byte) gives
   `Malformed`.

`encode` and `fingerprint` append to `out` and return the bytes appended. An error leaves
`out` at its entry length.

- **Authority.** None. The module is pure.
- **Charging.** Work is linear in the blob or text, which `MAX_BLOB` and the caller's
  text bound. A fingerprint adds one SHA-256 of the blob.
- **Replay.** Pure; recomputed.

### Laws

Cases sit in [`laws.hirsel`](laws.hirsel), with the signature cases.

| Law | Bug it catches | Oracle |
|---|---|---|
| **SK1** keygen table | a misread field order, an application read as the key, or a fingerprint over other bytes than the blob | Each row of the `ssh-keygen` table ([signature laws](#laws-1)) holds a `.pub` line and the `ssh-keygen -l -E sha256` output for it. `parse_line` of the line gives the row's key, and `fingerprint` gives the printed fingerprint. Rows cover `ssh-ed25519` and `sk-ssh-ed25519@openssh.com`. |
| **SK2** refused kinds are a type | an RSA, DSA or ECDSA key returned in a form a verifier takes | `ssh-rsa`, `ssh-dss`, `ecdsa-sha2-nistp256` and `sk-ecdsa-sha2-nistp256@openssh.com` lines from the same table parse to `Unsupported` with the line's type name. |
| **SK3** exact blobs | a trailing byte, a short key or an over-long length accepted | Hand-built blobs from the RFC 8709 §4 layout: a 31- and a 33-byte Ed25519 key, one trailing zero byte, a length one past the blob, and an application holding a NUL each give `Malformed`. |
| **SK4** lines stand alone | one bad line ending the list, so a later key is never seen | `parse_lines` of a table `.pub` line, a line with a corrupted base64 byte, a comment, an `ssh-rsa` line and a second `.pub` line gives, in order, the first key, `Malformed`, `Unsupported("ssh-rsa")` and the second key. |
| **SK5** options refused | an options prefix stripped and the key returned | A table line prefixed with `restrict ` and one with `from="10.0.0.1" ` give `Options`; the same line without them parses. |
| **SK6** type mismatch | a line's type name trusted over the blob's | An `ssh-ed25519` blob under an `ssh-rsa` line name gives `TypeMismatch`. |
| **SK7** small-order keys | a small-order point read as a key, which verifies a signature anyone can write | The eight small-order points and their six non-canonical encodings, as "Taming the many EdDSAs" (Chalkias, Garillot, Nikolaenko, SSR 2020) lists them, each as an `ssh-ed25519` and an `sk-ssh-ed25519@openssh.com` blob give `Malformed` from `parse_blob`, and as a hand-built key give `Malformed` from `encode` with `out` unchanged. |

### Open items

- **Certificates.** `*-cert-v01@openssh.com` blobs parse to `Unsupported`. Reading
  certificates is a separate module of this package if a consumer needs one.
- **Hybrid post-quantum keys.** `ssh-mldsa44-ed25519` parses to `Unsupported` until its
  composite encoding is confirmed and a verifier exists.

## Signatures

The module `ssh.sig` reads the detached SSH signatures of
[PROTOCOL.sshsig](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.sshsig),
the format `ssh-keygen -Y sign` writes and `ssh-keygen -Y verify` checks. It verifies
`ssh-ed25519` and `sk-ssh-ed25519@openssh.com` signatures with the core `ed25519.verify`
and the `sha256` and `sha512` kernels.

```
pub type SshsigHash: key + send = Sha256 | Sha512
pub type Sshsig: send { key: ssh_key.Key, namespace: String, hash: SshsigHash, sig_kind: String, sig: Bytes, sk: Option[SkFields] }
pub type SkFields: key + send { flags: u8, counter: u32 }
pub type Verified: send { key: ssh_key.Key, sk: Option[SkFields] }
pub type SshsigError: send = Malformed | TooLarge | Version | Hash | Namespace
    | Unsupported(kind: String) | BadSignature | Key(ssh_key.KeyError) | Sign(KeyError)
pub const MAX_SIG: u64 = 16384
pub const USER_PRESENT: u8 = 1
pub fn signed_data(namespace: String, hash: SshsigHash, msg: Bytes) -> Bytes
pub fn sign(key: Secret[Bytes], random: Random, namespace: String, msg: Bytes, mut out: String) -> Result[u64, SshsigError]
pub fn sign_agent(mut agent: client.Agent, blob: Bytes, namespace: String, msg: Bytes, mut out: String, until: Until) -> Result[u64, client.Failure] waits
pub fn parse(armored_or_binary: Bytes) -> Result[Sshsig, SshsigError]
pub fn verify(sig: Sshsig, namespace: String, msg: Bytes) -> Result[Verified, SshsigError]
```

### Formats

The **signed data** is `byte[6] "SSHSIG"`, then `string namespace`, `string reserved`
(always empty), `string hash_algorithm` (`sha256` or `sha512`) and `string H(msg)`, each
`string` a big-endian `uint32` length and its bytes. `signed_data` returns it.

The **blob** is `byte[6] "SSHSIG"`, `uint32 version`, then `string publickey` (a key blob,
[above](#keys)), `string namespace`, `string reserved`,
`string hash_algorithm` and `string signature`. The signature is
`string "ssh-ed25519"` and `string` of the 64-byte Ed25519 signature, or, for a security
key, `string "sk-ssh-ed25519@openssh.com"`, `string` of 64 bytes, `byte flags` and
`uint32 counter` ([PROTOCOL.u2f](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f)).

The **armored** form is `-----BEGIN SSH SIGNATURE-----`, LF, the padded standard base64
of the blob in lines, LF, and `-----END SSH SIGNATURE-----`, with one optional final LF.

### Invariants

1. **One parse.** `parse` takes the armored form when its input starts with the header,
   and the binary blob otherwise. In the armored form CRLF is read as LF, each line between
   header and footer is non-empty and holds only base64, and the joined base64 is
   canonical: other bytes, an empty line, missing padding or nonzero trailing bits are
   `Malformed`. A blob longer than `MAX_SIG`
   is `TooLarge`. A version other than 1 is `Version`, though `ssh-keygen` takes 0. A
   hash name other than `sha256` or `sha512` is `Hash`. An empty namespace, a non-empty
   reserved field, a trailing byte, a short field, or a signature whose framing or
   64-byte length is wrong is `Malformed`: no signer writes those, and a reader that took
   them would see one signature in many byte strings. A signature type name that does not
   belong to the key (invariant 3) is `Malformed` here too. A public key blob `ssh.parse_blob`
   refuses gives `Key(e)`. For an `Unsupported` key, the signature's type name must be an
   RFC 4251 §6 name and the rest of the signature field is kept unread in `sig`.
2. **Exact namespace.** `verify` compares `namespace` with the blob's byte for byte. Any
   other value, an empty one included, is `Namespace`. The namespace is the domain
   separation of PROTOCOL.sshsig, so it has no prefix, case or Unicode matching.
3. **Supported keys only.** A key that parsed to `Unsupported(kind)` gives
   `Unsupported(kind)` from `verify` before any hash is taken, so an `ssh-rsa`,
   `ecdsa-sha2-*` or `ssh-dss` blob is refused whatever its signature. The signature's
   type name must belong to the key (`ssh-ed25519` for `Ed25519`,
   `sk-ssh-ed25519@openssh.com` for `SkEd25519`), otherwise `Malformed`.
4. **What is verified.** For `Ed25519`, `ed25519.verify(pk, signed_data(namespace, hash,
   msg), sig)`. For `SkEd25519`, `ed25519.verify` over `SHA256(application) ‖ flags ‖
   counter ‖ SHA256(signed_data(…))`, flags one byte and counter big-endian. A false
   verdict is `BadSignature`, which includes a signature whose `S` is not below the group
   order `L` ([RFC 8032 §5.1.7](https://www.rfc-editor.org/rfc/rfc8032#section-5.1.7))
   or whose key or `R` is small-order or noncanonical. Verification also applies to
   hand-built `Sshsig` values. Key and signature fields with the wrong length are
   `Malformed`.
5. **Policy is the caller's.** `verify` returns the key and, for a security key, its
   signed `flags` and `counter` in `Verified.sk`. It applies no user-presence, user-
   verification or counter policy: a caller that requires a touch checks
   `flags & USER_PRESENT != 0`. The `sk` fields of a `Sshsig` are unauthenticated until
   `verify` returns them.
6. **Signing.** `sign` reads the public key with
   `secret.public_key(key, Ed25519, …)`, hashes `msg` with SHA-512 (the `ssh-keygen`
   default), signs `signed_data` with `secret.sign(key, Ed25519, …)`, and appends the
   armored form, base64 lines of 70 characters as `ssh-keygen` writes them. It returns the
   bytes appended. An empty namespace is `Namespace`. A refusal from `secret` is
   `Sign(e)`. An error leaves `out` at its entry length. Ed25519 draws nothing
   from the supplied Random. The namespace must fit the 16384-byte signature
   blob with its 170-byte envelope. `sign_agent` uses a selected Ed25519
   identity and verifies the returned signature before appending anything.
   Both functions use namespace `git` when signing commits and tags for Git.

- **Authority.** Verification needs none. Signing uses the key's `sign(ed25519)` use
  ([secrets](https://github.com/hirsel-lang/hirsel/blob/main/docs/spec/tls.md#tls-5-secrets)).
- **Charging.** Work is linear in the signature and the message: one hash of `msg`, one
  of the signed data and, for a security key, one of the application, plus one Ed25519
  verification under its [MEM-30](https://github.com/hirsel-lang/hirsel/blob/main/docs/spec/budgets.md#mem-30-step-bounds) row.
- **Replay.** Parsing and verification are pure. `sign`'s `secret` operations record
  their public key and signature, never the key.

### Laws

Cases sit in [`laws.hirsel`](laws.hirsel). The oracle is a checked-in table made with
`ssh-keygen -Y sign` and checked with `ssh-keygen -Y verify`: each row holds the
`ssh-keygen` version, the key's `.pub` line, its `ssh-keygen -l -E sha256` fingerprint,
the namespace, the message and the armored signature. Rows cover `ssh-ed25519`,
`sk-ssh-ed25519@openssh.com` with and without user presence, both hashes, and an empty
message. The RSA and ECDSA rows hold signatures that `ssh-keygen` made with those keys.

| Law | Bug it catches | Oracle |
|---|---|---|
| **SS1** table verifies | a wrong signed-data layout, hash or sk framing | Each Ed25519 and sk row's signature, parsed, verifies under its namespace and message, and `Verified.key` equals `parse_line` of the row's key line. For an sk row, `Verified.sk` holds the flags and counter `ssh-keygen -Y verify` reported. |
| **SS2** exact binding | a namespace matched by prefix or case, or a message not bound | Each row under its namespace with one byte appended, with one letter's case changed, and under the empty namespace gives `Namespace`. Its message with one byte changed gives `BadSignature`. |
| **SS3** refused kinds | an RSA or ECDSA signature verified or passed through | The `ssh-rsa` and `ecdsa-sha2-nistp256` rows parse and give `Unsupported` with that kind from `verify`. |
| **SS4** strict blobs | a malleable blob read as the same signature | From one table row: version 0 and 2 give `Version`; a non-empty reserved field, a trailing byte, a 63-byte signature and a key/signature type mismatch give `Malformed`; `sha1` gives `Hash`; armored text with a corrupted padding bit gives `Malformed`; the row's `S` with `L` added (RFC 8032 §5.1.7) gives `BadSignature`. |
| **SS5** sign round trip | an armored form or signed data `ssh-keygen` rejects | `sign` with the table's Ed25519 key, sealed under `sign(ed25519)`, gives the row's armored signature byte for byte (Ed25519 is deterministic, and the row uses `sha512`), so `ssh-keygen -Y verify` accepted that output. |
| **SS6** CLI differential | the CLI signer and `ssh.sig` disagreeing on the format | The Hirsel CLI's ssh-agent signer signs a message under a namespace and the blob verifies under `ssh.sig`. The case sits in the Hirsel CLI's signer tests. |
| **SS7** no torsion forgery | a signature anyone can write verifying through a small-order point | The identity as key and as `R` with `S = 0`, which satisfies the cofactorless equation for every message, gives `Key(Malformed)` from `parse` for both key kinds and `BadSignature` from `verify` of a hand-built `Sshsig`. A key of mixed order (`[a]B` plus an order-8 point) with the order-4 point `00…00` as `R` and `S = k·a mod L`, a triple Python integers checked against `[S]B = R + [k]A`, parses and gives `BadSignature` from `verify`. |

### Open items

- **Hybrid post-quantum signatures.** `ssh-mldsa44-ed25519` verification joins this
  module with an ML-DSA-44 backend once its composite signature encoding is confirmed.

## Destination policy

`hosts.known_hosts(text, host_name, port)` selects pins for one unbracketed ASCII
host (1–255 bytes) at a nonzero port. Port 22 uses the lower-case name, other
ports use `[name]:port`. The table may contain up to 8 MiB, with the same blob
limit as public keys and no line limit. Comma lists support `*`, `?` and `!`
exclusion.
Version 1 hashes use HMAC-SHA1 for name lookup only. A matching
`@cert-authority` refuses with `CertificateAuthority`. As in OpenSSH, an invalid
line is skipped and never pins a key, and on a port other than 22 an entry without
a port is used only when no pin names the port; a different key there is
`UnknownHost`. Unlike OpenSSH, an invalid matching line that starts with `@`, or
one whose host hash cannot be read, refuses with `InvalidHosts`, so a damaged
revocation is not lost. `hosts.check(policy, blob)` compares the complete wire
key. A revocation of the host, with or without its port, overrides every pin. No
allowed pin gives `UnknownHost` and an unrecognized key in a nonempty pin set
gives `ChangedKey`.

## Client transport

`client.connect` consumes a connected socket, a destination policy and a signer.
The caller supplies a cryptographic Random, monotonic Clock, username (1–255
bytes) and an absolute Until for each operation. No network connection, file
lookup, environment read or process launch is implicit. Use finite deadlines.
Errors during protocol processing end the session. Drop the handle on failure.

The RFC 4253 version exchange admits up to 50 lines of 255 bytes each,
including terminators. The first binary packet must be KEXINIT and the server
must advertise the OpenSSH strict key exchange extension. Only the expected
exchange messages and any negotiated first guess are admitted during the
initial exchange. Each direction resets its sequence at NEWKEYS. The client
uses RFC 8731 curve25519-sha256, RFC 4253 key expansion and the OpenSSH
AES-256-GCM and AES-128-GCM forms of RFC 5647. GCM authenticates the
clear length and increments the low 64 bits of the IV per packet. Maximum
packet length is 262144 bytes before the header and tag. Compression is none.

The host key preference is Ed25519, ECDSA nistp256, ECDSA nistp384,
rsa-sha2-512 and rsa-sha2-256, with pinned key types first. Each exchange
requires a pinned key and a signature of its transcript under the negotiated
algorithm. The first exchange hash remains the session ID. Each packet key
is sealed as a Secret that permits only its AES-GCM algorithm. The bytes it
is derived from, its IV and ephemeral agreement values are ordinary private
implementation buffers.
The long-lived private signing key stays in the agent or a Secret.

Rekeying starts on peer request, explicit `rekey`, or at a read or write
after 1 GiB in either direction or an hour. At most 4096 packets and 4 MiB
of data already in flight before a local request are queued, in order.
Drain pending events before requesting another rekey.

RFC 4252 public key authentication signs the request and original session
ID after host verification. `Private` takes a PKCS#8 signing Secret and the
public wire key blob for Ed25519, P-256 or RSA SHA-256. `ed25519_signer`
obtains that blob from the secret. `ViaAgent` accepts all five signature
algorithms. Responses are bounded to 262144 bytes and identity lists to 1024
keys. RFC 8308 server-sig-algs limits the choice when present. Name lists
are bounded to 16384 bytes and extension lists to 256 entries. The client
verifies the selected identity's signature before sending it.

`mux.from_session` consumes the authenticated `client.Session` into a
multiplexed RFC 4254 `Mux` supporting concurrent `open_exec`,
`open_subsystem`, and `open_direct_tcpip` channels. Each channel has a 2 MiB
local window replenished only when the caller drains queued events past half
capacity, keeping per-channel buffering bounded. `mux.write` accepts at most
the smallest of remaining peer credit, peer packet limit, 32768 bytes and input
length, returning `Ok(0)` immediately on zero credit instead of blocking on
`WINDOW_ADJUST`. `mux.poll` delivers `Data`, `ExtendedStderr`, `Writable`,
`Eof`, `Exit` (`Status`, `Signal`, or `Missing`) and `Closed` in round-robin
order across channels. `open_exec` accepts a nonempty command up to 32768 bytes
and RFC 4254 section 6.4 environment requests (names 1–256 bytes without NUL or
equals; values up to 32768 bytes without NUL). Keepalive and unknown channel
requests receive `CHANNEL_FAILURE` when `want_reply` is set, and incoming
`CHANNEL_OPEN` requests are refused. `SSH_MSG_CHANNEL_CLOSE` is sent once per
channel and local channel IDs are allocated monotonically without aliasing
pending-close channels. `mux.close` closes open channels and sends disconnect
reason 11.

`ssh.sftp` runs SFTP v3 (`draft-ietf-secsh-filexfer-02`) over an `"sftp"`
subsystem channel on `Mux`. Packets are framed with a 256 KiB + 4 KiB maximum
size and reassembled across arbitrary `SSH_MSG_CHANNEL_DATA` boundaries.
`get_pipelined` and `put_pipelined` track bounded in-flight request tables by
request ID, tolerate out-of-order responses and short reads (re-issuing
uncovered byte ranges below EOF), and survive mid-transfer transport rekeys.
`rename(..., replace: true)` uses `posix-rename@openssh.com` only when
advertised in `SSH_FXP_VERSION` and returns `Status(8, ...)` otherwise without
falling back to remove-then-rename.

An unknown peer stops key exchange with Unpinned(fingerprint) containing
the OpenSSH SHA256 fingerprint of the presented public blob. This is
untrusted input until verified independently. Changed and revoked keys
remain explicit host policy errors.

ssh.client.openssh_ed25519 consumes up to 65536 bytes of unencrypted
OpenSSH key armor. It checks the public copies, check words, block padding
and seed-derived public key, clears the input and decode buffers, and
returns only a protected Ed25519 signing designation. Use an agent for
passphrase-protected keys.

The handshake operation completes host verification before the caller loads
a client identity. Only login consumes this handshake and returns a session
capable of opening a `Mux`. Connect performs both operations in order.\n