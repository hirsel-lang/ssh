# hirsel.ai/ssh

SSH clients, OpenSSH public keys and SSH signatures for Hirsel.
`hirsel.ai/ssh@1` depends only on `std@1`.
The caller supplies all streams, credentials, trust data, randomness and time.

## Multiplexed channels, SFTP v3, and local forwarding

```hirsel
let policy = ssh.hosts.known_hosts(pins, "repo.example", 22)?
let signer = ssh.client.ed25519_signer(take key)?
let session = ssh.client.connect(take socket, random, clock, take policy, "git", take signer, until)?
let mut m = ssh.mux.from_session(take session)
let ch = ssh.mux.open_exec(mut m, "git-upload-pack 'owner/repo.git'", [], until)?
```

Use a connected socket and a PKCS#8 Ed25519 `Secret[Bytes]` with
`sign(ed25519)`. For an agent, wrap its connected socket in `ssh.client.agent`,
select a public blob from `identities`, and pass `ViaAgent(take agent, take blob)`.
The command goes directly to the remote shell. Quote variable arguments.

`ssh.mux` multiplexes `open_exec`, `open_subsystem`, and `open_direct_tcpip`
channels over one `Mux` session with per-channel RFC 4254 flow control, bounded
receive queues, and close-handshake symmetry before channel-ID reuse.
`mux.write` returns the number of input bytes accepted without blocking on
`WINDOW_ADJUST`. Drain `mux.poll` when a channel's window is empty and retry
after `Writable(id)`. Use `mux.send_eof` for EOF and `mux.close_channel` /
`mux.close` to tear down channels or the session. The
[loopback consumer](interop/check.hirsel) exercises bidirectional streaming and
mid-transfer rekeying.

`ssh.sftp` implements an SFTP v3 (`draft-ietf-secsh-filexfer-02`) client over
`mux.open_subsystem(mut m, "sftp", until)` with `stat`, `lstat`, `open`,
`read_at`, `write_at`, pipelined `get_pipelined` and `put_pipelined` (handling
short reads, out-of-order replies, and mid-transfer rekeys), `readdir`,
`rename` (using `posix-rename@openssh.com` when `replace: true`), `remove`,
`mkdir`, and `close_handle`.

The [client profile](SPEC.md#client-transport) requires strict key exchange.
It has functional interoperability checks and has not had a security audit.

## Public keys and detached signatures

- The root module `ssh` reads the public key blobs of
  [RFC 4253 §6.6](https://www.rfc-editor.org/rfc/rfc4253#section-6.6) and
  [RFC 8709 §4](https://www.rfc-editor.org/rfc/rfc8709#section-4), the one-key lines of
  `authorized_keys` files and a forge's `.keys` listing, and renders `SHA256:`
  fingerprints.
- The module `ssh.sig` reads and verifies the detached signatures of OpenSSH's
  [PROTOCOL.sshsig](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.sshsig),
  the format `ssh-keygen -Y sign` writes.

In the public key and detached signature API, only `ssh-ed25519` and `sk-ssh-ed25519@openssh.com` keys are read in full. RSA, DSA,
ECDSA, certificates and every other kind parse to `Unsupported(kind)`, a variant no
verifier takes.

## Signing commits and tags

For Git's `gpg.format=ssh`, call
`ssh.sig.sign(key, random, "git", msg, mut out)` with a PKCS#8 Ed25519
signing secret or
`ssh.sig.sign_agent(mut agent, blob, "git", msg, mut out, until)`
with an agent identity. Both append an armored SSH signature to a string.

## Verifying a signature

```hirsel
let sig = ssh.sig.parse(armored)?
let verified = ssh.sig.verify(sig, "git", msg)?
for line in ssh.parse_lines(allowed) {
    if line == Ok(clone(verified.key)) {
        // ...
    }
}
```

`verify` compares the namespace byte for byte and applies no user-presence or counter
policy: a caller that requires a touch checks `flags & ssh.sig.USER_PRESENT != 0` on
`verified.sk`.

## Laws

[`laws.hirsel`](laws.hirsel) checks the package against a table that OpenSSH 9.6p1's
`ssh-keygen` made and verified, never this package: key lines and their fingerprints,
signatures by Ed25519 and security keys under both hashes, and RSA and ECDSA keys and
signatures that must stay `Unsupported`. [`conformance_laws.hirsel`](conformance_laws.hirsel)
adds cases and stock results from OpenSSH 10.2p1. [SPEC.md](SPEC.md) holds the full contract
and laws SK1 to SK7 and SS1 to SS7.

## License

MIT. See [LICENSE](LICENSE).
