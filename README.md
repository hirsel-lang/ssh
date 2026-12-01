# hirsel.ai/ssh

OpenSSH public keys and SSH signatures for Hirsel. The package is `hirsel.ai/ssh@1`:
pure Hirsel, `authority: []`, and it depends on `std@1` only.

- The root module `ssh` reads the public key blobs of
  [RFC 4253 §6.6](https://www.rfc-editor.org/rfc/rfc4253#section-6.6) and
  [RFC 8709 §4](https://www.rfc-editor.org/rfc/rfc8709#section-4), the one-key lines of
  `authorized_keys` files and a forge's `.keys` listing, and renders `SHA256:`
  fingerprints.
- The module `ssh.sig` reads and verifies the detached signatures of OpenSSH's
  [PROTOCOL.sshsig](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.sshsig),
  the format `ssh-keygen -Y sign` writes.

Only `ssh-ed25519` and `sk-ssh-ed25519@openssh.com` keys are read in full. RSA, DSA,
ECDSA, certificates and every other kind parse to `Unsupported(kind)`, a variant no
verifier takes.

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
signatures that must stay `Unsupported`. [SPEC.md](SPEC.md) holds the full contract and
laws SK1 to SK6 and SS1 to SS4.

## License

MIT. See [LICENSE](LICENSE).
