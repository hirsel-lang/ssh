# OpenSSH

OpenSSH 9.6p1 PROTOCOL.u2f and PROTOCOL.sshsig. The existing two security key signatures are checked against independently changed flags, counter, application and signature. Protocol facts only.

`openssh_vectors.hirsel` holds public cases from OpenSSH portable 10.2p1, commit
`d01efaa1c9ed84fd9011201dbc3c7cb0a82bcee3`:

- `regress/unittests/hostkeys/testdata/known_hosts` with the expected results of
  `test_iterate.c` (placed in the public domain).
- `regress/unittests/sshsig/testdata`: the signatures, public keys, message and namespace.
  The private keys are not included.
- The option strings of `regress/unittests/authopt/tests.c`, in `conformance_laws.hirsel`
  (placed in the public domain).

The rest of OpenSSH is under the BSD-style terms of its `LICENCE` file. The host pattern
results and the wrapped signatures are the output of a stock OpenSSH_10.2p1 `ssh-keygen`,
signing with the throwaway key in `laws.hirsel`.

The `stock_ssh` results are those of a stock OpenSSH_10.2p1 `ssh` connecting to a throwaway
`sshd -i` with keys made for the run.

Differences from OpenSSH, on purpose, where `ssh` would accept the key: an invalid
`known_hosts` line that starts with `@` and may name the host refuses the file; a matching
`@cert-authority` line is a refusal; a `@revoked` line without a port also covers a key
pinned for another port. RSA, DSA,
ECDSA, ECDSA security-key and WebAuthn signatures parse and are `Unsupported`.

# RustCrypto ssh-key

The `sshsig_*` signatures, public keys and `authorized_keys` example of
[RustCrypto/SSH](https://github.com/RustCrypto/SSH) `ssh-key/tests/examples`, commit
`34e2b5557e5765a028669b74a6c9701edbdf4241`, used under the MIT licence in
`LICENSE-RUSTCRYPTO-SSH`. No private key is included.

# X25519

The RFC 7748 routines in curve.hirsel are from the Hirsel toolchain.

MIT License

Copyright (c) 2026 Samuel Galanakis

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
