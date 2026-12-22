# OpenSSH loopback check

Use a disposable local account, an isolated OpenSSH server and freshly generated
test identities. The driver accepts one connection target, loopback port 22222.
Never point it at a personal agent or key file.

Build in a scratch workspace with this repository copied to `ssh` and
the contents of this directory copied to a sibling `interop`. Put
`pkg_v1.Workspace(members: ["ssh", "interop"])` in the workspace
`hirsel.hdata`. From the workspace root, with `D` the absolute path of a
private fixture directory containing a test Ed25519 PKCS#8 DER file
`key.der` and a test agent socket `agent`, run

```
hirsel lock .
hirsel build interop --entry local/interop@1/check/main \
    --grant "Net=Connect 127.0.0.1/32 22222-22222;UnixRoot test $D;UnixConnect test agent" \
    --grant Random --grant Clock --grant Args --grant Stdout \
    --grant "Secret:key=file:$D/key.der sign(ed25519)" -o "$D/run"
```

Authorize only the two disposable public keys. Load just the agent's test
key into the new agent. Restrict the server to public key authentication,
disable forwarding, PTYs and user RC files, and use
`ForceCommand cat; printf marker >&2; exit 23` with `RekeyLimit 1M`.
Set `KexAlgorithms curve25519-sha256`, one `HostKeyAlgorithms` choice
and one AES-GCM `Ciphers` choice per run. Pass one complete known_hosts
line as the third argument.

```
"$D/run" "$test_account" private "[loop.example]:22222 $(cat "$D/host.pub")"
"$D/run" "$test_account" agent "[loop.example]:22222 $(cat "$D/host.pub")"
"$D/run" "$test_account" wrong "[loop.example]:22222 $(cat "$D/different.pub")"
```

The first two runs send and compare 64 MiB, stderr, EOF and exit status
across server-initiated rekeys and client rekeys made while data is in flight. Check the server log for
repeated NEWKEYS, channel close and disconnect reason 11. The wrong-key
case must stop before any user authentication request.

For the Git check initialize a disposable empty bare repository at
`owner/repo.git` under the fixture directory. Restrict the test server
to running `git-upload-pack 'owner/repo.git'` there. Pass mode `git`
and a fourth argument containing the expected advertisement as hex,
obtained by piping `printf 0000` into the same local `git-upload-pack`
command and hex-encoding stdout without line breaks. The driver compares
the advertisement, sends a flush and checks exit status zero.

The `sign` and `sign-agent` modes need only the account and mode arguments.
They write an armored signature for `example tag` followed by LF. Verify
with `ssh-keygen -Y verify`, namespace `git`, and an allowed-signers file
containing the corresponding test public key.
