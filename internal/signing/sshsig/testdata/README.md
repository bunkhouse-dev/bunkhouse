# SSHSIG fixtures

Signatures made by the real OpenSSH, for the tests of the package above. Every file
here except this one is written by `make-fixtures.sh`.

No file here is a private key, and none ever was on this machine's disk: the keys are
made inside a container and are gone with it. They are test keys and protect nothing.

## How they were made

From the repository root, with rootless podman:

    podman run --rm -v "$PWD/internal/signing/sshsig/testdata:/out" \
        docker.io/library/debian:13 sh /out/make-fixtures.sh

Inside the container the script:

1. Installs Debian's `openssh-client`, and builds OpenSSH's software security key,
   `regress/misc/sk-dummy`, from the source of that same Debian package
   (`apt-get source openssh`). The software key stands in for a hardware key:
   `ssh-keygen` loads it through `SSH_SK_PROVIDER` and talks to it as it would to a
   token.
2. Makes new keys with `ssh-keygen -t ed25519-sk` and `-t ecdsa-sk`, one plain
   `ed25519` and one plain `ecdsa` key, which may also sign policy, and one `rsa`
   key, which may not.
3. Signs `message` with `ssh-keygen -Y sign -n bunkhouse-approval-v1`, and takes the
   armor off each signature: the first and last lines are dropped and the rest are
   joined. That is the `sshsig` value of C2.
4. Makes two more signatures from the good signature of each of the four allowed types
   by editing its bytes: one byte put in
   the reserved field, and one byte added after the last field. `ssh-keygen` writes
   neither.
5. Puts the armor back on every `.sshsig` value and asks `ssh-keygen -Y verify` about
   it. The script fails if `ssh-keygen` does not answer as listed below.
6. Copies out the public keys without their comments, the message, the signatures and
   what `ssh-keygen` said.

Each run makes new keys, so it replaces every fixture at once. The tests do not depend
on which keys they are. After a run, copy the new `openssh-verify.txt` into the block
under "What `ssh-keygen -Y verify` said"; a test fails until the two agree.

These were made with OpenSSH 10.0p2 as Debian 13 ships it (`openssh-client`
1:10.0p1-7+deb13u4).

## The files

`message` is the worked example under "Canonical bytes" in
[C2](../../../../docs/contracts/C2-signed-envelopes.md): the 370 payload bytes of an
approval ticket, with no newline after them. Its domain is `bunkhouse-approval-v1`.

A `.pub` file is a key in the form C2 gives it in a payload: the type, one space and
the base64. A `.sshsig` file is one `sshsig` value. Both end with a newline that is
not part of the value. `fingerprints.txt` has what `ssh-keygen -l` printed for each
key.

| Key | Made with |
| :-- | :-- |
| `ed25519-sk`, `ecdsa-sk` | `ssh-keygen -t <type>` |
| `ed25519-sk-other`, `ecdsa-sk-other` | the same: a second key of each type |
| `ed25519-sk-pin`, `ecdsa-sk-pin` | `-O verify-required`, so the key sets the user-verification flag as well as user presence (flags `0x05`) |
| `ed25519-sk-notouch`, `ecdsa-sk-notouch` | `-O no-touch-required`, so the key signs with the user-presence flag clear (flags `0x00`) |
| `plain-ed25519`, `plain-ecdsa` | `ssh-keygen -t ed25519`, `-t ecdsa -b 256`: plain keys, which may sign policy unless the admins record requires security keys |
| `plain-rsa` | `ssh-keygen -t rsa -b 3072`: a type that may not sign policy |

| Signature | What it is |
| :-- | :-- |
| `<key>.sshsig` | the message signed by that key in `bunkhouse-approval-v1` |
| `<key>.other-namespace.sshsig` | the message signed in `bunkhouse-admins-v1`, for the four keys of the allowed types |
| `<key>.sha256.sshsig` | signed with `-O hashalg=sha256`, for the same four |
| `<key>.reserved.sshsig` | `<key>.sshsig` with the byte `x` put in the reserved field, for the same four |
| `<key>.trailing.sshsig` | `<key>.sshsig` with a zero byte added after the last field, for the same four |
| `ed25519-sk.armored`, `ecdsa-sk.armored` | the same signatures as `ed25519-sk.sshsig` and `ecdsa-sk.sshsig`, as `ssh-keygen` wrote them |

## What `ssh-keygen -Y verify` said

This is `openssh-verify.txt`, copied here. Each entry is `ssh-keygen`'s verdict on a
signature, checked as the named identity in the named namespace, and under it what
`ssh-keygen` printed. `TestOpenSSHFixtures` holds what Bunkhouse says about the same
files.

```
OpenSSH_10.0p2 Debian-7+deb13u4, OpenSSL 3.5.10 1 Dec 2026
Debian package openssh-client 1:10.0p1-7+deb13u4

# Good signatures: ssh-keygen and Bunkhouse both accept.
accept ed25519-sk.sshsig as ed25519-sk in bunkhouse-approval-v1
    Good "bunkhouse-approval-v1" signature for ed25519-sk with ED25519-SK key SHA256:JGanfTTWvd8IwV3DSXqA2UqwU9YxMZMl6+J5tHUx0kQ
accept ed25519-sk-pin.sshsig as ed25519-sk-pin in bunkhouse-approval-v1
    Good "bunkhouse-approval-v1" signature for ed25519-sk-pin with ED25519-SK key SHA256:khUq/4ZDEfPGb30y9jn5YT5ceIHb04f23hQu+7R78Oc
accept ecdsa-sk.sshsig as ecdsa-sk in bunkhouse-approval-v1
    Good "bunkhouse-approval-v1" signature for ecdsa-sk with ECDSA-SK key SHA256:0czts/fXPYhhK+44n/w63WqgH+KpgSRJiqxCezVUlms
accept ecdsa-sk-pin.sshsig as ecdsa-sk-pin in bunkhouse-approval-v1
    Good "bunkhouse-approval-v1" signature for ecdsa-sk-pin with ECDSA-SK key SHA256:E8vMBUWbrzxBUsrFsDKaY81rH0+x9fBK2qV/DwsGruU
accept plain-ed25519.sshsig as plain-ed25519 in bunkhouse-approval-v1
    Good "bunkhouse-approval-v1" signature for plain-ed25519 with ED25519 key SHA256:7t1wP59QkKoWXvCOOYL7PHYfxhkrk/wNihQBB58VL7Y
accept plain-ecdsa.sshsig as plain-ecdsa in bunkhouse-approval-v1
    Good "bunkhouse-approval-v1" signature for plain-ecdsa with ECDSA key SHA256:0HfCPhVLZ+rNfAJHTSB5Gvcn0uU0c81CMcyT4pb3ji0

# ssh-keygen and Bunkhouse both refuse.
reject ed25519-sk-other.sshsig as ed25519-sk in bunkhouse-approval-v1
    Could not verify signature.
reject ecdsa-sk-other.sshsig as ecdsa-sk in bunkhouse-approval-v1
    Could not verify signature.
reject ed25519-sk.other-namespace.sshsig as ed25519-sk in bunkhouse-approval-v1
    Couldn't verify signature: namespace does not match
Could not verify signature.
reject ed25519-sk.trailing.sshsig as ed25519-sk in bunkhouse-approval-v1
    Signature contains trailing data
Could not verify signature.
reject ecdsa-sk.other-namespace.sshsig as ecdsa-sk in bunkhouse-approval-v1
    Couldn't verify signature: namespace does not match
Could not verify signature.
reject ecdsa-sk.trailing.sshsig as ecdsa-sk in bunkhouse-approval-v1
    Signature contains trailing data
Could not verify signature.
reject plain-ed25519.other-namespace.sshsig as plain-ed25519 in bunkhouse-approval-v1
    Couldn't verify signature: namespace does not match
Could not verify signature.
reject plain-ed25519.trailing.sshsig as plain-ed25519 in bunkhouse-approval-v1
    Signature contains trailing data
Could not verify signature.
reject plain-ecdsa.other-namespace.sshsig as plain-ecdsa in bunkhouse-approval-v1
    Couldn't verify signature: namespace does not match
Could not verify signature.
reject plain-ecdsa.trailing.sshsig as plain-ecdsa in bunkhouse-approval-v1
    Signature contains trailing data
Could not verify signature.
reject ed25519-sk.sshsig as ecdsa-sk in bunkhouse-approval-v1
    Could not verify signature.
reject ecdsa-sk.sshsig as ed25519-sk in bunkhouse-approval-v1
    Could not verify signature.
reject plain-ed25519.sshsig as ed25519-sk in bunkhouse-approval-v1
    Could not verify signature.
reject plain-ecdsa.sshsig as ecdsa-sk in bunkhouse-approval-v1
    Could not verify signature.

# ssh-keygen accepts, Bunkhouse refuses.
accept ed25519-sk-notouch.sshsig as ed25519-sk-notouch in bunkhouse-approval-v1
    Good "bunkhouse-approval-v1" signature for ed25519-sk-notouch with ED25519-SK key SHA256:WPTdtW0+EVSVTsKfl+ylAxq1J4siQUzenAgeYhIqpe8
accept ecdsa-sk-notouch.sshsig as ecdsa-sk-notouch in bunkhouse-approval-v1
    Good "bunkhouse-approval-v1" signature for ecdsa-sk-notouch with ECDSA-SK key SHA256:KKHTHwrCDP61/8hIsfMiZypbGSgjogSQ1zdArfZQqo8
accept ed25519-sk.sha256.sshsig as ed25519-sk in bunkhouse-approval-v1
    Good "bunkhouse-approval-v1" signature for ed25519-sk with ED25519-SK key SHA256:JGanfTTWvd8IwV3DSXqA2UqwU9YxMZMl6+J5tHUx0kQ
accept ed25519-sk.reserved.sshsig as ed25519-sk in bunkhouse-approval-v1
    Good "bunkhouse-approval-v1" signature for ed25519-sk with ED25519-SK key SHA256:JGanfTTWvd8IwV3DSXqA2UqwU9YxMZMl6+J5tHUx0kQ
accept ecdsa-sk.sha256.sshsig as ecdsa-sk in bunkhouse-approval-v1
    Good "bunkhouse-approval-v1" signature for ecdsa-sk with ECDSA-SK key SHA256:0czts/fXPYhhK+44n/w63WqgH+KpgSRJiqxCezVUlms
accept ecdsa-sk.reserved.sshsig as ecdsa-sk in bunkhouse-approval-v1
    Good "bunkhouse-approval-v1" signature for ecdsa-sk with ECDSA-SK key SHA256:0czts/fXPYhhK+44n/w63WqgH+KpgSRJiqxCezVUlms
accept plain-ed25519.sha256.sshsig as plain-ed25519 in bunkhouse-approval-v1
    Good "bunkhouse-approval-v1" signature for plain-ed25519 with ED25519 key SHA256:7t1wP59QkKoWXvCOOYL7PHYfxhkrk/wNihQBB58VL7Y
accept plain-ed25519.reserved.sshsig as plain-ed25519 in bunkhouse-approval-v1
    Good "bunkhouse-approval-v1" signature for plain-ed25519 with ED25519 key SHA256:7t1wP59QkKoWXvCOOYL7PHYfxhkrk/wNihQBB58VL7Y
accept plain-ecdsa.sha256.sshsig as plain-ecdsa in bunkhouse-approval-v1
    Good "bunkhouse-approval-v1" signature for plain-ecdsa with ECDSA key SHA256:0HfCPhVLZ+rNfAJHTSB5Gvcn0uU0c81CMcyT4pb3ji0
accept plain-ecdsa.reserved.sshsig as plain-ecdsa in bunkhouse-approval-v1
    Good "bunkhouse-approval-v1" signature for plain-ecdsa with ECDSA key SHA256:0HfCPhVLZ+rNfAJHTSB5Gvcn0uU0c81CMcyT4pb3ji0
accept plain-rsa.sshsig as plain-rsa in bunkhouse-approval-v1
    Good "bunkhouse-approval-v1" signature for plain-rsa with RSA key SHA256:gsrC4C7za34U1R6YFJm8GivywA4SEYHUMR5y8+8R120
```

The last group is why C2 has Bunkhouse verify signatures with its own code:
`ssh-keygen` accepts a signature made without a touch, one hashed with SHA-256, one
with a reserved field that is not empty, and one from an RSA key.

## What a software key does not show

The software key signs in the same format as a hardware key, and sets the flags it is
asked for. It does not show what a real token does: which flags it sets, how its
counter moves, and whether every laptop's `ssh-keygen` can sign with it. That needs a
test with a hardware key.
