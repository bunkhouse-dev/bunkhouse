#!/bin/sh
# Makes every fixture in this directory with the real OpenSSH. README.md says
# how to run it and what each file is.
#
# It runs as root inside a throwaway docker.io/library/debian:13 container,
# with this directory mounted at /out. It installs Debian's OpenSSH, builds
# OpenSSH's software security key (regress/misc/sk-dummy) from the source of
# that same Debian package, makes new keys, signs with `ssh-keygen -Y sign`
# and has `ssh-keygen -Y verify` judge each signature.
#
# Private keys are written under /work, inside the container, and are gone when
# the container is removed. Nothing under /out is ever a private key. Each run
# makes new keys, so it replaces every fixture at once.
set -eu

OUT=$(cd "$(dirname "$0")" && pwd)
WORK=/work
NS=bunkhouse-approval-v1     # the domain of the message, which is an approval ticket
OTHER_NS=bunkhouse-admins-v1 # another domain, for a signature that must not cross over
mkdir -p "$WORK/src" "$WORK/keys"

# quietly <command...>: run it, and show what it printed only if it fails.
quietly() {
    "$@" >"$WORK/log" 2>&1 || {
        cat "$WORK/log" >&2
        echo "make-fixtures.sh: failed: $*" >&2
        exit 1
    }
}

# --- OpenSSH and its software security key ----------------------------------

export DEBIAN_FRONTEND=noninteractive
sed -i 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/debian.sources
quietly apt-get -q update
quietly apt-get -q -y install --no-install-recommends \
    openssh-client build-essential dpkg-dev autoconf automake libssl-dev zlib1g-dev \
    ca-certificates
cd "$WORK/src"
quietly apt-get -q source openssh
cd "$WORK"/src/openssh-*/
quietly autoreconf # Debian's patches change configure.ac
quietly ./configure
# One after the other: the second links against what the first builds.
quietly make -j8 openbsd-compat/libopenbsd-compat.a
quietly make regress/misc/sk-dummy/sk-dummy.so
export SSH_SK_PROVIDER="$PWD/regress/misc/sk-dummy/sk-dummy.so"

# A key made with `-O verify-required` asks for a PIN. The software key takes
# any, and there is no terminal here, so ssh-keygen gets one from this program.
printf '#!/bin/sh\necho 123456\n' >"$WORK/askpass"
chmod +x "$WORK/askpass"
export SSH_ASKPASS="$WORK/askpass" SSH_ASKPASS_REQUIRE=force

# --- The message --------------------------------------------------------------

# The worked example under "Canonical bytes" in C2: the 370 payload bytes of an
# approval ticket, with no newline after them. C2 gives their SHA-256.
cd "$WORK/keys"
printf '%s' '{"account":"sarah-admin","admins_head":"sha256:5d0c0f3e8a41152c8789140a1960f46a8d13bbc8b2c66881b19cea9b17687fd8","approval_id":"apr-01jf3k9t7q2m8x4v6b0n5c1d2e","domain":"bunkhouse-approval-v1","epoch":1,"expires_at":1797514200,"issued_at":1797499800,"min_policy_serial":18,"org_id":"org-7f3k2m9xq4","reason":"debug OOM on inf-1","target":{"tag":"inference"},"uid":25042}' >message
echo 'fc38b8cfc7ec47761728f83128ffbe0be8f03531b390237547f35744ccc0e1f1  message' >message.sha256
quietly sha256sum -c message.sha256

# --- Keys ---------------------------------------------------------------------

for t in ed25519-sk ecdsa-sk; do
    quietly ssh-keygen -q -t "$t" -N '' -C fixture -f "$t"
    quietly ssh-keygen -q -t "$t" -N '' -C fixture -f "$t-other"
    quietly ssh-keygen -q -t "$t" -N '' -C fixture -O verify-required -f "$t-pin"
    quietly ssh-keygen -q -t "$t" -N '' -C fixture -O no-touch-required -f "$t-notouch"
done
# The two plain types, which may sign policy unless the admins record requires
# security keys.
quietly ssh-keygen -q -t ed25519 -N '' -C fixture -f plain-ed25519
quietly ssh-keygen -q -t ecdsa -b 256 -N '' -C fixture -f plain-ecdsa
# A type that may not sign policy.
quietly ssh-keygen -q -t rsa -b 3072 -N '' -C fixture -f plain-rsa

# --- Signatures ---------------------------------------------------------------

# armor <name>: the armored signature that <name>.sshsig came from, on standard
# output. ssh-keygen breaks the base64 into lines of 70 characters.
armor() {
    echo '-----BEGIN SSH SIGNATURE-----'
    fold -w 70 "$1.sshsig"
    echo '-----END SSH SIGNATURE-----'
}

# sign <name> <key> <namespace> [ssh-keygen option...]
# Signs the message and writes <name>.armored as ssh-keygen made it, and
# <name>.sshsig in the form C2 gives: the lines between the armor lines, joined.
sign() {
    name=$1 key=$2 ns=$3
    shift 3
    quietly ssh-keygen -q -Y sign -f "$key" -n "$ns" "$@" message
    mv message.sig "$name.armored"
    sed '1d;$d' "$name.armored" | tr -d '\n' >"$name.sshsig"
    echo >>"$name.sshsig"
    # The armor lines were the first and the last, and nothing else was lost.
    armor "$name" | quietly cmp - "$name.armored"
}

for t in ed25519-sk ecdsa-sk; do
    sign "$t-pin" "$t-pin" "$NS"
    sign "$t-other" "$t-other" "$NS"
    sign "$t-notouch" "$t-notouch" "$NS"
done
for t in ed25519-sk ecdsa-sk plain-ed25519 plain-ecdsa; do
    sign "$t" "$t" "$NS"
    sign "$t.other-namespace" "$t" "$OTHER_NS"
    sign "$t.sha256" "$t" "$NS" -O hashalg=sha256
done
sign plain-rsa plain-rsa "$NS"

# Two things ssh-keygen never writes, made by editing a good signature.

# u32 <file> <offset>: the big-endian 32-bit number at that offset.
u32() {
    od -An -tu1 -j "$2" -N 4 "$1" | awk '{ print (($1 * 256 + $2) * 256 + $3) * 256 + $4 }'
}

for t in ed25519-sk ecdsa-sk plain-ed25519 plain-ecdsa; do
    base64 -d "$t.sshsig" >blob

    # One byte in the reserved field, which is empty in every signature that
    # ssh-keygen makes. The field follows "SSHSIG", the version, the public
    # key and the namespace.
    at=10
    at=$((at + 4 + $(u32 blob $at)))
    at=$((at + 4 + $(u32 blob $at)))
    quietly test "$(u32 blob $at)" = 0
    {
        head -c "$at" blob
        printf '\000\000\000\001x'
        tail -c "+$((at + 5))" blob
    } | base64 -w 0 >"$t.reserved.sshsig"
    echo >>"$t.reserved.sshsig"

    # One byte after the last field.
    {
        cat blob
        printf '\000'
    } | base64 -w 0 >"$t.trailing.sshsig"
    echo >>"$t.trailing.sshsig"
done

# --- What ssh-keygen -Y verify says --------------------------------------------

# Each key is its own identity in the allowed-signers file.
for pub in *.pub; do
    printf '%s %s\n' "${pub%.pub}" "$(cut -d' ' -f1,2 "$pub")"
done >allowed_signers

# verify <want: accept|reject> <signature name> <identity> <namespace>
# ssh-keygen judges the armored file rebuilt from the .sshsig value, so what it
# accepts is what is committed here.
failed=0
verify() {
    want=$1 name=$2 identity=$3 ns=$4
    armor "$name" >rebuilt.armored
    if said=$(ssh-keygen -Y verify -f allowed_signers -I "$identity" -n "$ns" -s rebuilt.armored <message 2>&1); then
        got=accept
    else
        got=reject
    fi
    [ "$got" = "$want" ] || failed=1
    said=$(printf '%s' "$said" | tr -d '\r') # ssh-keygen ends its error lines with CR LF
    printf '%s %s.sshsig as %s in %s\n    %s\n' "$got" "$name" "$identity" "$ns" "$said"
}

{
    ssh -V 2>&1
    dpkg-query -W -f 'Debian package openssh-client ${Version}\n' openssh-client
    echo
    echo '# Good signatures: ssh-keygen and Bunkhouse both accept.'
    for t in ed25519-sk ecdsa-sk; do
        verify accept "$t" "$t" "$NS"
        verify accept "$t-pin" "$t-pin" "$NS"
    done
    verify accept plain-ed25519 plain-ed25519 "$NS"
    verify accept plain-ecdsa plain-ecdsa "$NS"
    echo
    echo '# ssh-keygen and Bunkhouse both refuse.'
    for t in ed25519-sk ecdsa-sk; do
        verify reject "$t-other" "$t" "$NS"
    done
    for t in ed25519-sk ecdsa-sk plain-ed25519 plain-ecdsa; do
        verify reject "$t.other-namespace" "$t" "$NS"
        verify reject "$t.trailing" "$t" "$NS"
    done
    verify reject ed25519-sk ecdsa-sk "$NS"
    verify reject ecdsa-sk ed25519-sk "$NS"
    verify reject plain-ed25519 ed25519-sk "$NS"
    verify reject plain-ecdsa ecdsa-sk "$NS"
    echo
    echo '# ssh-keygen accepts, Bunkhouse refuses.'
    for t in ed25519-sk ecdsa-sk; do
        verify accept "$t-notouch" "$t-notouch" "$NS"
    done
    for t in ed25519-sk ecdsa-sk plain-ed25519 plain-ecdsa; do
        verify accept "$t.sha256" "$t" "$NS"
        verify accept "$t.reserved" "$t" "$NS"
    done
    verify accept plain-rsa plain-rsa "$NS"
} >openssh-verify.txt
[ "$failed" = 0 ] || {
    cat openssh-verify.txt
    echo 'ssh-keygen did not do what this script expects' >&2
    exit 1
}

# --- Copy out everything except private keys -----------------------------------

rm -f "$OUT"/*.pub "$OUT"/*.sshsig "$OUT"/*.armored "$OUT"/message \
    "$OUT"/fingerprints.txt "$OUT"/openssh-verify.txt
for pub in *.pub; do
    # The form C2 gives a key in a payload: type, one space, base64. No comment.
    cut -d' ' -f1,2 "$pub" >"$OUT/$pub"
    printf '%s %s\n' "${pub%.pub}" "$(ssh-keygen -l -E sha256 -f "$pub" | cut -d' ' -f2)"
done >fingerprints.txt
cp message fingerprints.txt openssh-verify.txt ./*.sshsig "$OUT"/
# One armored signature of each type, for the test that armor is refused.
cp ed25519-sk.armored ecdsa-sk.armored "$OUT"/
if grep -l 'BEGIN [A-Z ]*PRIVATE KEY' "$OUT"/* >/dev/null 2>&1; then
    echo 'a private key reached the output directory' >&2
    exit 1
fi
cat openssh-verify.txt
