# Sourced by container-run-secrets.sh, on the laptop, before gpu-1 is
# unenrolled: a secret handed to two services on gpu-1 (C3, "Services"),
# with the real systemd. svc-test.service runs as a local system user and
# svc-keep.service as root; each records its starts and a hash of its
# credential svc-token, or "none", under /run/<unit>. svc-test is handed
# the secret, sees a new value with restart: manual and then auto, and
# loses it; svc-keep keeps it until services_unenrolled checks that
# unenroll takes it away.
#
# Not DynamicUser=yes: under rootless podman such a unit does not start
# ("Failed to set up mount namespacing: Operation not supported"), and
# with CAP_SYS_ADMIN added systemd skips every credential without an
# error, which the drop-in's guard turns into a failed start.

echo "-- 13. a secret handed to services"
on gpu-1 'cat >/usr/local/bin/svc-test && chmod 755 /usr/local/bin/svc-test' <<'EOF'
#!/bin/sh
# Records this start, and the hash of the credential svc-token or none.
d=$RUNTIME_DIRECTORY
echo start >>"$d/starts"
if [ -n "${CREDENTIALS_DIRECTORY:-}" ] && [ -r "$CREDENTIALS_DIRECTORY/svc-token" ]; then
	sha256sum <"$CREDENTIALS_DIRECTORY/svc-token" | cut -c1-64 >"$d/hash"
else
	echo none >"$d/hash"
fi
exec sleep infinity
EOF
on gpu-1 'cat >/etc/systemd/system/svc-test.service' <<'EOF'
[Service]
User=svc-test
RuntimeDirectory=svc-test
RuntimeDirectoryPreserve=yes
ExecStart=/usr/local/bin/svc-test
EOF
on gpu-1 'cat >/etc/systemd/system/svc-keep.service' <<'EOF'
[Service]
RuntimeDirectory=svc-keep
RuntimeDirectoryPreserve=yes
ExecStart=/usr/local/bin/svc-test
EOF
on gpu-1 'useradd --system --no-create-home --shell /usr/sbin/nologin svc-test && systemctl daemon-reload && systemctl start svc-test.service svc-keep.service'
# starts UNIT: how often it started. copy UNIT: the hash of its copy, or
# none. current: the hash of the delivered file. starts_are UNIT N and
# copy_is UNIT HASH pass when they say so, for eventually: a unit's start
# writes them a moment after systemctl returns.
starts() { on gpu-1 "wc -l </run/$1/starts"; }
copy() { on gpu-1 "cat /run/$1/hash"; }
current() { on gpu-1 'sha256sum </run/bunkhouse/secrets/svc-token | cut -c1-64'; }
starts_are() { test "$(starts "$1")" = "$2"; }
copy_is() { test "$(copy "$1")" = "$2"; }
dropin=/run/systemd/system/svc-test.service.d/bunkhouse-secret-svc-token.conf
check "13: svc-test runs, with no credential yet" eventually copy_is svc-test none
check "13: svc-keep runs, with no credential yet" eventually copy_is svc-keep none
# sign: tim signs and pushes what he changed in secrets/access.yaml by hand.
sign() {
	as tim git commit -q -a -m "$1" && ran "13: tim signs: $1" $O/13-sign.out as tim bunkhouse sign --yes
}

ran "13: tim: bunkhouse secret add svc-token --tags gpu --services svc-test.service,svc-keep.service" $O/13.out \
	as tim bash -c 'echo svc-token-1 | bunkhouse secret add svc-token --tags gpu --services svc-test.service,svc-keep.service --yes'
publish
says "13: the drop-in hands it to svc-test" <(on gpu-1 cat $dropin) "LoadCredential=svc-token:/run/bunkhouse/secrets/svc-token"
is "13: the drop-in is root's, 0644" "root:root 644" mode gpu-1 $dropin
is "13: restart: manual, so svc-test was not restarted" "1" starts svc-test
is "13: and still has no copy" "none" copy svc-test
on gpu-1 bunkhouse status >$O/13-status.out 2>&1
says "13: bunkhouse status lists the secret" $O/13-status.out "svc-token (restart: manual)"
says "13: svc-test is stale" $O/13-status.out "svc-test.service  stale: it was started before the current value"
says "13: with the command that restarts it" $O/13-status.out "run: sudo systemctl restart svc-test.service"
on gpu-1 systemctl restart svc-test.service
v1=$(current)
check "13: restarted by hand, svc-test (User=svc-test) reads the value" eventually copy_is svc-test $v1
on gpu-1 bunkhouse status >$O/13-status.out 2>&1
says "13: and is handed" $O/13-status.out "svc-test.service  handed"

echo svc-token-2 >/tmp/svc-value
chmod 644 /tmp/svc-value
ran "13: tim: bunkhouse secret set svc-token, restart: manual" $O/13-set.out as tim bunkhouse secret set svc-token --from-file /tmp/svc-value
publish
check "13: gpu-1 has the new value" test "$(current)" != "$v1"
is "13: manual: svc-test was not restarted" "2" starts svc-test
is "13: and still has the old value" "$v1" copy svc-test
on gpu-1 bunkhouse status >$O/13-status.out 2>&1
says "13: it is stale" $O/13-status.out "svc-test.service  stale"

sed -i '/- "svc-test.service"/a\    restart: "auto"' /laptop/tim/policy/secrets/access.yaml
sign "svc-token restarts its services"
v2=$(current)
publish
check "13: auto: the stale svc-test was restarted once" eventually starts_are svc-test 3
check "13: and reads the current value" eventually copy_is svc-test $v2
echo svc-token-3 >/tmp/svc-value
ran "13: tim: bunkhouse secret set svc-token, restart: auto" $O/13-set.out as tim bunkhouse secret set svc-token --from-file /tmp/svc-value
keep_before=$(starts svc-keep)
publish
v3=$(current)
check "13: a new value restarts svc-test once" eventually starts_are svc-test 4
check "13: with the new value" eventually copy_is svc-test $v3
check "13: and svc-keep (root) once" eventually starts_are svc-keep $((keep_before + 1))
check "13: svc-keep reads it too" eventually copy_is svc-keep $v3
tick
is "13: another tick restarts nothing" "4" starts svc-test

keep_before=$(starts svc-keep)
sed -i '/- "svc-test.service"/d; /restart: "auto"/d' /laptop/tim/policy/secrets/access.yaml
sign "svc-test no longer gets svc-token, and restart is manual again"
log gpu-1 >/dev/null
publish
check "13: svc-test's drop-in is gone" on gpu-1 test ! -e $dropin
check "13: svc-test was restarted, although restart is manual" eventually starts_are svc-test 5
check "13: and has no copy" eventually copy_is svc-test none
is "13: svc-keep was left alone" "$keep_before" starts svc-keep
log gpu-1 >$O/13-log.out
says "13: the agent says so" $O/13-log.out 'msg="restarted a service that lost a secret" secret=svc-token unit=svc-test.service'

keep_at_end=$(starts svc-keep)

# services_unenrolled: after gpu-1 is unenrolled, no drop-in of the
# agent's is left, and svc-keep was restarted without its copy, with
# restart: manual.
services_unenrolled() {
	is "13: unenroll leaves no drop-in" "0" on gpu-1 'ls /run/systemd/system/*.d/bunkhouse-secret-* 2>/dev/null | wc -l'
	check "13: svc-keep was restarted" eventually starts_are svc-keep $((keep_at_end + 1))
	check "13: and has no copy" eventually copy_is svc-keep none
}
