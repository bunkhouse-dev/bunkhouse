#!/bin/sh
# Checks the shipped library as built: what it exports, what it takes from the
# C library, its fixed table path and its hardening.
set -eu
lib=$1
fail=0
NM=${NM:-nm}
READELF=${READELF:-readelf}
bad() { echo "check-lib: $*" >&2; fail=1; }

# Only the module's entry points are visible.
exported=$($NM -D --defined-only "$lib" | awk '{print $3}' | sort)
want='_nss_bunkhouse_endgrent
_nss_bunkhouse_endpwent
_nss_bunkhouse_getgrent_r
_nss_bunkhouse_getgrgid_r
_nss_bunkhouse_getgrnam_r
_nss_bunkhouse_getpwent_r
_nss_bunkhouse_getpwnam_r
_nss_bunkhouse_getpwuid_r
_nss_bunkhouse_initgroups_dyn
_nss_bunkhouse_setgrent
_nss_bunkhouse_setpwent'
[ "$exported" = "$want" ] || bad "exports differ: $exported"

# It takes from the C library only these: no environment, no other files'
# functions, no programs, no network, no logging (C4, "Readers take nothing
# from their surroundings").
allowed='__cxa_finalize __errno_location __memcpy_chk __stack_chk_fail __stack_chk_guard
__open_2 __open64_2 close fstat fstat64 memchr memcmp memcpy memset mmap mmap64 munmap open open64
pthread_atfork __register_atfork pthread_mutex_lock pthread_mutex_unlock pthread_setcancelstate realloc
strlen __gmon_start__ _ITM_deregisterTMCloneTable _ITM_registerTMCloneTable'
for s in $($NM -D --undefined-only "$lib" | awk '{print $NF}' | sed 's/@.*//'); do
	case " $(echo $allowed) " in
	*" $s "*) ;;
	*) bad "takes $s from the C library" ;;
	esac
done

# It needs the C library alone (and, on arm64, the dynamic loader, which holds
# the stack guard there).
needed=$($READELF -d "$lib" | awk '/NEEDED/ {print $NF}' | tr -d '[]' |
	grep -v '^ld-linux-aarch64\.so\.1$' || true)
[ "$needed" = "libc.so.6" ] || bad "needs: $needed"
$READELF -d "$lib" | grep -q 'SONAME.*\[libnss_bunkhouse.so.2\]' || bad "soname"

# The path is fixed; no test path is in it.
grep -q -a '/var/lib/bunkhouse/nss/table' "$lib" || bad "fixed path missing"
if grep -q -a 'build/.*/t/table' "$lib"; then bad "a test path is built in"; fi

# Hardening: full RELRO, no executable stack, no text relocations.
$READELF -l "$lib" | grep -q GNU_RELRO || bad "no RELRO"
$READELF -d "$lib" | grep -q 'BIND_NOW\|FLAGS.*NOW' || bad "not bound now"
$READELF -l "$lib" | grep -A1 GNU_STACK | grep -q 'RWE' && bad "executable stack"
$READELF -d "$lib" | grep -q TEXTREL && bad "text relocations"

[ $fail -eq 0 ] && echo "check-lib: $(basename "$lib") $(stat -c %s "$lib") bytes, ok"
exit $fail
