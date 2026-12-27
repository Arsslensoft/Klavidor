#!/usr/bin/env bash
# Signs the store build's app bundle with the Play upload key, with the JDK's own jarsigner
# (.github/workflows/store.yml). The key and its password come from the environment, never from
# arguments, and are never printed:
#
#   PLAY_UPLOAD_KEYSTORE           a PKCS12 keystore in base64, alias upload, with an RSA key
#   PLAY_UPLOAD_KEYSTORE_PASSWORD  its password (the store's and the key's)
#
#   sign_bundle.sh <unsigned.aab> <signed.aab>
#
# jarsigner is $JARSIGNER, else the one of $JAVA_HOME_17_X64 or $JAVA_HOME, else the PATH's.
set -euo pipefail

[ $# -eq 2 ] || { echo "usage: $0 <unsigned.aab> <signed.aab>" >&2; exit 2; }
unsigned="$1"
signed="$2"
[ -n "${PLAY_UPLOAD_KEYSTORE:-}" ] || { echo "sign_bundle.sh: PLAY_UPLOAD_KEYSTORE is not set" >&2; exit 1; }
[ -n "${PLAY_UPLOAD_KEYSTORE_PASSWORD:-}" ] || { echo "sign_bundle.sh: PLAY_UPLOAD_KEYSTORE_PASSWORD is not set" >&2; exit 1; }
[ -f "$unsigned" ] || { echo "sign_bundle.sh: no bundle at $unsigned" >&2; exit 1; }

jdk="${JAVA_HOME_17_X64:-${JAVA_HOME:-}}"
jarsigner="${JARSIGNER:-${jdk:+$jdk/bin/}jarsigner}"

umask 077
work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/sign.XXXXXX")"
trap 'rm -rf "$work"' EXIT
# printf is the shell's own, so the key is in no process's arguments
printf '%s' "$PLAY_UPLOAD_KEYSTORE" | base64 -d > "$work/upload.p12"
unset PLAY_UPLOAD_KEYSTORE

# The algorithms Android's documentation gives for an app bundle. -storepass:env names the variable
"$jarsigner" -keystore "$work/upload.p12" -storetype pkcs12 \
  -storepass:env PLAY_UPLOAD_KEYSTORE_PASSWORD -keypass:env PLAY_UPLOAD_KEYSTORE_PASSWORD \
  -sigalg SHA256withRSA -digestalg SHA-256 -signedjar "$signed" "$unsigned" upload

# -verify exits 0 for an unsigned jar too: what it says is what counts
verdict="$("$jarsigner" -J-Duser.language=en -verify "$signed")"
case "$verdict" in
  *"jar verified."*) echo "Signed $(basename "$signed")" ;;
  *) echo "sign_bundle.sh: the signed bundle does not verify" >&2; exit 1 ;;
esac
