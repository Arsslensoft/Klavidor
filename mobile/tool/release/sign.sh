#!/usr/bin/env bash
# Signs the free build's unsigned release APKs with Klavidor's release key, on
# the owner's machine and never on a build machine (openspec:
# add-fdroid-release, design decision 8). The signed file is the built file
# with a signature added and nothing else changed.
#
#   tool/release/sign.sh <keystore> <key alias> <dir with the unsigned APKs>
#
# Before it signs anything it asks GitHub for the build attestation of every APK: that release.yml
# made this very file from the tag v<version> its name says, at the commit that tag names in this
# clone, which must be on origin/main. A file that was built elsewhere, or swapped on the draft
# release, is refused. It needs the GitHub CLI, logged in (gh auth login), and a clone that has the
# tag: run `git fetch origin --tags` first. The script itself fetches nothing.
#
# Each klavidor-<version>-<abi>-unsigned.apk gives klavidor-<version>-<abi>.apk
# beside it, and SHA256SUMS lists every file of the release. It uses apksigner
# from build-tools 34 and refuses any other: F-Droid checks a release by
# copying its signature onto its own build, and cannot copy a signature that
# apksigner 35 or later made. Set APKSIGNER to its path if it is not in
# $ANDROID_HOME/build-tools/34.0.0. It asks for the keystore's password once, unless
# KLAVIDOR_KEYSTORE_PASSWORD holds it, and hands it to apksigner through that variable.
set -euo pipefail

[ $# -eq 3 ] || { echo "usage: $0 <keystore> <key alias> <dir with the unsigned APKs>" >&2; exit 2; }
keystore="$1"
alias="$2"
dir="$3"
tools="${ANDROID_HOME:-$HOME/Android/Sdk}/build-tools/34.0.0"
apksigner="${APKSIGNER:-$tools/apksigner}"
zipalign="${ZIPALIGN:-$tools/zipalign}"

# apksigner's own --version says 0.9 in every build-tools; the build-tools it
# came with say which it is.
version="$(sed -n 's/^Pkg.Revision=//p' "$(dirname "$apksigner")/source.properties" 2>/dev/null || true)"
case "$version" in
  34.*) ;;
  *) echo "sign.sh: apksigner of build-tools ${version:-unknown}; F-Droid can copy only a signature made by build-tools 34's" >&2; exit 1 ;;
esac

shopt -s nullglob
unsigned=("$dir"/klavidor-*-unsigned.apk)
[ ${#unsigned[@]} -gt 0 ] || { echo "sign.sh: no klavidor-*-unsigned.apk in $dir" >&2; exit 1; }

# Every APK is checked before the first is signed, and before the password is asked for
repo="${KLAVIDOR_REPO:-Arsslensoft/Klavidor}"
gh="${GH:-gh}"
command -v "$gh" >/dev/null || { echo "sign.sh: the GitHub CLI (gh) is needed to check the attestations" >&2; exit 1; }
release=""
for apk in "${unsigned[@]}"; do
  name="$(basename "$apk" -unsigned.apk)"
  name="${name#klavidor-}"
  version=""
  for abi in armeabi-v7a arm64-v8a x86_64; do
    case "$name" in *-"$abi") version="${name%-"$abi"}" ;; esac
  done
  [ -n "$version" ] || { echo "sign.sh: $(basename "$apk") is not named klavidor-<version>-<abi>-unsigned.apk" >&2; exit 1; }
  [ -z "$release" ] || [ "$release" = "$version" ] ||
    { echo "sign.sh: APKs of two releases, $release and $version, in $dir" >&2; exit 1; }
  release="$version"
done

clone="$(cd "$(dirname "$0")" && pwd)"
commit="$(git -C "$clone" rev-parse --verify --quiet "refs/tags/v$release^{commit}")" ||
  { echo "sign.sh: this clone has no tag v$release (git fetch origin --tags): nothing is signed" >&2; exit 1; }
git -C "$clone" merge-base --is-ancestor "$commit" refs/remotes/origin/main ||
  { echo "sign.sh: v$release is not on origin/main (git fetch origin): nothing is signed" >&2; exit 1; }

for apk in "${unsigned[@]}"; do
  "$gh" attestation verify "$apk" --repo "$repo" --source-digest "$commit" \
    --cert-identity "https://github.com/$repo/.github/workflows/release.yml@refs/tags/v$release" >/dev/null ||
    { echo "sign.sh: GitHub does not attest that release.yml built $(basename "$apk") from v$release: nothing is signed" >&2; exit 1; }
  echo "Attested: $(basename "$apk"), built by release.yml from v$release ($commit)"
done

if [ -z "${KLAVIDOR_KEYSTORE_PASSWORD:-}" ]; then
  read -rs -p "Keystore password: " KLAVIDOR_KEYSTORE_PASSWORD
  echo
fi
export KLAVIDOR_KEYSTORE_PASSWORD

for apk in "${unsigned[@]}"; do
  signed="${apk%-unsigned.apk}.apk"
  # The build aligns its APKs; signing must not change a byte of what it built.
  "$zipalign" -c -p 4 "$apk"
  "$apksigner" sign --ks "$keystore" --ks-key-alias "$alias" --ks-pass env:KLAVIDOR_KEYSTORE_PASSWORD \
    --v4-signing-enabled false --in "$apk" --out "$signed"
  "$apksigner" verify --print-certs "$signed" | grep -i 'SHA-256'
done

(cd "$dir" && sha256sum klavidor-*.apk > SHA256SUMS && cat SHA256SUMS)
