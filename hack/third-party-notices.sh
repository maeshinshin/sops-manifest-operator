#!/usr/bin/env bash
# Writes THIRD-PARTY-NOTICES: the licence and notice files of every module linked into the linux manager binary.
set -euo pipefail
export LC_ALL=C CGO_ENABLED=0 GOOS=linux
cd "$(dirname "$0")/.."

# One line per linked package: module, version, module directory, package directory.
pkgs=$(for arch in amd64 arm64; do
  GOARCH=$arch go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}} {{$.Dir}}{{end}}{{end}}' ./cmd
done | sort -u)

# Licence files sit in the module root and, for copied code, next to the packages below it.
files=$(while read -r mod version root dir; do
  while :; do
    for f in "$dir"/{LICENSE,LICENCE,License,COPYING,NOTICE,PATENTS}*; do
      [[ -f $f && $f != *.go ]] && echo "$mod $version ${f#"$root"/} $f"
    done
    [[ $dir == "$root" ]] && break
    dir=${dir%/*}
  done
done <<<"$pkgs" | sort -u)

missing=$(comm -23 <(cut -d' ' -f1 <<<"$pkgs" | sort -u) <(cut -d' ' -f1 <<<"$files" | sort -u))
[[ -z $missing ]] || { echo "no licence file in: $missing" >&2; exit 1; }

rule() { printf '\n%s\n%s\n\n' "$(printf '=%.0s' {1..80})" "$1"; }
{
  cat <<'TEXT'
Third-party notices

The sops-manifest-operator binary includes the Go standard library and the modules below, each under its own
licence. Their licence and notice files follow.

Source code of the parts under the Mozilla Public License 2.0

The source code of each module below, at exactly the version named and unmodified, is available from the Go module
proxy at the address given.

TEXT
  while read -r mod version _ path; do
    if grep -q 'Mozilla Public License' "$path"; then
      # The module proxy writes an upper-case letter as "!" and the lower-case letter.
      echo "$mod $version"
      echo "    https://proxy.golang.org/$(sed 's/[A-Z]/!\l&/g' <<<"$mod")/@v/$(sed 's/[A-Z]/!\l&/g' <<<"$version").zip"
    fi
  done <<<"$files" | paste - - | sort -u | tr '\t' '\n'
  rule "Go standard library"
  cat "$(go env GOROOT)/LICENSE"
  # Identical texts are printed once, under every file that carries them.
  sums=$(while read -r mod version name path; do
    echo "$(sha256sum <"$path" | cut -c1-64) $path $mod $version: $name"
  done <<<"$files")
  while read -r sum; do
    rule "$(grep "^$sum " <<<"$sums" | cut -d' ' -f3-)"
    cat "$(grep -m1 "^$sum " <<<"$sums" | cut -d' ' -f2)"
  done < <(awk '!seen[$1]++ {print $1}' <<<"$sums")
} >THIRD-PARTY-NOTICES
