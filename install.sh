#!/bin/sh
# aws-gate client installer: downloads the release archive for this OS and architecture,
# checks it against the release's checksums.txt, and installs the aws-gate binary.
#
#   curl -fsSL https://raw.githubusercontent.com/scope-lab-vu/aws-gate/main/install.sh | sh
#
# Options (after `sh -s --`): --prefix=DIR (default ~/.local/bin), --no-modify-path.
# AWS_GATE_VERSION=vX.Y.Z pins a release (default: latest).
# Windows: run it from Git Bash. WSL gets the Linux build.

set -eu

REPO="scope-lab-vu/aws-gate"
PREFIX="${HOME:?HOME is not set; pass --prefix=DIR}/.local/bin"
modify_path=1

err() { echo "aws-gate-install: $*" >&2; exit 1; }

for arg in "$@"; do
  case "$arg" in
    --prefix=?*)      PREFIX="${arg#--prefix=}" ;;
    --no-modify-path) modify_path=0 ;;
    -h|--help)        echo "usage: install.sh [--prefix=DIR] [--no-modify-path]"; exit 0 ;;
    *)                err "unknown argument: $arg" ;;
  esac
done

os=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$os" in
  darwin|linux)                  bin=aws-gate;     ext=tar.gz ;;
  mingw*|msys*|cygwin*|windows*) os=windows; bin=aws-gate.exe; ext=zip ;;
  *) err "unsupported OS: $os" ;;
esac
arch=$(uname -m)
case "$arch" in
  x86_64|amd64)  arch=amd64 ;;
  arm64|aarch64) arch=arm64 ;;
  *) err "unsupported architecture: $arch" ;;
esac
[ "$os/$arch" = "windows/arm64" ] && err "no windows/arm64 build; use the amd64 one"

command -v curl >/dev/null 2>&1 || err "curl is required"
if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum "$1" | awk '{print $1}'; }
elif command -v shasum >/dev/null 2>&1; then
  sha256() { shasum -a 256 "$1" | awk '{print $1}'; }
else
  err "sha256sum or shasum is required"
fi

if [ -n "${AWS_GATE_VERSION:-}" ]; then
  tag="v${AWS_GATE_VERSION#v}"
  base="https://github.com/$REPO/releases/download/$tag"
else
  tag="latest"
  base="https://github.com/$REPO/releases/latest/download"
fi
archive="aws-gate_${os}_${arch}.${ext}"

tmp=$(mktemp -d 2>/dev/null || mktemp -d -t aws-gate-install) || err "mktemp failed"
trap 'rm -rf "$tmp"' EXIT
trap 'rm -rf "$tmp"; exit 130' INT
trap 'rm -rf "$tmp"; exit 143' TERM

echo "aws-gate-install: downloading $archive ($tag)"
curl -fsSL --max-time 120 "$base/$archive" -o "$tmp/$archive" || err "download failed: $base/$archive"
curl -fsSL --max-time 60 "$base/checksums.txt" -o "$tmp/checksums.txt" || err "download failed: $base/checksums.txt"

expected=$(awk -v f="$archive" '$2 == f {print $1; exit}' "$tmp/checksums.txt")
[ -n "$expected" ] || err "no checksum for $archive in checksums.txt"
[ "$expected" = "$(sha256 "$tmp/$archive")" ] || err "checksum mismatch for $archive"

# Extract only the binary.
if [ "$ext" = "zip" ]; then
  command -v unzip >/dev/null 2>&1 || err "unzip is required"
  unzip -p "$tmp/$archive" "$bin" > "$tmp/$bin" || err "extracting $bin failed"
else
  tar -xzf "$tmp/$archive" -C "$tmp" "$bin" || err "extracting $bin failed"
fi
chmod +x "$tmp/$bin"

mkdir -p "$PREFIX" || err "cannot create $PREFIX"
mv "$tmp/$bin" "$PREFIX/$bin" || err "cannot write to $PREFIX; pass --prefix=DIR"
# A curl download has no quarantine flag, but clear it in case the archive carried one.
if [ "$os" = "darwin" ]; then xattr -d com.apple.quarantine "$PREFIX/$bin" 2>/dev/null || true; fi

echo "aws-gate-install: installed $("$PREFIX/$bin" --version 2>/dev/null || echo "$bin") to $PREFIX/$bin"

case ":$PATH:" in *":$PREFIX:"*) exit 0 ;; esac

case "${SHELL:-}" in
  */zsh)  rc="$HOME/.zshrc" ;;
  */bash) if [ "$os" = "darwin" ]; then rc="$HOME/.bash_profile"; else rc="$HOME/.bashrc"; fi ;;
  *)      rc="$HOME/.profile" ;;
esac
line="export PATH=\"$PREFIX:\$PATH\""

# The rc file may spell the folder as $HOME/... or ~/... rather than expanded.
home_form=$(printf '%s' "$PREFIX" | sed "s|^$HOME|\$HOME|")
tilde_form=$(printf '%s' "$PREFIX" | sed "s|^$HOME|~|")
if grep -Fqs -e "$PREFIX" -e "$home_form" -e "$tilde_form" "$rc"; then
  echo "aws-gate-install: $rc already adds $PREFIX to PATH; open a new terminal, or run: . $rc"
  exit 0
fi
if [ "$modify_path" -eq 1 ]; then
  printf '\n# Added by the aws-gate installer\n%s\n' "$line" >> "$rc" \
    && echo "aws-gate-install: added $PREFIX to PATH in $rc; open a new terminal, or run: . $rc" \
    && exit 0
fi
echo "aws-gate-install: $PREFIX is not on your PATH. Add it with:"
echo "  echo '$line' >> $rc && . $rc"
