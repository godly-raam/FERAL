#!/bin/sh
set -eu

REPOSITORY="${FERAL_REPOSITORY:-godly-raam/FERAL}"
INSTALL_DIR="${FERAL_INSTALL_DIR:-${HOME:-}/.local/bin}"
VERSION="${FERAL_VERSION:-}"
BASE_URL="${FERAL_RELEASE_BASE_URL:-}"
REQUIRE_SIGNATURE="${FERAL_REQUIRE_SIGNATURE:-0}"
PUBKEY_FILE="${FERAL_RELEASE_PUBKEY_FILE:-}"

say() {
  printf '%s\n' "$*"
}

die() {
  printf 'feral install: %s\n' "$*" >&2
  exit 1
}

case "$(uname -s 2>/dev/null || true)" in
  Linux) ;;
  *) die "unsupported operating system; Linux only" ;;
esac

arch="$(uname -m 2>/dev/null || true)"
case "$arch" in
  x86_64|amd64) target="x86_64-unknown-linux-gnu" ;;
  aarch64|arm64) target="aarch64-unknown-linux-gnu" ;;
  *) die "unsupported Linux architecture: $arch" ;;
esac

if [ -z "$VERSION" ]; then
  latest_url="https://github.com/${REPOSITORY}/releases/latest"
  if command -v curl >/dev/null 2>&1; then
    VERSION="$(curl -fsSLI --proto '=https' --proto-redir '=https' -o /dev/null -w '%{url_effective}' "$latest_url" | sed 's#.*/tag/##')"
  elif command -v wget >/dev/null 2>&1; then
    VERSION="$(wget --https-only --server-response --spider "$latest_url" 2>&1 | awk '/^  Location: .*\/tag\// { sub(/.*\/tag\//, ""); gsub(/\r/, ""); print }' | tail -n 1)"
  else
    die "curl or wget is required"
  fi
fi
[ -n "$VERSION" ] || die "cannot determine latest release version; set FERAL_VERSION"
case "$VERSION" in
  v*) ;;
  *) VERSION="v${VERSION}" ;;
esac
if [ -z "$BASE_URL" ]; then
  BASE_URL="https://github.com/${REPOSITORY}/releases/download/${VERSION}"
fi

case "$BASE_URL" in
  https://*) ;;
  *) die "release URL must use HTTPS: $BASE_URL" ;;
esac

fetch() {
  url="$1"
  dest="$2"
  case "$url" in
    https://*) ;;
    *) die "refusing non-HTTPS URL: $url" ;;
  esac
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o "$dest" "$url" || return 1
  elif command -v wget >/dev/null 2>&1; then
    wget --https-only -q -O "$dest" "$url" || return 1
  else
    die "curl or wget is required"
  fi
}

tmp="$(mktemp -d "${TMPDIR:-/tmp}/feral-install.XXXXXX")" || die "cannot create temporary directory"
cleanup() {
  rm -rf "$tmp"
}
trap cleanup EXIT HUP INT TERM

base="${BASE_URL%/}"
archive="feral-${target}-${VERSION}.tar.gz"
fetch "${base}/SHA256SUMS" "${tmp}/SHA256SUMS" || die "cannot download SHA256SUMS"
fetch "${base}/${archive}" "${tmp}/${archive}" || die "cannot download ${archive}"

expected="$(awk -v file="$archive" '$2 == file || $2 == "*" file { print $1 }' "${tmp}/SHA256SUMS")"
[ -n "$expected" ] || die "SHA256SUMS does not list ${archive}"
if command -v sha256sum >/dev/null 2>&1; then
  actual="$(sha256sum "${tmp}/${archive}" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
  actual="$(shasum -a 256 "${tmp}/${archive}" | awk '{ print $1 }')"
else
  die "sha256sum or shasum is required"
fi
[ "$actual" = "$expected" ] || die "SHA-256 checksum mismatch for ${archive}"
say "verified: SHA-256 checksum"

have_signature=0
if fetch "${base}/SHA256SUMS.sig" "${tmp}/SHA256SUMS.sig" 2>/dev/null; then
  have_signature=1
fi
if [ "$REQUIRE_SIGNATURE" = "1" ] && [ "$have_signature" -ne 1 ]; then
  die "SHA256SUMS.sig is required but was not published"
fi
if [ "$have_signature" -eq 1 ]; then
  command -v openssl >/dev/null 2>&1 || die "openssl is required to verify SHA256SUMS.sig"
  if [ -n "$PUBKEY_FILE" ]; then
    pubkey="$PUBKEY_FILE"
  else
    pubkey="${tmp}/feral-release-pubkey.pem"
    cat > "$pubkey" <<'PEM'
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEABMFkIZPCYbIlvrpMnC4A9VZ+3b6d5WUedKK+zJP3Ilc=
-----END PUBLIC KEY-----
PEM
  fi
  openssl pkeyutl -verify -rawin -pubin -inkey "$pubkey" -sigfile "${tmp}/SHA256SUMS.sig" -in "${tmp}/SHA256SUMS" >/dev/null 2>&1 || die "Ed25519 signature verification failed"
  say "verified: Ed25519 signature"
fi

tar -xzf "${tmp}/${archive}" -C "$tmp" feral || die "archive does not contain feral"
[ -f "${tmp}/feral" ] || die "archive does not contain feral"
mkdir -p "$INSTALL_DIR" || die "cannot create ${INSTALL_DIR}"
if command -v install >/dev/null 2>&1; then
  install -m 0755 "${tmp}/feral" "${INSTALL_DIR}/feral" || die "cannot install feral to ${INSTALL_DIR}"
else
  cp "${tmp}/feral" "${INSTALL_DIR}/feral" || die "cannot install feral to ${INSTALL_DIR}"
  chmod 0755 "${INSTALL_DIR}/feral" || die "cannot mark feral executable"
fi
say "installed: ${INSTALL_DIR}/feral"
