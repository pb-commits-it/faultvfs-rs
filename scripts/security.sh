#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

BIN_DIR="${ROOT}/.toolchain/bin"
mkdir -p "${BIN_DIR}"
export PATH="${BIN_DIR}:${HOME}/.cargo/bin:${PATH}"

GITLEAKS_SHA="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"
GITLEAKS_BIN_SHA="88f91962aa2f93ac6ab281d553b9e125f5197bbbce38f9f2437f7299c32e5509"
CARGO_AUDIT_SHA="4f01c74ed84b2dffd0b1d37012a62cdf2a92c96e25bdf8eec7fcc0d4d3eb7811"
CARGO_AUDIT_BIN_SHA="ae133cc7bdfc6d61d1f9d000da3259423f1a232e6275e9ade45b4b4c67207b64"
CARGO_DENY_SHA="f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c"

TMP_DIRS=()
cleanup() {
  for d in "${TMP_DIRS[@]:-}"; do
    if [ -n "${d}" ] && [ -d "${d}" ]; then
      rm -rf "${d}"
    fi
  done
}
trap cleanup EXIT

bin_hash_matches() {
  [ -x "$1" ] && printf '%s  %s\n' "$2" "$1" | sha256sum --strict -c - >/dev/null 2>&1
}

ensure_gitleaks() {
  local bin="${BIN_DIR}/gitleaks"
  if bin_hash_matches "${bin}" "${GITLEAKS_BIN_SHA}"; then
    return 0
  fi
  local tmp
  tmp="$(mktemp -d)"
  TMP_DIRS+=("${tmp}")
  curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "${tmp}/gitleaks.tgz" \
    "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz"
  printf '%s  %s\n' "${GITLEAKS_SHA}" "${tmp}/gitleaks.tgz" | sha256sum --strict -c - >/dev/null
  local member
  member="$(tar -tzf "${tmp}/gitleaks.tgz" | grep -E '(^|/)gitleaks$' | head -n 1)"
  [ -n "${member}" ] || { echo "gitleaks binary not found in archive" >&2; return 1; }
  tar -xzf "${tmp}/gitleaks.tgz" -O "${member}" > "${tmp}/gitleaks"
  chmod +x "${tmp}/gitleaks"
  bin_hash_matches "${tmp}/gitleaks" "${GITLEAKS_BIN_SHA}"
  mv -f "${tmp}/gitleaks" "${bin}"
}

ensure_cargo_audit() {
  local bin="${BIN_DIR}/cargo-audit"
  if bin_hash_matches "${bin}" "${CARGO_AUDIT_BIN_SHA}"; then
    return 0
  fi
  local tmp
  tmp="$(mktemp -d)"
  TMP_DIRS+=("${tmp}")
  curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "${tmp}/cargo-audit.tgz" \
    "https://github.com/rustsec/rustsec/releases/download/cargo-audit%2Fv0.23.0/cargo-audit-x86_64-unknown-linux-musl-v0.23.0.tgz"
  printf '%s  %s\n' "${CARGO_AUDIT_SHA}" "${tmp}/cargo-audit.tgz" | sha256sum --strict -c - >/dev/null
  local member
  member="$(tar -tzf "${tmp}/cargo-audit.tgz" | grep -E '(^|/)cargo-audit$' | head -n 1)"
  [ -n "${member}" ] || { echo "cargo-audit binary not found in archive" >&2; return 1; }
  tar -xzf "${tmp}/cargo-audit.tgz" -O "${member}" > "${tmp}/cargo-audit"
  chmod +x "${tmp}/cargo-audit"
  bin_hash_matches "${tmp}/cargo-audit" "${CARGO_AUDIT_BIN_SHA}"
  mv -f "${tmp}/cargo-audit" "${bin}"
}

ensure_cargo_deny() {
  local bin="${BIN_DIR}/cargo-deny"
  local stamp="${BIN_DIR}/.cargo-deny.sha256"
  if [ -x "${bin}" ] && [ -f "${stamp}" ] && [ "$(cat "${stamp}")" = "${CARGO_DENY_SHA}" ]; then
    return 0
  fi
  local tmp
  tmp="$(mktemp -d)"
  TMP_DIRS+=("${tmp}")
  curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "${tmp}/cargo-deny.tgz" \
    "https://github.com/EmbarkStudios/cargo-deny/releases/download/0.22.3/cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz"
  printf '%s  %s\n' "${CARGO_DENY_SHA}" "${tmp}/cargo-deny.tgz" | sha256sum --strict -c - >/dev/null
  local member
  member="$(tar -tzf "${tmp}/cargo-deny.tgz" | grep -E '(^|/)cargo-deny$' | head -n 1)"
  [ -n "${member}" ] || { echo "cargo-deny binary not found in archive" >&2; return 1; }
  tar -xzf "${tmp}/cargo-deny.tgz" -O "${member}" > "${tmp}/cargo-deny"
  chmod +x "${tmp}/cargo-deny"
  mv -f "${tmp}/cargo-deny" "${bin}"
  printf '%s\n' "${CARGO_DENY_SHA}" > "${stamp}"
}

echo "==> Ensure pinned gitleaks + cargo-audit + cargo-deny"
ensure_gitleaks
ensure_cargo_audit
ensure_cargo_deny

echo "==> Secret scan (gitleaks git + dir)"
gitleaks git --redact --exit-code 1 --no-banner .
gitleaks dir --redact --exit-code 1 --no-banner .

echo "==> RustSec dependency audit (cargo-audit)"
cargo-audit audit

echo "==> Supply-chain policy audit (cargo-deny)"
cargo-deny check advisories bans licenses sources

echo "security.sh: ALL CHECKS PASSED"
