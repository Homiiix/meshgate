#!/usr/bin/env bash
# Builds the release assets into dist/: static linux/amd64, linux/arm64 and linux/arm (armv7) binaries,
# the kernel helper, the systemd units, lightweight per-arch + universal offline bundles,
# and SHA256SUMS, which install.sh verifies.
# GitHub Actions runs this when a v* tag is pushed and attaches dist/* to the release.
# Usage: scripts/build-release.sh [version]
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
VERSION="${1:-$(sed -n 's/^var Version = "\(.*\)"/\1/p' pkg/version/version.go)}"
VERSION="${VERSION#v}"
if [[ ! "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([+-][A-Za-z0-9][A-Za-z0-9.-]*)?$ ]]; then
    printf 'Invalid release version: %s\n' "${VERSION}" >&2
    exit 2
fi
LDFLAGS="-s -w -X meshgate/pkg/version.Version=${VERSION}"

rm -rf dist
mkdir -p dist
# Asset name, then GOARCH and GOARM.
for target in "amd64 amd64 -" "arm64 arm64 -" "armv7 arm 7"; do
    read -r name goarch goarm <<< "${target}"
    [[ "${goarm}" == "-" ]] && goarm=""
    CGO_ENABLED=0 GOOS=linux GOARCH="${goarch}" GOARM="${goarm}" go build -trimpath -ldflags="${LDFLAGS}" -o "dist/meshgate-linux-${name}" ./cmd/meshgate
    CGO_ENABLED=0 GOOS=linux GOARCH="${goarch}" GOARM="${goarm}" go build -trimpath -ldflags="${LDFLAGS}" -o "dist/meshgate-engine-linux-${name}" ./cmd/meshgate-engine
    CGO_ENABLED=0 GOOS=linux GOARCH="${goarch}" GOARM="${goarm}" go build -trimpath -ldflags="${LDFLAGS}" -o "dist/meshgate-hub-linux-${name}" ./cmd/meshgate-hub
done
cp scripts/meshgate-kernel.sh systemd/*.service pkg/localproxy/meshgate-proxy.service install.sh dist/
(cd dist && sha256sum meshgate-linux-* meshgate-engine-linux-* meshgate-hub-linux-* meshgate-kernel.sh ./*.service install.sh | sed 's#  \./#  #' > SHA256SUMS)

pack_zip() {
    local stage_dir="$1" out_zip="$2"
    if command -v zip >/dev/null 2>&1; then
        (cd "${stage_dir}" && zip -9 -rq "${out_zip}" meshgate-offline)
    else
        python3 - "${stage_dir}" "${out_zip}" <<'PYTHON'
import os
import stat
import sys
import zipfile

stage, out_zip = sys.argv[1], sys.argv[2]
root = os.path.join(stage, "meshgate-offline")
with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
    for name in sorted(os.listdir(root)):
        full = os.path.join(root, name)
        st = os.stat(full)
        zi = zipfile.ZipInfo(f"meshgate-offline/{name}")
        zi.compress_type = zipfile.ZIP_DEFLATED
        zi.external_attr = (stat.S_IMODE(st.st_mode) & 0xFFFF) << 16
        with open(full, "rb") as fh:
            zf.writestr(zi, fh.read())
PYTHON
    fi
}

make_offline_bundle() {
    local label="$1" zip_name="$2" tgz_name="$3"
    shift 3
    local stage bundle_dir
    stage="$(mktemp -d)"
    bundle_dir="${stage}/meshgate-offline"
    mkdir -p "${bundle_dir}"
    cp dist/meshgate-kernel.sh dist/*.service dist/install.sh LICENSE NOTICE THIRD_PARTY_LICENSES "${bundle_dir}/"
    local a
    for a in "$@"; do
        cp "dist/meshgate-linux-${a}" "dist/meshgate-engine-linux-${a}" "dist/meshgate-hub-linux-${a}" "${bundle_dir}/"
    done
    chmod 0755 "${bundle_dir}"/meshgate-linux-* "${bundle_dir}"/meshgate-engine-linux-* "${bundle_dir}"/meshgate-hub-linux-* "${bundle_dir}/meshgate-kernel.sh" "${bundle_dir}/install.sh"
    chmod 0644 "${bundle_dir}"/*.service
    cat > "${bundle_dir}/OFFLINE.txt" <<EOF
MeshGate v${VERSION} — Offline Bundle (${label})

Install or update (no GitHub / internet access required):
  sudo bash meshgate-offline/install.sh

First server (usually Kharej): install MeshGate and the Hub dashboard:
  sudo bash meshgate-offline/install.sh --hub
Every other server: in the dashboard click "Add server" and run the one line
it shows; it downloads MeshGate from the hub (no internet needed) and joins.

Install and immediately connect a tunnel from a setup link:
  sudo bash meshgate-offline/install.sh --apply-link 'ctunnel://...'

The built-in proxy is configured from Manage > Built-in Proxy on the exit server.
Upgrade both peers before reconnecting a WS/WSS tunnel with Stream encryption enabled.
EOF
    (cd "${bundle_dir}" && sha256sum meshgate-linux-* meshgate-engine-linux-* meshgate-hub-linux-* meshgate-kernel.sh ./*.service install.sh OFFLINE.txt LICENSE NOTICE THIRD_PARTY_LICENSES | sed 's#  \./#  #' > SHA256SUMS)
    pack_zip "${stage}" "${PWD}/dist/${zip_name}"
    if [[ -n "${tgz_name}" ]]; then
        tar -C "${stage}" -czf "${PWD}/dist/${tgz_name}" meshgate-offline
    fi
    rm -rf "${stage}"
}

# Lightweight per-architecture offline bundles.
make_offline_bundle "linux/amd64" "meshgate-offline-amd64.zip" "meshgate-offline-amd64.tar.gz" amd64
make_offline_bundle "linux/arm64" "meshgate-offline-arm64.zip" "" arm64
make_offline_bundle "linux/armv7" "meshgate-offline-armv7.zip" "" armv7
# Universal all-architecture bundle for mixed/unknown CPUs.
make_offline_bundle "linux/amd64, linux/arm64, linux/armv7" "meshgate-offline.zip" "meshgate-offline.tar.gz" amd64 arm64 armv7

(cd dist && sha256sum meshgate-offline-*.zip meshgate-offline-*.tar.gz meshgate-offline.zip meshgate-offline.tar.gz >> SHA256SUMS)
cat dist/SHA256SUMS
