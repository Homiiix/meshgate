#!/usr/bin/env bash
# MeshGate installer.
#
# First server (runs the dashboard; usually your Kharej server):
#   curl -fsSL https://raw.githubusercontent.com/Homiiix/meshgate/main/install.sh | sudo bash
# It asks what this server is. Other servers are added from the dashboard:
# click "Add server" and run the one line it shows there.
#
# Without questions:
#   ... | sudo bash -s -- --hub [--public-cert] [--user NAME]   this server runs the dashboard
#   ... | sudo bash -s -- --join 'mgjoin1.…'                     join an existing dashboard
#
# Move a hub onto a clean server (terminal required; restored hub stays stopped):
#   sudo bash install.sh --restore-hub /root/hub.mgb
#
# Offline (no GitHub access; copy the bundle to the server first):
#   sudo bash meshgate-offline/install.sh [--hub]
#
# Explicit arguments override MESHGATE_VERSION; source mode uses MESHGATE_LOCAL=1.
# When run from an extracted offline bundle, offline mode is enabled automatically.
set -euo pipefail

REPO="${MESHGATE_REPO:-Homiiix/meshgate}"
GO_VERSION="${MESHGATE_GO_VERSION:-}"
[[ "$REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || { echo "invalid repository" >&2; exit 1; }

die() { echo -e "\033[1;31m✗ error:\033[0m $*" >&2; exit 1; }
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
    C_RST='\033[0m'; C_BOLD='\033[1m'; C_CYAN='\033[96m'; C_GREEN='\033[92m'; C_YELLOW='\033[93m'; C_GRAY='\033[90m'
else
    C_RST=''; C_BOLD=''; C_CYAN=''; C_GREEN=''; C_YELLOW=''; C_GRAY=''
fi
step() { printf '%b▸%b %b%s%b\n' "${C_CYAN}" "${C_RST}" "${C_BOLD}" "$*" "${C_RST}"; }
ok()   { printf '%b✓%b %s\n' "${C_GREEN}" "${C_RST}" "$*"; }
warn() { printf '%b!%b %s\n' "${C_YELLOW}" "${C_RST}" "$*" >&2; }

install_stage=preflight
failed_service=-
HUB_RESTORED=0
installer_exit() {
    local rc="$1" disk_version
    if ((rc != 0)); then
        if [[ "$HUB_RESTORED" == 1 && "${ONTO_NODE:-0}" == 1 ]]; then
            # A move onto one of the hub's own servers: the old hub keeps the
            # settings, and Uninstall here would also remove this server's
            # tunnels and its place in the hub.
            warn "Installation incomplete. This server's MeshGate and tunnels were not touched; the old hub keeps running."
            warn "To retry, remove only the hub copy: systemctl disable --now meshgate-hub; rm -rf /etc/meshgate-hub /usr/local/bin/meshgate-hub /etc/systemd/system/meshgate-hub.service /etc/systemd/system/meshgate-hub.service.d; systemctl daemon-reload"
        elif [[ "$HUB_RESTORED" == 1 ]]; then
            warn "Installation incomplete. Keep this hub off and preserve /etc/meshgate-hub and the backup."
            if [[ -x /usr/local/bin/meshgate-hub && -f /etc/systemd/system/meshgate-hub.service.d/restore.conf ]]; then
                warn "For software repair, fix the failure, confirm the hub is inactive and disabled, then rerun the same installer without --restore-hub or --hub."
            else
                warn "Retry the restore on a clean server."
            fi
        fi
        disk_version="$(/usr/local/bin/meshgate version 2>/dev/null | awk '$1 == "meshgate" {print $2; exit}')" || disk_version=""
        printf 'MESHGATE_FAILURE %s %s %s\n' "$install_stage" "${disk_version:-unknown}" "$failed_service" >&2
    fi
    if [[ -n "${WORK:-}" ]]; then rm -rf -- "$WORK"; fi
}
WORK=""
trap 'installer_exit "$?"' EXIT

# bash -c SCRIPT VERSION puts VERSION in $0, whereas bash install.sh VERSION
# and bash -c SCRIPT -- VERSION put it in $1. Never treat a file path as a tag.
resolve_installer_version() {
    local launch_name="$1" source_path="$2"
    shift 2
    local positional=()
    APPLY_LINK="${MESHGATE_APPLY_LINK:-}"
    OFFLINE_PATH="${MESHGATE_OFFLINE:-}"
    HUB_WANTED=0
    HUB_RESTORE=""
    JOIN_TOKEN=""
    PUBLIC_CERT=""   # 1 / 0 / "" (ask)
    HUB_USER=""
    if [[ -z "$source_path" && "$launch_name" == "--apply-link" ]]; then
        [[ "$#" -ge 1 && -n "$1" ]] || die "--apply-link requires a ctunnel:// setup link"
        APPLY_LINK="$1"
        shift
    elif [[ -z "$source_path" && "$launch_name" == --apply-link=* ]]; then
        APPLY_LINK="${launch_name#--apply-link=}"
        [[ -n "$APPLY_LINK" ]] || die "--apply-link requires a ctunnel:// setup link"
    elif [[ -z "$source_path" && "$launch_name" == "--offline" ]]; then
        [[ "$#" -ge 1 && -n "$1" ]] || die "--offline requires a bundle path (.zip, .tar.gz, or directory)"
        OFFLINE_PATH="$1"
        shift
    elif [[ -z "$source_path" && "$launch_name" == --offline=* ]]; then
        OFFLINE_PATH="${launch_name#--offline=}"
        [[ -n "$OFFLINE_PATH" ]] || die "--offline requires a bundle path (.zip, .tar.gz, or directory)"
    fi
    while [[ "$#" -gt 0 ]]; do
        case "$1" in
            --apply-link)
                [[ "$#" -ge 2 && -n "$2" ]] || die "--apply-link requires a ctunnel:// setup link"
                APPLY_LINK="$2"
                shift 2
                ;;
            --apply-link=*)
                APPLY_LINK="${1#--apply-link=}"
                [[ -n "$APPLY_LINK" ]] || die "--apply-link requires a ctunnel:// setup link"
                shift
                ;;
            --offline)
                [[ "$#" -ge 2 && -n "$2" ]] || die "--offline requires a bundle path (.zip, .tar.gz, or directory)"
                OFFLINE_PATH="$2"
                shift 2
                ;;
            --offline=*)
                OFFLINE_PATH="${1#--offline=}"
                [[ -n "$OFFLINE_PATH" ]] || die "--offline requires a bundle path (.zip, .tar.gz, or directory)"
                shift
                ;;
            --restore-hub)
                [[ $# -ge 2 && $2 == /* && -z "$HUB_RESTORE" ]] || die "--restore-hub requires one absolute archive path"
                HUB_RESTORE="$2"
                HUB_WANTED=1
                shift 2
                ;;
            --hub)
                HUB_WANTED=1
                shift
                ;;
            --join)
                [[ "$#" -ge 2 && -n "$2" ]] || die "--join requires a join token (mgjoin1.…)"
                JOIN_TOKEN="$2"
                shift 2
                ;;
            --public-cert)
                PUBLIC_CERT=1
                shift
                ;;
            --no-public-cert)
                PUBLIC_CERT=0
                shift
                ;;
            --user)
                [[ "$#" -ge 2 && -n "$2" ]] || die "--user requires a name"
                HUB_USER="$2"
                shift 2
                ;;
            *)
                positional+=("$1")
                shift
                ;;
        esac
    done
    [[ "${#positional[@]}" -le 1 ]] || die "expected at most one version argument"
    VERSION="${MESHGATE_VERSION:-latest}"
    if [[ "${#positional[@]}" -eq 1 ]]; then
        VERSION="${positional[0]}"
    elif [[ -z "$source_path" && ( "$launch_name" == latest || "$launch_name" =~ ^v?[0-9] ) ]]; then
        VERSION="$launch_name"
    fi
    [[ "$VERSION" == latest || "$VERSION" =~ ^v?[0-9][A-Za-z0-9_.-]*$ ]] || die "invalid version"
    if [[ "$VERSION" != latest && "$VERSION" != v* ]]; then
        VERSION="v${VERSION}"
    fi
    if [[ -n "$HUB_RESTORE" && -n "${HUB_USER}${PUBLIC_CERT}${JOIN_TOKEN}${APPLY_LINK}" ]]; then
        die "--restore-hub cannot be combined with login, certificate, join or setup flags"
    fi
    if [[ -n "$HUB_USER" ]]; then
        [[ "$HUB_USER" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{2,31}$ ]] || die "--user: 3-32 characters, a-z 0-9 . _ -"
    fi
    if [[ -n "$JOIN_TOKEN" ]]; then
        [[ "${#JOIN_TOKEN}" -le 2048 && "$JOIN_TOKEN" =~ ^mgjoin1\.[A-Za-z0-9_-]+$ ]] || die "invalid join token"
    fi
    if [[ -n "$APPLY_LINK" ]]; then
        [[ "${#APPLY_LINK}" -le 8192 && "$APPLY_LINK" =~ ^ctunnel://[A-Za-z0-9_-]+$ ]] || die "invalid setup link"
    fi
}
resolve_installer_version "$0" "${BASH_SOURCE[0]:-}" "$@"

[[ "${EUID:-$(id -u)}" -eq 0 ]] || die "run as root: sudo bash -c \"\$(curl -sL https://raw.githubusercontent.com/${REPO}/main/install.sh)\""
command -v systemctl >/dev/null 2>&1 || die "systemd is required"

# ARCH names the release assets; GO_TARGET is for building from source, where
# Go calls 32-bit ARM GOARCH=arm.
GO_TARGET=()
case "$(uname -m)" in
    x86_64|amd64)  ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    armv7l|armv7|armv8l|armhf) ARCH="armv7"; GO_TARGET=(GOARCH=arm GOARM=7) ;;
    *) die "unsupported architecture $(uname -m) (amd64, arm64 and armv7 only)" ;;
esac

# Auto-detect an extracted offline bundle when install.sh is launched directly from it.
script="${BASH_SOURCE[0]:-}"
OFFLINE_SRC="${OFFLINE_PATH:-}"
if [[ -z "${OFFLINE_SRC}" && "${MESHGATE_LOCAL:-0}" != "1" && -n "${script}" && -f "${script}" ]]; then
    script_dir="$(cd "$(dirname "${script}")" && pwd)"
    if [[ -f "${script_dir}/SHA256SUMS" && -f "${script_dir}/meshgate-linux-${ARCH}" && -f "${script_dir}/meshgate-engine-linux-${ARCH}" && -f "${script_dir}/meshgate-kernel.sh" ]]; then
        OFFLINE_SRC="${script_dir}"
    fi
fi

# ---------------------------------------------------------------- questions
# With no role on the command line, ask what this server is. The script often
# arrives through a pipe, so questions read from the terminal (/dev/tty).
has_tty() { [[ "${MESHGATE_NO_MENU:-0}" != 1 ]] && { : </dev/tty; } 2>/dev/null; }
ask() { # ask PROMPT DEFAULT -> REPLY
    local a=""
    printf '%b?%b %s ' "${C_CYAN}" "${C_RST}" "$1" >/dev/tty
    IFS= read -r a </dev/tty || true
    REPLY="${a:-$2}"
}
ask_secret() {
    local a=""
    printf '%b?%b %s ' "${C_CYAN}" "${C_RST}" "$1" >/dev/tty
    IFS= read -rs a </dev/tty || true
    printf '\n' >/dev/tty
    REPLY="$a"
}
HUB_PASSWORD=""
ALREADY_HUB=0
[[ -x /usr/local/bin/meshgate-hub ]] && ALREADY_HUB=1
ALREADY_JOINED=0
[[ -f /etc/meshgate/node.json ]] && ALREADY_JOINED=1
if [[ "${HUB_WANTED}" == 0 && -z "${JOIN_TOKEN}" && -z "${APPLY_LINK}" && "${ALREADY_HUB}" == 0 && "${ALREADY_JOINED}" == 0 ]] && has_tty; then
    {
        echo
        printf '%b  MeshGate installer%b\n' "${C_BOLD}" "${C_RST}"
        printf '%b  MeshGate runs a dashboard on one server and tunnels between your servers.%b\n' "${C_GRAY}" "${C_RST}"
        echo
        echo "  What is this server?"
        echo "    1) The main server: it runs the dashboard (usually your Kharej server)"
        echo "    2) Another server: connect it to a dashboard I already have"
        echo "    3) Only install MeshGate; I will connect it later"
        echo
    } >/dev/tty
    while :; do
        ask "Choose 1, 2 or 3 [1]:" 1
        case "$REPLY" in 1|2|3) break ;; esac
    done
    case "$REPLY" in
        1)
            HUB_WANTED=1
            ;;
        2)
            echo "  In the dashboard click \"Add server\". You can run that line here instead of this installer;" >/dev/tty
            echo "  or paste it (or just the mgjoin1.… token) now." >/dev/tty
            while :; do
                ask "Line or token:" ""
                JOIN_TOKEN="$(printf '%s' "$REPLY" | sed "s/[\"' ]/\\n/g" | grep -m1 '^mgjoin1\.' || true)"
                [[ "$JOIN_TOKEN" =~ ^mgjoin1\.[A-Za-z0-9_-]+$ ]] && break
                echo "  That has no join token (it starts with mgjoin1.). Try again." >/dev/tty
                JOIN_TOKEN=""
            done
            ;;
    esac
fi
if [[ "${HUB_WANTED}" == 1 && "${ALREADY_HUB}" == 0 && -z "${HUB_RESTORE:-}" ]] && has_tty; then
    if [[ -z "${PUBLIC_CERT}" ]]; then
        echo "  The dashboard opens over HTTPS. Let's Encrypt can give it a free certificate for this" >/dev/tty
        echo "  server's IP, so the browser shows no warning (TCP port 80 must be reachable)." >/dev/tty
        ask "Get the free certificate? [Y/n]:" y
        case "$REPLY" in [Nn]*) PUBLIC_CERT=0 ;; *) PUBLIC_CERT=1 ;; esac
    fi
    if [[ -z "${HUB_USER}" ]]; then
        ask "Dashboard username [admin]:" admin
        HUB_USER="$REPLY"
        [[ "$HUB_USER" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{2,31}$ ]] || { warn "invalid username; using admin"; HUB_USER="admin"; }
    fi
    while :; do
        ask_secret "Dashboard password (at least 10 characters; Enter = make one for me):"
        HUB_PASSWORD="$REPLY"
        [[ -z "$HUB_PASSWORD" || "${#HUB_PASSWORD}" -ge 10 ]] && break
        echo "  Too short." >/dev/tty
    done
fi

# Serialize package installation and binary/unit replacement across invocations.
if command -v flock >/dev/null 2>&1; then
    exec 9>/run/meshgate-install.lock
    flock -w 120 9 || die "another installation is running"
elif [[ -z "${OFFLINE_SRC}" ]]; then
    die "install util-linux (flock) first"
fi

# A one-line hub move may add the hub to one of the hub's own servers. Its
# MeshGate (already the hub's version) stays as it is: only the hub is added.
ONTO_NODE=0
if [[ -n "$HUB_RESTORE" && "${MESHGATE_RESTORE_ONTO_NODE:-0}" == 1 ]]; then
    ONTO_NODE=1
fi
if [[ -n "$HUB_RESTORE" ]]; then
    [[ -f "$HUB_RESTORE" && ! -L "$HUB_RESTORE" ]] || die "expected a regular backup file"
    [[ "${MESHGATE_LOCAL:-0}" != 1 ]] || die "restore requires a release, not a local build"
    # Detect even dangling boot links: installing the missing unit could
    # otherwise activate the restored identity at the next boot.
    if [[ "$ONTO_NODE" == 1 ]]; then
        [[ -x /usr/local/bin/meshgate && -f /etc/meshgate/node.json ]] || die "expected a server that already runs MeshGate"
        restore_paths=(/etc/meshgate-hub /usr/local/bin/meshgate-hub /etc/systemd/system/{,*.wants/,*.requires/}meshgate-hub.service{,.d}
            /run/systemd/system/{,*.wants/,*.requires/}meshgate-hub.service{,.d})
        unit_pattern='^meshgate-hub[.]service$' busy="this server already has a MeshGate Hub"
    else
        restore_paths=(/etc/meshgate /etc/meshgate-hub /usr/local/bin/meshgate{,-*} /usr/local/lib/meshgate
            /etc/systemd/system/{,*.wants/,*.requires/}meshgate* /run/systemd/system/{,*.wants/,*.requires/}meshgate*)
        unit_pattern='^meshgate' busy="restore needs a fresh server"
    fi
    for path in "${restore_paths[@]}"; do
        [[ ! -e "$path" && ! -L "$path" ]] || die "$busy: $path already exists"
    done
    # A pattern with no match exits 1 on current systemd, so list every
    # service file (never empty under systemd) and filter here.
    all_units="$(systemctl list-unit-files --no-legend --type=service)" || die "cannot check existing MeshGate services"
    [[ -n "$all_units" ]] || die "cannot check existing MeshGate services"
    existing_units="$(awk -v p="$unit_pattern" '$1 ~ p' <<<"$all_units")"
    [[ -z "$existing_units" ]] || die "restore needs a server without MeshGate services: $(awk '{printf "%s ", $1}' <<<"$existing_units")"
fi

if [[ -n "${OFFLINE_SRC}" ]]; then
    command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 || command -v openssl >/dev/null 2>&1 \
        || die "sha256sum, shasum, or openssl is required to verify the offline bundle"
    command -v ip >/dev/null 2>&1 || warn "iproute2 (ip) is not installed — Layer-4 tunnels work; install iproute2 for Layer-3/L2 tunnels"
    command -v iptables >/dev/null 2>&1 || warn "iptables is not installed — Layer-4 tunnels work; install iptables for L3 NAT/port-forwarding"
else
    missing=()
    command -v ip >/dev/null 2>&1        || missing+=(iproute2)
    command -v iptables >/dev/null 2>&1  || missing+=(iptables)
    command -v curl >/dev/null 2>&1      || missing+=(curl)
    command -v sha256sum >/dev/null 2>&1 || missing+=(coreutils)
    if [[ "${MESHGATE_LOCAL:-0}" == "1" ]] && ! command -v go >/dev/null 2>&1 && ! command -v python3 >/dev/null 2>&1; then
        missing+=(python3)
    fi
    if [[ "${#missing[@]}" -gt 0 ]]; then
        command -v apt-get >/dev/null 2>&1 || die "please install: ${missing[*]}"
        echo "Installing ${missing[*]}..."
        apt-get update -qq && apt-get install -y -qq "${missing[@]}"
    fi
fi

ASSETS=(
    "meshgate-linux-${ARCH}"
    "meshgate-engine-linux-${ARCH}"
    "meshgate-kernel.sh"
    "meshgate@.service"
    "meshgate-engine@.service"
    "meshgate-panel.service"
    "meshgate-agent.service"
)

# fetch_release downloads the assets and SHA256SUMS of one release into WORK and stops
# before installing anything if a file is missing from SHA256SUMS or its hash differs.
fetch_release() {
    local base a line
    if [[ "${VERSION}" == "latest" ]]; then
        # GitHub /releases/latest excludes draft and pre-release entries.
        # Resolve it once so every asset belongs to the same stable tag.
        local resolved
        resolved="$(curl -fsSL --retry 3 --connect-timeout 15 --max-time 60 -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")"
        VERSION="${resolved##*/}"
        [[ "$VERSION" =~ ^v[0-9][A-Za-z0-9_.-]*$ ]] || die "cannot resolve release tag"
        base="https://github.com/${REPO}/releases/download/${VERSION}"
    else
        [[ "${VERSION}" == v* ]] || VERSION="v${VERSION}"
        base="https://github.com/${REPO}/releases/download/${VERSION}"
    fi
    echo "Downloading MeshGate (${VERSION}) from github.com/${REPO}..."
    curl -fsSL --retry 3 --connect-timeout 15 --max-time 300 "${base}/SHA256SUMS" -o "${WORK}/SHA256SUMS" \
        || die "download failed: ${base}/SHA256SUMS"
    if awk '$2 == "meshgate-proxy.service" { found = 1 } END { exit !found }' "${WORK}/SHA256SUMS"; then
        ASSETS+=(meshgate-proxy.service)
    fi
    if [[ "${HUB_WANTED:-0}" == 1 || -x /usr/local/bin/meshgate-hub ]]; then
        if awk -v n="meshgate-hub-linux-${ARCH}" '$2 == n { found = 1 } END { exit !found }' "${WORK}/SHA256SUMS"; then
            # The hub, and install.sh so the hub can hand this version to other servers.
            ASSETS+=("meshgate-hub-linux-${ARCH}" meshgate-hub.service install.sh)
            BUNDLE_DIR="${WORK}"
        elif [[ "${HUB_WANTED:-0}" == 1 ]]; then
            die "release ${VERSION} has no dashboard (meshgate-hub) for ${ARCH}"
        fi
    fi
    for a in "${ASSETS[@]}"; do
        curl -fsSL --retry 3 --connect-timeout 15 --max-time 300 "${base}/${a}" -o "${WORK}/${a}" \
            || die "download failed: ${base}/${a}"
    done

    echo "Verifying SHA-256..."
    for a in "${ASSETS[@]}"; do
        line="$(awk -v name="$a" '$2 == name && length($1) == 64 && $1 !~ /[^0-9a-fA-F]/ {print}' "${WORK}/SHA256SUMS")"
        [[ "$(printf '%s\n' "$line" | wc -l)" -eq 1 ]] || die "duplicate checksum for ${a}"
        [[ -n "${line}" ]] || die "${a} is not listed in SHA256SUMS. Nothing was installed."
        (cd "${WORK}" && echo "${line}" | sha256sum -c --status) \
            || die "checksum mismatch for ${a}: the download is corrupt or was modified. Nothing was installed."
    done
    echo "All ${#ASSETS[@]} files verified."
}

# Go publishes archive hashes in its download JSON, not per-archive .sha256 files.
bootstrap_go() {
    local metadata_url='https://go.dev/dl/?mode=json' selection archive digest dl_arch="$ARCH"
    # Go ships one 32-bit ARM archive, for armv6l, which runs on armv7.
    [[ "$ARCH" == "armv7" ]] && dl_arch="armv6l"
    if [[ -n "$GO_VERSION" ]]; then
        [[ "$GO_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "invalid Go version"
        metadata_url+='&include=all'
    fi
    curl -fsSL --retry 3 --connect-timeout 15 --max-time 120 "$metadata_url" -o "${WORK}/go-releases.json"
    selection="$(python3 - "${WORK}/go-releases.json" "$GO_VERSION" "$dl_arch" <<'PYTHON'
import json
import re
import sys

try:
    with open(sys.argv[1], encoding="utf-8") as stream:
        releases = json.load(stream)
    requested, arch = sys.argv[2:]
    for release in releases:
        version = release["version"]
        if requested:
            if version != "go" + requested:
                continue
        elif not release.get("stable"):
            continue
        if not re.fullmatch(r"go[0-9]+\.[0-9]+\.[0-9]+", version):
            continue
        filename = f"{version}.linux-{arch}.tar.gz"
        for asset in release["files"]:
            if asset.get("filename") != filename or asset.get("kind") != "archive":
                continue
            digest = asset.get("sha256", "")
            if not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise ValueError("invalid Go SHA-256 in download metadata")
            print(version[2:], digest)
            sys.exit(0)
    raise ValueError("requested Linux Go archive not found in download metadata")
except (OSError, ValueError, TypeError, KeyError) as error:
    print(f"Go download metadata: {error}", file=sys.stderr)
    sys.exit(1)
PYTHON
)" || die "cannot select a verified Go archive"
    read -r GO_VERSION digest <<< "$selection"
    archive="go${GO_VERSION}.linux-${dl_arch}.tar.gz"
    echo "Go not found; downloading Go ${GO_VERSION}..."
    curl -fsSL --retry 3 --connect-timeout 15 --max-time 300 "https://go.dev/dl/${archive}" -o "${WORK}/go.tgz"
    printf '%s  %s\n' "$digest" "${WORK}/go.tgz" | sha256sum -c --status || die "Go checksum mismatch"
    tar -C "$WORK" -xzf "${WORK}/go.tgz"
    export PATH="${WORK}/go/bin:${PATH}"
}

# use_checkout lays out a local source tree like a release, building binaries if needed.
use_checkout() {
    local src="$1"
    echo "Installing from ${src}..."
    if ! command -v go >/dev/null 2>&1; then
        bootstrap_go
    fi
    echo "Building from source..."
    (cd "${src}" && mkdir -p bin \
        && env CGO_ENABLED=0 "${GO_TARGET[@]}" go build -trimpath -ldflags="-s -w" -o "bin/meshgate-linux-${ARCH}" ./cmd/meshgate \
        && env CGO_ENABLED=0 "${GO_TARGET[@]}" go build -trimpath -ldflags="-s -w" -o "bin/meshgate-engine-linux-${ARCH}" ./cmd/meshgate-engine)
    cp "${src}/bin/meshgate-linux-${ARCH}" "${src}/bin/meshgate-engine-linux-${ARCH}" "${src}/scripts/meshgate-kernel.sh" "${src}"/systemd/*.service "${WORK}/"
    if [[ -f "${src}/pkg/localproxy/meshgate-proxy.service" ]]; then
        cp "${src}/pkg/localproxy/meshgate-proxy.service" "${WORK}/"
    fi
}

verify_sha256_file() {
    local expected="$1" file="$2" actual=""
    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$file" | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
        actual="$(shasum -a 256 "$file" | awk '{print $1}')"
    elif command -v openssl >/dev/null 2>&1; then
        actual="$(openssl dgst -sha256 "$file" | awk '{print $NF}')"
    else
        die "no SHA-256 tool available (sha256sum, shasum, or openssl)"
    fi
    [[ "${actual,,}" == "${expected,,}" ]]
}

# use_offline installs verified release assets from a local directory, .zip, or .tar.gz
# without making any network or package-manager calls.
use_offline() {
    local src="$1" bundle_dir="" extract_dir a line expected
    if [[ -d "$src" ]]; then
        if [[ -f "${src}/SHA256SUMS" ]]; then
            bundle_dir="$src"
        elif [[ -f "${src}/meshgate-offline/SHA256SUMS" ]]; then
            bundle_dir="${src}/meshgate-offline"
        else
            die "invalid offline directory: SHA256SUMS not found in ${src}"
        fi
    elif [[ -f "$src" ]]; then
        extract_dir="${WORK}/offline-extract"
        mkdir -p "${extract_dir}"
        step "Extracting offline bundle (${src})..."
        case "$src" in
            *.zip|*.ZIP)
                if command -v unzip >/dev/null 2>&1; then
                    unzip -qo "$src" -d "${extract_dir}" || die "failed to extract ${src}"
                elif command -v python3 >/dev/null 2>&1; then
                    python3 -m zipfile -e "$src" "${extract_dir}" || die "failed to extract ${src}"
                elif command -v busybox >/dev/null 2>&1; then
                    busybox unzip -qo "$src" -d "${extract_dir}" || die "failed to extract ${src}"
                elif command -v bsdtar >/dev/null 2>&1; then
                    bsdtar -xf "$src" -C "${extract_dir}" || die "failed to extract ${src}"
                else
                    die "no zip extractor found (install unzip or python3, or use meshgate-offline.tar.gz)"
                fi
                ;;
            *.tar.gz|*.tgz|*.TAR.GZ|*.TGZ)
                tar --no-same-owner -xzf "$src" -C "${extract_dir}" || die "failed to extract ${src}"
                ;;
            *.tar|*.TAR)
                tar --no-same-owner -xf "$src" -C "${extract_dir}" || die "failed to extract ${src}"
                ;;
            *)
                die "unsupported offline archive: ${src} (expected .zip, .tar.gz, or directory)"
                ;;
        esac
        if [[ -f "${extract_dir}/SHA256SUMS" ]]; then
            bundle_dir="${extract_dir}"
        elif [[ -f "${extract_dir}/meshgate-offline/SHA256SUMS" ]]; then
            bundle_dir="${extract_dir}/meshgate-offline"
        else
            local cand
            for cand in "${extract_dir}"/*; do
                if [[ -d "$cand" && -f "${cand}/SHA256SUMS" ]]; then
                    bundle_dir="$cand"
                    break
                fi
            done
        fi
        [[ -n "${bundle_dir}" ]] || die "invalid offline archive: SHA256SUMS not found inside ${src}"
    else
        die "offline bundle not found: ${src}"
    fi

    step "Installing MeshGate offline (linux/${ARCH})..."
    tr -d '\r' < "${bundle_dir}/SHA256SUMS" > "${WORK}/SHA256SUMS"
    if [[ -f "${bundle_dir}/meshgate-proxy.service" ]] ||
        awk '$2 == "meshgate-proxy.service" { found = 1 } END { exit !found }' "${WORK}/SHA256SUMS"; then
        ASSETS+=(meshgate-proxy.service)
    fi
    BUNDLE_DIR="${bundle_dir}"
    # The hub ships in the bundle: install it when asked, update it when present.
    if awk -v n="meshgate-hub-linux-${ARCH}" '$2 == n { found = 1 } END { exit !found }' "${WORK}/SHA256SUMS"; then
        if [[ "${HUB_WANTED:-0}" == 1 || -x /usr/local/bin/meshgate-hub ]]; then
            ASSETS+=("meshgate-hub-linux-${ARCH}" meshgate-hub.service)
        fi
    elif [[ "${HUB_WANTED:-0}" == 1 ]]; then
        die "this offline bundle has no MeshGate Hub for linux/${ARCH}"
    fi
    for a in "${ASSETS[@]}"; do
        [[ -f "${bundle_dir}/${a}" ]] || die "missing ${a} in offline bundle (this server is linux/${ARCH}; use meshgate-offline-${ARCH}.zip or the universal meshgate-offline.zip)"
        cp "${bundle_dir}/${a}" "${WORK}/${a}"
    done

    install_stage=verify-assets
    step "Verifying SHA-256..."
    for a in "${ASSETS[@]}"; do
        line="$(awk -v name="$a" '$2 == name && length($1) == 64 && $1 !~ /[^0-9a-fA-F]/ {print}' "${WORK}/SHA256SUMS")"
        [[ -n "${line}" ]] || die "${a} is not listed in SHA256SUMS. Nothing was installed."
        [[ "$(printf '%s\n' "$line" | wc -l)" -eq 1 ]] || die "duplicate checksum for ${a}"
        expected="${line%% *}"
        verify_sha256_file "${expected}" "${WORK}/${a}" \
            || die "checksum mismatch for ${a}: the offline bundle is corrupt or was modified. Nothing was installed."
    done
    ok "Offline bundle verified (${#ASSETS[@]} files for linux/${ARCH})."
}

WORK="$(mktemp -d)"
install_stage=prepare-assets

BUNDLE_DIR=""
if [[ -n "${OFFLINE_SRC:-}" ]]; then
    use_offline "${OFFLINE_SRC}"
elif [[ "${MESHGATE_LOCAL:-0}" == "1" && -n "${script}" && -f "${script}" && -f "$(dirname "${script}")/scripts/meshgate-kernel.sh" ]]; then
    use_checkout "$(cd "$(dirname "${script}")" && pwd)"
else
    fetch_release
fi

if [[ -n "$HUB_RESTORE" ]]; then
    # Use this release's verified binary, never a program from the backup.
    # The installer itself may be arriving on stdin. A one-line hub move
    # supplies the passphrase in a private file instead of a terminal.
    install_stage=restore-hub
    chmod 0700 "${WORK}/meshgate-hub-linux-${ARCH}"
    if [[ "$ONTO_NODE" == 1 ]]; then
        chmod 0700 "${WORK}/meshgate-linux-${ARCH}"
        [[ "$("${WORK}/meshgate-linux-${ARCH}" version 2>/dev/null)" == "$(/usr/local/bin/meshgate version 2>/dev/null)" ]] \
            || die "this server runs another MeshGate version than the hub; update it from the hub first (Update all servers)"
    fi
    pass_src=/dev/tty restore_out=/dev/stdout
    if [[ -n "${MESHGATE_RESTORE_PASSFILE:-}" ]]; then
        pass_src="$MESHGATE_RESTORE_PASSFILE" restore_out=/dev/null
        [[ -f "$pass_src" && ! -L "$pass_src" && -O "$pass_src" ]] || die "MESHGATE_RESTORE_PASSFILE must be a regular file owned by root"
        [[ "$(stat -c %a "$pass_src")" == 600 ]] || die "MESHGATE_RESTORE_PASSFILE must not be readable by others (chmod 600)"
    fi
    "${WORK}/meshgate-hub-linux-${ARCH}" restore "$HUB_RESTORE" -dir /etc/meshgate-hub <"$pass_src" >"$restore_out" \
        || die "restore failed; check the passphrase, backup and destination"
    HUB_RESTORED=1
fi

install_stage=install-files
# Rename on the same filesystem: running executables remain intact until restart.
atomic_binary() {
    local staged
    staged="$(mktemp "$(dirname "$2")/.meshgate-install.XXXXXX")"
    if ! install -m "${3:-0755}" "$1" "$staged" || ! mv -f "$staged" "$2"; then
        rm -f "$staged"
        die "cannot install $2"
    fi
}
# 2.7.0 to 2.13.0 kept a closed-source Backhaul build in the add-on caches.
rm -f /etc/meshgate/addons/bin/9ca8ce89611a6070-backhaul_premium \
    /etc/meshgate-hub/addons/9ca8ce89611a6070d13c107bbde4facdc448d03bf6a25cba8dc788eb99545a18
# On one of the hub's servers (ONTO_NODE) the same MeshGate version already
# runs: leave its programs and services, and so its tunnels, untouched.
if [[ "$ONTO_NODE" == 0 ]]; then
atomic_binary "${WORK}/meshgate-linux-${ARCH}" /usr/local/bin/meshgate
atomic_binary "${WORK}/meshgate-engine-linux-${ARCH}" /usr/local/bin/meshgate-engine
fi
if [[ -n "$HUB_RESTORE" ]]; then
    # Install the activation guard and binary before reloading systemd.
    # A plain installer retry can then repair the software without restoring
    # again. Even a stale Wants= cannot start it until explicit enable --now.
    install -d -m 0755 /etc/systemd/system/meshgate-hub.service.d
    printf '%s\n' '[Unit]' 'ConditionPathExists=/etc/systemd/system/multi-user.target.wants/meshgate-hub.service' > "${WORK}/restore.conf"
    atomic_binary "${WORK}/restore.conf" /etc/systemd/system/meshgate-hub.service.d/restore.conf 0644
    atomic_binary "${WORK}/meshgate-hub-linux-${ARCH}" /usr/local/bin/meshgate-hub
fi
if [[ "$ONTO_NODE" == 1 ]]; then
    install_stage=reload-systemd
    systemctl daemon-reload
else
# Older versions linked /usr/local/bin/c-tunnel to MeshGate; remove only that
# link (a real c-tunnel install is never touched).
if [[ "$(readlink /usr/local/bin/c-tunnel 2>/dev/null)" == /usr/local/bin/meshgate ]]; then
    rm -f /usr/local/bin/c-tunnel
fi
install -d -m 0755 /usr/local/lib/meshgate
sed 's/\r$//' "${WORK}/meshgate-kernel.sh" > "${WORK}/kernel-normalized"
atomic_binary "${WORK}/kernel-normalized" /usr/local/lib/meshgate/meshgate-kernel
units=(meshgate@.service meshgate-engine@.service meshgate-panel.service meshgate-agent.service)
if [[ -f "${WORK}/meshgate-proxy.service" ]]; then
    units+=(meshgate-proxy.service)
fi
for unit in "${units[@]}"; do
    sed 's/\r$//' "${WORK}/${unit}" > "${WORK}/unit-normalized"
    atomic_binary "${WORK}/unit-normalized" "/etc/systemd/system/${unit}" 0644
done
install -d -m 0700 /etc/meshgate /etc/meshgate/tunnels
if command -v restorecon >/dev/null 2>&1; then
    restorecon -RF /usr/local/bin/meshgate /usr/local/bin/meshgate-engine /usr/local/lib/meshgate /etc/systemd/system/meshgate*.service 2>/dev/null || true
fi
install_stage=reload-systemd
systemctl daemon-reload

# Pick up the new engine and panel binaries on update.
install_stage=list-engines
engines="$(systemctl list-units --all --type=service --plain --no-legend 'meshgate-engine@*.service')"
install_stage=restart-service
while read -r engine _; do
    [[ "$engine" == meshgate-engine@*.service ]] || continue
    failed_service="$engine"
    systemctl try-restart "$engine" || die "files installed, but engine restart failed; inspect journalctl -u $engine"
done <<< "$engines"
failed_service=meshgate-panel.service
systemctl try-restart "$failed_service" || die "files installed, but panel restart failed; inspect journalctl -u $failed_service"
if [[ -f /etc/systemd/system/meshgate-proxy.service ]]; then
    failed_service=meshgate-proxy.service
    systemctl try-restart "$failed_service" || die "files installed, but proxy restart failed; inspect journalctl -u $failed_service"
fi
failed_service=meshgate-agent.service
install_stage=enable-service
systemctl enable "$failed_service" >/dev/null 2>&1 || die "cannot enable $failed_service"
install_stage=restart-service
systemctl restart "$failed_service" || die "files installed, but agent did not start; inspect journalctl -u $failed_service"
# A joined server runs the hub control channel: pick up the new binary.
failed_service=meshgate-node.service
if [[ -f /etc/systemd/system/meshgate-node.service ]]; then
    systemctl try-restart "$failed_service" || warn "meshgate-node did not restart; inspect journalctl -u meshgate-node"
fi
failed_service=-
fi # ONTO_NODE

install_hub() {
    [[ -f "${WORK}/meshgate-hub-linux-${ARCH}" ]] || return 0
    local fresh=0
    [[ -x /usr/local/bin/meshgate-hub ]] || fresh=1
    step "Installing MeshGate Hub..."
    install_stage=install-hub
    if [[ -z "$HUB_RESTORE" ]]; then
        atomic_binary "${WORK}/meshgate-hub-linux-${ARCH}" /usr/local/bin/meshgate-hub
    fi
    # Tab completion for the meshgate-hub command line (best effort).
    if [[ -d /etc/bash_completion.d ]]; then
        /usr/local/bin/meshgate-hub completion bash > /etc/bash_completion.d/meshgate-hub 2>/dev/null \
            || rm -f /etc/bash_completion.d/meshgate-hub
    fi
    sed 's/\r$//' "${WORK}/meshgate-hub.service" > "${WORK}/unit-normalized"
    atomic_binary "${WORK}/unit-normalized" /etc/systemd/system/meshgate-hub.service 0644
    install -d -m 0700 /etc/meshgate-hub
    if [[ -n "${PUBLIC_CERT}" ]]; then
        printf 'MESHGATE_HUB_PUBLIC_CERT=%s\n' "${PUBLIC_CERT}" > /etc/meshgate-hub/hub.env
        chmod 0600 /etc/meshgate-hub/hub.env
    fi
    # Keep this bundle so the hub can install other servers with one command.
    if [[ -n "${BUNDLE_DIR}" ]]; then
        rm -rf /etc/meshgate-hub/bundle.new
        install -d -m 0700 /etc/meshgate-hub/bundle.new
        local f digest asset staged
        cp "${WORK}/SHA256SUMS" /etc/meshgate-hub/bundle.new/
        # Check the copied bytes too, including other CPU types that the
        # installer itself did not need. Never redistribute an adjacent backup.
        while read -r digest asset; do
            [[ "$digest" =~ ^[[:xdigit:]]{64}$ && "$asset" =~ ^[a-zA-Z0-9@][a-zA-Z0-9@._-]{0,80}$ && "$asset" != SHA256SUMS ]] || continue
            f="${BUNDLE_DIR}/$asset"
            [[ -f "$f" && ! -L "$f" && ! "$f" -ef "$HUB_RESTORE" ]] || continue
            staged="${WORK}/asset-check"
            cp "$f" "$staged"
            if verify_sha256_file "$digest" "$staged"; then
                mv "$staged" "/etc/meshgate-hub/bundle.new/$asset"
            else
                warn "Not distributing $asset: checksum mismatch"
            fi
        done < "${WORK}/SHA256SUMS"
        rm -rf /etc/meshgate-hub/bundle && mv /etc/meshgate-hub/bundle.new /etc/meshgate-hub/bundle
    fi
    systemctl daemon-reload
    # No bootstrap login, local enrollment or automatic second active hub.
    if [[ -n "$HUB_RESTORE" ]]; then
        return 0
    fi
    # A moved hub's old host can still be an enrolled node. A routine
    # node upgrade must never re-enable its retired control plane.
    if [[ "$HUB_WANTED" == 0 ]] && ! systemctl is-enabled --quiet meshgate-hub.service; then
        if systemctl is-active --quiet meshgate-hub.service; then
            systemctl try-restart meshgate-hub.service || die "cannot refresh the running hub"
        fi
        return 0
    fi
    failed_service=meshgate-hub.service
    systemctl enable "$failed_service" >/dev/null 2>&1 || die "cannot enable $failed_service"
    systemctl restart "$failed_service" || die "hub installed, but it did not start; inspect journalctl -u $failed_service"
    failed_service=-
    for _ in $(seq 1 30); do [[ -S /etc/meshgate-hub/admin.sock ]] && break; sleep 1; done
    if [[ "$fresh" == 1 ]]; then ok "MeshGate Hub installed."; else ok "MeshGate Hub updated."; fi
    # This server joins its own hub, so it shows up as a server right away.
    if [[ "${HUB_WANTED}" == 1 ]] && ! /usr/local/bin/meshgate node status >/dev/null 2>&1; then
        local tok
        if tok="$(/usr/local/bin/meshgate-hub join -raw 2>/dev/null)" && [[ "$tok" == mgjoin1.* ]]; then
            # Through loopback (the public address may not loop back behind NAT),
            # announcing the public IP the dashboard uses.
            local pubip hport
            pubip="$(/usr/local/bin/meshgate-hub info 2>/dev/null | sed -n 's#^dashboard: https://\([0-9.]*\):.*#\1#p')"
            hport="$(/usr/local/bin/meshgate-hub info 2>/dev/null | sed -n 's#^dashboard: https://.*:\([0-9]*\).*#\1#p')"
            if /usr/local/bin/meshgate node join "$tok" -hub "wss://127.0.0.1:${hport:-8443}/v1/node" ${pubip:+-ip "$pubip"} </dev/null >/dev/null; then
                ok "This server joined its hub as \"$(hostname)\"."
            else
                warn "joining this server to its hub failed; in the dashboard click Add server"
            fi
        fi
    fi
    # The login chosen in the questions (or --user): set it on the running hub.
    if [[ "$fresh" == 1 && ( -n "${HUB_USER}" || -n "${HUB_PASSWORD}" ) ]]; then
        local pw="${HUB_PASSWORD}"
        if [[ -z "$pw" ]]; then
            pw="$(tr -d '\n' < /etc/meshgate-hub/initial-password 2>/dev/null || true)"
        fi
        if [[ -n "$pw" ]]; then
            if printf '%s\n' "$pw" | /usr/local/bin/meshgate-hub passwd -user "${HUB_USER:-admin}" >/dev/null 2>&1; then
                HUB_LOGIN_USER="${HUB_USER:-admin}" HUB_LOGIN_PW="$pw"
            else
                warn "could not set the dashboard login; set it with: sudo meshgate-hub passwd"
            fi
        fi
    elif [[ "$fresh" == 1 && -f /etc/meshgate-hub/initial-password ]]; then
        HUB_LOGIN_USER=admin HUB_LOGIN_PW="$(tr -d '\n' < /etc/meshgate-hub/initial-password)"
    fi
    HUB_DONE=1
}
HUB_DONE=0
HUB_LOGIN_USER=""
HUB_LOGIN_PW=""
install_hub

if [[ -n "${JOIN_TOKEN}" ]]; then
    install_stage=join-hub
    step "Joining the hub..."
    /usr/local/bin/meshgate node join "$JOIN_TOKEN" </dev/null || die "MeshGate installed, but joining the hub failed"
fi
install_stage=read-version

echo
INSTALLED_VER="$(/usr/local/bin/meshgate version | awk '{print $2}')"
ok "MeshGate ${INSTALLED_VER} installed."

apply_setup_link() {
    [[ -n "${APPLY_LINK:-}" ]] || return 0
    step "Connecting tunnel from setup link..."
    /usr/local/bin/meshgate apply-link "$APPLY_LINK" || die "MeshGate installed, but applying the setup link failed"
}
install_stage=apply-setup-link
apply_setup_link

# ---------------------------------------------------------------- summary
box() { # lines of the final summary
    local w=74 l
    printf '\n %b╭%s╮%b\n' "${C_GREEN}" "$(printf '─%.0s' $(seq 1 $w))" "${C_RST}"
    for l in "$@"; do
        printf ' %b│%b %-*s %b│%b\n' "${C_GREEN}" "${C_RST}" $((w - 2)) "$l" "${C_GREEN}" "${C_RST}"
    done
    printf ' %b╰%s╯%b\n\n' "${C_GREEN}" "$(printf '─%.0s' $(seq 1 $w))" "${C_RST}"
}
if [[ -n "$HUB_RESTORE" && -n "${MESHGATE_RESTORE_PASSFILE:-}" ]]; then
    # A one-line move: its script starts this hub and moves the servers.
    ok "Hub settings restored."
elif [[ -n "$HUB_RESTORE" ]]; then
    box "Hub restored, NOT started. Keep your existing login." \
        "Disable the old hub first: systemctl disable --now meshgate-hub" \
        "Then here: systemctl enable --now meshgate-hub" \
        "Check: meshgate-hub info  and  meshgate-hub servers" \
        "On each node whose address changed: meshgate node repoint HOST:PORT"
elif [[ "${HUB_DONE}" == 1 ]]; then
    url="$(/usr/local/bin/meshgate-hub info 2>/dev/null | sed -n 's/^dashboard: //p')"
    if [[ "${ALREADY_HUB}" == 1 ]]; then
        lines=("MeshGate updated to ${INSTALLED_VER}." "" "Dashboard:  ${url:-https://<this server>:8443}")
    else
        lines=("MeshGate ${INSTALLED_VER} is ready." "" "Dashboard:  ${url:-https://<this server>:8443}")
    fi
    if [[ -n "${HUB_LOGIN_USER}" ]]; then
        lines+=("Username:   ${HUB_LOGIN_USER}" "Password:   ${HUB_LOGIN_PW}")
    else
        lines+=("Login:      the username and password you set before")
    fi
    if [[ "${PUBLIC_CERT}" == 1 ]]; then
        lines+=("" "Certificate: Let's Encrypt is being asked now (about 1 min)." "If the browser still warns, open TCP port 80 and wait.")
    elif [[ "$(grep -s MESHGATE_HUB_PUBLIC_CERT=1 /etc/meshgate-hub/hub.env)" == "" ]]; then
        lines+=("" "The browser warns about the certificate once: continue.")
    fi
    lines+=("" "Next steps:" " 1. Open the dashboard and sign in." " 2. Click \"Add server\" and run that line on your Iran server." " 3. Testing finds the best tunnel; Tunnels creates it.")
    lines+=("" "Open TCP 8443 in the firewall if the page does not load.")
    lines+=("Server menu: sudo meshgate     Change login: sudo meshgate-hub passwd")
    box "${lines[@]}"
elif [[ -n "${JOIN_TOKEN}" ]]; then
    box "MeshGate ${INSTALLED_VER} is installed and connected." "" "This server now shows as online in your dashboard." "Create and test tunnels there." "" "Server menu: sudo meshgate"
elif [[ -z "${APPLY_LINK:-}" ]]; then
    if [[ "${ALREADY_JOINED}" == 1 || "${ALREADY_HUB}" == 1 ]]; then
        box "MeshGate updated to ${INSTALLED_VER}." "" "Server menu: sudo meshgate"
    else
        box "MeshGate ${INSTALLED_VER} is installed." "" "Connect it to a dashboard: run the line from \"Add server\"," "or open the server menu: sudo meshgate"
    fi
fi
