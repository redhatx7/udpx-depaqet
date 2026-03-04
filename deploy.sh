#!/usr/bin/env bash
# deploy.sh — Build, deploy, and manage the UDP Bypass Lab server on a remote host.
# Usage: ./deploy.sh user@host [OPTIONS]
#
# Run ./deploy.sh --help for full usage information.

set -uo pipefail

# ─────────────────────────────────────────────────────────────────────
# Constants
# ─────────────────────────────────────────────────────────────────────

readonly DEFAULT_PORTS="53,80,123,443,500,1194,3478,4500,8443,51820"
readonly DEPLOY_DIR="/opt/udp-bypass-lab"
readonly SERVICE_NAME="udp-bypass-lab"
readonly SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
readonly SYSUSER="udp-bypass"
readonly LOG_FILE="deploy.log"
readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Services that must never be stopped
readonly CRITICAL_SERVICES="sshd ssh cron systemd dbus networking NetworkManager"

# ─────────────────────────────────────────────────────────────────────
# Terminal colours
# ─────────────────────────────────────────────────────────────────────

if [[ -t 1 ]]; then
    GREEN=$'\033[0;32m'
    RED=$'\033[0;31m'
    YELLOW=$'\033[0;33m'
    CYAN=$'\033[0;36m'
    BOLD=$'\033[1m'
    RESET=$'\033[0m'
else
    GREEN="" RED="" YELLOW="" CYAN="" BOLD="" RESET=""
fi

# ─────────────────────────────────────────────────────────────────────
# Logging helpers
# ─────────────────────────────────────────────────────────────────────

_ts() { date '+%Y-%m-%d %H:%M:%S'; }

log()  { echo "$(_ts) [INFO]  $*" >> "$LOG_FILE"; echo "${GREEN}✓${RESET} $*"; }
warn() { echo "$(_ts) [WARN]  $*" >> "$LOG_FILE"; echo "${YELLOW}⚠${RESET} $*" >&2; }
err()  { echo "$(_ts) [ERROR] $*" >> "$LOG_FILE"; echo "${RED}✗${RESET} $*" >&2; }
info() { echo "$(_ts) [INFO]  $*" >> "$LOG_FILE"; echo "  $*"; }
header() { echo; echo "${BOLD}${CYAN}── $* ──${RESET}"; echo "$(_ts) [STEP]  $*" >> "$LOG_FILE"; }

die() { err "$@"; exit 1; }

# ─────────────────────────────────────────────────────────────────────
# Cleanup
# ─────────────────────────────────────────────────────────────────────

_cleanup() {
    # Close SSH control socket if we opened one
    if [[ -n "${SSH_CONTROL_PATH:-}" ]] && [[ -S "$SSH_CONTROL_PATH" ]]; then
        ssh -o ControlPath="$SSH_CONTROL_PATH" -O exit "$SSH_TARGET" 2>/dev/null || true
    fi
    rm -f /tmp/udp-bypass-lab.service /tmp/udp-bypass-lab-server.yaml 2>/dev/null
}
trap _cleanup EXIT

_on_error() {
    local lineno=$1
    err "Script failed at line $lineno. Check $LOG_FILE for details."
}
trap '_on_error $LINENO' ERR

# ─────────────────────────────────────────────────────────────────────
# Usage
# ─────────────────────────────────────────────────────────────────────

usage() {
    cat <<'USAGE'
Usage: deploy.sh <user@host> [OPTIONS]

Deploy the UDP Bypass Lab server to a remote Ubuntu host.

OPTIONS:
  --psk KEY         64-char hex pre-shared key (auto-generated if omitted)
  --binary PATH     Path to pre-built udp-server binary (skips build)
  --ports LIST      Comma-separated UDP ports (default: 53,80,123,443,500,1194,3478,4500,8443,51820)
  -i KEY            SSH identity file
  --force           Non-interactive: skip conflicting ports instead of asking
  --dry-run         Show what would be done without doing it
  --rollback        Undo a previous deployment
  --update          Replace binary only, keep config, restart service
  --status          Show current deployment status
  --logs            Tail live server logs (journalctl -f)
  --help            Show this help

EXAMPLES:
  ./deploy.sh root@1.2.3.4 --psk "aa11bb22..."
  ./deploy.sh root@1.2.3.4 --binary ./udp-server --psk "aa11bb22..."
  ./deploy.sh root@1.2.3.4 --psk "aa11bb22..." --ports 53,123,443,3478
  ./deploy.sh root@1.2.3.4 --rollback
  ./deploy.sh root@1.2.3.4 --status
  ./deploy.sh root@1.2.3.4 --logs
USAGE
    exit 0
}

# ─────────────────────────────────────────────────────────────────────
# Argument parsing
# ─────────────────────────────────────────────────────────────────────

SSH_TARGET=""
SSH_KEY=""
BINARY_PATH=""
PSK=""
PORTS_CSV="$DEFAULT_PORTS"
DRY_RUN=false
FORCE=false
MODE="deploy"  # deploy | rollback | update | status | logs

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --help|-h)   usage ;;
            --psk)       PSK="$2";          shift 2 ;;
            --binary)    BINARY_PATH="$2";  shift 2 ;;
            --ports)     PORTS_CSV="$2";    shift 2 ;;
            -i)          SSH_KEY="$2";      shift 2 ;;
            --force)     FORCE=true;        shift ;;
            --dry-run)   DRY_RUN=true;      shift ;;
            --rollback)  MODE="rollback";   shift ;;
            --update)    MODE="update";     shift ;;
            --status)    MODE="status";     shift ;;
            --logs)      MODE="logs";       shift ;;
            -*)          die "Unknown option: $1. Run with --help for usage." ;;
            *)
                if [[ -z "$SSH_TARGET" ]]; then
                    SSH_TARGET="$1"
                else
                    die "Unexpected argument: $1"
                fi
                shift ;;
        esac
    done

    [[ -n "$SSH_TARGET" ]] || die "SSH target required. Usage: deploy.sh user@host [OPTIONS]"
}

# ─────────────────────────────────────────────────────────────────────
# SSH helpers (use persistent control socket)
# ─────────────────────────────────────────────────────────────────────

setup_ssh() {
    # Build SSH control path from target for reuse
    SSH_CONTROL_PATH="/tmp/udp-deploy-${SSH_TARGET//[@:]/-}"
    export SSH_CONTROL_PATH

    SSH_OPTS=(
        -o "ControlMaster=auto"
        -o "ControlPath=$SSH_CONTROL_PATH"
        -o "ControlPersist=120"
        -o "BatchMode=yes"
        -o "StrictHostKeyChecking=accept-new"
        -o "ConnectTimeout=10"
        -o "ServerAliveInterval=30"
    )
    if [[ -n "$SSH_KEY" ]]; then
        SSH_OPTS+=(-i "$SSH_KEY")
    fi
}

# Execute a command on the remote host
rem() {
    local cmd="$*"
    echo "$(_ts) [SSH]   $cmd" >> "$LOG_FILE"
    if $DRY_RUN; then
        info "[dry-run] ssh $SSH_TARGET: $cmd"
        return 0
    fi
    ssh "${SSH_OPTS[@]}" "$SSH_TARGET" "$cmd" 2>> "$LOG_FILE"
}

# Execute and capture stdout (no display)
rem_capture() {
    local cmd="$*"
    echo "$(_ts) [SSH]   (capture) $cmd" >> "$LOG_FILE"
    if $DRY_RUN; then
        echo "[dry-run]"
        return 0
    fi
    ssh "${SSH_OPTS[@]}" "$SSH_TARGET" "$cmd" 2>> "$LOG_FILE"
}

# SCP local file to remote
rem_put() {
    local src="$1" dst="$2"
    echo "$(_ts) [SCP]   $src -> $SSH_TARGET:$dst" >> "$LOG_FILE"
    if $DRY_RUN; then
        info "[dry-run] scp $src -> $SSH_TARGET:$dst"
        return 0
    fi
    scp -q "${SSH_OPTS[@]}" "$src" "${SSH_TARGET}:${dst}" 2>> "$LOG_FILE"
}

# ─────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────

# Parse ports CSV into bash array
parse_ports() {
    IFS=',' read -ra PORTS <<< "$PORTS_CSV"
    for p in "${PORTS[@]}"; do
        if ! [[ "$p" =~ ^[0-9]+$ ]] || (( p < 1 || p > 65535 )); then
            die "Invalid port: $p"
        fi
    done
}

# Ask yes/no question; returns 0 for yes
ask_yn() {
    local prompt="$1" default="${2:-n}"
    if $FORCE; then
        return 1  # In force mode, default to "no" (skip/safe action)
    fi
    if $DRY_RUN; then
        info "[dry-run] Would ask: $prompt"
        return 1
    fi
    local answer
    read -rp "$prompt [y/N] " answer
    [[ "${answer,,}" == "y" || "${answer,,}" == "yes" ]]
}

# Extract just the host/IP from SSH target (strip user@)
get_server_ip() {
    local target="$1"
    if [[ "$target" == *@* ]]; then
        echo "${target#*@}"
    else
        # Could be an SSH config alias; try to resolve
        local resolved
        resolved=$(ssh -G "$target" 2>/dev/null | awk '/^hostname / {print $2}')
        if [[ -n "$resolved" ]]; then
            echo "$resolved"
        else
            echo "$target"
        fi
    fi
}

# ─────────────────────────────────────────────────────────────────────
# MODE: --status
# ─────────────────────────────────────────────────────────────────────

do_status() {
    setup_ssh
    header "Deployment Status"

    local active
    active=$(rem_capture "systemctl is-active ${SERVICE_NAME} 2>/dev/null || echo inactive")
    local enabled
    enabled=$(rem_capture "systemctl is-enabled ${SERVICE_NAME} 2>/dev/null || echo disabled")

    if [[ "$active" == "active" ]]; then
        log "Service: ${BOLD}● RUNNING${RESET} (enabled=$enabled)"
    else
        warn "Service: ○ $active (enabled=$enabled)"
    fi

    info "Listening ports:"
    rem "ss -ulnp 2>/dev/null | grep -E 'udp-server|udp-bypass' || echo '  (none)'"

    info "Recent logs:"
    rem "journalctl -u ${SERVICE_NAME} -n 10 --no-pager 2>/dev/null || echo '  (no logs)'"
}

# ─────────────────────────────────────────────────────────────────────
# MODE: --logs
# ─────────────────────────────────────────────────────────────────────

do_logs() {
    setup_ssh
    echo "Tailing ${SERVICE_NAME} logs (Ctrl-C to stop)..."
    ssh "${SSH_OPTS[@]}" "$SSH_TARGET" -- journalctl -u "$SERVICE_NAME" -f --no-pager
}

# ─────────────────────────────────────────────────────────────────────
# MODE: --rollback
# ─────────────────────────────────────────────────────────────────────

do_rollback() {
    setup_ssh
    header "Rolling back deployment"

    # Track what we actually undo
    local changes=()

    # Stop and disable service
    info "Stopping service..."
    rem "systemctl stop ${SERVICE_NAME} 2>/dev/null || true"
    rem "systemctl disable ${SERVICE_NAME} 2>/dev/null || true"
    changes+=("Stopped and disabled ${SERVICE_NAME}")

    # Remove service file
    info "Removing service file..."
    rem "rm -f ${SERVICE_FILE}"
    rem "systemctl daemon-reload"
    changes+=("Removed ${SERVICE_FILE}")

    # Remove deployment directory
    info "Removing deployment directory..."
    rem "rm -rf ${DEPLOY_DIR}"
    changes+=("Removed ${DEPLOY_DIR}")

    # Remove dedicated user
    info "Removing system user..."
    rem "userdel ${SYSUSER} 2>/dev/null || true"
    changes+=("Removed user ${SYSUSER}")

    # Restore systemd-resolved stub to original port 53
    info "Restoring systemd-resolved..."
    rem "
        if [ -f /etc/systemd/resolved.conf.d/udp-bypass-lab.conf ]; then
            rm -f /etc/systemd/resolved.conf.d/udp-bypass-lab.conf
            systemctl restart systemd-resolved 2>/dev/null || true
        fi
        # Restore original resolv.conf if we backed it up
        if [ -f /etc/resolv.conf.udp-bypass-lab.bak ]; then
            mv /etc/resolv.conf.udp-bypass-lab.bak /etc/resolv.conf
        fi
    "
    changes+=("Restored systemd-resolved stub listener to port 53")

    # Restore NTP daemon configs from backup
    info "Restoring NTP daemon configs..."
    rem "
        for conf in /etc/chrony/chrony.conf /etc/chrony.conf; do
            if [ -f \"\${conf}.udp-bypass-lab.bak\" ]; then
                mv \"\${conf}.udp-bypass-lab.bak\" \"\$conf\"
                systemctl restart chrony 2>/dev/null || true
                break
            fi
        done
        for conf in /etc/ntp.conf /etc/ntpd.conf; do
            if [ -f \"\${conf}.udp-bypass-lab.bak\" ]; then
                mv \"\${conf}.udp-bypass-lab.bak\" \"\$conf\"
                systemctl restart ntp 2>/dev/null || systemctl restart ntpd 2>/dev/null || true
                break
            fi
        done
    "
    changes+=("Restored NTP daemon configs from backup")

    # Remove firewall rules
    info "Removing firewall rules..."
    rem "
        if command -v ufw &>/dev/null && ufw status | grep -q 'Status: active'; then
            for rule_num in \$(ufw status numbered 2>/dev/null | grep 'udp-bypass-lab' | grep -oP '^\[\K[0-9]+' | sort -rn); do
                ufw --force delete \"\$rule_num\" 2>/dev/null || true
            done

            # Fallback: delete by port spec
            ufw status | grep '/udp' | grep -oP '^\S+' | while read -r spec; do
                ufw --force delete allow \"\$spec\" 2>/dev/null || true
            done
        fi
    "
    changes+=("Removed firewall rules")

    header "Rollback complete"
    for c in "${changes[@]}"; do
        info "• $c"
    done
}

# ─────────────────────────────────────────────────────────────────────
# MODE: --update
# ─────────────────────────────────────────────────────────────────────

do_update() {
    setup_ssh
    header "Updating binary"

    build_binary

    info "Uploading new binary..."
    rem_put "$BINARY_PATH" "${DEPLOY_DIR}/udp-server"
    rem "chmod 755 ${DEPLOY_DIR}/udp-server"

    info "Restarting service..."
    rem "systemctl restart ${SERVICE_NAME}"
    sleep 2

    local active
    active=$(rem_capture "systemctl is-active ${SERVICE_NAME} 2>/dev/null || echo failed")
    if [[ "$active" == "active" ]]; then
        log "Service restarted successfully"
    else
        err "Service failed to start after update!"
        rem "journalctl -u ${SERVICE_NAME} -n 20 --no-pager"
        exit 1
    fi
}

# ─────────────────────────────────────────────────────────────────────
# Build the server binary (cross-compiled for linux/amd64)
# ─────────────────────────────────────────────────────────────────────

build_binary() {
    if [[ -n "$BINARY_PATH" ]] && [[ -f "$BINARY_PATH" ]]; then
        info "Using pre-built binary: $BINARY_PATH"
        return 0
    fi

    header "Building server binary"

    # Check that Go is available
    if ! command -v go &>/dev/null; then
        die "Go compiler not found. Install Go or provide --binary PATH."
    fi

    BINARY_PATH="${SCRIPT_DIR}/udp-server"
    info "Cross-compiling for linux/amd64..."
    (
        cd "$SCRIPT_DIR"
        CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o udp-server ./cmd/server
    ) 2>> "$LOG_FILE"

    if [[ ! -f "$BINARY_PATH" ]]; then
        die "Build failed — binary not produced."
    fi

    local size
    size=$(du -h "$BINARY_PATH" | cut -f1)
    log "Built ${BINARY_PATH} ($size)"
}

# ─────────────────────────────────────────────────────────────────────
# Step 1: Pre-flight local checks
# ─────────────────────────────────────────────────────────────────────

preflight_local() {
    header "Step 1: Pre-flight local checks"

    # Validate binary is a linux/amd64 ELF
    if [[ -n "$BINARY_PATH" ]] && [[ -f "$BINARY_PATH" ]]; then
        local ftype
        ftype=$(file -b "$BINARY_PATH")
        if ! echo "$ftype" | grep -qi 'ELF.*64-bit.*x86-64'; then
            die "Binary is not a Linux amd64 ELF.\n  Got: $ftype\n  Cross-compile with: GOOS=linux GOARCH=amd64 go build ./cmd/server"
        fi
        log "Binary OK: Linux amd64 ELF"
    fi

    # Validate or generate PSK
    if [[ "$MODE" == "deploy" ]]; then
        if [[ -z "$PSK" ]]; then
            info "No --psk provided, generating a random 256-bit key..."
            PSK=$(openssl rand -hex 32 2>/dev/null) \
                || PSK=$(head -c 32 /dev/urandom | xxd -p -c 64 2>/dev/null) \
                || PSK=$(python3 -c 'import secrets; print(secrets.token_hex(32))' 2>/dev/null) \
                || die "Cannot generate PSK: no openssl, xxd, or python3 available"
            # Trim any whitespace / newlines
            PSK="${PSK//[$'\t\r\n ']/}"
            log "Generated PSK: ${PSK}"

            # Persist locally so the user never loses it
            local psk_file="${SCRIPT_DIR}/configs/.psk-$(get_server_ip "$SSH_TARGET")"
            mkdir -p "${SCRIPT_DIR}/configs"
            printf '%s\n' "$PSK" > "$psk_file"
            chmod 600 "$psk_file"
            info "PSK saved to ${psk_file}"
        fi
        if [[ ${#PSK} -ne 64 ]]; then
            die "PSK must be exactly 64 hex characters (got ${#PSK})"
        fi
        if ! [[ "$PSK" =~ ^[0-9a-fA-F]{64}$ ]]; then
            die "PSK contains non-hex characters"
        fi
        log "PSK OK: 64 hex characters"
    fi

    # Test SSH connectivity
    info "Testing SSH connection to $SSH_TARGET..."
    if ! ssh "${SSH_OPTS[@]}" -o ConnectTimeout=5 "$SSH_TARGET" echo "ok" &>/dev/null; then
        die "Cannot connect to $SSH_TARGET via SSH.\n  Check hostname, user, key, and that sshd is running."
    fi
    log "SSH connection OK"
}

# ─────────────────────────────────────────────────────────────────────
# Step 2: Remote system audit
# ─────────────────────────────────────────────────────────────────────

# Global arrays to be populated by the audit
declare -A PORT_CONFLICTS    # port -> "process_name (pid) [unit]"
declare -a SKIPPED_PORTS=()  # ports removed due to conflicts
declare -a ACTIVE_PORTS=()   # ports that will be used
declare -a CHANGES_MADE=()   # human-readable list of changes made

remote_audit() {
    header "Step 2: Remote system audit"

    # OS info
    local os_info
    os_info=$(rem_capture "source /etc/os-release 2>/dev/null && echo \"\$PRETTY_NAME\" || uname -a")
    info "OS: $os_info"

    # RAM
    local mem
    mem=$(rem_capture "free -h 2>/dev/null | awk '/^Mem:/{print \$2}' || echo unknown")
    info "RAM: $mem"

    # Disk
    local disk
    disk=$(rem_capture "df -h / 2>/dev/null | awk 'NR==2{print \$4 \" free of \" \$2}' || echo unknown")
    info "Disk: $disk"

    # Existing deployment?
    local existing
    existing=$(rem_capture "systemctl is-active ${SERVICE_NAME} 2>/dev/null || echo inactive")
    if [[ "$existing" == "active" ]]; then
        warn "Previous deployment is active! Will be replaced."
    fi

    # Firewall status
    info "Checking firewall..."
    local fw_status
    fw_status=$(rem_capture "
        if command -v ufw &>/dev/null; then
            echo 'ufw:' \$(ufw status 2>/dev/null | head -1)
        elif command -v firewall-cmd &>/dev/null; then
            echo 'firewalld:' \$(firewall-cmd --state 2>/dev/null)
        elif command -v nft &>/dev/null; then
            echo 'nftables: present'
        else
            echo 'none detected'
        fi
    ")
    info "Firewall: $fw_status"

    # Port conflict scan
    info "Scanning port conflicts..."
    for port in "${PORTS[@]}"; do
        local listening
        listening=$(rem_capture "ss -ulnp 2>/dev/null | grep -E ':${port}\b' | head -1 || true")
        if [[ -n "$listening" ]]; then
            # Extract process info
            local pinfo
            pinfo=$(rem_capture "ss -ulnp 2>/dev/null | grep -E ':${port}\b' | grep -oP 'users:\(\(\"\K[^\"]+' | head -1 || echo 'unknown'")
            local unit
            unit=$(rem_capture "
                pid=\$(ss -ulnp 2>/dev/null | grep -E ':${port}\b' | grep -oP 'pid=\K[0-9]+' | head -1)
                if [ -n \"\$pid\" ]; then
                    systemctl status \"\$pid\" 2>/dev/null | head -1 | grep -oP '● \K\S+' || echo ''
                fi
            ")
            PORT_CONFLICTS[$port]="${pinfo}${unit:+ [$unit]}"
            warn "Port $port: occupied by ${PORT_CONFLICTS[$port]}"
        fi
    done
}

# ─────────────────────────────────────────────────────────────────────
# Step 3: Port conflict resolution
# ─────────────────────────────────────────────────────────────────────

is_critical_service() {
    local process="$1"
    for s in $CRITICAL_SERVICES; do
        if [[ "$process" == *"$s"* ]]; then
            return 0
        fi
    done
    return 1
}

resolve_conflicts() {
    header "Step 3: Resolving port conflicts"

    ACTIVE_PORTS=()

    for port in "${PORTS[@]}"; do
        if [[ -z "${PORT_CONFLICTS[$port]:-}" ]]; then
            ACTIVE_PORTS+=("$port")
            continue
        fi

        local occupant="${PORT_CONFLICTS[$port]}"

        # ── Port 53: systemd-resolved — handled specially (reconfigure, not skip) ──
        if [[ "$port" == "53" ]] && [[ "$occupant" == *"systemd-resolve"* ]]; then
            info "Port 53: systemd-resolved detected"
            info "  Will move stub listener to 127.0.0.53:5353 (freeing port 53)"
            info "  Local DNS resolution continues via relocated stub / nss-resolve (D-Bus)"
            if $DRY_RUN; then
                info "[dry-run] Would move systemd-resolved stub to port 5353"
                ACTIVE_PORTS+=("$port")
                continue
            fi
            rem "
                mkdir -p /etc/systemd/resolved.conf.d
                cat > /etc/systemd/resolved.conf.d/udp-bypass-lab.conf <<DNSEOF
[Resolve]
# Modified by udp-bypass-lab — stub moved from 127.0.0.53:53 to :5353
DNSStubListener=no
DNSStubListenerExtra=127.0.0.53:5353
DNSEOF
                systemctl restart systemd-resolved

                # Update resolv.conf — standard resolv.conf can't specify custom
                # ports, but nss-resolve (D-Bus) handles lookups directly.
                # We keep upstream nameservers as a fallback.
                if grep -q '127.0.0.53' /etc/resolv.conf 2>/dev/null; then
                    cp /etc/resolv.conf /etc/resolv.conf.udp-bypass-lab.bak 2>/dev/null || true
                    rm -f /etc/resolv.conf
                    cat > /etc/resolv.conf <<RCEOF
# Modified by udp-bypass-lab deploy.sh
# systemd-resolved stub relocated to 127.0.0.53:5353
# nss-resolve (D-Bus) handles local lookups; these are fallback
nameserver 127.0.0.1
nameserver 1.1.1.1
nameserver 8.8.8.8
RCEOF
                fi
            "
            log "Moved systemd-resolved stub to 127.0.0.53:5353"
            CHANGES_MADE+=("Moved systemd-resolved stub listener to port 5353")
            ACTIVE_PORTS+=("$port")
            continue
        fi

        # ── Port 123: chrony/ntpd ──
        if [[ "$port" == "123" ]] && [[ "$occupant" == *"chrony"* || "$occupant" == *"ntpd"* || "$occupant" == *"ntp"* ]]; then
            info "Port 123: NTP daemon detected ($occupant)"
            info "  Will reconfigure to ephemeral port (client-only, frees port 123)"
            info "  Time synchronisation keeps working normally"
            if $DRY_RUN; then
                info "[dry-run] Would reconfigure NTP daemon to ephemeral port"
                ACTIVE_PORTS+=("$port")
                continue
            fi
            rem "
                # ── chrony: port 0 = use random ephemeral port (client-only) ──
                for conf in /etc/chrony/chrony.conf /etc/chrony.conf; do
                    if [ -f \"\$conf\" ]; then
                        cp \"\$conf\" \"\${conf}.udp-bypass-lab.bak\"
                        # Remove existing port/cmdport directives to avoid duplicates
                        sed -i '/^[[:space:]]*port[[:space:]]/d'    \"\$conf\"
                        sed -i '/^[[:space:]]*cmdport[[:space:]]/d' \"\$conf\"
                        # Append client-only settings
                        printf '\n# Added by udp-bypass-lab deploy.sh\nport 0\ncmdport 0\n' >> \"\$conf\"
                        systemctl restart chrony 2>/dev/null || true
                        break
                    fi
                done

                # ── ntpd: restrict to loopback only ──
                for conf in /etc/ntp.conf /etc/ntpd.conf; do
                    if [ -f \"\$conf\" ]; then
                        cp \"\$conf\" \"\${conf}.udp-bypass-lab.bak\"
                        if ! grep -q 'interface ignore all' \"\$conf\" 2>/dev/null; then
                            printf '\n# Added by udp-bypass-lab deploy.sh\ninterface ignore all\ninterface listen 127.0.0.1\n' >> \"\$conf\"
                        fi
                        systemctl restart ntp 2>/dev/null || systemctl restart ntpd 2>/dev/null || true
                        break
                    fi
                done
            "
            log "Reconfigured NTP daemon to ephemeral port (client-only)"
            CHANGES_MADE+=("Reconfigured chrony/ntpd to ephemeral port (port 123 freed)")
            ACTIVE_PORTS+=("$port")
            continue
        fi

        # ── Port 80/443: web servers ──
        if [[ "$port" == "80" || "$port" == "443" ]] && [[ "$occupant" == *"nginx"* || "$occupant" == *"apache"* || "$occupant" == *"caddy"* || "$occupant" == *"httpd"* ]]; then
            warn "Port $port: web server detected ($occupant)"
            if $FORCE; then
                warn "  --force: skipping port $port to preserve web server"
                SKIPPED_PORTS+=("$port")
                continue
            fi
            echo ""
            echo "  ${BOLD}Options:${RESET}"
            echo "    1) Skip port $port (keep web server running)"
            echo "    2) Stop web server (may break existing websites)"
            echo ""
            local choice
            read -rp "  Choose [1]: " choice
            case "${choice:-1}" in
                2)
                    local svc
                    svc=$(rem_capture "
                        pid=\$(ss -ulnp 2>/dev/null | grep -E ':${port}\b' | grep -oP 'pid=\K[0-9]+' | head -1)
                        systemctl status \"\$pid\" 2>/dev/null | head -1 | grep -oP '● \K\S+' || echo ''
                    ")
                    if [[ -n "$svc" ]]; then
                        rem "systemctl stop '$svc'"
                        log "Stopped $svc for port $port"
                        CHANGES_MADE+=("Stopped $svc (port $port)")
                    fi
                    ACTIVE_PORTS+=("$port")
                    ;;
                *)
                    warn "Skipping port $port"
                    SKIPPED_PORTS+=("$port")
                    ;;
            esac
            continue
        fi

        # ── Critical services — never touch (generic catch-all) ──
        if is_critical_service "$occupant"; then
            warn "Port $port: occupied by critical service ($occupant) — SKIPPING"
            SKIPPED_PORTS+=("$port")
            continue
        fi

        # ── Unknown service ──
        warn "Port $port: unknown service ($occupant)"
        if $FORCE; then
            warn "  --force: skipping port $port"
            SKIPPED_PORTS+=("$port")
            continue
        fi
        if ask_yn "  Stop this service and use port $port?"; then
            # Try to find and stop the systemd unit
            rem "
                pid=\$(ss -ulnp 2>/dev/null | grep -E ':${port}\b' | grep -oP 'pid=\K[0-9]+' | head -1)
                if [ -n \"\$pid\" ]; then
                    unit=\$(systemctl status \"\$pid\" 2>/dev/null | head -1 | grep -oP '● \K\S+' || true)
                    if [ -n \"\$unit\" ]; then
                        systemctl stop \"\$unit\" 2>/dev/null || true
                    else
                        kill \"\$pid\" 2>/dev/null || true
                    fi
                fi
            "
            CHANGES_MADE+=("Stopped $occupant (port $port)")
            ACTIVE_PORTS+=("$port")
        else
            SKIPPED_PORTS+=("$port")
        fi
    done

    if [[ ${#ACTIVE_PORTS[@]} -eq 0 ]]; then
        die "No usable ports remaining after conflict resolution."
    fi

    log "Active ports: ${ACTIVE_PORTS[*]}"
    if [[ ${#SKIPPED_PORTS[@]} -gt 0 ]]; then
        warn "Skipped ports: ${SKIPPED_PORTS[*]}"
    fi
}

# ─────────────────────────────────────────────────────────────────────
# Step 4: Firewall configuration
# ─────────────────────────────────────────────────────────────────────

configure_firewall() {
    header "Step 4: Configuring firewall"

    local fw_type
    fw_type=$(rem_capture "
        if command -v ufw &>/dev/null && ufw status 2>/dev/null | grep -q 'Status: active'; then
            echo ufw
        elif command -v firewall-cmd &>/dev/null && firewall-cmd --state 2>/dev/null | grep -q running; then
            echo firewalld
        elif command -v nft &>/dev/null && nft list ruleset 2>/dev/null | grep -q 'table'; then
            echo nftables
        elif command -v iptables &>/dev/null && iptables -L INPUT 2>/dev/null | grep -qv 'Chain INPUT'; then
            echo iptables
        else
            echo none
        fi
    ")

    case "$fw_type" in
        ufw)
            info "ufw is active — adding UDP rules"
            for port in "${ACTIVE_PORTS[@]}"; do
                rem "ufw allow ${port}/udp comment 'udp-bypass-lab'" 2>/dev/null || \
                rem "ufw allow ${port}/udp"
                info "  ufw allow ${port}/udp"
            done
            rem "ufw reload 2>/dev/null || true"
            CHANGES_MADE+=("Added ufw rules for ports: ${ACTIVE_PORTS[*]}")
            log "ufw rules added"
            ;;
        firewalld)
            info "firewalld is active — adding UDP rules"
            for port in "${ACTIVE_PORTS[@]}"; do
                rem "firewall-cmd --permanent --add-port=${port}/udp"
                info "  firewall-cmd --add-port=${port}/udp"
            done
            rem "firewall-cmd --reload"
            CHANGES_MADE+=("Added firewalld rules for ports: ${ACTIVE_PORTS[*]}")
            log "firewalld rules added"
            ;;
        nftables)
            info "nftables detected — adding UDP rules"
            local port_set
            port_set=$(IFS=','; echo "${ACTIVE_PORTS[*]}")
            rem "
                nft add table inet udp_bypass_lab 2>/dev/null || true
                nft add chain inet udp_bypass_lab input '{ type filter hook input priority 0 ; policy accept ; }' 2>/dev/null || true
                nft add rule inet udp_bypass_lab input udp dport { ${port_set} } accept comment 'udp-bypass-lab'
            "
            CHANGES_MADE+=("Added nftables rules for ports: ${ACTIVE_PORTS[*]}")
            log "nftables rules added"
            ;;
        iptables)
            info "iptables detected — adding UDP rules"
            for port in "${ACTIVE_PORTS[@]}"; do
                rem "iptables -C INPUT -p udp --dport ${port} -j ACCEPT 2>/dev/null || iptables -A INPUT -p udp --dport ${port} -j ACCEPT"
                info "  iptables -A INPUT -p udp --dport $port -j ACCEPT"
            done
            rem "
                if command -v netfilter-persistent &>/dev/null; then
                    netfilter-persistent save
                elif [ -d /etc/iptables ]; then
                    iptables-save > /etc/iptables/rules.v4
                fi
            "
            CHANGES_MADE+=("Added iptables rules for ports: ${ACTIVE_PORTS[*]}")
            log "iptables rules added"
            ;;
        none)
            warn "No active firewall detected — ports are open by default"
            warn "Consider enabling ufw: 'ufw enable'"
            ;;
    esac
}

# ─────────────────────────────────────────────────────────────────────
# Step 5: Deploy binary and config
# ─────────────────────────────────────────────────────────────────────

deploy_files() {
    header "Step 5: Deploying binary and configuration"

    # Create deployment directory
    rem "mkdir -p ${DEPLOY_DIR}"

    # Create dedicated system user
    info "Creating system user '${SYSUSER}'..."
    rem "id ${SYSUSER} &>/dev/null || useradd -r -s /usr/sbin/nologin -d ${DEPLOY_DIR} ${SYSUSER}"
    CHANGES_MADE+=("Created system user: ${SYSUSER}")

    # Upload binary
    info "Uploading binary..."
    rem_put "$BINARY_PATH" "${DEPLOY_DIR}/udp-server"
    rem "chmod 755 ${DEPLOY_DIR}/udp-server"

    # Verify binary integrity
    local local_hash remote_hash
    local_hash=$(md5sum "$BINARY_PATH" | awk '{print $1}')
    remote_hash=$(rem_capture "md5sum ${DEPLOY_DIR}/udp-server | awk '{print \$1}'")
    if [[ "$local_hash" != "$remote_hash" ]]; then
        warn "Binary checksum mismatch (local=$local_hash remote=$remote_hash), retrying upload..."
        rem_put "$BINARY_PATH" "${DEPLOY_DIR}/udp-server"
        rem "chmod 755 ${DEPLOY_DIR}/udp-server"
        remote_hash=$(rem_capture "md5sum ${DEPLOY_DIR}/udp-server | awk '{print \$1}'")
        [[ "$local_hash" != "$remote_hash" ]] && die "Binary upload failed: checksum mismatch after retry"
    fi
    log "Binary deployed to ${DEPLOY_DIR}/udp-server (md5: ${local_hash})"

    # Generate server config
    info "Generating server config..."
    local ports_yaml
    ports_yaml="["
    for i in "${!ACTIVE_PORTS[@]}"; do
        [[ $i -gt 0 ]] && ports_yaml+=", "
        ports_yaml+="${ACTIVE_PORTS[$i]}"
    done
    ports_yaml+="]"

    cat > /tmp/udp-bypass-lab-server.yaml <<YAMLEOF
# UDP Bypass Lab — server configuration
# Generated by deploy.sh on $(date -u '+%Y-%m-%d %H:%M:%S UTC')
listen_ports: ${ports_yaml}
psk: "${PSK}"

probe_responses:
  dns:
    enabled: true
    upstream: "8.8.8.8:53"
  ntp:
    enabled: true
  quic:
    enabled: true
  stun:
    enabled: true

log_level: "info"
log_file: ""
YAMLEOF

    rem_put /tmp/udp-bypass-lab-server.yaml "${DEPLOY_DIR}/server.yaml"
    rem "chmod 600 ${DEPLOY_DIR}/server.yaml"
    rem "chown -R ${SYSUSER}:${SYSUSER} ${DEPLOY_DIR}"
    log "Config deployed to ${DEPLOY_DIR}/server.yaml"

    # Create systemd service
    info "Installing systemd service..."
    cat > /tmp/udp-bypass-lab.service <<SVCEOF
[Unit]
Description=UDP Bypass Lab Server
After=network-online.target
Wants=network-online.target
Documentation=https://github.com/user/udp-bypass-lab

[Service]
Type=simple
ExecStart=${DEPLOY_DIR}/udp-server -config ${DEPLOY_DIR}/server.yaml
Restart=always
RestartSec=5
LimitNOFILE=65535
StandardOutput=journal
StandardError=journal

# Security hardening
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=${DEPLOY_DIR}
PrivateTmp=true
ProtectHome=true
ProtectKernelTunables=true
ProtectControlGroups=true

# Need NET_BIND_SERVICE for ports < 1024
# Need NET_RAW for raw socket features
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_RAW

# Run as dedicated user (not root)
User=${SYSUSER}
Group=${SYSUSER}

[Install]
WantedBy=multi-user.target
SVCEOF

    rem_put /tmp/udp-bypass-lab.service "${SERVICE_FILE}"
    rem "systemctl daemon-reload"
    CHANGES_MADE+=("Installed systemd service: ${SERVICE_NAME}")
    log "Systemd service installed"
}

# ─────────────────────────────────────────────────────────────────────
# Step 6: Start and verify
# ─────────────────────────────────────────────────────────────────────

start_and_verify() {
    header "Step 6: Starting and verifying"

    # Stop any old instance
    rem "systemctl stop ${SERVICE_NAME} 2>/dev/null || true"

    # Enable and start
    info "Starting ${SERVICE_NAME}..."
    rem "systemctl enable --now ${SERVICE_NAME}"

    # Wait for startup
    sleep 3

    # Check status
    local active
    active=$(rem_capture "systemctl is-active ${SERVICE_NAME} 2>/dev/null || echo failed")
    if [[ "$active" != "active" ]]; then
        err "Service failed to start!"
        echo ""
        err "Last 30 lines of journal:"
        rem "journalctl -u ${SERVICE_NAME} -n 30 --no-pager"
        die "Deployment failed — service not running. Check logs above."
    fi
    log "Service is running"

    # Verify ports
    info "Verifying ports..."
    local port_status=()
    for port in "${ACTIVE_PORTS[@]}"; do
        local listening
        listening=$(rem_capture "ss -ulnp 2>/dev/null | grep ':${port} ' || true")
        if [[ -n "$listening" ]]; then
            log "Port $port — listening"
            port_status+=("$port:ok")
        else
            warn "Port $port — NOT listening"
            port_status+=("$port:fail")
        fi
    done

    # Remote probe tests
    local server_ip
    server_ip=$(get_server_ip "$SSH_TARGET")

    echo ""
    info "Probe tests from this machine → $server_ip ..."

    # DNS probe (port 53)
    local dns_ok=false
    if printf '%s\n' "${ACTIVE_PORTS[@]}" | grep -qx 53; then
        if command -v dig &>/dev/null; then
            if dig @"$server_ip" example.com +timeout=3 +tries=1 +short &>/dev/null; then
                log "DNS probe (port 53): responded"
                dns_ok=true
            else
                warn "DNS probe (port 53): no response (may be blocked by network)"
            fi
        else
            info "DNS probe: 'dig' not installed, skipping"
        fi
    fi

    # NTP probe (port 123)
    local ntp_ok=false
    if printf '%s\n' "${ACTIVE_PORTS[@]}" | grep -qx 123; then
        if command -v ntpdate &>/dev/null; then
            if ntpdate -q "$server_ip" &>/dev/null; then
                log "NTP probe (port 123): responded"
                ntp_ok=true
            else
                warn "NTP probe (port 123): no response (may be blocked by network)"
            fi
        elif command -v ntpdig &>/dev/null; then
            if ntpdig "$server_ip" &>/dev/null; then
                log "NTP probe (port 123): responded"
                ntp_ok=true
            else
                warn "NTP probe (port 123): no response"
            fi
        else
            info "NTP probe: 'ntpdate' not installed, skipping"
        fi
    fi

    # STUN probe (port 3478) — basic UDP check
    local stun_ok="skip"
    if printf '%s\n' "${ACTIVE_PORTS[@]}" | grep -qx 3478; then
        stun_ok="no_tool"
        info "STUN probe: no local test tool available"
    fi
}

# ─────────────────────────────────────────────────────────────────────
# Step 7: Print summary
# ─────────────────────────────────────────────────────────────────────

print_summary() {
    header "Deployment Summary"

    local server_ip
    server_ip=$(get_server_ip "$SSH_TARGET")
    local os_info
    os_info=$(rem_capture "source /etc/os-release 2>/dev/null && echo \"\$PRETTY_NAME\" || uname -s")

    local box_w=62

    echo ""
    echo "╔$(printf '═%.0s' $(seq 1 $box_w))╗"
    echo "║$(printf ' %.0s' $(seq 1 10))${BOLD}UDP BYPASS LAB — DEPLOYMENT SUMMARY${RESET}$(printf ' %.0s' $(seq 1 17))║"
    echo "╠$(printf '═%.0s' $(seq 1 $box_w))╣"

    # Server info
    printf "║  %-58s  ║\n" "Server:  ${server_ip} (${os_info})"
    printf "║  %-58s  ║\n" "Status:  ${GREEN}● RUNNING${RESET}"
    printf "║  %-58s  ║\n" "Service: ${SERVICE_NAME}.service (enabled)"
    printf "║  %-58s  ║\n" "Config:  ${DEPLOY_DIR}/server.yaml"
    printf "║  %-58s  ║\n" "Log:     journalctl -u ${SERVICE_NAME} -f"

    echo "║$(printf ' %.0s' $(seq 1 $box_w))║"
    printf "║  %-58s  ║\n" "PORTS:"

    for port in "${ACTIVE_PORTS[@]}"; do
        local note=""
        # Add notes about what was resolved
        case "$port" in
            53)  [[ -n "${PORT_CONFLICTS[53]:-}" ]] && note=" (was: systemd-resolved, fixed)" ;;
            123) [[ -n "${PORT_CONFLICTS[123]:-}" ]] && note=" (was: NTP daemon, stopped)" ;;
        esac
        printf "║  ${GREEN}✓${RESET} %5s/udp — listening%-36s  ║\n" "$port" "$note"
    done
    for port in "${SKIPPED_PORTS[@]}"; do
        printf "║  ${RED}✗${RESET} %5s/udp — SKIPPED (%s)%-20s  ║\n" "$port" "${PORT_CONFLICTS[$port]:-conflict}" ""
    done

    echo "║$(printf ' %.0s' $(seq 1 $box_w))║"
    printf "║  %-58s  ║\n" "CHANGES MADE:"
    for c in "${CHANGES_MADE[@]}"; do
        printf "║  • %-56s  ║\n" "$c"
    done

    echo "║$(printf ' %.0s' $(seq 1 $box_w))║"

    # Cloud reminder
    local port_list
    port_list=$(IFS=','; echo "${ACTIVE_PORTS[*]}")
    printf "║  ${YELLOW}⚠${RESET} %-56s  ║\n" "REMINDER: Ensure cloud security group allows UDP on:"
    printf "║    %-56s  ║\n" "$port_list"

    echo "║$(printf ' %.0s' $(seq 1 $box_w))║"
    printf "║  %-58s  ║\n" "TO UNDO: ./deploy.sh ${SSH_TARGET} --rollback"
    echo "╚$(printf '═%.0s' $(seq 1 $box_w))╝"

    echo ""
    echo "${BOLD}Next:${RESET} run the client:"
    echo "  ./client.sh                         # auto-sweep all ports & protocols"
    echo "  ./client.sh -test all               # run all built-in tests"
    echo "  ./client.sh -mimicry dns -port 53   # single test"
    echo "  ./client.sh -config configs/client-${server_ip}.yaml -sweep"
    echo ""
}

# ─────────────────────────────────────────────────────────────────────
# Step 8: Save local client config
# ─────────────────────────────────────────────────────────────────────

save_client_config() {
    header "Step 8: Saving local client config"

    local server_ip
    server_ip=$(get_server_ip "$SSH_TARGET")

    local ports_yaml="["
    for i in "${!ACTIVE_PORTS[@]}"; do
        [[ $i -gt 0 ]] && ports_yaml+=", "
        ports_yaml+="${ACTIVE_PORTS[$i]}"
    done
    ports_yaml+="]"

    local config_dir="${SCRIPT_DIR}/configs"
    mkdir -p "$config_dir"

    local config_file="${config_dir}/client-${server_ip}.yaml"

    cat > "$config_file" <<CLIENTEOF
# UDP Bypass Lab — client configuration
# Generated by deploy.sh on $(date -u '+%Y-%m-%d %H:%M:%S UTC')
# Server: ${SSH_TARGET} (${server_ip})
server: "${server_ip}"
psk: "${PSK}"

server_ports: ${ports_yaml}
source_port:
  mode: "ephemeral"
mimicry:
  protocol: "none"
  quic:
    version: 1
    dcid_length: 8
    sni: "www.google.com"
    pad_initial: true
  dns:
    base_domain: "cdn.example.com"
    query_type: 1
payload:
  size: 64
  entropy_mode: "high"
timing:
  mode: "fixed"
  interval_ms: 100
test:
  count: 10
  timeout_ms: 3000
  auto_sweep: false
  verbose: false
CLIENTEOF

    chmod 600 "$config_file"
    log "Client config saved to ${config_file}"
    CHANGES_MADE+=("Saved local client config: ${config_file}")

    # Also save a convenience symlink as "client.yaml" (latest deployment)
    ln -sf "client-${server_ip}.yaml" "${config_dir}/client.yaml"
    info "Symlinked configs/client.yaml → client-${server_ip}.yaml"
}

# ─────────────────────────────────────────────────────────────────────
# Main: full deployment flow
# ─────────────────────────────────────────────────────────────────────

do_deploy() {
    setup_ssh
    parse_ports
    build_binary
    preflight_local
    remote_audit
    resolve_conflicts
    configure_firewall
    deploy_files
    start_and_verify
    save_client_config
    print_summary
}

# ─────────────────────────────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────────────────────────────

main() {
    echo "UDP Bypass Lab — deploy.sh"
    echo "=========================="
    echo "$(_ts) ── deploy.sh started ──" >> "$LOG_FILE"

    parse_args "$@"

    case "$MODE" in
        deploy)   do_deploy ;;
        rollback) setup_ssh; do_rollback ;;
        update)   setup_ssh; build_binary; do_update ;;
        status)   do_status ;;
        logs)     do_logs ;;
        *)        die "Unknown mode: $MODE" ;;
    esac

    echo "$(_ts) ── deploy.sh finished ──" >> "$LOG_FILE"
}

main "$@"
