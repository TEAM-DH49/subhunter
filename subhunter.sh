#!/usr/bin/env bash

# ============================================================
#  SubHunter — Subdomain Discovery, Liveness & Takeover
#  (hardened + extended)
# ============================================================
# Authorized security testing only.

set -Eeuo pipefail
IFS=$'\n\t'

VERSION="2.0.0"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
SCRIPT_NAME=$(basename "$0")

RED=$'\033[0;31m'
GREEN=$'\033[0;32m'
YELLOW=$'\033[1;33m'
CYAN=$'\033[0;36m'
MAGENTA=$'\033[0;35m'
BOLD=$'\033[1m'
NC=$'\033[0m'

DOMAIN=""
OUTDIR=""
WORDLIST=""
THREADS=50
RESOLVE_ONLY=false
SKIP_ENUM=false
SUBFILE=""
DO_INSTALL=false
PORT_SCAN=false
DEEP=false
PASSIVE_ONLY=false
RATE_LIMIT=0
TIMEOUT_SECONDS=10

# initialized early so summary never crashes under set -u
ALL_SUBS=""
LIVE_SUBS=""
RESOLVED=""
CNAME_FILE=""
TAKEOVER_FILE=""
DANGLING_FILE=""
LOGFILE=""

banner() {
    echo -e "${CYAN}${BOLD}"
    cat << 'EOF'
   ___       __  __  __            __
  / __/__ __/ / / / / /_ _____  / /____ ____
 _\ \/ // / _ \/ _ \/ // / _ \/ __/ -_) __/
/___/\_,_/_.__/_//_/\_,_/_//_/\__/\__/_/

  Subdomain Discovery | Liveness | Takeover
  Telegram: https://t.me/haxshadow
EOF
    echo -e "  v${VERSION}${NC}"
}

usage() {
    local exit_code="${1:-0}"
    cat <<EOF
${BOLD}Usage:${NC}
  $SCRIPT_NAME -d <domain> [options]

${BOLD}Options:${NC}
  -d <domain>       Target domain (required)
  -o <dir>          Output directory (default: ./subhunter_results/<domain>)
  -w <wordlist>     Custom wordlist for DNS brute-force/permutation seed
  -t <threads>      Thread count (default: 50)
  -r                Resolve/liveness only — skip takeover checks
  -s                Skip subdomain enumeration, use existing file with -f
  -f <file>         Existing subdomain list file (one per line)
  -p                Optional port scan on resolved hosts (naabu/nmap)
  -D                Deep mode (extra passive sources + permutation if alterx exists)
  -P                Passive-only (no brute-force / no active port scan)
  --install         Install missing tools then continue
  --timeout <sec>   HTTP/DNS timeout seconds (default: 10)
  -h, --help        Show this help

${BOLD}Examples:${NC}
  $SCRIPT_NAME -d example.com
  $SCRIPT_NAME -d example.com -t 100 -o /tmp/results --install
  $SCRIPT_NAME -d example.com -s -f my_subs.txt
  $SCRIPT_NAME -d example.com -D -p
EOF
    exit "$exit_code"
}

log() {
    local msg="$1"
    echo -e "$msg"
    if [[ -n "${LOGFILE:-}" ]]; then
        printf '%s %s\n' "$(date '+%H:%M:%S')" "$msg" | sed 's/\x1B\[[0-9;]*m//g' >> "$LOGFILE"
    fi
}

warn() { log "${YELLOW}[!] $*${NC}"; }
info() { log "${CYAN}[*] $*${NC}"; }
ok()   { log "${GREEN}[+] $*${NC}"; }
bad()  { log "${RED}[-] $*${NC}"; }

have() { command -v "$1" >/dev/null 2>&1; }

count_lines() {
    local f="$1"
    if [[ -f "$f" ]]; then
        wc -l < "$f" | tr -d ' '
    else
        echo 0
    fi
}

safe_touch() {
    local f="$1"
    mkdir -p "$(dirname "$f")"
    : > "$f"
}

sanitize_domain() {
    local d="$1"
    d="${d#http://}"
    d="${d#https://}"
    d="${d%%/*}"
    d="${d%%:*}"
    d="${d#.}"
    d="${d%.}"
    d=$(printf '%s' "$d" | tr '[:upper:]' '[:lower:]')
    printf '%s' "$d"
}

valid_domain() {
    local d="$1"
    [[ "$d" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$ ]]
}

valid_threads() {
    [[ "$1" =~ ^[0-9]+$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 500 ]
}

require_arg() {
    local opt="$1" val="${2:-}"
    if [[ -z "$val" || "$val" == -* ]]; then
        echo -e "${RED}[!] Option $opt requires a value${NC}" >&2
        exit 1
    fi
}

run_timeout() {
    local secs="$1"; shift
    if have timeout; then
        if timeout --help 2>&1 | grep -q -- '--preserve-status'; then
            timeout --preserve-status "$secs" "$@"
        else
            timeout "$secs" "$@"
        fi
    elif have gtimeout; then
        if gtimeout --help 2>&1 | grep -q -- '--preserve-status'; then
            gtimeout --preserve-status "$secs" "$@"
        else
            gtimeout "$secs" "$@"
        fi
    else
        "$@"
    fi
}

append_unique() {
    # append stdin lines to file, normalized
    local out="$1"
    mkdir -p "$(dirname "$out")"
    if have anew; then
        tr -d '\r' | sed '/^$/d' | anew "$out" >/dev/null || true
    else
        tr -d '\r' | sed '/^$/d' >> "$out"
    fi
}

normalize_domains() {
    # reads stdin, prints valid-ish subdomains for target
    local target="$1"
    local escaped
    escaped=$(printf '%s' "$target" | sed 's/[.[\*^$()+?{|\\]/\\&/g')
    tr -d '\r' \
        | tr '[:upper:]' '[:lower:]' \
        | sed 's/^\*\.\+//' \
        | sed 's/^https\?:\/\///; s/^http\?:\/\///; s/\/.*$//' \
        | sed 's/:[0-9]\+$//' \
        | sed 's/\.$//' \
        | grep -E '^[a-z0-9.-]+$' \
        | grep -E "(^|[a-z0-9-]+\\.)${escaped}$" \
        || true
}

dedupe_file() {
    local f="$1"
    [[ -f "$f" ]] || return 0
    local tmp
    tmp=$(mktemp "${TMPDIR:-/tmp}/subhunter.XXXXXX")
    if sort -u "$f" > "$tmp"; then
        mv "$tmp" "$f"
    else
        rm -f "$tmp"
        return 1
    fi
}

check_tool() {
    local t="$1"
    if have "$t"; then
        echo -e "  ${GREEN}[+]${NC} $t"
        return 0
    else
        echo -e "  ${RED}[-]${NC} $t"
        return 1
    fi
}

detect_pkg_manager() {
    if have apt-get; then echo apt
    elif have dnf; then echo dnf
    elif have yum; then echo yum
    elif have pacman; then echo pacman
    elif have brew; then echo brew
    elif have apk; then echo apk
    else echo none
    fi
}

install_prereqs() {
    local pm
    pm=$(detect_pkg_manager)
    info "Package manager: $pm"
    case "$pm" in
        apt)
            sudo apt-get update -y >/dev/null 2>&1 || true
            sudo apt-get install -y curl dnsutils jq python3 git unzip ca-certificates nmap >/dev/null 2>&1 || true
            ;;
        dnf)
            sudo dnf install -y curl bind-utils jq python3 git unzip ca-certificates nmap >/dev/null 2>&1 || true
            ;;
        yum)
            sudo yum install -y curl bind-utils jq python3 git unzip ca-certificates nmap >/dev/null 2>&1 || true
            ;;
        pacman)
            sudo pacman -Sy --noconfirm curl bind-tools jq python git unzip ca-certificates nmap >/dev/null 2>&1 || true
            ;;
        brew)
            brew install curl bind jq python git nmap >/dev/null 2>&1 || true
            ;;
        apk)
            sudo apk add --no-cache curl bind-tools jq python3 git unzip ca-certificates nmap >/dev/null 2>&1 || true
            ;;
        none)
            warn "No supported package manager detected; skipping OS package install"
            ;;
    esac
}

install_go_tool() {
    local bin="$1" pkg="$2"
    local force="${3:-false}"
    if [[ "$force" != "true" ]] && have "$bin"; then return 0; fi
    if ! have go; then
        warn "Go not installed; cannot install $bin ($pkg)"
        return 1
    fi
    info "Installing $bin ..."
    GO111MODULE=on go install "$pkg" >/dev/null 2>&1 || {
        warn "go install failed for $bin"
        return 1
    }
    return 0
}

install_findomain() {
    have findomain && return 0
    local os arch url tmp
    os=$(uname -s | tr '[:upper:]' '[:lower:]')
    arch=$(uname -m)
    case "$os" in
        linux) os="linux" ;;
        darwin) os="osx" ;;
        *) warn "findomain auto-install unsupported on OS=$os"; return 1 ;;
    esac
    case "$arch" in
        x86_64|amd64) arch="" ;;
        aarch64|arm64) arch="-aarch64" ;;
        *) warn "findomain auto-install unsupported on arch=$arch"; return 1 ;;
    esac
    url="https://github.com/Findomain/Findomain/releases/latest/download/findomain-${os}${arch}.zip"
    tmp=$(mktemp -d "${TMPDIR:-/tmp}/findomain.XXXXXX")
    info "Installing findomain from release ..."
    if have curl && curl -fsSL "$url" -o "$tmp/findomain.zip"; then
        if have unzip; then
            unzip -oq "$tmp/findomain.zip" -d "$tmp" || true
        elif have python3; then
            python3 -m zipfile -e "$tmp/findomain.zip" "$tmp" >/dev/null 2>&1 || true
        fi
        local bin
        bin=$(find "$tmp" -type f -name 'findomain*' | head -1 || true)
        if [[ -n "$bin" ]]; then
            chmod +x "$bin"
            local dest="${HOME}/.local/bin"
            mkdir -p "$dest"
            mv "$bin" "$dest/findomain"
            export PATH="$PATH:$dest"
            ok "findomain installed to $dest/findomain"
        else
            warn "findomain binary not found after download"
        fi
    else
        warn "findomain download failed"
    fi
    rm -rf "$tmp"
}

install_missing() {
    echo -e "\n${YELLOW}[*] Install missing tools now? (y/n)${NC}"
    local ans="n"
    if [[ -t 0 ]]; then
        read -r ans || ans="n"
    else
        warn "Non-interactive shell detected; skipping install prompt (use --install in an interactive terminal)."
        return 0
    fi
    [[ "$ans" != "y" ]] && { echo "Skipping install."; return 0; }

    install_prereqs

    if ! have go; then
        warn "Go is not installed. Install Go first: https://go.dev/dl/ (needed for ProjectDiscovery/tomnomnom tools)"
    fi

    # Go tools
    install_go_tool subfinder  "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest" || true
    if [[ "${HAS_HTTPX:-false}" == false ]]; then
        install_go_tool httpx "github.com/projectdiscovery/httpx/cmd/httpx@latest" true || true
    else
        install_go_tool httpx "github.com/projectdiscovery/httpx/cmd/httpx@latest" || true
    fi
    install_go_tool dnsx       "github.com/projectdiscovery/dnsx/cmd/dnsx@latest" || true
    install_go_tool nuclei     "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest" || true
    install_go_tool naabu      "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest" || true
    install_go_tool assetfinder "github.com/tomnomnom/assetfinder@latest" || true
    install_go_tool anew       "github.com/tomnomnom/anew@latest" || true
    install_go_tool waybackurls "github.com/tomnomnom/waybackurls@latest" || true
    install_go_tool subjack    "github.com/haccer/subjack@latest" || true
    install_go_tool amass      "github.com/owasp-amass/amass/v4/...@master" || true
    install_go_tool alterx     "github.com/projectdiscovery/alterx/cmd/alterx@latest" || true

    install_findomain || true

    # ensure GOPATH/bin is in PATH for this run
    if have go; then
        export PATH="$PATH:$(go env GOPATH 2>/dev/null)/bin:${HOME}/.local/bin"
    else
        export PATH="$PATH:${HOME}/.local/bin"
    fi
    hash -r 2>/dev/null || true
    ok "Install pass complete."
}

# ── Parse Args ──────────────────────────────────────────────
while [[ $# -gt 0 ]]; do
    case "$1" in
        -d) require_arg "$1" "${2:-}"; DOMAIN="$2"; shift 2 ;;
        -o) require_arg "$1" "${2:-}"; OUTDIR="$2"; shift 2 ;;
        -w) require_arg "$1" "${2:-}"; WORDLIST="$2"; shift 2 ;;
        -t) require_arg "$1" "${2:-}"; THREADS="$2"; shift 2 ;;
        -f) require_arg "$1" "${2:-}"; SUBFILE="$2"; shift 2 ;;
        -r) RESOLVE_ONLY=true; shift ;;
        -s) SKIP_ENUM=true; shift ;;
        -p) PORT_SCAN=true; shift ;;
        -D) DEEP=true; shift ;;
        -P) PASSIVE_ONLY=true; shift ;;
        --install) DO_INSTALL=true; shift ;;
        --timeout) require_arg "$1" "${2:-}"; TIMEOUT_SECONDS="$2"; shift 2 ;;
        -h|--help) usage 0 ;;
        --) shift; break ;;
        -*) echo -e "${RED}[!] Unknown option: $1${NC}" >&2; usage 2 ;;
        *)  echo -e "${RED}[!] Unexpected argument: $1${NC}" >&2; usage 2 ;;
    esac
done

DOMAIN=$(sanitize_domain "$DOMAIN")
[[ -z "$DOMAIN" ]] && { echo -e "${RED}[!] -d <domain> is required${NC}" >&2; usage 2; }
valid_domain "$DOMAIN" || { echo -e "${RED}[!] Invalid domain: $DOMAIN${NC}" >&2; exit 1; }
valid_threads "$THREADS" || { echo -e "${RED}[!] Invalid thread count: $THREADS (1-500)${NC}" >&2; exit 1; }
[[ "$TIMEOUT_SECONDS" =~ ^[0-9]+$ ]] && [ "$TIMEOUT_SECONDS" -ge 1 ] && [ "$TIMEOUT_SECONDS" -le 300 ] || { echo -e "${RED}[!] Invalid timeout: $TIMEOUT_SECONDS (1-300)${NC}" >&2; exit 1; }

if [[ "$SKIP_ENUM" == true && -z "$SUBFILE" ]]; then
    echo -e "${RED}[!] -s requires -f <file>${NC}" >&2
    exit 1
fi
if [[ -n "$SUBFILE" && ! -f "$SUBFILE" ]]; then
    echo -e "${RED}[!] Subdomain file not found: $SUBFILE${NC}" >&2
    exit 1
fi
if [[ -n "$WORDLIST" && ! -f "$WORDLIST" ]]; then
    echo -e "${RED}[!] Wordlist not found: $WORDLIST${NC}" >&2
    exit 1
fi

# safe default output dir (sanitize path component)
SAFE_DOMAIN=$(printf '%s' "$DOMAIN" | tr -cd 'a-zA-Z0-9._-')
[[ -z "$OUTDIR" ]] && OUTDIR="./subhunter_results/${SAFE_DOMAIN}"
mkdir -p "$OUTDIR"

LOGFILE="$OUTDIR/subhunter.log"
ALL_SUBS="$OUTDIR/all_subdomains.txt"
LIVE_SUBS="$OUTDIR/live_subdomains.txt"
RESOLVED="$OUTDIR/resolved.txt"
CNAME_FILE="$OUTDIR/cnames.txt"
TAKEOVER_FILE="$OUTDIR/takeover_vulnerable.txt"
DANGLING_FILE="$OUTDIR/dangling_cnames.txt"
: > "$LOGFILE"

# ── Main ────────────────────────────────────────────────────
banner
log "${BOLD}Target:${NC}  $DOMAIN"
log "${BOLD}Output:${NC}  $OUTDIR"
log "${BOLD}Threads:${NC} $THREADS"
log "${BOLD}Time:${NC}    $(date)"
echo ""

# ── Dependency Check ────────────────────────────────────────
info "Checking tools..."
MISSING=0
for tool in subfinder amass assetfinder findomain httpx dnsx nuclei subjack naabu anew curl dig; do
    check_tool "$tool" || MISSING=1
done

if [[ "$DO_INSTALL" == true || "$MISSING" -eq 1 ]]; then
    if [[ "$DO_INSTALL" == true ]]; then
        install_missing
    else
        warn "Some tools are missing. Run with --install to auto-install, or install manually."
    fi
fi
echo ""

# Re-check key availability after install attempt
HAS_SUBFINDER=false; have subfinder && HAS_SUBFINDER=true
HAS_AMASS=false;     have amass && HAS_AMASS=true
HAS_ASSETFINDER=false; have assetfinder && HAS_ASSETFINDER=true
HAS_FINDOMAIN=false; have findomain && HAS_FINDOMAIN=true
HAS_HTTPX=false;     have httpx && HAS_HTTPX=true
HAS_DNSX=false;      have dnsx && HAS_DNSX=true
HAS_NUCLEI=false;    have nuclei && HAS_NUCLEI=true
HAS_SUBJACK=false;   have subjack && HAS_SUBJACK=true
HAS_NAABU=false;     have naabu && HAS_NAABU=true
HAS_ANEW=false;      have anew && HAS_ANEW=true
HAS_DIG=false;       have dig && HAS_DIG=true
HAS_CURL=false;      have curl && HAS_CURL=true
HAS_JQ=false;        have jq && HAS_JQ=true
HAS_PYTHON=false;    have python3 && HAS_PYTHON=true

strip_ansi_file() {
    local f="$1"
    [[ -f "$f" ]] || return 0
    local tmp
    tmp=$(mktemp "${TMPDIR:-/tmp}/subhunter.XXXXXX")
    sed -E $'s/\x1B\\[[0-9;]*[A-Za-z]//g' "$f" > "$tmp" 2>/dev/null && mv "$tmp" "$f" || rm -f "$tmp"
}

is_pd_httpx() {
    local bin="$1"
    [[ -n "$bin" && -x "$bin" ]] || return 1
    local help_out ver_out
    help_out=$("$bin" -h 2>&1 | head -n 120 || true)
    ver_out=$("$bin" -version 2>&1 | head -n 40 || true)
    printf '%s\n%s' "$help_out" "$ver_out" | grep -qi 'pip install .httpx\[cli\]' && return 1
    printf '%s\n%s' "$help_out" "$ver_out" | grep -qi 'projectdiscovery\.io' && return 0
    printf '%s' "$help_out" | grep -q -- '-status-code' && printf '%s' "$help_out" | grep -qE '(^|[[:space:]])-l[,[:space:]]| -list| -silent| -threads'
}

HTTPX_BIN=""
resolve_httpx_bin() {
    local c
    while IFS= read -r c; do
        [[ -z "$c" ]] && continue
        if is_pd_httpx "$c"; then
            printf '%s' "$c"
            return 0
        fi
    done < <(which -a httpx 2>/dev/null || command -v httpx 2>/dev/null || true)

    if have go; then
        local gp
        gp=$(go env GOPATH 2>/dev/null || true)
        if [[ -n "$gp" && -x "$gp/bin/httpx" ]] && is_pd_httpx "$gp/bin/httpx"; then
            printf '%s' "$gp/bin/httpx"
            return 0
        fi
        if [[ -n "$gp" && -x "$gp/bin/httpx.exe" ]] && is_pd_httpx "$gp/bin/httpx.exe"; then
            printf '%s' "$gp/bin/httpx.exe"
            return 0
        fi
    fi

    return 1
}

if [[ "$HAS_HTTPX" == true ]]; then
    HTTPX_BIN=$(resolve_httpx_bin || true)
    if [[ -z "$HTTPX_BIN" ]]; then
        warn "Found 'httpx' on PATH, but no ProjectDiscovery httpx binary was detected (name collision or broken install). Will use curl fallback if available."
        HAS_HTTPX=false
    else
        ok "Using ProjectDiscovery httpx: $HTTPX_BIN"
    fi
fi

# ════════════════════════════════════════════════════════════
#  PHASE 1: SUBDOMAIN ENUMERATION
# ════════════════════════════════════════════════════════════
safe_touch "$ALL_SUBS"

if [[ "$SKIP_ENUM" == true ]]; then
    warn "Skipping enumeration — using provided file: $SUBFILE"
    normalize_domains "$DOMAIN" < "$SUBFILE" > "$ALL_SUBS" || true
    dedupe_file "$ALL_SUBS"
else
    log "${MAGENTA}${BOLD}═══ PHASE 1: Subdomain Enumeration ═══${NC}"

    TMP_MERGE="$OUTDIR/.merge.tmp"
    safe_touch "$TMP_MERGE"

    # ── subfinder ───────────────────────────────────────────
    if [[ "$HAS_SUBFINDER" == true ]]; then
        info "Running subfinder..."
        subfinder -d "$DOMAIN" -silent -all -o "$OUTDIR/subfinder.txt" 2>/dev/null || true
        normalize_domains "$DOMAIN" < "$OUTDIR/subfinder.txt" >> "$TMP_MERGE" 2>/dev/null || true
        ok "subfinder: $(count_lines "$OUTDIR/subfinder.txt") lines"
    fi

    # ── amass (passive) ─────────────────────────────────────
    if [[ "$HAS_AMASS" == true ]]; then
        info "Running amass (passive, 5 min timeout)..."
        run_timeout 300 amass enum -passive -d "$DOMAIN" -o "$OUTDIR/amass.txt" 2>/dev/null || true
        normalize_domains "$DOMAIN" < "$OUTDIR/amass.txt" >> "$TMP_MERGE" 2>/dev/null || true
        ok "amass: $(count_lines "$OUTDIR/amass.txt") lines"
    fi

    # ── assetfinder ─────────────────────────────────────────
    if [[ "$HAS_ASSETFINDER" == true ]]; then
        info "Running assetfinder..."
        assetfinder --subs-only "$DOMAIN" > "$OUTDIR/assetfinder.txt" 2>/dev/null || true
        normalize_domains "$DOMAIN" < "$OUTDIR/assetfinder.txt" >> "$TMP_MERGE" 2>/dev/null || true
        ok "assetfinder: $(count_lines "$OUTDIR/assetfinder.txt") lines"
    fi

    # ── findomain ───────────────────────────────────────────
    if [[ "$HAS_FINDOMAIN" == true ]]; then
        info "Running findomain..."
        findomain -t "$DOMAIN" -u "$OUTDIR/findomain.txt" >/dev/null 2>&1 || true
        normalize_domains "$DOMAIN" < "$OUTDIR/findomain.txt" >> "$TMP_MERGE" 2>/dev/null || true
        ok "findomain: $(count_lines "$OUTDIR/findomain.txt") lines"
    fi

    # ── crt.sh ──────────────────────────────────────────────
    if [[ "$HAS_CURL" == true ]]; then
        info "Querying crt.sh..."
        CRT_RAW="$OUTDIR/crtsh.json"
        CRT_OUT="$OUTDIR/crtsh.txt"
        safe_touch "$CRT_OUT"
        if curl -fsSL --max-time 45 "https://crt.sh/?q=%25.${DOMAIN}&output=json" -o "$CRT_RAW" 2>/dev/null; then
            if [[ "$HAS_PYTHON" == true ]]; then
                python3 - "$CRT_RAW" "$CRT_OUT" <<'PY' 2>/dev/null || true
import json,sys
src,dst=sys.argv[1],sys.argv[2]
try:
    data=json.load(open(src,encoding='utf-8',errors='ignore'))
except Exception:
    data=[]
names=set()
for row in data:
    for part in str(row.get('name_value','')).split('\n'):
        part=part.strip().lower().lstrip('*.')
        if part:
            names.add(part)
open(dst,'w',encoding='utf-8').write('\n'.join(sorted(names)) + ('\n' if names else ''))
PY
            elif [[ "$HAS_JQ" == true ]]; then
                jq -r '.[].name_value // empty' "$CRT_RAW" 2>/dev/null | sed 's/\*\.//g' | tr '[:upper:]' '[:lower:]' | sed '/^$/d' | sort -u > "$CRT_OUT" || true
            else
                tr -d '\n' < "$CRT_RAW" | sed 's/},{/}\n{/g' | sed -n 's/.*"name_value":"\([^"]*\)".*/\1/p' | sed 's/\\n/\n/g' | sed 's/\*\.//g' | tr '[:upper:]' '[:lower:]' | sort -u > "$CRT_OUT" || true
            fi
        else
            warn "crt.sh query failed (network/rate-limit)"
        fi
        normalize_domains "$DOMAIN" < "$CRT_OUT" >> "$TMP_MERGE" 2>/dev/null || true
        ok "crt.sh: $(count_lines "$CRT_OUT") lines"
    fi

    # ── Hackertarget (passive) ──────────────────────────────
    if [[ "$HAS_CURL" == true ]]; then
        info "Querying hackertarget hostsearch..."
        curl -fsSL --max-time 30 "https://api.hackertarget.com/hostsearch/?q=${DOMAIN}" -o "$OUTDIR/hackertarget.txt" 2>/dev/null || true
        cut -d',' -f1 "$OUTDIR/hackertarget.txt" 2>/dev/null | normalize_domains "$DOMAIN" >> "$TMP_MERGE" || true
        ok "hackertarget: $(count_lines "$OUTDIR/hackertarget.txt") lines"
    fi

    # ── RapidDNS (passive, best effort HTML scrape) ─────────
    if [[ "$HAS_CURL" == true && "$DEEP" == true ]]; then
        info "Querying rapiddns (best effort)..."
        curl -fsSL --max-time 30 "https://rapiddns.io/subdomain/${DOMAIN}?full=1#result" -o "$OUTDIR/rapiddns.html" 2>/dev/null || true
        grep -Eo '[a-zA-Z0-9._-]+\.'"${DOMAIN//./\\.}" "$OUTDIR/rapiddns.html" 2>/dev/null | normalize_domains "$DOMAIN" >> "$TMP_MERGE" || true
        ok "rapiddns: extracted $(grep -Eo '[a-zA-Z0-9._-]+\.'"${DOMAIN//./\\.}" "$OUTDIR/rapiddns.html" 2>/dev/null | wc -l | tr -d ' ') candidates"
    fi

    # ── BufferOver (passive) ────────────────────────────────
    if [[ "$HAS_CURL" == true && "$DEEP" == true ]]; then
        info "Querying bufferover.run..."
        curl -fsSL --max-time 30 "https://dns.bufferover.run/dns?q=.${DOMAIN}" -o "$OUTDIR/bufferover.json" 2>/dev/null || true
        if [[ "$HAS_PYTHON" == true && -s "$OUTDIR/bufferover.json" ]]; then
            python3 - "$OUTDIR/bufferover.json" <<'PY' 2>/dev/null | normalize_domains "$DOMAIN" >> "$TMP_MERGE" || true
import json,sys
try:
    d=json.load(open(sys.argv[1],encoding='utf-8',errors='ignore'))
except Exception:
    d={}
for k in ('FDNS_A','RDNS'):
    for row in d.get(k,[]) or []:
        parts=str(row).split(',')
        print(parts[-1].strip().lower())
PY
        fi
        ok "bufferover: $(count_lines "$OUTDIR/bufferover.json") raw lines"
    fi

    # ── Anubis (jldc) passive ───────────────────────────────
    if [[ "$HAS_CURL" == true && "$DEEP" == true ]]; then
        info "Querying anubis (jldc)..."
        curl -fsSL --max-time 30 "https://jldc.me/anubis/subdomains/${DOMAIN}" -o "$OUTDIR/anubis.json" 2>/dev/null || true
        if [[ -s "$OUTDIR/anubis.json" ]]; then
            tr '[]",' ' ' < "$OUTDIR/anubis.json" | tr ' ' '\n' | normalize_domains "$DOMAIN" >> "$TMP_MERGE" || true
        fi
        ok "anubis: $(count_lines "$OUTDIR/anubis.json") raw lines"
    fi

    # ── Wordlist brute-force (optional) ─────────────────────
    if [[ -n "$WORDLIST" && "$PASSIVE_ONLY" == false && "$HAS_DNSX" == true ]]; then
        info "Brute-forcing with wordlist via dnsx..."
        sed 's/\r$//' "$WORDLIST" | awk 'NF && $1 !~ /^#/' | sed "s/$/.${DOMAIN}/" \
            | dnsx -silent -a -aaaa -threads "$THREADS" -o "$OUTDIR/bruteforce_resolved.txt" 2>/dev/null || true
        normalize_domains "$DOMAIN" < "$OUTDIR/bruteforce_resolved.txt" >> "$TMP_MERGE" || true
        ok "brute-force resolved: $(count_lines "$OUTDIR/bruteforce_resolved.txt")"
    elif [[ -n "$WORDLIST" && "$PASSIVE_ONLY" == false && "$HAS_DNSX" == false && "$HAS_DIG" == true ]]; then
        warn "dnsx missing; wordlist brute-force skipped (install dnsx for fast brute force)"
    fi

    # ── Alterx permutations (optional, deep) ────────────────
    if [[ "$DEEP" == true && "$PASSIVE_ONLY" == false && -n "$WORDLIST" && -f "$OUTDIR/bruteforce_resolved.txt" ]] && have alterx && [[ "$HAS_DNSX" == true ]]; then
        info "Generating permutations with alterx..."
        alterx -l "$OUTDIR/bruteforce_resolved.txt" -p "{{word}}-{{sub}}.{{suffix}}" -pp word="$WORDLIST" -silent 2>/dev/null \
            | head -5000 | dnsx -silent -a -aaaa -threads "$THREADS" -o "$OUTDIR/alterx_resolved.txt" 2>/dev/null || true
        normalize_domains "$DOMAIN" < "$OUTDIR/alterx_resolved.txt" >> "$TMP_MERGE" || true
        ok "alterx resolved: $(count_lines "$OUTDIR/alterx_resolved.txt")"
    fi

    # ── Merge & deduplicate ─────────────────────────────────
    info "Merging and deduplicating..."
    # always include apex/domain itself? no, keep subdomains only; but include root if discovered
    normalize_domains "$DOMAIN" < "$TMP_MERGE" | sort -u > "$ALL_SUBS" || true
    rm -f "$TMP_MERGE"
    ok "Total unique subdomains: $(count_lines "$ALL_SUBS")"
fi

echo ""

# ════════════════════════════════════════════════════════════
#  PHASE 2: DNS RESOLUTION & LIVENESS CHECK
# ════════════════════════════════════════════════════════════
log "${MAGENTA}${BOLD}═══ PHASE 2: DNS Resolution & Liveness ═══${NC}"
safe_touch "$RESOLVED"
safe_touch "$CNAME_FILE"
safe_touch "$LIVE_SUBS"

# ── Wildcard detection ──────────────────────────────────────
WILDCARD_IPS=""
if [[ "$HAS_DIG" == true ]]; then
    rand="subhunter-noexist-$RANDOM-$RANDOM.${DOMAIN}"
    WILDCARD_IPS=$(dig +short +time=2 +tries=1 A "$rand" 2>/dev/null | sort -u | tr '\n' ' ' || true)
    if [[ -n "${WILDCARD_IPS// }" ]]; then
        warn "Possible wildcard DNS detected for random host ($rand): $WILDCARD_IPS"
        warn "Results may contain wildcard false positives; manual validation recommended."
        printf '%s\n' "$WILDCARD_IPS" > "$OUTDIR/wildcard_ips.txt"
    else
        ok "No obvious wildcard A records detected"
    fi
fi

# ── DNS resolution ──────────────────────────────────────────
if [[ "$HAS_DNSX" == true ]]; then
    info "Resolving DNS (A/AAAA)..."
    dnsx -l "$ALL_SUBS" -silent -a -aaaa -resp -threads "$THREADS" -o "$RESOLVED" 2>/dev/null || true
    strip_ansi_file "$RESOLVED"
    ok "Resolved: $(count_lines "$RESOLVED")"

    info "Extracting CNAME records..."
    dnsx -l "$ALL_SUBS" -silent -cname -resp -threads "$THREADS" -o "$CNAME_FILE" 2>/dev/null || true
    strip_ansi_file "$CNAME_FILE"
    ok "CNAME records: $(count_lines "$CNAME_FILE")"
elif [[ "$HAS_DIG" == true ]]; then
    warn "dnsx not found — using dig fallback (slower)"
    while IFS= read -r sub || [[ -n "$sub" ]]; do
        [[ -z "$sub" ]] && continue
        ip=$(dig +short +time=2 +tries=1 A "$sub" 2>/dev/null | grep -E '^[0-9.]+' | head -1 || true)
        ip6=$(dig +short +time=2 +tries=1 AAAA "$sub" 2>/dev/null | grep -E ':' | head -1 || true)
        if [[ -n "$ip" || -n "$ip6" ]]; then
            echo "$sub [${ip:-$ip6}]" >> "$RESOLVED"
        fi
        cname=$(dig +short +time=2 +tries=1 CNAME "$sub" 2>/dev/null | head -1 | sed 's/\.$//' || true)
        if [[ -n "$cname" ]]; then
            echo "$sub [$cname]" >> "$CNAME_FILE"
        fi
    done < "$ALL_SUBS"
    ok "Resolved: $(count_lines "$RESOLVED")"
    ok "CNAME records: $(count_lines "$CNAME_FILE")"
else
    warn "No dnsx/dig available; DNS resolution skipped"
fi

# ── HTTP liveness probe ────────────────────────────────────
if [[ "$HAS_HTTPX" == true ]]; then
    info "Probing HTTP/HTTPS liveness..."
    safe_touch "$OUTDIR/httpx_full.txt"
    if "$HTTPX_BIN" -l "$ALL_SUBS" -silent -threads "$THREADS" \
        -status-code -title -tech-detect -follow-redirects -ip -cdn \
        -timeout "$TIMEOUT_SECONDS" \
        -o "$OUTDIR/httpx_full.txt" >/tmp/subhunter_httpx.err 2>&1; then
        strip_ansi_file "$OUTDIR/httpx_full.txt"
        awk '{print $1}' "$OUTDIR/httpx_full.txt" | sed '/^$/d' | sort -u > "$LIVE_SUBS"
        ok "Live subdomains (HTTP): $(count_lines "$LIVE_SUBS")"
    else
        warn "ProjectDiscovery httpx probe failed; falling back to curl liveness checks."
        rm -f "$OUTDIR/httpx_full.txt"
        HAS_HTTPX=false
    fi
fi

if [[ "$HAS_HTTPX" == false && "$HAS_CURL" == true ]]; then
    warn "httpx not found — using curl fallback (slower, less detail)"
    safe_touch "$OUTDIR/httpx_full.txt"
    while IFS= read -r sub || [[ -n "$sub" ]]; do
        [[ -z "$sub" ]] && continue
        for scheme in https http; do
            status=$(curl -s -o /dev/null -w "%{http_code}" --max-time "$TIMEOUT_SECONDS" -I "${scheme}://${sub}" 2>/dev/null || true)
            if [[ "$status" =~ ^[0-9]+$ ]] && [ "$status" -gt 0 ] && [ "$status" -lt 600 ]; then
                echo "${scheme}://${sub} [$status]" >> "$LIVE_SUBS"
                echo "${scheme}://${sub} [$status]" >> "$OUTDIR/httpx_full.txt"
                break
            fi
        done
    done < "$ALL_SUBS"
    dedupe_file "$LIVE_SUBS"
    dedupe_file "$OUTDIR/httpx_full.txt"
    ok "Live subdomains (HTTP): $(count_lines "$LIVE_SUBS")"
else
    warn "No httpx/curl available; liveness check skipped"
fi

# ── Optional port scan ──────────────────────────────────────
if [[ "$PORT_SCAN" == true && "$PASSIVE_ONLY" == false ]]; then
    log "${MAGENTA}${BOLD}═══ OPTIONAL: Port Scan ═══${NC}"
    # extract bare hosts from resolved/live
    HOSTS_FILE="$OUTDIR/hosts.txt"
    sed -E 's#^https?://##; s/ .*//; s/\[.*\]//; s/:.*$//' "$RESOLVED" "$LIVE_SUBS" 2>/dev/null | sed '/^$/d' | sort -u > "$HOSTS_FILE" || true
    if [[ ! -s "$HOSTS_FILE" ]]; then
        cp "$ALL_SUBS" "$HOSTS_FILE" 2>/dev/null || true
    fi
    if [[ "$HAS_NAABU" == true ]]; then
        info "Running naabu (top ports)..."
        naabu -l "$HOSTS_FILE" -top-ports 100 -silent -o "$OUTDIR/naabu.txt" 2>/dev/null || true
        ok "naabu results: $(count_lines "$OUTDIR/naabu.txt")"
    elif have nmap; then
        info "Running nmap (top ports, light)..."
        run_timeout 300 nmap -iL "$HOSTS_FILE" --top-ports 100 -T3 -Pn -oN "$OUTDIR/nmap.txt" >/dev/null 2>&1 || true
        ok "nmap output: $OUTDIR/nmap.txt"
    else
        warn "Port scan requested but naabu/nmap not available"
    fi
fi

echo ""

# ════════════════════════════════════════════════════════════
#  PHASE 3: SUBDOMAIN TAKEOVER DETECTION
# ════════════════════════════════════════════════════════════
safe_touch "$TAKEOVER_FILE"
safe_touch "$DANGLING_FILE"

if [[ "$RESOLVE_ONLY" == true ]]; then
    warn "Resolve-only mode — skipping takeover checks"
else
    log "${MAGENTA}${BOLD}═══ PHASE 3: Subdomain Takeover Detection ═══${NC}"

    # ── Method 1: nuclei takeover templates ─────────────────
    if [[ "$HAS_NUCLEI" == true ]]; then
        info "Running nuclei takeover templates..."
        # newer nuclei templates use http/takeovers; fallback to technologies? no.
        nuclei -l "$ALL_SUBS" -tags takeover -silent \
            -o "$OUTDIR/nuclei_takeover.txt" -c "$THREADS" 2>/dev/null || \
        nuclei -l "$ALL_SUBS" -t http/takeovers/ -silent \
            -o "$OUTDIR/nuclei_takeover.txt" -c "$THREADS" 2>/dev/null || true
        if [[ -s "$OUTDIR/nuclei_takeover.txt" ]]; then
            cat "$OUTDIR/nuclei_takeover.txt" >> "$TAKEOVER_FILE"
            bad "nuclei reported $(count_lines "$OUTDIR/nuclei_takeover.txt") potential takeover(s) (verify manually)"
        else
            ok "nuclei: no takeover templates matched"
        fi
    else
        warn "nuclei not available; skipping template-based takeover scan"
    fi

    # ── Method 2: subjack ───────────────────────────────────
    if [[ "$HAS_SUBJACK" == true ]]; then
        info "Running subjack..."
        FP_FILE=""
        if have go; then
            GOPATH_DIR=$(go env GOPATH 2>/dev/null || true)
            if [[ -n "$GOPATH_DIR" ]]; then
                FP_FILE=$(find "$GOPATH_DIR/pkg/mod" -type f -name 'fingerprints.json' -path '*subjack*' 2>/dev/null | head -1 || true)
            fi
        fi
        if [[ -n "$FP_FILE" && -f "$FP_FILE" ]]; then
            subjack -w "$ALL_SUBS" -t "$THREADS" -timeout 30 -ssl -c "$FP_FILE" -o "$OUTDIR/subjack.txt" -v 2>/dev/null || true
        else
            subjack -w "$ALL_SUBS" -t "$THREADS" -timeout 30 -ssl -o "$OUTDIR/subjack.txt" -v 2>/dev/null || true
        fi
        if [[ -s "$OUTDIR/subjack.txt" ]]; then
            cat "$OUTDIR/subjack.txt" >> "$TAKEOVER_FILE"
            bad "subjack reported $(count_lines "$OUTDIR/subjack.txt") potential takeover(s) (verify manually)"
        else
            ok "subjack: no takeovers detected"
        fi
    else
        warn "subjack not available; skipping"
    fi

    # ── Method 3: CNAME-based manual analysis ───────────────
    info "Analyzing CNAME records for dangling pointers..."

    TAKEOVER_SIGNATURES=(
        "s3.amazonaws.com" "amazonaws.com" "elasticbeanstalk.com"
        "herokuapp.com" "herokudns.com" "cloudfront.net"
        "azurewebsites.net" "blob.core.windows.net" "cloudapp.net" "trafficmanager.net" "azure-api.net" "azurefd.net"
        "github.io" "bitbucket.io" "wordpress.com" "pantheon.io" "ghost.io"
        "shopify.com" "myshopify.com" "surge.sh" "netlify.app" "netlify.com"
        "fly.dev" "webflow.io" "cargocollective.com" "feedpress.me" "freshdesk.com"
        "helpscoutdocs.com" "statuspage.io" "smugmug.com" "strikingly.com" "tilda.ws"
        "readme.io" "zendesk.com" "teamwork.com" "unbounce.com" "uservoice.com" "wufoo.com"
        "animaapp.io" "landingi.com" "ngrok.io" "pingdom.com" "proposify.com" "uberflip.com" "uptimerobot.com"
        "vercel-dns.com" "vercel.app"
    )

    get_dig_status() {
        local name="$1"
        local st
        st=$(dig +noall +comments +time=2 +tries=1 "$name" 2>/dev/null | awk -F': ' '/status:/{print $2}' | awk -F',' '{print $1}' | head -1 || true)
        printf '%s' "${st:-UNKNOWN}"
    }

    has_dns_answer() {
        local name="$1" type="$2"
        dig +short +time=2 +tries=1 "$type" "$name" 2>/dev/null | grep -qE '.+'
    }

    if [[ -s "$CNAME_FILE" && "$HAS_DIG" == true ]]; then
        while IFS= read -r line || [[ -n "$line" ]]; do
            [[ -z "$line" ]] && continue
            subdomain=$(printf '%s' "$line" | awk '{print $1}')
            cname=$(printf '%s' "$line" | sed -n 's/.*\[\([^][]*\)\][[:space:]]*$/\1/p' | head -1 | sed 's/\.$//')
            [[ -z "$cname" || "${cname^^}" == "CNAME" ]] && continue

            for sig in "${TAKEOVER_SIGNATURES[@]}"; do
                if printf '%s' "$cname" | grep -Fqi "$sig"; then
                    cname_status=$(get_dig_status "$cname")
                    sub_status=$(get_dig_status "$subdomain")
                    target_resolves=false
                    if has_dns_answer "$cname" A || has_dns_answer "$cname" AAAA || has_dns_answer "$cname" CNAME; then
                        target_resolves=true
                    fi

                    if [[ "$cname_status" == "NXDOMAIN" && "$target_resolves" == false ]]; then
                        msg="VULNERABLE_CNAME_NXDOMAIN subdomain=$subdomain cname=$cname cname_status=$cname_status subdomain_status=$sub_status signature=$sig"
                        echo "$msg" >> "$DANGLING_FILE"
                        echo -e "${RED}[VULNERABLE]${NC} $subdomain -> $cname (CNAME target NXDOMAIN)"
                    elif [[ "$target_resolves" == false ]]; then
                        # could be SERVFAIL/noanswer/timeout; needs manual check
                        http_code="000"
                        if [[ "$HAS_CURL" == true ]]; then
                            http_code=$(curl -s -o /dev/null -w "%{http_code}" --max-time "$TIMEOUT_SECONDS" "http://$subdomain" 2>/dev/null || echo "000")
                        fi
                        msg="POSSIBLE_DANGLING_CNAME subdomain=$subdomain cname=$cname cname_status=$cname_status subdomain_status=$sub_status http=$http_code signature=$sig"
                        echo "$msg" >> "$DANGLING_FILE"
                        echo -e "${YELLOW}[POSSIBLE]${NC}  $subdomain -> $cname (target unresolved, status=$cname_status, http=$http_code)"
                    fi
                    break
                fi
            done
        done < "$CNAME_FILE"

        if [[ -s "$DANGLING_FILE" ]]; then
            cat "$DANGLING_FILE" >> "$TAKEOVER_FILE"
            bad "Dangling CNAME candidates: $(count_lines "$DANGLING_FILE") (manual verification required)"
        else
            ok "No dangling CNAMEs detected by heuristic"
        fi
    elif [[ ! -s "$CNAME_FILE" ]]; then
        warn "No CNAME data available — skipping CNAME takeover heuristic"
    else
        warn "dig not available — skipping CNAME takeover heuristic"
    fi

    # ── Takeover summary ────────────────────────────────────
    echo ""
    if [[ -s "$TAKEOVER_FILE" ]]; then
        sort -u "$TAKEOVER_FILE" -o "$TAKEOVER_FILE"
        bad "TOTAL TAKEOVER CANDIDATES: $(count_lines "$TAKEOVER_FILE")"
        log "${RED}Review:${NC} $TAKEOVER_FILE"
    else
        ok "No subdomain takeover candidates detected"
    fi
fi

# ════════════════════════════════════════════════════════════
#  PHASE 4: REPORT
# ════════════════════════════════════════════════════════════
echo ""
log "${MAGENTA}${BOLD}═══ RESULTS SUMMARY ═══${NC}"
echo ""

TOTAL_SUBS=$(count_lines "$ALL_SUBS")
TOTAL_RESOLVED=$(count_lines "$RESOLVED")
TOTAL_LIVE=$(count_lines "$LIVE_SUBS")
TOTAL_CNAMES=$(count_lines "$CNAME_FILE")
TOTAL_TAKEOVER=$(count_lines "$TAKEOVER_FILE")

log "  ${CYAN}Subdomains found:${NC}     $TOTAL_SUBS"
log "  ${CYAN}DNS resolved:${NC}         $TOTAL_RESOLVED"
log "  ${CYAN}Live (HTTP/S):${NC}        $TOTAL_LIVE"
log "  ${CYAN}CNAME records:${NC}        $TOTAL_CNAMES"

if [[ "$RESOLVE_ONLY" == true ]]; then
    log "  ${YELLOW}Takeover checks:${NC}      skipped (-r)"
else
    if [[ "$TOTAL_TAKEOVER" -gt 0 ]]; then
        log "  ${RED}${BOLD}Takeover candidates:${NC}  ${RED}$TOTAL_TAKEOVER${NC}"
    else
        log "  ${GREEN}Takeover candidates:${NC}  0"
    fi
fi

# small JSON summary (easy for other tools)
SUMMARY_JSON="$OUTDIR/summary.json"
if [[ "$HAS_PYTHON" == true ]]; then
    python3 - "$SUMMARY_JSON" "$DOMAIN" "$OUTDIR" "$TOTAL_SUBS" "$TOTAL_RESOLVED" "$TOTAL_LIVE" "$TOTAL_CNAMES" "$TOTAL_TAKEOVER" "$RESOLVE_ONLY" "$TIMESTAMP" <<'PY' 2>/dev/null || true
import json,sys
out,domain,outdir,subs,res,live,cnames,takeover,resolve_only,ts=sys.argv[1:]
obj={
  "domain":domain,
  "output_dir":outdir,
  "timestamp":ts,
  "subdomains":int(subs),
  "resolved":int(res),
  "live_http":int(live),
  "cnames":int(cnames),
  "takeover_candidates":int(takeover),
  "resolve_only":resolve_only.lower()=="true"
}
open(out,'w',encoding='utf-8').write(json.dumps(obj,indent=2)+"\n")
PY
elif [[ "$HAS_JQ" == true ]]; then
    jq -n --arg domain "$DOMAIN" --arg outdir "$OUTDIR" --arg ts "$TIMESTAMP" \
        --argjson subdomains "$TOTAL_SUBS" --argjson resolved "$TOTAL_RESOLVED" \
        --argjson live "$TOTAL_LIVE" --argjson cnames "$TOTAL_CNAMES" \
        --argjson takeover "$TOTAL_TAKEOVER" --argjson resolve_only "$([[ "$RESOLVE_ONLY" == true ]] && echo true || echo false)" \
        '{domain:$domain,output_dir:$outdir,timestamp:$ts,subdomains:$subdomains,resolved:$resolved,live_http:$live,cnames:$cnames,takeover_candidates:$takeover,resolve_only:$resolve_only}' > "$SUMMARY_JSON" 2>/dev/null || true
fi

echo ""
log "${BOLD}Output directory:${NC} $OUTDIR"
echo ""
log "${BOLD}Key files:${NC}"
log "  all_subdomains.txt      — unique discovered subdomains"
log "  resolved.txt            — DNS resolved records"
log "  live_subdomains.txt     — HTTP/HTTPS live targets"
log "  cnames.txt              — CNAME records"
log "  httpx_full.txt          — HTTP details (when httpx/curl used)"
[[ "$PORT_SCAN" == true ]] && log "  naabu.txt / nmap.txt    — port scan output (if run)"
[[ "$RESOLVE_ONLY" != true ]] && log "  takeover_vulnerable.txt — takeover candidates (manual verify)"
[[ -f "$SUMMARY_JSON" ]] && log "  summary.json            — machine-readable summary"
log "  subhunter.log           — full log"

echo ""
log "${GREEN}${BOLD}[*] SubHunter complete.${NC}"
