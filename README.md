# SubHunter

Subdomain discovery + DNS/HTTP liveness + takeover-candidate scanner (Bash).

> Use only on authorized targets.

## What it does

- Passive subdomain enumeration (subfinder/amass/assetfinder/findomain/crt.sh + extra sources in deep mode)
- DNS resolution (A/AAAA + CNAME)
- HTTP/HTTPS liveness probing (ProjectDiscovery `httpx` preferred, curl fallback)
- Optional port scan (`naabu` / `nmap`)
- Takeover candidate checks (nuclei/subjack + CNAME heuristic; manual verification required)
- Tool auto-install helper (`--install`)

## Requirements

- Bash (Linux/WSL/Git Bash recommended)
- `curl` + `dig` recommended
- Optional recon tools: `subfinder`, `dnsx`, `httpx` (ProjectDiscovery), `nuclei`, `amass`, `assetfinder`, `findomain`, `naabu`, `nmap`, `subjack`

## Usage

```bash
# basic
bash subhunter.sh -d example.com

# install missing tools (best effort) then run
bash subhunter.sh -d example.com --install

# safe resolve/liveness only (no takeover scan)
bash subhunter.sh -d example.com -r

# use existing subdomain list
bash subhunter.sh -d example.com -s -f subs.txt -r

# deep passive mode + port scan
bash subhunter.sh -d example.com -D -p

# custom output / threads / timeout
bash subhunter.sh -d example.com -t 100 --timeout 15 -o ./subhunter_results/example.com
```

## Output

Results are written to `./subhunter_results/<domain>/` by default:

- `all_subdomains.txt`
- `resolved.txt`
- `cnames.txt`
- `live_subdomains.txt`
- `httpx_full.txt` (when httpx/curl probe used)
- `takeover_vulnerable.txt` (candidates; manual verify)
- `summary.json`
- `subhunter.log`

## Notes

- Takeover findings are **candidates** and must be manually verified.
- If a Python package named `httpx` is on PATH, SubHunter detects name-collision and falls back to ProjectDiscovery `httpx`/curl.
