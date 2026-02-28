# 🛡️ AI-Integrated CORS Scanner v4.0
### Ultimate Edition — Async · GPT-4 · Local LLM · ML · PoC Generator · Chain Detection

```
 ██████╗ ██████╗ ██████╗ ███████╗    ███████╗ ██████╗ █████╗ ███╗  ██╗
██╔════╝██╔═══██╗██╔══██╗██╔════╝    ██╔════╝██╔════╝██╔══██╗████╗ ██║
██║     ██║   ██║██████╔╝███████╗    ███████╗██║     ███████║██╔██╗██║
██║     ██║   ██║██╔══██╗╚════██║    ╚════██║██║     ██╔══██║██║╚████║
╚██████╗╚██████╔╝██║  ██║███████║    ███████║╚██████╗██║  ██║██║ ╚███║
 ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚══════╝    ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚══╝
```

> A **production-grade, single-file** CORS vulnerability scanner powered by three parallel AI pipelines.
> Detects misconfigurations, generates working exploits, identifies multi-vuln attack chains,
> and delivers enterprise-quality reports — all from one Python script.

---

## 📋 Table of Contents

- [Architecture](#-architecture)
- [Features](#-features)
- [Requirements](#-requirements)
- [Installation](#-installation)
- [Quick Start](#-quick-start)
- [CLI Reference](#-cli-reference)
- [AI Engine Pipelines](#-ai-engine-pipelines)
- [Vulnerability Coverage](#-vulnerability-coverage)
- [Attack Chain Detection](#-attack-chain-detection)
- [Output Formats](#-output-formats)
- [Integrations](#-integrations)
- [CI/CD Integration](#-cicd-integration)
- [Usage Examples](#-usage-examples)
- [Troubleshooting](#-troubleshooting)
- [Changelog](#-changelog)
- [Legal Notice](#-legal-notice)

---

## 🏗️ Architecture

```
                    ┌──────────────────────────────┐
                    │          CORS Scanner         │
                    │  Async · 14 Origins · 4 HTTP  │
                    │  Methods · JSONP · Subdomain  │
                    │  Enum · Auth Scanning · WAF   │
                    └─────────────┬────────────────┘
                                  │
                    ┌─────────────▼────────────────┐
                    │           AI Engine           │
                    │     Consensus Orchestrator    │
                    └──┬──────────┬────────────┬───┘
                       │          │            │
           ┌───────────▼──┐  ┌────▼────┐  ┌───▼──────────────┐
           │   GPT-4       │  │  Local  │  │  ML Classification│
           │   Analysis    │  │   LLM   │  │  Gradient Boost   │
           └──────┬────────┘  └────┬────┘  └────────┬─────────┘
                  │                │                 │
           ┌──────▼────────┐  ┌────▼────┐  ┌────────▼─────────┐
           │  Smart        │  │ Offline │  │  Pattern          │
           │  Interpreter  │  │Analysis │  │  Recognition      │
           └──────┬────────┘  └────┬────┘  └────────┬─────────┘
                  └────────────────┴─────────────────┘
                                   │
             ┌─────────────────────▼──────────────────────┐
             │             Intelligent Reports              │
             │  HTML Dashboard · JSON · SARIF · PoC Files  │
             │  Slack · Discord · Teams · CI/CD Exit Code  │
             └─────────────────────────────────────────────┘
```

---

## ✨ Features

### 🔍 Scanning Engine

| Feature | Detail |
|---|---|
| **Async HTTP engine** | `aiohttp` — 10–50× faster than synchronous scanners |
| **14 origin probes** | Evil, null, unicode zero-width, HTTP downgrade, prefix/suffix bypass, IPv6, localhost, trusted-name confusion |
| **4 HTTP methods** | GET · POST · PUT · OPTIONS per origin probe |
| **Preflight bypass** | Probes `DELETE`, `PATCH`, `PUT` via pre-flight `OPTIONS` |
| **JSONP detection** | Auto-appends `?callback=alert` to detect legacy JSONP endpoints |
| **Subdomain enumeration** | Threaded DNS resolution across a 35-entry wordlist |
| **Authenticated scanning** | Cookie jar + Bearer token for post-login endpoint testing |
| **Rate limiting + jitter** | Randomised per-probe delay to evade WAF detection |
| **Endpoint classification** | Auto-tags each URL: `auth / payment / admin / api / public` |
| **Sync fallback** | If `aiohttp` is unavailable, falls back to `requests` automatically |

### 🧠 AI Intelligence

| Feature | Detail |
|---|---|
| **GPT-4 Analysis** | Contextual interpretation, CVE mapping, attack scenarios, remediation code |
| **Local LLM (Ollama)** | Air-gapped analysis — Mistral, LLaMA 2, CodeLlama, Phi |
| **ML Classification** | Gradient Boosting on 13-feature vectors — per-finding severity prediction |
| **AI Consensus Engine** | Cross-engine score averaging with disagreement flagging |
| **Business Impact Scorer** | 0–10 composite score weighted by endpoint type, credentials, and chains |
| **Remediation code** | Auto-generated Nginx · Express · Django config snippets |

### 💥 Exploit & Chain Analysis

| Feature | Detail |
|---|---|
| **PoC Generator** | Working HTML/JS exploit for every unique vulnerability found |
| **GPT-4 PoC refinement** | Optionally AI-polishes payloads for higher realism |
| **Attack Chain Detector** | CORS+CSRF · CORS+Auth-Bypass · CORS+IDOR · CORS+Payment · CORS+Subdomain Takeover |
| **Kill chain narratives** | Step-by-step attacker playbook for every detected chain |

### 📊 Reporting

| Format | Detail |
|---|---|
| **Interactive HTML** | Chart.js charts · severity filter · collapsible PoCs · dark theme |
| **JSON** | Full machine-readable report with all AI outputs and ML predictions |
| **SARIF** | GitHub / GitLab native format — appears in Security tab automatically |
| **PoC HTML files** | One self-contained exploit per vuln type in `cors_pocs/` |
| **Console** | Colour-coded · severity-sorted · kill chains · remediation code inline |

---

## 📦 Requirements

### Python Version
```
Python 3.10 · 3.11 · 3.12 · 3.13
```

### Packages

| Package | Purpose | Required? |
|---|---|---|
| `requests>=2.31.0` | Sync HTTP + webhook alerts | ✅ Core |
| `urllib3>=2.0.0` | TLS warning suppression | ✅ Core |
| `aiohttp>=3.9.0` | Async HTTP engine (10–50× speed) | ⭐ Strongly recommended |
| `openai>=1.12.0` | GPT-4 analysis + PoC refinement | ⚡ Optional |
| `numpy>=1.26.0` | ML feature vectors | ⚡ Optional |
| `scikit-learn>=1.3.0` | Gradient Boosting classifier | ⚡ Optional |
| `rich>=13.7.0` | Enhanced terminal output | ⚡ Optional |

> **Graceful degradation** — every optional package has a built-in fallback.
> The scanner runs with only `requests` installed if needed.

---

## 🚀 Installation

### 1. Clone the repository
```bash
git clone https://github.com/yourrepo/cors-scanner-v4
cd cors-scanner-v4
```

### 2. Create a virtual environment
```bash
python3 -m venv venv

# Activate:
source venv/bin/activate        # Linux / macOS
venv\Scripts\activate           # Windows
```

### 3. Install dependencies
```bash
pip install -r requirements.txt
```

### 4. Troubleshoot aiohttp (if needed)

```bash
# Step 1 — upgrade pip first
pip install --upgrade pip

# Step 2 — retry
pip install aiohttp

# Python 3.13 specifically:
pip install aiohttp --pre

# Corporate proxy / SSL issues:
pip install aiohttp --trusted-host pypi.org --trusted-host files.pythonhosted.org

# Minimum install (sync fallback only — everything still works):
pip install requests urllib3
```

### 5. (Optional) Set up Ollama for local LLM
```bash
# Install from https://ollama.ai, then:
ollama serve
ollama pull mistral      # or: llama2 · codellama · phi
```

### 6. (Optional) Configure OpenAI key
```bash
export OPENAI_API_KEY=sk-...
# or pass --openai-key at runtime
```

---

## ⚡ Quick Start

```bash
# Offline demo — full AI pipeline, no network or API keys needed
python cors_scanner.py --mock

# Scan a single URL
python cors_scanner.py -u https://api.example.com

# Scan multiple URLs
python cors_scanner.py https://api.example.com https://auth.example.com

# Scan from a file
python cors_scanner.py -f targets.txt
```

---

## 🖥️ CLI Reference

```
usage: cors_scanner.py [targets ...]
                           [-u URL] [-f FILE] [--enumerate-subdomains]
                           [--cookie K=V] [--bearer TOKEN]
                           [--openai-key KEY] [--local-model MODEL]
                           [--timeout N] [--concurrency N] [--rate-limit N]
                           [--output PREFIX] [--format {json,html,sarif,all}]
                           [--poc-dir DIR]
                           [--slack URL] [--discord URL] [--teams URL]
                           [--fail-on {CRITICAL,HIGH,MEDIUM,LOW,never}]
                           [-v] [--no-banner] [--mock]
```

### Targets

| Argument | Description |
|---|---|
| `targets` | One or more target URLs (space-separated) |
| `-u, --url URL` | Single target URL |
| `-f, --file FILE` | File containing one URL per line |
| `--enumerate-subdomains` | Auto-enumerate and scan live subdomains |

### Authentication

| Argument | Description |
|---|---|
| `--cookie K=V` | Add a cookie (repeatable: `--cookie a=1 --cookie b=2`) |
| `--bearer TOKEN` | Bearer token sent as `Authorization: Bearer <token>` |

### AI

| Argument | Default | Description |
|---|---|---|
| `--openai-key KEY` | `$OPENAI_API_KEY` | OpenAI API key |
| `--local-model MODEL` | `mistral` | Ollama model name |

### Performance

| Argument | Default | Description |
|---|---|---|
| `--timeout N` | `10` | HTTP request timeout in seconds |
| `--concurrency N` | `30` | Max concurrent async connections |
| `--rate-limit N` | `0.05` | Per-probe delay in seconds (WAF evasion) |

### Output

| Argument | Default | Description |
|---|---|---|
| `--output PREFIX` | `cors_report_v4` | Filename prefix for all report files |
| `--format` | `all` | `json` · `html` · `sarif` · `all` |
| `--poc-dir DIR` | `cors_pocs` | Directory for PoC HTML exploit files |

### Alerts & CI/CD

| Argument | Description |
|---|---|
| `--slack URL` | Slack incoming webhook URL |
| `--discord URL` | Discord webhook URL |
| `--teams URL` | Microsoft Teams webhook URL |
| `--fail-on LEVEL` | Exit code `1` if CRITICAL/HIGH/MEDIUM/LOW found |

### Misc

| Argument | Description |
|---|---|
| `-v, --verbose` | Print every individual probe result |
| `--no-banner` | Suppress the ASCII banner |
| `--mock` | Use built-in synthetic data (offline demo / CI testing) |

---

## 🧠 AI Engine Pipelines

### Path 1 — GPT-4 Analysis → Smart Interpretation

Sends the top 12 vulnerable findings to GPT-4 with a structured security-expert prompt.

Returns: risk score · confidence · interpretation · recommendations · CVE references · attack scenarios · remediation code (Nginx, Express, Django).

**Fallback:** `SmartInterpreter` — a rule-based engine with CVE mappings, attack scenario templates, and hardcoded remediation snippets. Requires no API call.

---

### Path 2 — Local LLM → Offline Analysis

Connects to [Ollama](https://ollama.ai) on `localhost:11434`. Supports any model: `mistral`, `llama2`, `codellama`, `phi`. Zero data leaves your machine — ideal for air-gapped, classified, or GDPR-sensitive environments.

**Fallback:** `OfflineAnalyzer` — pure heuristic scoring based on severity counts. No external calls.

---

### Path 3 — ML Classification → Pattern Recognition

A **Gradient Boosting Classifier** trained on 1,100 synthetic CORS samples with 13 features:

```
wildcard_acao · reflected_acao · null_acao · credentials_true
options_method · vary_absent · status_2xx · has_acam · has_acah
sensitive_endpoint · is_authenticated · is_preflight · is_jsonp
```

Produces per-finding severity predictions with confidence scores.

`PatternRecognizer` generates statistical distributions across vulnerability types, severities, HTTP methods, and endpoint categories.

---

### Consensus Layer

All three engine outputs are merged into a single consensus object:
- Average and maximum risk scores
- Agreement flag — warns when engines differ by more than 2 points
- Deduplicated combined recommendation list

---

## 🔍 Vulnerability Coverage

| Severity | Vulnerability Type |
|---|---|
| 🔴 **CRITICAL** | Reflected Origin + Credentials |
| 🔴 **CRITICAL** | Wildcard Origin + Credentials |
| 🔴 **CRITICAL** | Null Origin + Credentials |
| 🔴 **CRITICAL** | Prefix/Suffix Bypass + Credentials |
| 🟠 **HIGH** | Reflected Origin (no credentials) |
| 🟠 **HIGH** | Null Origin Allowed |
| 🟠 **HIGH** | Prefix/Suffix Bypass |
| 🟠 **HIGH** | Preflight Dangerous Method (DELETE / PATCH / PUT) |
| 🟠 **HIGH** | JSONP Endpoint Detected |
| 🟠 **HIGH** | Credentialed CORS – Partially Open |
| 🟡 **MEDIUM** | Wildcard Origin (no credentials) |
| 🔵 **INFO** | CORS Present – Restricted |
| 🔵 **INFO** | No CORS headers |

### Origin Vectors Sent Per Endpoint

```
https://evil.com                      Standard attacker domain
https://attacker.com                  Secondary attacker domain
null                                  Null origin (sandboxed iframe)
http://{host}                         HTTP downgrade bypass
https://evil​.com                      Unicode zero-width space injection
https://{host}.evil.com               Suffix injection bypass
https://evil.com.{host}               Prefix injection bypass
https://not{host}                     Partial string match bypass
http://localhost                      Localhost trust abuse
http://127.0.0.1                      Loopback trust abuse
http://[::1]                          IPv6 localhost bypass
https://trusted.evil.{host}           Trusted-name confusion
https://sub.{host}                    Sibling subdomain probe
```

---

## ⛓️ Attack Chain Detection

| Chain | Severity | Trigger Condition |
|---|---|---|
| **CORS + CSRF** | 🔴 CRITICAL | Credentialed CORS on any endpoint |
| **CORS + Auth-Bypass** | 🔴 CRITICAL | Vulnerable `auth` or `admin` endpoint |
| **CORS + IDOR** | 🟠 HIGH | Vulnerable URL with `/user/` or `/account/` pattern |
| **CORS + Payment Data Leak** | 🔴 CRITICAL | Vulnerable `payment` endpoint |
| **CORS + Subdomain Takeover** | 🔴 CRITICAL | Prefix/suffix bypass detected |

Each chain includes a unique ID, a description of the compound risk, and a full **kill chain** — a step-by-step narrative of how an attacker would exploit it end-to-end.

---

## 📄 Output Formats

### `cors_report_v4.html` — Interactive Dashboard

Dark-theme single-page report featuring:
- 8 stat cards (URLs scanned, vulnerabilities, criticals, chains, PoCs, AI risk score)
- 3 Chart.js charts — severity, vuln type breakdown, endpoint type distribution
- Filterable findings table — All / Critical / High / Medium
- Collapsible attack chain cards with kill-chain steps
- Collapsible PoC HTML payloads with syntax highlighting
- Per-platform remediation code (Nginx · Express · Django)
- Business impact score breakdown

---

### `cors_report_v4.json` — Machine-Readable

Complete structured report including:
- All findings (sorted by severity)
- All AI analysis results with scores and CVEs
- Per-finding ML predictions
- Attack chain objects with kill chains
- Consensus scores and agreement flags
- Business impact scoring breakdown
- Scan metadata (ID, timestamp, duration)

---

### `cors_report_v4.sarif` — GitHub / GitLab Native

[SARIF 2.1.0](https://sarifweb.azurewebsites.net/) format natively supported by:
- **GitHub** — appears in the Security tab → Code Scanning Alerts
- **GitLab** — appears in Security Dashboard
- **VS Code** — SARIF Viewer extension
- **Azure DevOps** — Pipeline artifact reports

---

### `cors_pocs/` — Exploit HTML Files

One self-contained HTML exploit file per unique vulnerability type:

| File | Exploit Technique |
|---|---|
| `poc_01_reflected-origin-credentials.html` | Credentialed `fetch()` session hijack |
| `poc_02_null-origin-allowed.html` | Sandboxed iframe null-origin exfiltration |
| `poc_03_wildcard-origin.html` | Wildcard ACAO cross-origin read |
| `poc_04_prefix-suffix-bypass-credentials.html` | Regex bypass credential theft |
| `poc_05_jsonp-endpoint-detected.html` | JSONP callback hijack data theft |
| `poc_06_preflight-dangerous-method.html` | Dangerous method via pre-flight |

---

## 🔗 Integrations

### Slack
```bash
python cors_scanner.py -u https://api.example.com \
  --slack https://hooks.slack.com/services/T000/B000/xxxx
```
Sends a colour-coded attachment with risk badge, target, vuln count, chain count, and summary.

---

### Discord
```bash
python cors_scanner.py -u https://api.example.com \
  --discord https://discord.com/api/webhooks/xxx/yyy
```

---

### Microsoft Teams
```bash
python cors_scanner.py -u https://api.example.com \
  --teams https://outlook.office.com/webhook/xxx
```

---

## ⚙️ CI/CD Integration

### Exit Codes

| Code | Meaning |
|---|---|
| `0` | Scan complete, no findings at or above `--fail-on` level |
| `1` | One or more findings at or above `--fail-on` severity |

---

### GitHub Actions

```yaml
name: CORS Security Scan

on: [push, pull_request]

jobs:
  cors-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.12'

      - name: Install dependencies
        run: pip install -r requirements.txt

      - name: Run CORS Scanner
        env:
          OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
        run: |
          python cors_scanner.py \
            -f endpoints.txt \
            --format sarif \
            --output cors-results \
            --fail-on HIGH \
            --no-banner

      - name: Upload SARIF to GitHub Security
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: cors-results.sarif
```

---

### GitLab CI

```yaml
cors-security-scan:
  stage: test
  image: python:3.12
  before_script:
    - pip install -r requirements.txt
  script:
    - python cors_scanner.py -f endpoints.txt --format sarif --fail-on CRITICAL --no-banner
  artifacts:
    reports:
      sast: cors_report_v4.sarif
  allow_failure: false
```

---

## 📚 Usage Examples

### Basic scan
```bash
python cors_scanner.py -u https://api.example.com
```

### With GPT-4 + local LLM
```bash
export OPENAI_API_KEY=sk-...
ollama serve &
python cors_scanner.py -u https://api.example.com --local-model mistral
```

### Authenticated scan
```bash
python cors_scanner.py -u https://api.example.com \
  --cookie "session=eyJhbGciOi..." \
  --cookie "csrf_token=abc123" \
  --bearer "eyJhbGciOiJSUzI1NiJ9..."
```

### Full enterprise pentest
```bash
python cors_scanner.py \
  -f targets.txt \
  --enumerate-subdomains \
  --cookie "session=abc" \
  --bearer "eyJ..." \
  --openai-key sk-... \
  --local-model mistral \
  --concurrency 50 \
  --rate-limit 0.1 \
  --format all \
  --output client_pentest \
  --poc-dir client_pocs \
  --slack https://hooks.slack.com/... \
  --fail-on HIGH \
  --verbose
```

### Stealth mode (WAF evasion)
```bash
python cors_scanner.py -f targets.txt \
  --concurrency 3 \
  --rate-limit 2.0 \
  --timeout 20
```

### Scriptable JSON output
```bash
python cors_scanner.py -u https://api.example.com \
  --format json --no-banner | jq '.overall_risk'
```

### Offline demo (no internet, no API keys)
```bash
python cors_scanner.py --mock --format all
```

---

## 🔧 Troubleshooting

### aiohttp not installing
```bash
# Always try upgrading pip first
pip install --upgrade pip
pip install aiohttp

# Python 3.13 specifically
pip install aiohttp --pre

# Corporate network / proxy
pip install aiohttp \
  --trusted-host pypi.org \
  --trusted-host files.pythonhosted.org

# Verify success
python -c "import aiohttp; print('OK:', aiohttp.__version__)"
```

> If aiohttp still won't install, the scanner automatically uses `requests` as a sync fallback — no code changes needed. You lose concurrency speed but all other features work identically.

---

### InsecureRequestWarning flooding output
Already fixed in v4.0 — `urllib3.disable_warnings()` is called at startup. If you still see it, ensure you're running the latest version of `cors_scanner.py`.

---

### GPT-4 not responding
- Check your API key: `echo $OPENAI_API_KEY`
- Verify quota at [platform.openai.com](https://platform.openai.com)
- The scanner falls back to `SmartInterpreter` automatically — scan will continue

---

### Ollama not detected
- Ensure Ollama is running: `ollama serve`
- Verify on `http://localhost:11434/api/tags`
- The scanner falls back to `OfflineAnalyzer` automatically if Ollama isn't reachable

---

### scikit-learn / numpy import errors
```bash
pip install numpy scikit-learn --upgrade
```
If still failing, ML classification is skipped and `PatternRecognizer` handles pattern analysis instead.

---

## 🗂️ File Structure

```
cors-scanner-v4/
├── cors_scanner.py        # Complete single-file tool (~1,900 lines)
├── requirements.txt          # Python dependencies
├── README.md                 # This file
├── targets.txt               # Your target URLs (one per line)
│
└── Generated output/
    ├── cors_report_v4.html       # Interactive HTML dashboard
    ├── cors_report_v4.json       # Full JSON report
    ├── cors_report_v4.sarif      # GitHub/GitLab SARIF
    └── cors_pocs/
        ├── poc_01_reflected-origin-credentials.html
        ├── poc_02_null-origin-allowed.html
        ├── poc_03_wildcard-origin.html
        └── ...
```

---

## 🔄 Changelog

### v4.0 — Ultimate Edition *(current)*
- Full async rewrite with `aiohttp` — 10–50× speed improvement
- 14 origin probes (up from 7) — Unicode, encoded, IPv6, HTTP-downgrade vectors added
- Preflight dangerous-method probes: DELETE · PATCH · PUT
- JSONP endpoint auto-detection
- Subdomain enumeration with threaded DNS resolution (35-word wordlist)
- Authenticated scanning — Cookie jar + Bearer token
- Exploit PoC generator — 6 HTML/JS templates + optional GPT-4 refinement
- Attack chain detector — 5 chain types with full kill-chain narratives
- Business Impact Scorer — 0–10 weighted composite score
- AI Consensus Engine — cross-engine agreement flagging
- Remediation code generation — Nginx · Express · Django
- SARIF 2.1.0 output for GitHub and GitLab
- Slack · Discord · Teams webhook alerts
- CI/CD `--fail-on` exit codes
- Interactive HTML dashboard with Chart.js + live severity filtering
- Gradient Boosting Classifier — upgraded from Random Forest, 13 features

### v3.0
- Initial release — sequential scanning, GPT-4, Local LLM, Random Forest ML, HTML + JSON reports

---

## ⚠️ Legal Notice

```
This tool is for AUTHORISED SECURITY TESTING ONLY.

Always obtain explicit written permission from the system owner
before scanning any target. Unauthorised use may violate:

  · Computer Fraud and Abuse Act (CFAA) — United States
  · Computer Misuse Act (CMA)           — United Kingdom
  · General Data Protection Regulation (GDPR) — European Union
  · Equivalent legislation in your jurisdiction

The authors accept no liability for any misuse of this tool.
Use responsibly. Test ethically.
```

---

<div align="center">
Built for the global cybersecurity community<br>
<code>Python · aiohttp · OpenAI GPT-4 · Ollama · scikit-learn · rich</code>
</div>
