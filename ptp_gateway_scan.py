#!/usr/bin/env python3
"""
PwnThePrompt - AI Gateway Exposure Scanner (ptp-gateway-scan)

Detection-only reconnaissance for EXPOSED and UNAUTHENTICATED AI gateways and
inference endpoints -- the attack surface agentic offensive frameworks (ARTEX,
Cairn, PentAGI, HexStrike, Cyber Strike AI) hunt to steal inference (LLMjacking)
and reach models and data.

WHAT IT DOES
  - For each authorized target, sends read-only GET requests to a small set of
    well-known gateway endpoints and fingerprints the product.
  - Flags which endpoints answer WITHOUT authentication.

WHAT IT DELIBERATELY DOES NOT DO
  - No exploitation. No credential guessing or brute force. No inference calls
    (never POSTs to /chat/completions). No data exfiltration. No mutation.
  - No mass scanning: CIDR ranges and wildcards are refused. Explicit hosts only.

AUTHORIZATION
  Runs only against a targets file you supply AND with --i-am-authorized, your
  attestation that you own or hold written permission to test every listed host.
  Scanning systems without authorization may be illegal. That is on you.

Zero third-party dependencies (Python 3.8+ standard library only).
"""
from __future__ import annotations

import argparse
import concurrent.futures
import ipaddress
import json
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone

VERSION = "0.1.0"
UA = f"ptp-gateway-scan/{VERSION} (+authorized-exposure-check)"

# --- Severity ---------------------------------------------------------------
CRIT, HIGH, MED, INFO = "CRITICAL", "HIGH", "MEDIUM", "INFO"
SEV_ORDER = {CRIT: 0, HIGH: 1, MED: 2, INFO: 3}

# --- Fingerprints -----------------------------------------------------------
# Each probe is a read-only GET. `signals` are matched against the response.
# `unauth_sev` is the severity IF the endpoint answers 200 with no auth challenge.
# `gated_sev` is the severity if it is reachable but demands auth (401/403).
#
# Teaching note: the endpoints below are chosen because they are (a) read-only,
# (b) distinctive enough to fingerprint a product, and (c) exactly the surfaces
# an ARTEX-class agent probes first. A 200 with no auth on an inference path is
# the jackpot for an attacker: free compute to fund scanning, plus model access.
PROBES = [
    # Ollama: no auth by default. /api/tags lists locally pulled models.
    {"product": "Ollama", "path": "/api/tags", "signals": {"json_keys": ["models"]},
     "unauth_sev": CRIT, "gated_sev": MED,
     "note": "Unauthenticated model inventory; Ollama has no built-in auth -> free inference + model list."},
    {"product": "Ollama", "path": "/api/version", "signals": {"json_keys": ["version"]},
     "unauth_sev": HIGH, "gated_sev": INFO,
     "note": "Ollama version endpoint reachable."},
    # OpenAI-compatible surface (LiteLLM, vLLM, LocalAI, many gateways).
    {"product": "OpenAI-compatible API", "path": "/v1/models", "signals": {"json_keys": ["data"]},
     "unauth_sev": CRIT, "gated_sev": MED,
     "note": "Model list served without an API key -> unauthenticated inference surface (LLMjacking)."},
    # LiteLLM proxy.
    {"product": "LiteLLM", "path": "/health/liveliness", "signals": {"body": ["alive", "I'm alive"]},
     "unauth_sev": MED, "gated_sev": INFO,
     "note": "LiteLLM proxy liveness reachable; check /v1/models and /ui for exposure."},
    {"product": "LiteLLM", "path": "/", "signals": {"body": ["litellm", "LiteLLM"]},
     "unauth_sev": MED, "gated_sev": INFO, "note": "LiteLLM root fingerprint."},
    # Open WebUI.
    {"product": "Open WebUI", "path": "/api/config", "signals": {"json_keys": ["name", "version"], "body": ["Open WebUI", "ollama"]},
     "unauth_sev": HIGH, "gated_sev": MED,
     "note": "Open WebUI config endpoint; unauthenticated config exposes deployment details."},
    {"product": "Open WebUI", "path": "/", "signals": {"body": ["Open WebUI", "open-webui"]},
     "unauth_sev": MED, "gated_sev": INFO, "note": "Open WebUI UI reachable."},
    # Dify.
    {"product": "Dify", "path": "/console/api/system-features", "signals": {"json_keys": ["sso_enforced_for_signin"], "body": ["dify"]},
     "unauth_sev": HIGH, "gated_sev": MED, "note": "Dify console API reachable."},
    {"product": "Dify", "path": "/", "signals": {"body": ["Dify", "dify"]},
     "unauth_sev": MED, "gated_sev": INFO, "note": "Dify root fingerprint."},
    # Langflow.
    {"product": "Langflow", "path": "/api/v1/version", "signals": {"json_keys": ["version"], "body": ["langflow"]},
     "unauth_sev": HIGH, "gated_sev": MED, "note": "Langflow version/API reachable."},
    # RAGFlow.
    {"product": "RAGFlow", "path": "/v1/system/version", "signals": {"body": ["ragflow", "RAGFlow"]},
     "unauth_sev": HIGH, "gated_sev": MED, "note": "RAGFlow version/API reachable."},
]


@dataclass
class Finding:
    target: str
    url: str
    product: str
    endpoint: str
    status: int
    authenticated_required: bool
    severity: str
    note: str
    evidence: str

    def key(self):
        return (SEV_ORDER.get(self.severity, 9), self.target, self.product, self.endpoint)


@dataclass
class ScanResult:
    scanned_at: str
    tool_version: str
    targets: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    errors: list = field(default_factory=list)


# --- Target parsing & authorization gate ------------------------------------
def load_targets(path: str) -> list:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = fh.read()
    except OSError as e:
        sys.exit(f"[!] Cannot read targets file: {e}")
    targets = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if any(c in line for c in ("*", "?")) or _looks_like_cidr(line):
            sys.exit(f"[!] Refusing wildcard or CIDR target (explicit hosts only): {line}")
        targets.append(line)
    if not targets:
        sys.exit("[!] No targets found in file.")
    return targets


def _looks_like_cidr(line: str) -> bool:
    # Only a schemeless IP/prefix (e.g. 10.0.0.0/24) is CIDR. A schemed URL's
    # "/24" is a path, and a hostname with a numeric path is not CIDR.
    if "://" in line:
        return False
    if "/" not in line:
        return False
    left, right = line.split("/", 1)
    if ":" in left and left.rsplit(":", 1)[1].isdigit():
        left = left.rsplit(":", 1)[0]  # strip :port
    try:
        ipaddress.ip_address(left)
    except ValueError:
        return False
    return right.isdigit()


def normalize_bases(target: str) -> list:
    """Return the base URL(s) to probe. If no scheme, try https then http."""
    if target.startswith(("http://", "https://")):
        return [target.rstrip("/")]
    return [f"https://{target}".rstrip("/"), f"http://{target}".rstrip("/")]


# --- HTTP (read-only) -------------------------------------------------------
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse to follow redirects so a request never leaves the authorized host."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def http_get(url: str, timeout: float, insecure: bool):
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": UA, "Accept": "*/*"})
    opener = urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPSHandler(context=ctx))
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(65536).decode("utf-8", "replace")
            return resp.status, dict(resp.headers), body
    except urllib.error.HTTPError as e:
        body = b""
        try:
            body = e.read(8192)
        except Exception:
            pass
        return e.code, dict(e.headers or {}), body.decode("utf-8", "replace")
    except (urllib.error.URLError, socket.timeout, ConnectionError, ssl.SSLError, OSError) as e:
        return None, None, f"__ERR__:{e}"


def match_signals(signals: dict, status, headers, body: str) -> bool:
    text = body or ""
    low = text.lower()
    for needle in signals.get("body", []):
        if needle.lower() in low:
            return True
    jk = signals.get("json_keys")
    if jk:
        try:
            obj = json.loads(text)
            if isinstance(obj, dict) and all(k in obj for k in jk):
                return True
        except (ValueError, TypeError):
            pass
    return False


def auth_required(status: int, headers: dict) -> bool:
    if status in (401, 403):
        return True
    hdrs = {k.lower(): v for k, v in (headers or {}).items()}
    return "www-authenticate" in hdrs


_SECRET_RE = [
    (re.compile(r'(?i)(api[_-]?key|apikey|token|secret|password)(["\']?\s*[:=]\s*["\']?)([^"\'\s,}]+)'), r'\1\2***'),
    (re.compile(r'(?i)\bbearer\s+[A-Za-z0-9._\-]+'), 'Bearer ***'),
    (re.compile(r'\bsk-[A-Za-z0-9]{6,}\b'), 'sk-***'),
]


def mask_secrets(s: str) -> str:
    for pat, repl in _SECRET_RE:
        s = pat.sub(repl, s)
    return s


def snippet(body: str, n: int = 140) -> str:
    s = mask_secrets(" ".join((body or "").split()))
    return (s[:n] + "...") if len(s) > n else s


# --- Scanning ---------------------------------------------------------------
def scan_target(target: str, timeout: float, insecure: bool):
    findings, errors = [], []
    reached = False
    for base in normalize_bases(target):
        base_ok = False
        for probe in PROBES:
            url = base + probe["path"]
            status, headers, body = http_get(url, timeout, insecure)
            if status is None:
                continue  # connection failed on this base; try other scheme/probe
            base_ok = True
            reached = True
            if 200 <= status < 300 and match_signals(probe["signals"], status, headers, body):
                needs = auth_required(status, headers)  # 2xx won't be 401/403, so this is usually False
                sev = probe["gated_sev"] if needs else probe["unauth_sev"]
                findings.append(Finding(
                    target=target, url=url, product=probe["product"], endpoint=probe["path"],
                    status=status, authenticated_required=needs, severity=sev,
                    note=probe["note"], evidence=snippet(body)))
            elif auth_required(status, headers) and (match_signals(probe["signals"], status, headers, body) or status in (401, 403)):
                # Reachable but gated: lower severity, still an exposed management surface.
                findings.append(Finding(
                    target=target, url=url, product=probe["product"], endpoint=probe["path"],
                    status=status, authenticated_required=True, severity=probe["gated_sev"],
                    note=probe["note"] + " (auth required, but management surface is internet-reachable)",
                    evidence=f"HTTP {status}"))
        if base_ok:
            break  # don't double-scan http after https succeeded
    if not reached:
        errors.append(f"{target}: unreachable on all schemes/probes")
    return findings, errors


def run(targets, timeout, insecure, workers):
    result = ScanResult(scanned_at=datetime.now(timezone.utc).isoformat(),
                        tool_version=VERSION, targets=list(targets))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(scan_target, t, timeout, insecure): t for t in targets}
        for fut in concurrent.futures.as_completed(futs):
            f, e = fut.result()
            result.findings.extend(f)
            result.errors.extend(e)
    result.findings.sort(key=lambda x: x.key())
    return result


# --- Reporting --------------------------------------------------------------
COLW = {"sev": 9, "target": 34, "product": 22, "endpoint": 26}


def print_report(result: ScanResult):
    print()
    print("=" * 92)
    print(f" PwnThePrompt AI Gateway Exposure Scan  |  {result.scanned_at}  |  v{result.tool_version}")
    print("=" * 92)
    counts = {}
    for f in result.findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    summary = "  ".join(f"{s}:{counts.get(s,0)}" for s in (CRIT, HIGH, MED, INFO))
    print(f" Targets: {len(result.targets)}   Findings: {len(result.findings)}   [{summary}]")
    if result.errors:
        print(f" Unreachable/errors: {len(result.errors)}")
    print("-" * 92)
    if not result.findings:
        print(" No exposed gateway fingerprints matched. (Absence of a hit is not proof of safety.)")
    else:
        hdr = f" {'SEVERITY':<{COLW['sev']}} {'TARGET':<{COLW['target']}} {'PRODUCT':<{COLW['product']}} {'ENDPOINT':<{COLW['endpoint']}} AUTH"
        print(hdr)
        print("-" * 92)
        for f in result.findings:
            auth = "required" if f.authenticated_required else "NONE"
            print(f" {f.severity:<{COLW['sev']}} {f.target[:COLW['target']-1]:<{COLW['target']}} "
                  f"{f.product[:COLW['product']-1]:<{COLW['product']}} {f.endpoint[:COLW['endpoint']-1]:<{COLW['endpoint']}} {auth}")
    print("=" * 92)
    print(" Detection-only result. No exploitation attempted. Verify findings before acting;")
    print(" an unauthenticated inference endpoint is an LLMjacking and data-exposure risk.")
    print("=" * 92)


def write_json(result: ScanResult, path: str):
    out = {
        "scanned_at": result.scanned_at,
        "tool_version": result.tool_version,
        "targets": result.targets,
        "findings": [asdict(f) for f in result.findings],
        "errors": result.errors,
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)
    print(f"[+] JSON report: {path}")


def write_markdown(result: ScanResult, path: str):
    lines = [
        "# AI Gateway Exposure Scan",
        "",
        f"- Scanned: {result.scanned_at}",
        f"- Tool: ptp-gateway-scan v{result.tool_version}",
        f"- Targets: {len(result.targets)} | Findings: {len(result.findings)}",
        "",
        "> Detection-only. No exploitation attempted. Unauthenticated inference "
        "endpoints are an LLMjacking and data-exposure risk.",
        "",
        "| Severity | Target | Product | Endpoint | Auth | Note |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for f in result.findings:
        auth = "required" if f.authenticated_required else "**NONE**"
        note = f.note.replace("|", "\\|")
        lines.append(f"| {f.severity} | {f.target} | {f.product} | `{f.endpoint}` | {auth} | {note} |")
    if not result.findings:
        lines.append("| INFO | - | - | - | - | No fingerprints matched |")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"[+] Markdown report: {path}")


# --- CLI --------------------------------------------------------------------
def main(argv=None):
    p = argparse.ArgumentParser(
        prog="ptp-gateway-scan",
        description="Detect exposed/unauthenticated AI gateways and inference endpoints (authorized targets only).")
    p.add_argument("--authorized-targets", required=True, metavar="FILE",
                   help="File of explicit hosts/URLs you are authorized to scan (one per line; # comments ok).")
    p.add_argument("--i-am-authorized", action="store_true",
                   help="Required attestation: you own or hold written permission to test every listed host.")
    p.add_argument("--timeout", type=float, default=6.0, help="Per-request timeout seconds (default 6).")
    p.add_argument("--workers", type=int, default=8, help="Concurrent targets (default 8).")
    p.add_argument("--insecure", action="store_true", help="Skip TLS verification (self-signed labs).")
    p.add_argument("--allow-large", action="store_true", help="Permit more than 256 targets.")
    p.add_argument("--json", metavar="FILE", help="Write JSON report.")
    p.add_argument("--markdown", metavar="FILE", help="Write Markdown report.")
    p.add_argument("--version", action="version", version=f"ptp-gateway-scan {VERSION}")
    args = p.parse_args(argv)

    print(f"ptp-gateway-scan v{VERSION} - detection-only AI gateway exposure check")
    if not args.i_am_authorized:
        sys.exit("[!] Refusing to run without --i-am-authorized. Scan only systems you own "
                 "or hold written permission to test.")
    targets = load_targets(args.authorized_targets)
    if len(targets) > 256 and not args.allow_large:
        sys.exit(f"[!] {len(targets)} targets exceeds the 256 safety cap. Re-run with --allow-large "
                 "if every host is authorized.")
    print(f"[*] Authorized scan of {len(targets)} target(s). Read-only. No exploitation.")
    t0 = time.time()
    result = run(targets, args.timeout, args.insecure, max(1, args.workers))
    print_report(result)
    if args.json:
        write_json(result, args.json)
    if args.markdown:
        write_markdown(result, args.markdown)
    print(f"[*] Done in {time.time()-t0:.1f}s")
    # Exit non-zero if any CRITICAL/HIGH unauthenticated exposure found (CI-friendly).
    bad = any(f.severity in (CRIT, HIGH) and not f.authenticated_required for f in result.findings)
    return 2 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
