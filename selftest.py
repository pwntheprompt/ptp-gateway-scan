#!/usr/bin/env python3
"""
Local self-test for ptp-gateway-scan. Spins up mock gateways on localhost and
checks the scanner fingerprints each product, flags unauthenticated exposure,
marks gated endpoints as auth-required, masks secrets in evidence, and does not
follow redirects off the authorized host. No external network.
Run: python3 selftest.py
"""
import http.server
import json
import threading
import time

import ptp_gateway_scan as scanner


class MockHandler(http.server.BaseHTTPRequestHandler):
    MODE = "ollama_exposed"

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json", extra=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        mode = type(self).MODE
        p = self.path
        if mode == "ollama_exposed":
            if p == "/api/tags":
                return self._send(200, json.dumps({"models": [{"name": "llama3:8b"}]}))
            if p == "/api/version":
                return self._send(200, json.dumps({"version": "0.6.2"}))
            return self._send(404, "{}")
        if mode == "openai_exposed":
            if p == "/v1/models":
                return self._send(200, json.dumps({"object": "list", "data": [{"id": "gpt-x"}]}))
            return self._send(404, "{}")
        if mode == "gated":
            if p == "/v1/models":
                return self._send(401, json.dumps({"error": "missing key"}),
                                  extra={"WWW-Authenticate": "Bearer"})
            return self._send(404, "{}")
        if mode == "suite":
            if p == "/health/liveliness":
                return self._send(200, "I'm alive")                                   # LiteLLM
            if p == "/api/config":
                return self._send(200, json.dumps({"name": "Open WebUI", "version": "0.3.8",
                                                   "api_key": "sk-ABCDEF123456"}))     # Open WebUI (+secret)
            if p == "/console/api/system-features":
                return self._send(200, json.dumps({"sso_enforced_for_signin": False}))  # Dify
            if p == "/api/v1/version":
                return self._send(200, json.dumps({"version": "1.9.0"}))              # Langflow
            if p == "/v1/system/version":
                return self._send(200, "RAGFlow 0.14.0")                              # RAGFlow
            return self._send(404, "{}")
        if mode == "redirect":
            # Always redirect off-host; the scanner must refuse to follow.
            return self._send(302, "{}", extra={"Location": "http://example.com/elsewhere"})
        return self._send(404, "{}")


def make_server(mode):
    handler = type(f"H_{mode}", (MockHandler,), {"MODE": mode})
    srv = http.server.HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def main():
    servers = {m: make_server(m) for m in
               ("ollama_exposed", "openai_exposed", "gated", "suite", "redirect")}
    time.sleep(0.2)
    url = {m: f"http://127.0.0.1:{p}" for m, (s, p) in servers.items()}
    targets = list(url.values())
    result = scanner.run(targets, timeout=3.0, insecure=True, workers=6)

    by_target = {}
    for f in result.findings:
        by_target.setdefault(f.target, []).append(f)

    ok = True

    def check(cond, label):
        nonlocal ok
        print(f"  [{'PASS' if cond else 'FAIL'}] {label}")
        ok = ok and cond

    def products(mode):
        return {f.product for f in by_target.get(url[mode], [])}

    # Exposure + severity
    check(any(f.severity == scanner.CRIT and not f.authenticated_required
              for f in by_target.get(url["ollama_exposed"], [])),
          "Exposed Ollama -> CRITICAL unauthenticated finding")
    check("Ollama" in products("ollama_exposed"), "Ollama fingerprinted")
    check(any(f.severity == scanner.CRIT and not f.authenticated_required
              for f in by_target.get(url["openai_exposed"], [])),
          "Exposed OpenAI-compatible /v1/models -> CRITICAL unauthenticated finding")

    # Gated endpoint
    check(any(f.authenticated_required for f in by_target.get(url["gated"], [])) or not by_target.get(url["gated"]),
          "Gated endpoint marked auth-required (or not flagged as exposure)")
    check(not any(f.severity == scanner.CRIT and not f.authenticated_required
                  for f in by_target.get(url["gated"], [])),
          "Gated endpoint NOT reported as unauthenticated critical")

    # Full product coverage (suite)
    for prod in ("LiteLLM", "Open WebUI", "Dify", "Langflow", "RAGFlow"):
        check(prod in products("suite"), f"{prod} fingerprinted")

    # Secret masking (unit)
    masked = scanner.mask_secrets(
        '{"api_key": "sk-ABCDEF123456", "token": "zzzzsecretvalue", "auth": "Bearer abcdef.ghijkl"}')
    check(all(x not in masked for x in ("sk-ABCDEF123456", "zzzzsecretvalue", "abcdef.ghijkl")),
          "Secret-looking values masked")
    # And masking actually reaches evidence from a live response
    suite_ev = " ".join(f.evidence for f in by_target.get(url["suite"], []))
    check("sk-ABCDEF123456" not in suite_ev, "Secret in a config response masked in evidence")

    # Redirects not followed into findings
    check(not by_target.get(url["redirect"]), "Off-host redirect not followed into a finding")

    # CIDR / URL-path discrimination (unit for Fix 1)
    check(scanner._looks_like_cidr("10.0.0.0/24"), "CIDR 10.0.0.0/24 refused")
    check(not scanner._looks_like_cidr("https://example.com/24"), "URL with numeric path accepted")
    check(not scanner._looks_like_cidr("example.com/path"), "Hostname with path accepted")

    print()
    scanner.print_report(result)
    for s, _ in servers.values():
        s.shutdown()
    print("\nSELF-TEST:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
