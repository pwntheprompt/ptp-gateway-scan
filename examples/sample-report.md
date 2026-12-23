# Sample Output — ptp-gateway-scan

> **This is a DEMO against a lab of mock gateways running on localhost (127.0.0.1) —
> services stood up specifically to demonstrate the tool. It is NOT a scan of any real
> or third-party system.** It shows exactly what the scanner reports when it meets
> exposed, unauthenticated AI gateways.

Reproduce the equivalent yourself with zero setup: `python3 selftest.py`

![sample run](sample-run.png)

---

# AI Gateway Exposure Scan

- Scanned: 2026-12-23T01:31:24.012544+00:00
- Tool: ptp-gateway-scan v0.1.0
- Targets: 4 | Findings: 6

> Detection-only. No exploitation attempted. Unauthenticated inference endpoints are an LLMjacking and data-exposure risk.

| Severity | Target | Product | Endpoint | Auth | Note |
| --- | --- | --- | --- | --- | --- |
| CRITICAL | http://127.0.0.1:37777 | OpenAI-compatible API | `/v1/models` | **NONE** | Model list served without an API key -> unauthenticated inference surface (LLMjacking). |
| CRITICAL | http://127.0.0.1:42467 | Ollama | `/api/tags` | **NONE** | Unauthenticated model inventory; Ollama has no built-in auth -> free inference + model list. |
| HIGH | http://127.0.0.1:36115 | Open WebUI | `/api/config` | **NONE** | Open WebUI config endpoint; unauthenticated config exposes deployment details. |
| HIGH | http://127.0.0.1:42467 | Ollama | `/api/version` | **NONE** | Ollama version endpoint reachable. |
| MEDIUM | http://127.0.0.1:36115 | Open WebUI | `/` | **NONE** | Open WebUI UI reachable. |
| MEDIUM | http://127.0.0.1:44071 | OpenAI-compatible API | `/v1/models` | required | Model list served without an API key -> unauthenticated inference surface (LLMjacking). (auth required, but management surface is internet-reachable) |
