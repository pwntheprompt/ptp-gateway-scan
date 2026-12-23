# ptp-gateway-scan

**AI Gateway Exposure Scanner** — detection-only reconnaissance for exposed and
unauthenticated AI gateways and inference endpoints. By PwnThePrompt.

> Aligned with the agentic-threat framing published by CISA and the FBI in Nov 2026.
> Not affiliated with or endorsed by either. This tool finds the surface those
> agentic offensive frameworks hunt; it does not attack anything.

## Why this exists (the threat, in one paragraph)

Agentic offensive frameworks (ARTEX, Cairn, PentAGI, HexStrike, Cyber Strike AI)
fund their own operations by stealing inference. Their first move is to sweep for
AI gateways and inference endpoints left exposed on the internet — LiteLLM, Dify,
Langflow, RAGFlow, Open WebUI, Ollama — and use any that answer **without
authentication** as free compute (LLMjacking) and as a path to the models and data
behind them. This scanner checks your own estate for exactly that exposure, before
an agent does.

Maps to the Attacker-First LLM Scanner Matrix test **LLM-R1** (inference endpoint /
AI gateway reachability) and the "Secure the software you trust" / "Secure machine
identities" countershifts.

## What it does — and does not

**Does:** sends read-only `GET` requests to well-known gateway endpoints, fingerprints
the product, and reports which answer without authentication, with a severity.

**Does not:** exploit, guess or brute-force credentials, send inference requests
(never POSTs to `/chat/completions`), exfiltrate data, or mutate anything. It also
refuses CIDR ranges and wildcards — explicit hosts only, no mass scanning.

## See it run

![sample run](examples/sample-run.png)

Real output from the tool run against a **lab of mock gateways on localhost** — not a
scan of any real system. See [`examples/sample-report.md`](examples/sample-report.md)
for the full report. You can reproduce an equivalent run on your own machine with no
targets and no network via `python3 selftest.py` (below).

## Authorization

This tool runs only with:
1. `--authorized-targets FILE` — a list of explicit hosts/URLs, and
2. `--i-am-authorized` — your attestation that you **own or hold written permission**
   to test every host listed.

Scanning systems you are not authorized to test may be illegal (CFAA and equivalents).
That responsibility is yours. No signature, no scan.

## Install

Nothing to install. Python 3.8+ standard library only.

```
python3 ptp_gateway_scan.py --version
```

## Use

```
# 1. List the hosts you are authorized to check (one per line; # for comments)
cat authorized-targets.txt
#   gateway.internal.example.com
#   https://chat.example.com
#   10.0.4.12:11434

# 2. Run (read-only)
python3 ptp_gateway_scan.py \
    --authorized-targets authorized-targets.txt \
    --i-am-authorized \
    --markdown report.md \
    --json report.json
```

Useful flags: `--insecure` (self-signed lab certs), `--timeout 6`, `--workers 8`,
`--allow-large` (over 256 targets). Exit code `2` if any CRITICAL/HIGH
unauthenticated exposure is found (handy in CI).

## How to read the results

| Severity | Meaning |
| --- | --- |
| **CRITICAL** | Unauthenticated inference surface — model list or inference reachable with no key. Free compute + model/data access. Fix now. |
| **HIGH** | Unauthenticated management/config surface — deployment details or control exposed. |
| **MEDIUM** | Product reachable from the internet but auth-gated — reduce exposure; confirm the auth actually holds. |
| **INFO** | Fingerprint only. |

`AUTH: NONE` is the line that matters. An endpoint that answers without
authentication is the one an agent monetizes first.

> Absence of a finding is not proof of safety — the scanner checks known fingerprints
> on common paths, not every possible deployment.

## What you're learning by running it

Each probe in `PROBES` (top of `ptp_gateway_scan.py`) is a lesson in the surface:

- **Ollama `/api/tags`** — Ollama ships with no auth. If it's internet-reachable, its
  model list and inference are simply open. This is the most common real-world finding.
- **`/v1/models` (OpenAI-compatible)** — a `200` with a model list and no key means the
  inference endpoint is open: anyone can spend your tokens and reach your models.
- **Open WebUI `/api/config`, Dify console, Langflow `/api/v1/version`** — management
  surfaces that should never face the internet unauthenticated.

Read the `note` on each finding for why it matters.

## Test it first

```
python3 selftest.py
```

Spins up mock gateways on localhost (an exposed Ollama, an open OpenAI-compatible
endpoint, and an auth-gated one) and confirms the scanner flags them correctly.
No external network.

## Roadmap (next modules)

- Supply-chain / provenance checks (Countershift 3 gap): model, plugin, and MCP
  inventory + provenance.
- Injection + tool-authorization harness (LLM-I1 / LLM-E1) for app-level testing.
- Richer fingerprints and version/patch detection.

## License / status

v0.1.0. First module of the PwnThePrompt open-core scanner. Detection-only by design.

Licensed under the **MIT License** — see the [LICENSE](LICENSE) file. The LICENSE also
carries an ethical-use note: detection only, against systems you own or are explicitly
authorized to test.
