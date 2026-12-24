# Security Policy

`ptp-gateway-scan` is a **detection-only** security tool from PwnThePrompt. I take its
safety properties seriously and welcome good-faith reports.

## Reporting a vulnerability

**Please do not open a public issue for a security problem.** Instead:

1. **Preferred:** use GitHub's private vulnerability reporting — the **"Report a
   vulnerability"** button on this repo's **Security** tab.
2. **Backup:** DM **[@PwnThePrompt](https://x.com/pwntheprompt)** on X and we'll move to
   a private channel.

I aim to acknowledge reports within **5 business days** and to agree on a fix and
disclosure timeline with you. Credit is given to reporters who want it.

## What's in scope (especially valuable)

This tool promises to stay read-only and inside an explicit authorization boundary.
Reports that show it breaking those promises are the most important:

- Any path where the tool does more than a read-only **GET** — e.g. sends a non-GET
  request, submits inference/prompts, or attempts authentication.
- **Authorization-gate bypass** — scanning without `--i-am-authorized`, or getting it to
  accept CIDR ranges / wildcards / mass targets.
- A scan request **leaving the authorized host** (e.g. following a redirect off-host).
- **Secret or credential leakage** into console output or reports (a masking bypass).
- Crashes, hangs, or resource exhaustion triggered by a crafted server response.

## Out of scope

- Findings from running the tool against systems you are **not** authorized to test.
- Social-engineering, physical, or account-takeover attacks on the maintainer.

## Supported versions

Only the latest commit on `main` is supported. Please test against current `main`.

## Safe harbor

Good-faith research that respects this policy is welcome. Test only against copies or
lab targets **you own** — never against third parties. Don't access or destroy data,
and don't degrade others' systems while researching.
