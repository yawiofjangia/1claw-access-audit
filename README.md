# 1claw-access-audit

**What can this API key actually reach?** `1claw-access-audit` answers that
question for a [1Claw](https://1claw.co) account — and it does so *without
ever reading a secret value*.

```console
$ export ONECLAW_API_KEY=1ck_...        # your 1Claw API key
$ python3 access_audit.py
```

1Claw is a cloud HSM secrets manager for humans and AI agents. Keys and
agents accumulate over time, and it is easy to lose track of how much a
single leaked key would expose. This tool produces a short access report —
the vaults the key can see, the secrets inside them (metadata only), recent
audit-log activity, and a one-line "blast radius" summary — so you can
review and tighten 1Claw policies before something leaks, not after.

## What it does

Using only the **list** endpoints of the 1Claw API, it collects:

- **Vaults** — `GET /v1/vaults`
- **Secret metadata** — `GET /v1/vaults/:id/secrets` returns paths, types,
  versions and creation dates. The get-secret endpoint is *never* called, so
  no value is decrypted during an audit.
- **API usage** — `GET /v1/billing/usage` (plan and requests this month)
- **Recent audit activity** — `GET /v1/audit/events`, summarised by action

Example output:

```text
1Claw access audit
==================
Generated : 2026-11-26T12:00:00Z
Key type  : personal (1ck_)
Plan      : free (18/100 requests used this month)

Vault: default (…)
  Default vault for onboarding
  - examples/hello  [type=generic, v1, created 2026-11-26]

Recent audit-log activity (latest events):
  api_key.create: 1
  secret.read: 1

Blast radius: this key can reach 1 secret(s) across 1 vault(s).
Note: this audit listed metadata only — no secret value was fetched or decrypted.
```

## Usage

```console
python3 access_audit.py                    # full report
python3 access_audit.py --vault prod       # one vault only
python3 access_audit.py --json             # machine-readable report
python3 access_audit.py --audit-limit 25   # summarise more audit events
```

Works with both 1Claw key types: personal keys (`1ck_...`, exchanged at
`POST /v1/auth/api-key-token`) and agent keys (`ocv_...`, exchanged at
`POST /v1/auth/agent-token`). Auditing an *agent* key shows exactly what
that agent's policies let it reach — the view you want before deploying it.

Environment variables: `ONECLAW_API_KEY` (required), `ONECLAW_BASE_URL`
(default `https://api.1claw.co`).

## Requirements

Python 3.8+ — standard library only, nothing to install.
