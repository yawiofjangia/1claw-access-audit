#!/usr/bin/env python3
"""1claw-access-audit — report what a 1Claw API key can reach, without
ever reading a secret value.

Lists every vault the key can see and the *metadata* of the secrets inside
(path, type, version, created date) using only the list endpoints of the
1Claw API (https://1claw.co). It never calls the get-secret endpoint, so
running an audit cannot leak — or even decrypt — a single value.

It also summarises the account's API usage and the most recent audit-log
events, and finishes with a "blast radius" line: how many secrets across
how many vaults this one key can reach.

Usage:
    export ONECLAW_API_KEY=1ck_...          # or an agent key, ocv_...
    python3 access_audit.py                 # human-readable report
    python3 access_audit.py --json          # machine-readable
    python3 access_audit.py --vault prod    # audit one vault only
"""

import argparse
import collections
import datetime
import json
import os
import sys
import urllib.error
import urllib.request

BASE_URL = os.environ.get("ONECLAW_BASE_URL", "https://api.1claw.co")


class OneClawError(Exception):
    pass


class OneClaw:
    """Tiny 1Claw client (stdlib only) — see env_run.py for the auth flow."""

    def __init__(self, api_key):
        self._api_key = api_key
        self._token = None

    def _request(self, method, path, body=None, auth=True):
        req = urllib.request.Request(BASE_URL + path, method=method)
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            req.add_header("Content-Type", "application/json")
        if auth:
            req.add_header("Authorization", "Bearer " + self.token())
        try:
            with urllib.request.urlopen(req, data=data, timeout=30) as resp:
                raw = resp.read().decode()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            detail = ""
            try:
                detail = json.loads(e.read().decode() or "{}").get("detail", "")
            except Exception:
                pass
            raise OneClawError(f"{method} {path} -> HTTP {e.code} {detail}".strip())

    def token(self):
        if self._token is None:
            if self._api_key.startswith("ocv_"):
                data = self._request(
                    "POST", "/v1/auth/agent-token",
                    {"api_key": self._api_key}, auth=False)
            else:
                data = self._request(
                    "POST", "/v1/auth/api-key-token",
                    {"api_key": self._api_key}, auth=False)
            self._token = data["access_token"]
        return self._token

    def get(self, path):
        return self._request("GET", path)

    def vaults(self):
        data = self.get("/v1/vaults")
        return data if isinstance(data, list) else data.get("vaults", [])

    def list_secrets(self, vault_id):
        data = self.get(f"/v1/vaults/{vault_id}/secrets")
        return data if isinstance(data, list) else data.get("secrets", [])


def collect(client, vault_filter, audit_limit):
    report = {
        "generated_at": datetime.datetime.now(datetime.timezone.utc)
                        .strftime("%Y-%m-%dT%H:%M:%SZ"),
        "key_type": "agent (ocv_)" if client._api_key.startswith("ocv_")
                    else "personal (1ck_)",
        "vaults": [],
        "usage": None,
        "recent_audit_actions": {},
        "total_secrets": 0,
    }
    for vault in client.vaults():
        if vault_filter and vault_filter not in (vault["id"], vault.get("name")):
            continue
        secrets = [{
            "path": s.get("path"),
            "type": s.get("type"),
            "version": s.get("version"),
            "created_at": s.get("created_at"),
        } for s in client.list_secrets(vault["id"])]
        report["vaults"].append({
            "id": vault["id"],
            "name": vault.get("name"),
            "description": vault.get("description"),
            "created_at": vault.get("created_at"),
            "secrets": secrets,
        })
        report["total_secrets"] += len(secrets)

    try:
        usage = client.get("/v1/billing/usage")
        month = usage.get("current_month", {})
        report["usage"] = {
            "tier": usage.get("billing_tier"),
            "free_tier_limit": usage.get("free_tier_limit"),
            "requests_this_month": month.get("total_requests"),
        }
    except OneClawError:
        pass  # usage is a nice-to-have; the audit itself must not fail on it

    try:
        events = client.get(f"/v1/audit/events?limit={audit_limit}")
        ev_list = events if isinstance(events, list) else events.get("events", [])
        counts = collections.Counter(e.get("action", "?") for e in ev_list)
        report["recent_audit_actions"] = dict(counts)
        if ev_list:
            report["latest_audit_event_at"] = ev_list[0].get("timestamp")
    except OneClawError:
        pass

    return report


def render(report):
    lines = []
    lines.append("1Claw access audit")
    lines.append("==================")
    lines.append(f"Generated : {report['generated_at']}")
    lines.append(f"Key type  : {report['key_type']}")
    if report["usage"]:
        u = report["usage"]
        lines.append(f"Plan      : {u['tier']} "
                     f"({u['requests_this_month']}/{u['free_tier_limit']} "
                     f"requests used this month)")
    lines.append("")
    for vault in report["vaults"]:
        lines.append(f"Vault: {vault['name']} ({vault['id']})")
        if vault.get("description"):
            lines.append(f"  {vault['description']}")
        if not vault["secrets"]:
            lines.append("  (no secrets visible)")
        for s in vault["secrets"]:
            lines.append(f"  - {s['path']}  "
                         f"[type={s['type']}, v{s['version']}, "
                         f"created {str(s['created_at'])[:10]}]")
        lines.append("")
    if report["recent_audit_actions"]:
        lines.append("Recent audit-log activity (latest events):")
        for action, count in sorted(report["recent_audit_actions"].items()):
            lines.append(f"  {action}: {count}")
        lines.append("")
    lines.append(f"Blast radius: this key can reach {report['total_secrets']} "
                 f"secret(s) across {len(report['vaults'])} vault(s).")
    lines.append("Note: this audit listed metadata only — no secret value "
                 "was fetched or decrypted.")
    return "\n".join(lines)


def main(argv):
    parser = argparse.ArgumentParser(
        prog="1claw-access-audit",
        description="Audit what a 1Claw API key can access (metadata only).")
    parser.add_argument("--vault", default="",
                        help="only audit this vault (name or id)")
    parser.add_argument("--audit-limit", type=int, default=10,
                        help="how many recent audit events to summarise")
    parser.add_argument("--json", action="store_true",
                        help="print the report as JSON")
    args = parser.parse_args(argv)

    api_key = os.environ.get("ONECLAW_API_KEY", "").strip()
    if not api_key:
        print("error: set ONECLAW_API_KEY to your 1Claw API key "
              "(personal key 1ck_... or agent key ocv_...)", file=sys.stderr)
        return 2

    client = OneClaw(api_key)
    try:
        report = collect(client, args.vault, args.audit_limit)
    except OneClawError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(render(report))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
