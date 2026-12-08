import json
from datetime import datetime
from pathlib import Path

try:
    import yaml
except ImportError:
    raise SystemExit("Missing PyYAML. Install with: pip install pyyaml")

ROOT = Path(__file__).resolve().parent.parent
REQUIRED_FIELDS = ["title", "id", "logsource", "detection", "level"]


def parse_ts(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def validate_schema():
    rules = sorted((ROOT / "rules").glob("*.yml"))
    assert len(rules) == 3, f"Expected 3 rules, found {len(rules)}"
    for rule_path in rules:
        data = yaml.safe_load(rule_path.read_text())
        for field in REQUIRED_FIELDS:
            assert field in data, f"{rule_path.name} missing required field: {field}"
        print(f"[PASS] Schema valid: {rule_path.name} ({data['title']})")


def eval_cred_stuffing(events):
    # Matches rules/credential_stuffing.yml logic: >=15 events and >=8 unique users in 5m per IP
    urIs = ["/api/v1/auth/login", "/oauth/token", "/agent/login"]
    filtered = [
        e for e in events
        if any(u in e.get("cs-uri-stem", "") for u in urIs)
        and e.get("sc-status") in (401, 403)
        and e.get("c-ip") not in ("172.16.10.50",)
        and not str(e.get("c-ip", "")).startswith("10.20.")
    ]
    by_ip = {}
    for e in filtered:
        by_ip.setdefault(e["c-ip"], []).append(e)

    for ip, evs in by_ip.items():
        evs.sort(key=lambda x: parse_ts(x["@timestamp"]))
        for i, start_ev in enumerate(evs):
            t0 = parse_ts(start_ev["@timestamp"])
            win = [x for x in evs[i:] if (parse_ts(x["@timestamp"]) - t0).total_seconds() <= 300]
            users = {x.get("cs-username") for x in win if x.get("cs-username")}
            if len(users) >= 8 and len(win) >= 15:
                return True
    return False


def eval_web_shell(events):
    parents = ("/nginx", "/apache2", "/httpd", "/php-fpm", "/gunicorn")
    children = ("/sh", "/bash", "/dash", "/zsh", "/python3", "/perl")
    legit = ("collectstatic", "healthcheck")
    for e in events:
        p = e.get("ParentImage", "")
        c = e.get("Image", "")
        cmd = e.get("CommandLine", "")
        if p.endswith(parents) and c.endswith(children) and not any(k in cmd for k in legit):
            return True
    return False


def eval_oauth_grant(events):
    high_scopes = ("wallet:write", "transfers:create", "payments:disburse", "accounts:read_all")
    approved = {"partner-core-ledger-prod", "mobile-app-ios-v4", "mobile-app-android-v4"}
    for e in events:
        scopes = e.get("granted_scopes", "")
        if (
            e.get("event_action") == "oauth_consent_granted"
            and any(s in scopes for s in high_scopes)
            and e.get("client_id") not in approved
        ):
            return True
    return False


def run_tests():
    suites = [
        ("Credential Stuffing", ROOT / "tests/test_credential_stuffing.json", eval_cred_stuffing),
        ("Web Shell Execution", ROOT / "tests/test_web_shell.json", eval_web_shell),
        ("Suspicious OAuth Grant", ROOT / "tests/test_oauth_grant.json", eval_oauth_grant),
    ]
    for name, path, fn in suites:
        cases = json.loads(path.read_text())
        for item in cases:
            fired = fn(item["events"])
            expected = item["case"] == "true_positive"
            assert fired == expected, f"Failed {name} [{item['case']}]: got {fired}, expected {expected}"
            print(f"[PASS] {name} -> {item['case']}: fired={fired} ({item['description']})")


if __name__ == "__main__":
    validate_schema()
    run_tests()
