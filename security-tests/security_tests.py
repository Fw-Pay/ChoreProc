"""ChoreProc Phase 3 security test cases (D4).

Runs attacks from the Phase 1 threat model against the live API and records
expected vs. actual results. Run it once BEFORE deploying the Phase 3 code
and once AFTER:

    python security_tests.py before
    python security_tests.py after

Needs only the Python standard library. Reads test_config.json from this
folder (copy test_config.example.json and fill it in). Never commit
test_config.json: it holds login tokens.
"""
import http.client
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime
from urllib.parse import urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))


def request(url, method="GET", token=None, body=None, headers=None):
    """Send one HTTP request without following redirects. Returns (status, parsed body)."""
    parts = urlsplit(url)
    conn_cls = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(parts.netloc, timeout=20)
    h = {"Content-Type": "application/json"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    h.update(headers or {})
    path = parts.path + (f"?{parts.query}" if parts.query else "")
    data = body if isinstance(body, str) else (json.dumps(body) if body is not None else None)
    try:
        conn.request(method, path or "/", body=data, headers=h)
        res = conn.getresponse()
        raw = res.read().decode("utf-8", "replace")
    finally:
        conn.close()
    try:
        parsed = json.loads(raw)
    except ValueError:
        parsed = raw[:120]
    return res.status, parsed


def short(body):
    if isinstance(body, dict):
        return body.get("error") or body.get("message") or json.dumps(body)[:60]
    if isinstance(body, list):
        return f"{len(body)} item(s) returned"
    return str(body)[:60]


def main():
    label = sys.argv[1] if len(sys.argv) > 1 else "run"
    with open(os.path.join(HERE, "test_config.json"), encoding="utf-8") as f:
        cfg = json.load(f)
    api = cfg["api_url"].rstrip("/")
    ta, tb = cfg["token_a"].strip(), cfg["token_b"].strip()
    stamp = datetime.now().strftime("%m/%d %H:%M")
    today = date.today().isoformat()

    print("Setting up test data...")
    s, me = request(api + "/households", token=ta)
    if s != 200:
        sys.exit(f"User A's token was rejected ({s}). Tokens last 1 hour: copy fresh ones and try again.")
    s, hb_ = request(api + "/households", token=tb)
    if s != 200:
        sys.exit(f"User B's token was rejected ({s}). Copy a fresh token for user B.")
    ha = request(api + "/households", "POST", ta, {"name": f"Security Test A {stamp}", "type": "house"})[1]["id"]
    hb = request(api + "/households", "POST", tb, {"name": f"Security Test B {stamp}", "type": "house"})[1]["id"]
    s, added = request(f"{api}/households/{ha}/members", "POST", ta, {"email": cfg["email_b"], "role": "member"})
    if s != 201:
        sys.exit(f"Could not add user B to the test home ({s}: {short(added)}). Check email_b.")
    b_id = added["id"]
    s, members = request(f"{api}/households/{ha}/members", token=ta)
    a_id = next(m["id"] for m in members if m["role"] == "owner")
    chore_a = request(f"{api}/households/{ha}/chores", "POST", ta,
                      {"title": "Owner's chore", "assigned_to": a_id, "due_date": today})[1]["id"]
    chore_b = request(f"{api}/households/{ha}/chores", "POST", ta,
                      {"title": "Member's chore", "assigned_to": b_id, "due_date": today})[1]["id"]
    tampered = ta[:-6] + ("AAAAAA" if not ta.endswith("AAAAAA") else "BBBBBB")

    tests = []

    def t(name, threat, expected, result, ok=None, note=""):
        status, body = result
        passed = (status in expected) if ok is None else ok
        tests.append({"name": name, "threat": threat,
                      "expected": " or ".join(str(e) for e in expected),
                      "actual": f"{status} {short(body)}".strip() + (f" ({note})" if note else ""),
                      "result": "PASS" if passed else "FAIL"})

    H = f"{api}/households"
    t("No login token", "T09", [401], request(H))
    t("Forged token (random text)", "T09", [401], request(H, token="abc.def.ghi"))
    t("Tampered token (signature changed)", "T09", [401], request(H, token=tampered))
    t("Spoofed X-User-Id header (Phase 1 trick) to read B's home", "T09, T03", [403],
      request(f"{H}/{hb}/chores", token=ta, headers={"X-User-Id": b_id}))
    t("User A reads another household's chores", "T08", [403], request(f"{H}/{hb}/chores", token=ta))
    t("User A reads another household's members", "T08", [403], request(f"{H}/{hb}/members", token=ta))
    t("User A adds a chore to another household", "T08, T06", [403],
      request(f"{H}/{hb}/chores", "POST", ta, {"title": "Injected chore"}))
    t("Member B tries owner action: add a chore", "T12", [403],
      request(f"{H}/{ha}/chores", "POST", tb, {"title": "Member-made chore"}))
    t("Member B tries owner action: add a member as owner", "T12", [403],
      request(f"{H}/{ha}/members", "POST", tb, {"email": cfg["email_b"], "role": "owner"}))
    t("Member B marks the owner's chore done", "T06", [403],
      request(f"{H}/{ha}/chores/{chore_a}/done", "POST", tb))
    t("Member B marks own chore done (should work)", "Usability", [200],
      request(f"{H}/{ha}/chores/{chore_b}/done", "POST", tb))
    t("Owner A adds a chore (should work)", "Usability", [201],
      request(f"{H}/{ha}/chores", "POST", ta, {"title": "Owner-made chore", "due_date": today}))
    t("Invalid household ID in URL", "T05", [400], request(f"{H}/not-a-real-id/chores", token=ta))
    t("Oversized chore title (81 characters)", "T05", [400],
      request(f"{H}/{ha}/chores", "POST", ta, {"title": "x" * 81}))
    t("Malformed JSON body gets a generic error", "T13", [400],
      request(H, "POST", ta, "{not json"))
    xss = request(f"{H}/{ha}/chores", "POST", ta,
                  {"title": '<img src=x onerror="alert(1)">', "due_date": today})
    t("Script in chore title is stored as plain text", "T04", [201], xss,
      note="check it shows as text in the browser")

    def one(_):
        return request(H, token=ta)[0]
    with ThreadPoolExecutor(max_workers=40) as pool:
        codes = list(pool.map(one, range(60)))
    n429 = codes.count(429)
    t("Burst of 60 requests is throttled", "T11", [429], (429 if n429 else 200, f"{n429} of 60 got 429"),
      ok=n429 > 0)

    if cfg.get("site_url", "").startswith("https://") and "YOUR-" not in cfg["site_url"]:
        http_url = "http://" + cfg["site_url"][len("https://"):]
        t("Plain HTTP to the site redirects to HTTPS", "T07", [301], request(http_url))
    if cfg.get("s3_object_url", "").startswith("https://") and "YOUR-" not in cfg["s3_object_url"]:
        t("Direct S3 file URL is blocked", "T15", [403], request(cfg["s3_object_url"]))

    width = max(len(x["name"]) for x in tests)
    print()
    for i, x in enumerate(tests, 1):
        print(f"{i:>2}. {x['result']}  {x['name']:<{width}}  expected {x['expected']:<4} got {x['actual']}")
    passed = sum(x["result"] == "PASS" for x in tests)
    print(f"\n{passed} of {len(tests)} passed")

    out = os.path.join(HERE, f"results-{label}.md")
    with open(out, "w", encoding="utf-8") as f:
        f.write(f"# ChoreProc security tests: {label} ({datetime.now():%Y-%m-%d %H:%M})\n\n")
        f.write("| # | Test | Threat | Expected | Actual | Result |\n|---|---|---|---|---|---|\n")
        for i, x in enumerate(tests, 1):
            actual = x["actual"].replace("|", "\\|").replace("<", "&lt;")
            f.write(f"| {i} | {x['name']} | {x['threat']} | {x['expected']} | {actual} | {x['result']} |\n")
        f.write(f"\n**{passed} of {len(tests)} passed.**\n")
    with open(os.path.join(HERE, f"results-{label}.json"), "w", encoding="utf-8") as f:
        json.dump(tests, f, indent=1)
    print(f"Saved {out}")

    # Once both runs exist, build the before-vs-after table for D4 and the report.
    paths = [os.path.join(HERE, f"results-{x}.json") for x in ("before", "after")]
    if all(os.path.exists(p) for p in paths):
        before, after = (json.load(open(p, encoding="utf-8")) for p in paths)
        old = {x["name"]: x for x in before}
        cmp_out = os.path.join(HERE, "results-comparison.md")
        with open(cmp_out, "w", encoding="utf-8") as f:
            f.write("# ChoreProc security tests: before vs. after Phase 3\n\n")
            f.write("| # | Test | Threat | Expected | Before (Phase 2) | After (Phase 3) |\n"
                    "|---|---|---|---|---|---|\n")
            for i, x in enumerate(after, 1):
                b = old.get(x["name"])
                cell = lambda r: (r["result"] + ": " + r["actual"]).replace("|", "\\|").replace("<", "&lt;")
                f.write(f"| {i} | {x['name']} | {x['threat']} | {x['expected']} | "
                        f"{cell(b) if b else 'not run'} | {cell(x)} |\n")
        print(f"Saved {cmp_out}")


if __name__ == "__main__":
    main()
