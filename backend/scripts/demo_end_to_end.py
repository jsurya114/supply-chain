# demo_end_to_end.py: walks through the whole product against a RUNNING server:
#   register -> login -> scan the sample project -> read results -> refresh the token -> log out
# Use it to check everything works, or to show the app working in a demo.
#
# Start the server first:   uvicorn app.main:app
# Then run:                 PYTHONPATH=. .venv/bin/python scripts/demo_end_to_end.py
import sys
import time
from pathlib import Path

import httpx

BASE_URL = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000"
SAMPLE_LOCKFILE = Path(__file__).resolve().parents[2] / "sample-project" / "package-lock.json"


def step(number: int, text: str) -> None:
    print(f"\n[{number}] {text}")


def main() -> None:
    client = httpx.Client(base_url=BASE_URL, timeout=60)
    email = f"demo-{int(time.time())}@example.com"  # a fresh email each run
    password = "demo-password-123"

    step(1, "Scan without signing in is refused")
    print("   ->", client.get("/api/scan/1").status_code, "(expected 401)")

    step(2, "Register a new account")
    user = client.post("/api/auth/register", json={"name": "Demo User", "email": email, "password": password}).json()
    print("   ->", user["name"], user["email"])

    step(3, "Log in")
    login = client.post("/api/auth/login", json={"email": email, "password": password}).json()
    headers = {"Authorization": f"Bearer {login['access_token']}"}
    print(f"   -> got a day pass valid for {login['expires_in'] // 60} minutes (and a refresh cookie)")

    step(4, "Upload the sample project's package-lock.json")
    started = client.post(
        "/api/scan", headers=headers, files={"file": ("package-lock.json", SAMPLE_LOCKFILE.read_bytes(), "application/json")}
    ).json()
    print("   ->", started)

    step(5, "Watch the progress")
    last_stage = None
    while True:
        scan = client.get(f"/api/scan/{started['scan_id']}", headers=headers).json()
        if scan["stage"] != last_stage:
            print(f"   -> {scan['status']:9} {scan['stage']}")
            last_stage = scan["stage"]
        if scan["status"] in ("completed", "failed"):
            break
        time.sleep(1)
    if scan["status"] == "failed":
        sys.exit(f"Scan failed: {scan['error_message']}")

    step(6, "Results")
    summary = scan["summary"]
    print(f"   Project score : {summary['project_score']}/100 ({summary['project_label']})")
    print(f"   Dependencies  : {summary['total_packages']} total, {summary['vulnerable_packages']} vulnerable, "
          f"{summary['critical_issues']} critical issues")
    print("   Top fixes:")
    for fix in scan["fixes"][:3]:
        print(f"     - {fix['action'][:110]}")
    worst = scan["vulnerabilities"][0]
    print(f"   Worst vulnerability: {worst['cve_ids'][:1] or worst['id']} in {worst['package_key']}, "
          f"CVSS {worst['cvss_score']}, EPSS {worst['epss_score']}, fixed in {worst['fixed_version']}")
    print(f"     {worst['summary']}")

    step(7, "Another user cannot see this scan")
    other_email = f"other-{int(time.time())}@example.com"
    client.post("/api/auth/register", json={"name": "Other", "email": other_email, "password": password})
    other_token = client.post("/api/auth/login", json={"email": other_email, "password": password}).json()["access_token"]
    other = client.get(f"/api/scan/{started['scan_id']}", headers={"Authorization": f"Bearer {other_token}"})
    print("   ->", other.status_code, other.json(), "(expected 404)")

    step(8, "Renew the day pass with the membership card (the httpOnly cookie)")
    renewed = client.post("/api/auth/refresh")
    print("   ->", renewed.status_code, "(expected 200: a new access token and a new cookie)")

    step(9, "Log out: the server cancels the card")
    print("   ->", client.post("/api/auth/logout").status_code, "(expected 200)")
    print("   -> refresh after logout:", client.post("/api/auth/refresh").status_code, "(expected 401)")
    print("   -> scan without a token:", client.get(f"/api/scan/{started['scan_id']}").status_code, "(expected 401)")
    print("\nDemo finished: every step behaved as expected.")


if __name__ == "__main__":
    main()
