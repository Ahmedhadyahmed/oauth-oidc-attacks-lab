"""
Smoke test for Part 2: performs a complete, legitimate login as `alice`
(browser-less) and checks that the client shows her profile.

Start both servers first (two terminals), then:   python tests/smoke_test.py
"""
import html
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import requests
import config


def hidden_fields(page: str) -> dict:
    return {k: html.unescape(v) for k, v in re.findall(r'name="(\w+)" value="([^"]*)"', page)}


def main():
    s = requests.Session()  # keeps cookies, like a browser

    # 1. click "Login with OAuth" -> client redirects to AS -> AS asks us to sign in
    r = s.get(f"{config.CLIENT_URL}/login")
    assert "Sign in" in r.text, "expected the AS login page"
    print("[1] reached the AS login page")

    # 2. submit credentials -> AS redirects back to /authorize -> consent page
    r = s.post(r.url, data={**hidden_fields(r.text), "username": "alice", "password": "alice123"})
    assert "Allow access?" in r.text, "expected the consent page"
    print("[2] logged in at the AS, consent page shown")

    # 3. press Allow -> AS redirects to client /callback -> client logs us in
    r = s.post(f"{config.AS_URL}/authorize",
               data={**hidden_fields(r.text), "decision": "approve"})
    assert r.url.startswith(f"{config.CLIENT_URL}/profile"), f"unexpected final URL {r.url}"
    assert "Alice Victim" in r.text and "alice@example.test" in r.text
    print("[3] consent approved, client profile page shows Alice Victim")
    print("\nPASS: normal OAuth/OIDC login works end to end.")


if __name__ == "__main__":
    try:
        main()
    except (AssertionError, requests.RequestException) as exc:
        print(f"\nFAIL: {exc}")
        sys.exit(1)
