"""
Smoke test for Part 2: performs a complete login as the configured smoke user
(browser-less) and checks that the client shows that user's profile.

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
    username, user = config.test_user("smoke")

    # 1. click "Login with OAuth" -> client redirects to AS -> AS asks us to sign in
    r = s.get(config.endpoint("client", "login"), timeout=config.HTTP_TIMEOUT)
    assert "Sign in" in r.text, "expected the AS login page"
    print("[1] reached the AS login page")

    # 2. submit credentials -> AS continues the authorization request -> consent page
    r = s.post(
        r.url,
        data={**hidden_fields(r.text), "username": username, "password": user["password"]},
        timeout=config.HTTP_TIMEOUT,
    )
    assert "Allow access?" in r.text, "expected the consent page"
    print("[2] logged in at the AS, consent page shown")

    # 3. approve consent -> AS redirects to the configured callback -> client logs us in
    r = s.post(
        config.endpoint("auth", "authorize"),
        data={**hidden_fields(r.text), "decision": "approve"},
        timeout=config.HTTP_TIMEOUT,
    )
    assert r.url.startswith(config.endpoint("client", "profile")), f"unexpected final URL {r.url}"
    assert user["name"] in r.text and user["email"] in r.text
    print(f"[3] consent approved, client profile page shows {user['name']}")
    print("\nPASS: normal OAuth/OIDC login works end to end.")


if __name__ == "__main__":
    try:
        main()
    except (AssertionError, requests.RequestException) as exc:
        print(f"\nFAIL: {exc}")
        sys.exit(1)
