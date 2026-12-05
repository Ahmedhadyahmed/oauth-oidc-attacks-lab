"""
Client app ("Login with OAuth" website) for the OAuth/OIDC lab.   Port 5001

Routes
  /          home page with the login button
  /login     starts the flow: redirects the browser to the AS /authorize
  /callback  receives ?code=..., exchanges it at /token, validates the ID token
  /profile   protected page, shows the logged-in user
  /logout    clears the session

Part 2 (this file) implements the NORMAL, SAFE flow. Later parts plug in here:
  PART 4 : skip generating / checking `state` in vulnerable mode (login CSRF)
  PART 5 : skip PKCE in vulnerable mode; weaken validate_id_token() for the OIDC bonus
"""
import argparse
import base64
import hashlib
import os
import secrets
import sys
from urllib.parse import urlencode

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import jwt
import requests
from flask import Flask, redirect, request, session

import config
from ui import render_page

app = Flask(__name__)
app.secret_key = config.CLIENT_SESSION_SECRET
app.config["SESSION_COOKIE_NAME"] = "client_session"  # distinct name: cookies are shared across localhost ports

ROLE = "Client App"


def show_error(message: str, status: int = 400):
    return render_page(ROLE, "Error", "<h2>Login failed</h2><p>{{ message }}</p><a href='/'>Back</a>",
                       message=message), status


def validate_id_token(id_token: str, expected_nonce: str) -> dict:
    """Verify the ID token and return its claims. Raises jwt.PyJWTError / ValueError on failure.

    Checks: signature (RS256 only), iss, aud, exp, and nonce.
    PART 5 (OIDC bonus) HOOK: weaken these checks in vulnerable mode.
    """
    jwks = requests.get(f"{config.AS_URL}/jwks.json", timeout=5).json()
    kid = jwt.get_unverified_header(id_token).get("kid")
    key_data = next((k for k in jwks["keys"] if k.get("kid") == kid), None)
    if key_data is None:
        raise ValueError("Signing key not found in JWKS.")
    public_key = jwt.PyJWK(key_data).key

    claims = jwt.decode(
        id_token,
        public_key,
        algorithms=["RS256"],              # fixed allow-list: never trust the token's own `alg`
        audience=config.CLIENT_ID,
        issuer=config.ISSUER,
        options={"require": ["exp", "iss", "aud", "sub"]},
    )
    if claims.get("nonce") != expected_nonce:
        raise ValueError("nonce mismatch.")
    return claims


# ------------------------------------------------------------------- routes
@app.route("/")
def index():
    user = session.get("user")
    body = """<h2>Demo Client App</h2>
    {% if user %}
      <p>You are logged in as <b>{{ user.name }}</b>. <a href="/profile">Profile</a> | <a href="/logout">Log out</a></p>
    {% else %}
      <p>You are not logged in.</p>
      <a class="btn" href="/login">Login with OAuth</a>
    {% endif %}"""
    return render_page(ROLE, "Client App", body, user=user)


@app.route("/login")
def login():
    # `nonce` ties the ID token to this session (stops ID token replay).
    # This is unrelated to Attack 2 and stays on in both modes.
    session["oauth_nonce"] = secrets.token_urlsafe(16)
    params = {
        "response_type": "code",
        "client_id": config.CLIENT_ID,
        "redirect_uri": config.REGISTERED_REDIRECT_URI,
        "scope": "openid profile email",
        "nonce": session["oauth_nonce"],
    }

    # `state` ties the callback to THIS browser session (stops login CSRF).
    #
    # fixed mode (SAFE, required by RFC 6749 section 10.12):
    #     generate a fresh, unguessable state per login attempt, bind it to
    #     this session, and send it to the AS.
    #
    # vulnerable mode (PART 4, the bug being demonstrated):
    #     never generate or send a state at all. With nothing stored in the
    #     session to compare against, /callback below has no way to tell a
    #     legitimate callback from this login attempt apart from a code an
    #     attacker captured from their OWN login and handed to the victim's
    #     browser directly. Both look identical: just a GET to /callback
    #     with a code that happens to be valid.
    if config.MODE == "fixed":
        session["oauth_state"] = secrets.token_urlsafe(16)
        params["state"] = session["oauth_state"]
    # PKCE: binds the eventual /token exchange to THIS login attempt, even
    # if the authorization code itself leaks somewhere along the way (a
    # referer header, a proxy log, browser history, a misconfigured
    # redirect). The verifier never leaves this session; only its SHA-256
    # hash (the challenge) travels with the code.
    #
    # fixed mode (SAFE, required by RFC 9700 for all clients, public or
    # confidential):
    #     generate a fresh code_verifier, keep it in the session, and send
    #     only its challenge to the AS.
    #
    # vulnerable mode (PART 5, the bug being demonstrated -- stands in for
    # a public client, e.g. a mobile or SPA client, that never adopted
    # PKCE): send no challenge at all. The code the AS issues is then
    # redeemable by anyone who gets hold of it, with nothing extra needed.
    if config.MODE == "fixed":
        code_verifier = secrets.token_urlsafe(64)
        session["pkce_verifier"] = code_verifier
        digest = hashlib.sha256(code_verifier.encode()).digest()
        params["code_challenge"] = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
        params["code_challenge_method"] = "S256"
    return redirect(f"{config.AS_URL}/authorize?{urlencode(params)}")


@app.route("/callback")
def callback():
    if "error" in request.args:
        return show_error(f"The authorization server returned: {request.args['error']}")
    code = request.args.get("code")
    if not code:
        return show_error("Missing authorization code.")

    # fixed mode: require the state we stored in /login to come back unchanged.
    # A missing state (nothing was ever stored, e.g. this browser never
    # called our own /login), or one that doesn't match, means this request
    # did not originate from a login attempt THIS session actually started
    # -> reject it, whether or not the code itself is otherwise valid.
    #
    # vulnerable mode: skip this check entirely (PART 4). Any syntactically
    # valid code presented to /callback is exchanged, regardless of who
    # started the login that produced it.
    if config.MODE == "fixed":
        expected_state = session.pop("oauth_state", None)
        if not expected_state or request.args.get("state") != expected_state:
            return show_error("Invalid state (possible CSRF).")

    # Back-channel request: exchange the code for tokens (the browser never sees these).
    token_data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": config.REGISTERED_REDIRECT_URI,
        "client_id": config.CLIENT_ID,
        "client_secret": config.CLIENT_SECRET,
    }
    # Send back the verifier for the AS to hash and compare against the
    # challenge it stored for this code. In vulnerable mode no verifier was
    # ever generated, so there's nothing to send -- matching a code that was
    # issued with no challenge in the first place.
    pkce_verifier = session.pop("pkce_verifier", None)
    if pkce_verifier:
        token_data["code_verifier"] = pkce_verifier
    try:
        resp = requests.post(f"{config.AS_URL}/token", data=token_data, timeout=5)
    except requests.RequestException as exc:
        return show_error(f"Could not reach the token endpoint: {exc}", 502)
    if resp.status_code != 200:
        return show_error(f"Token endpoint error: {resp.text}")
    tokens = resp.json()

    try:
        claims = validate_id_token(tokens["id_token"], session.pop("oauth_nonce", None))
    except (jwt.PyJWTError, ValueError, KeyError) as exc:
        return show_error(f"ID token rejected: {exc}")

    info = requests.get(f"{config.AS_URL}/userinfo", timeout=5,
                        headers={"Authorization": f"Bearer {tokens['access_token']}"}).json()
    session["user"] = {"sub": claims["sub"], "name": info.get("name"), "email": info.get("email")}
    return redirect("/profile")


@app.route("/profile")
def profile():
    user = session.get("user")
    if not user:
        return redirect("/")
    body = """<h2>Profile</h2>
    <table>
      <tr><td>Name</td><td><b>{{ user.name }}</b></td></tr>
      <tr><td>Email</td><td>{{ user.email }}</td></tr>
      <tr><td>Subject</td><td>{{ user.sub }}</td></tr>
    </table>
    <p><a href="/logout">Log out</a></p>"""
    return render_page(ROLE, "Profile", body, user=user)


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="OAuth/OIDC lab: client app")
    parser.add_argument("--mode", choices=["vulnerable", "fixed"], help="overrides LAB_MODE")
    args = parser.parse_args()
    if args.mode:
        config.set_mode(args.mode)
    print(f"[CLIENT] mode={config.MODE}  http://localhost:{config.CLIENT_PORT}")
    app.run(host=config.HOST, port=config.CLIENT_PORT, debug=False)