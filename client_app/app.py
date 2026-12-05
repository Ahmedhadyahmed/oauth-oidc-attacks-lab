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
    # `state` ties the callback to THIS browser session (stops login CSRF).
    # PART 4 HOOK: vulnerable mode will not send / check state.
    session["oauth_state"] = secrets.token_urlsafe(16)
    # `nonce` ties the ID token to this session (stops ID token replay).
    session["oauth_nonce"] = secrets.token_urlsafe(16)
    params = {
        "response_type": "code",
        "client_id": config.CLIENT_ID,
        "redirect_uri": config.REGISTERED_REDIRECT_URI,
        "scope": "openid profile email",
        "state": session["oauth_state"],
        "nonce": session["oauth_nonce"],
    }
    # PART 5 HOOK: add code_challenge / code_challenge_method (PKCE) here.
    return redirect(f"{config.AS_URL}/authorize?{urlencode(params)}")


@app.route("/callback")
def callback():
    if "error" in request.args:
        return show_error(f"The authorization server returned: {request.args['error']}")
    code = request.args.get("code")
    if not code:
        return show_error("Missing authorization code.")

    # PART 4 HOOK: check that request.args["state"] equals session["oauth_state"].
    expected_state = session.pop("oauth_state", None)
    if not expected_state or request.args.get("state") != expected_state:
        return show_error("Invalid state (possible CSRF).")

    # Back-channel request: exchange the code for tokens (the browser never sees these).
    try:
        resp = requests.post(f"{config.AS_URL}/token", data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": config.REGISTERED_REDIRECT_URI,
            "client_id": config.CLIENT_ID,
            "client_secret": config.CLIENT_SECRET,
            # PART 5 HOOK: add "code_verifier" (PKCE) here.
        }, timeout=5)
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
