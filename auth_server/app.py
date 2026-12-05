"""
Authorization Server (AS) / OpenID Provider for the OAuth/OIDC lab.

Endpoints
  Routes are loaded from lab_settings.json.

Part 2 (this file) implements the NORMAL, SAFE flow. Later parts plug in here:
  PART 3 : weaken is_redirect_uri_allowed() in vulnerable mode (redirect_uri attack)
  PART 5 : require/verify PKCE (code_challenge / code_verifier) in fixed mode
"""
import argparse
import base64
import hashlib
import json
import os
import secrets
import sys
import time
from urllib.parse import urlencode

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from flask import Flask, jsonify, redirect, request, session, url_for

import config
from ui import render_page

app = Flask(__name__)
app.secret_key = config.AS_SESSION_SECRET
app.config["SESSION_COOKIE_NAME"] = config.AS_SESSION_COOKIE
ROLE = config.APP_NAMES["auth"]

# A fresh RSA key pair is created at every start. ID tokens are signed with the
# private key; clients verify it using the configured JWKS endpoint.
_private_key = rsa.generate_private_key(public_exponent=65537, key_size=config.RSA_KEY_SIZE)
_public_key = _private_key.public_key()

CLIENTS = {
    config.CLIENT_ID: {
        "secret": config.CLIENT_SECRET,
        "redirect_uris": [config.REGISTERED_REDIRECT_URI],  # the registered list
        "name": config.CLIENT_NAME,
    }
}
AUTH_CODES = {}     # code  -> record (see issue_code)
ACCESS_TOKENS = {}  # token -> {username, scope, client_id, exp}

# Parameters of an authorization request that we carry through login + consent.
AUTHZ_PARAMS = ["response_type", "client_id", "redirect_uri", "scope",
                "state", "nonce", "code_challenge", "code_challenge_method"]


def is_redirect_uri_allowed(client: dict, redirect_uri: str) -> bool:
    """Decide whether redirect_uri may be used for this client.

    fixed mode (the SAFE behaviour, required by RFC 9700):
        exact string match against the registered list.

    vulnerable mode (PART 3, the bug being demonstrated):
        the check only looks for a registered URI as a SUBSTRING of redirect_uri,
        instead of matching it exactly. The lab demonstrates the risk using
        configured local callback and listener endpoints.
    """
    if config.MODE == "fixed":
        return redirect_uri in client["redirect_uris"]
    return any(registered in redirect_uri for registered in client["redirect_uris"])


def pkce_verifier_matches(verifier: str, challenge: str, method: str) -> bool:
    """RFC 7636: does this code_verifier hash to the registered code_challenge?

    No config.MODE branch here on purpose. A real authorization server
    always enforces PKCE for any authorization code that was issued with a
    code_challenge attached -- there is no "fixed vs vulnerable" behaviour
    on the AS side. PART 5's vulnerability lives entirely on the CLIENT: a
    vulnerable-mode client (standing in for a public client that never
    adopted PKCE) simply never sends a code_challenge in the first place,
    so this function is never even called for its codes.
    """
    if method not in config.PKCE_ALLOWED_METHODS:
        return False
    if method in ("", "plain"):
        return secrets.compare_digest(verifier, challenge)
    digest = hashlib.sha256(verifier.encode()).digest()
    computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    return secrets.compare_digest(computed, challenge)


def error_page(message: str, status: int = 400):
    body = "<h2>Error</h2><p>{{ message }}</p>"
    return render_page(ROLE, "Error", body, message=message), status


def redirect_with(redirect_uri: str, **params):
    """Redirect back to the client, adding query parameters (None values dropped)."""
    params = {k: v for k, v in params.items() if v}
    sep = "&" if "?" in redirect_uri else "?"
    return redirect(f"{redirect_uri}{sep}{urlencode(params)}")


def get_authz_request(source) -> dict:
    return {name: source.get(name, "") for name in AUTHZ_PARAMS}


def validate_authz_request(req: dict):
    """Return (client, None) if valid, else (None, error message).
    Errors about client_id / redirect_uri are shown to the user and the browser is
    NOT redirected (RFC 6749 section 3.1.2.4), so we never redirect to a bad URI."""
    client = CLIENTS.get(req["client_id"])
    if client is None:
        return None, "Unknown client_id."
    if not req["redirect_uri"] or not is_redirect_uri_allowed(client, req["redirect_uri"]):
        return None, "Invalid redirect_uri."
    if req["response_type"] != config.RESPONSE_TYPE:
        return None, "Only response_type=code is supported."
    return client, None


def issue_code(req: dict, username: str) -> str:
    code = secrets.token_urlsafe(config.CODE_RANDOM_BYTES)
    AUTH_CODES[code] = {
        "client_id": req["client_id"],
        "redirect_uri": req["redirect_uri"],
        "username": username,
        "scope": req["scope"],
        "nonce": req["nonce"],
        "code_challenge": req["code_challenge"],            # PART 5 will enforce this
        "code_challenge_method": req["code_challenge_method"],
        "expires": time.time() + config.CODE_TTL,
        "used": False,
    }
    return code


def make_id_token(username: str, client_id: str, nonce: str) -> str:
    user = config.USERS[username]
    now = int(time.time())
    claims = {
        "iss": config.ISSUER,
        "sub": username,
        "aud": client_id,
        "iat": now,
        "exp": now + config.ID_TOKEN_TTL,
        "name": user["name"],
        "email": user["email"],
    }
    if nonce:
        claims["nonce"] = nonce
    return jwt.encode(
        claims,
        _private_key,
        algorithm=config.ID_TOKEN_ALGORITHM,
        headers={"kid": config.OIDC_KEY_ID},
    )


def token_error(error: str, description: str, status: int = 400):
    return jsonify({"error": error, "error_description": description}), status


def authenticate_client():
    """Return the client dict if client_id/secret are valid (form fields or HTTP Basic)."""
    auth = request.authorization
    client_id = auth.username if auth else request.form.get("client_id", "")
    secret = auth.password if auth else request.form.get("client_secret", "")
    client = CLIENTS.get(client_id)
    if client and secrets.compare_digest(client["secret"], secret or ""):
        return client_id, client
    return None, None


@app.route(config.ROUTES["auth"]["home"])
def index():
    body = """<h2>{{ app_name }}</h2>
    <p>Configured demo accounts:</p>
    <ul>{% for username, user in users.items() %}
      <li><code>{{ username }} / {{ user.password }}</code> — {{ user.name }}</li>
    {% endfor %}</ul>
    <p>Discovery: <a href="{{ url_for('discovery') }}">openid-configuration</a></p>"""
    return render_page(
        ROLE,
        ROLE,
        body,
        app_name=ROLE,
        users=config.USERS,
    )


@app.route(config.ROUTES["auth"]["login"], methods=["GET", "POST"])
def login():
    next_url = request.values.get("next", config.ROUTES["auth"]["home"])
    # only allow local paths as `next` (prevents our own open redirect)
    if not next_url.startswith("/") or next_url.startswith("//") or "\\" in next_url:
        next_url = config.ROUTES["auth"]["home"]
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        user = config.USERS.get(username)
        if user and secrets.compare_digest(user["password"], request.form.get("password", "")):
            session["user"] = username
            return redirect(next_url)
        error = "Wrong username or password."
    body = """<h2>Sign in</h2>
    {% if error %}<p style="color:#b00">{{ error }}</p>{% endif %}
    <form method="post">
      <input type="hidden" name="next" value="{{ next_url }}">
      <label>Username<input name="username" autofocus></label>
      <label>Password<input name="password" type="password"></label>
      <button type="submit">Sign in</button>
    </form>"""
    return render_page(ROLE, "Sign in", body, error=error, next_url=next_url)


@app.route(config.ROUTES["auth"]["authorize"], methods=["GET", "POST"])
def authorize():
    req = get_authz_request(request.values)
    client, err = validate_authz_request(req)
    if err:
        return error_page(err)

    username = session.get("user")
    if not username:  # not logged in: log in first, then come back here
        return redirect(url_for("login", next=f"{config.ROUTES['auth']['authorize']}?{urlencode(req)}"))

    if request.method == "POST":  # user pressed Allow / Deny on the consent page
        if request.form.get("decision") != "approve":
            return redirect_with(req["redirect_uri"], error="access_denied", state=req["state"])
        code = issue_code(req, username)
        return redirect_with(req["redirect_uri"], code=code, state=req["state"])

    body = """<h2>Allow access?</h2>
    <p><b>{{ client_name }}</b> wants to sign you in as <b>{{ user }}</b> and see:
       <code>{{ scope or 'nothing' }}</code></p>
    <form method="post">
      {% for k, v in req.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}
      <button name="decision" value="approve">Allow</button>
      <button name="decision" value="deny" class="deny">Deny</button>
    </form>"""
    return render_page(ROLE, "Consent", body,
                       client_name=client["name"], user=username, scope=req["scope"], req=req)


@app.route(config.ROUTES["auth"]["token"], methods=["POST"])
def token():
    client_id, client = authenticate_client()
    if client is None:
        return token_error("invalid_client", "Bad client credentials.", 401)
    if request.form.get("grant_type") != "authorization_code":
        return token_error("unsupported_grant_type", "Use grant_type=authorization_code.")

    record = AUTH_CODES.get(request.form.get("code", ""))
    if record is None:
        return token_error("invalid_grant", "Unknown authorization code.")
    if record["used"]:
        return token_error("invalid_grant", "Authorization code already used.")
    record["used"] = True  # codes are single use
    if time.time() > record["expires"]:
        return token_error("invalid_grant", "Authorization code expired.")
    if record["client_id"] != client_id:
        return token_error("invalid_grant", "Code was issued to another client.")
    if record["redirect_uri"] != request.form.get("redirect_uri", ""):
        return token_error("invalid_grant", "redirect_uri does not match the authorization request.")
    if record["code_challenge"]:
        # This code was issued with a PKCE challenge attached (the client
        # sent code_challenge at the authorization endpoint) -- so redeeming it REQUIRES the
        # matching code_verifier now, no matter who is presenting the code.
        # This is what stops Attack 3: an attacker who only intercepted the
        # code (e.g. via a leaked redirect, browser history, a proxy log)
        # never had the verifier, which was generated and kept entirely
        # inside the legitimate client's own session.
        verifier = request.form.get("code_verifier", "")
        method = record["code_challenge_method"] or config.PKCE_METHOD
        if not verifier or not pkce_verifier_matches(verifier, record["code_challenge"], method):
            return token_error("invalid_grant", "PKCE verification failed: code_verifier does not match code_challenge.")
    # If no code_challenge was registered for this code (vulnerable-mode
    # client, which never sent one), no PKCE check applies -- anyone who has
    # the code can redeem it, exactly like a pre-PKCE OAuth flow.

    access_token = secrets.token_urlsafe(config.ACCESS_TOKEN_RANDOM_BYTES)
    ACCESS_TOKENS[access_token] = {
        "username": record["username"], "scope": record["scope"],
        "client_id": client_id, "exp": time.time() + config.TOKEN_TTL,
    }
    response = {
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": config.TOKEN_TTL,
        "scope": record["scope"],
    }
    if config.OPENID_SCOPE in record["scope"].split():
        response["id_token"] = make_id_token(record["username"], client_id, record["nonce"])
    return jsonify(response)


@app.route(config.ROUTES["auth"]["userinfo"])
def userinfo():
    header = request.headers.get("Authorization", "")
    token_data = ACCESS_TOKENS.get(header[7:]) if header.startswith("Bearer ") else None
    if token_data is None or time.time() > token_data["exp"]:
        return jsonify({"error": "invalid_token"}), 401
    user = config.USERS[token_data["username"]]
    return jsonify({"sub": token_data["username"], "name": user["name"], "email": user["email"]})


@app.route(config.ROUTES["auth"]["jwks"])
def jwks():
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(_public_key))
    jwk.update({"kid": config.OIDC_KEY_ID, "use": "sig", "alg": config.ID_TOKEN_ALGORITHM})
    return jsonify({"keys": [jwk]})


@app.route(config.ROUTES["auth"]["discovery"])
def discovery():
    return jsonify({
        "issuer": config.ISSUER,
        "authorization_endpoint": config.endpoint("auth", "authorize"),
        "token_endpoint": config.endpoint("auth", "token"),
        "userinfo_endpoint": config.endpoint("auth", "userinfo"),
        "jwks_uri": config.endpoint("auth", "jwks"),
        "response_types_supported": [config.RESPONSE_TYPE],
        "id_token_signing_alg_values_supported": [config.ID_TOKEN_ALGORITHM],
    })


@app.route(config.ROUTES["auth"]["health"])
def health():
    return jsonify({"mode": config.MODE})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="OAuth/OIDC lab: authorization server")
    parser.add_argument("--mode", choices=config.MODES, help="overrides LAB_MODE")
    args = parser.parse_args()
    if args.mode:
        config.set_mode(args.mode)
    print(f"[AS] mode={config.MODE}  {config.AS_URL}")
    app.run(host=config.BIND_HOST, port=config.AS_PORT, debug=False)