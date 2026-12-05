"""
Client app ("Login with OAuth" website) for the OAuth/OIDC lab.
Routes are loaded from lab_settings.json.

Part 2 (this file) implements the NORMAL, SAFE flow. Later parts plug in here:
  PART 4 : skip generating / checking `state` in vulnerable mode (login CSRF)
  PART 5 : skip PKCE in vulnerable mode; weaken validate_id_token() for the OIDC bonus
"""
import argparse
import base64
import hashlib
import hmac
import os
import secrets
import subprocess
import sys
import time
from urllib.parse import urlencode

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import jwt
import requests
from flask import Flask, abort, redirect, request, session, url_for

import config
from ui import render_page

app = Flask(__name__)
app.secret_key = config.CLIENT_SESSION_SECRET
app.config["SESSION_COOKIE_NAME"] = config.CLIENT_SESSION_COOKIE

ROLE = config.APP_NAMES["client"]
PROJECT_ROOT = config.ROOT_DIR
LAB_SCENARIOS = config.SCENARIOS_BY_ID
_attacker_listener_process = None


def _scenario_result_label(exit_code: int | None, output: str) -> str:
    if exit_code != 0:
        return "check result"
    normalized_output = output.casefold()
    if "blocked" in normalized_output:
        return "blocked"
    if "attack succeeded" in normalized_output:
        return "attack succeeded"
    return "completed"


def show_error(message: str, status: int = 400):
    return render_page(
        ROLE,
        "Error",
        "<h2>Login failed</h2><p>{{ message }}</p><a href=\"{{ url_for('index') }}\">Back</a>",
        message=message,
    ), status


def validate_id_token(id_token: str, expected_nonce: str) -> dict:
    """Verify the ID token and return its claims. Raises jwt.PyJWTError / ValueError on failure.

    Checks: signature (RS256 only), iss, aud, exp, and nonce.
    PART 5 (OIDC bonus) HOOK: weaken these checks in vulnerable mode.
    """
    jwks_response = requests.get(config.endpoint("auth", "jwks"), timeout=config.HTTP_TIMEOUT)
    jwks_response.raise_for_status()
    jwks = jwks_response.json()
    if not isinstance(jwks, dict) or not isinstance(jwks.get("keys"), list):
        raise ValueError("Invalid JWKS response.")
    kid = jwt.get_unverified_header(id_token).get("kid")
    key_data = next((k for k in jwks["keys"] if k.get("kid") == kid), None)
    if key_data is None:
        raise ValueError("Signing key not found in JWKS.")
    public_key = jwt.PyJWK(key_data).key

    claims = jwt.decode(
        id_token,
        public_key,
        algorithms=[config.ID_TOKEN_ALGORITHM],  # fixed allow-list: never trust the token's own `alg`
        audience=config.CLIENT_ID,
        issuer=config.ISSUER,
        options={"require": ["exp", "iss", "aud", "sub"]},
    )
    if claims.get("nonce") != expected_nonce:
        raise ValueError("nonce mismatch.")
    return claims


@app.route(config.ROUTES["client"]["home"])
def index():
    user = session.get("user")
    body = """<h2>{{ client_name }}</h2>
    {% if user %}
      <p>You are logged in as <b>{{ user.name }}</b>.
      <a href="{{ url_for('profile') }}">Profile</a> |
      <a href="{{ url_for('lab_dashboard') }}">Lab tests</a> |
      <a href="{{ url_for('logout') }}">Log out</a></p>
    {% else %}
      <p>You are not logged in.</p>
      <p><a class="btn" href="{{ url_for('login') }}">Login with OAuth</a></p>
      <a href="{{ url_for('lab_dashboard') }}">Open lab tests</a>
    {% endif %}"""
    return render_page(ROLE, config.CLIENT_NAME, body, user=user, client_name=config.CLIENT_NAME)


def ensure_attacker_listener():
    global _attacker_listener_process

    try:
        response = requests.get(
            config.endpoint("attacker", "collect"),
            timeout=config.LISTENER_PROBE_TIMEOUT,
        )
        response.raise_for_status()
        return
    except requests.RequestException:
        pass

    listener_path = os.path.join(PROJECT_ROOT, "attacker", "listener.py")
    environment = os.environ.copy()
    environment["LAB_MODE"] = config.MODE
    if _attacker_listener_process is None or _attacker_listener_process.poll() is not None:
        _attacker_listener_process = subprocess.Popen(
            [sys.executable, listener_path, "--mode", config.MODE],
            cwd=PROJECT_ROOT,
            env=environment,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    for _ in range(config.LISTENER_START_ATTEMPTS):
        if _attacker_listener_process.poll() is not None:
            raise RuntimeError("The local attacker listener exited before it became ready.")
        try:
            response = requests.get(
                config.endpoint("attacker", "collect"),
                timeout=config.LISTENER_PROBE_TIMEOUT,
            )
            response.raise_for_status()
            return
        except requests.RequestException:
            time.sleep(config.LISTENER_START_DELAY)
    raise RuntimeError("The local attacker listener did not become ready.")


@app.route(config.ROUTES["client"]["lab"], methods=["GET", "POST"])
def lab_dashboard():
    if not config.is_loopback_address(request.remote_addr):
        abort(403)

    csrf_token = session.get("lab_csrf_token")
    if not csrf_token:
        csrf_token = secrets.token_urlsafe(config.CSRF_TOKEN_RANDOM_BYTES)
        session["lab_csrf_token"] = csrf_token

    result = None
    try:
        auth_mode_response = requests.get(config.endpoint("auth", "health"), timeout=config.HTTP_TIMEOUT)
        auth_mode_response.raise_for_status()
        auth_status = auth_mode_response.json()
        if not isinstance(auth_status, dict):
            raise RuntimeError("The authorization server returned an invalid health response.")
        auth_mode = auth_status.get("mode")
        if auth_mode not in config.MODES:
            raise RuntimeError("The authorization server returned an invalid mode.")
        mode_error = None
    except requests.RequestException as exc:
        auth_mode = None
        mode_error = f"Could not read authorization server status: {exc}"
    except RuntimeError as exc:
        auth_mode = None
        mode_error = str(exc)

    if request.method == "POST":
        submitted_token = request.form.get("csrf_token", "")
        if not hmac.compare_digest(submitted_token, csrf_token):
            abort(400)

        scenario = request.form.get("scenario", "")
        if scenario not in LAB_SCENARIOS:
            abort(400)

        scenario_config = LAB_SCENARIOS[scenario]
        title = scenario_config["title"]
        if mode_error:
            result = {"title": title, "exit_code": None, "output": mode_error}
        elif config.MODE != auth_mode:
            result = {
                "title": title,
                "exit_code": None,
                "output": (
                    "Mode mismatch: client is running "
                    f"{config.MODE}, authorization server is running {auth_mode}. "
                    "Restart both with the same mode before testing."
                ),
            }
        else:
            try:
                if scenario_config["needs_listener"]:
                    ensure_attacker_listener()
                environment = os.environ.copy()
                environment["LAB_MODE"] = config.MODE
                script_path = os.path.join(PROJECT_ROOT, "exploits", scenario_config["script"])
                completed = subprocess.run(
                    [sys.executable, script_path],
                    cwd=PROJECT_ROOT,
                    env=environment,
                    capture_output=True,
                    text=True,
                    timeout=config.SCENARIO_TIMEOUT,
                    check=False,
                )
                result = {
                    "title": title,
                    "exit_code": completed.returncode,
                    "output": (completed.stdout + completed.stderr).strip(),
                }
            except subprocess.TimeoutExpired:
                result = {
                    "title": title,
                    "exit_code": None,
                    "output": "The scenario timed out while contacting the local lab services.",
                }
            except (OSError, RuntimeError) as exc:
                result = {"title": title, "exit_code": None, "output": str(exc)}

    result_label = _scenario_result_label(result["exit_code"], result["output"]) if result else None

    body = """<h2>OAuth/OIDC Lab Tests</h2>
    <p>Run a scenario against this local lab. Results depend on the mode the
    authorization server and client were started with.</p>
    <p><b>Client mode:</b> {{ client_mode }} |
    <b>Authorization server mode:</b> {{ auth_mode or 'unavailable' }}</p>
    {% if mode_error %}<p role="alert">{{ mode_error }}</p>
    {% elif client_mode != auth_mode %}<p role="alert">Modes do not match. Restart both services in the same mode.</p>
    {% else %}<p>Modes match. Vulnerable mode demonstrates issues; fixed mode should block them.</p>{% endif %}
    {% for key, scenario in scenarios.items() %}
      <form method="post" style="margin:12px 0">
        <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
        <button type="submit" name="scenario" value="{{ key }}">{{ scenario.title }}</button>
      </form>
    {% endfor %}
    {% if result %}
      <h3>{{ result.title }} — {{ result_label }}</h3>
      <pre>{{ result.output }}</pre>
    {% endif %}
    <p><a href="{{ url_for('index') }}">Back to client app</a></p>"""
    return render_page(
        ROLE,
        "Lab Tests",
        body,
        mode=config.MODE,
        client_mode=config.MODE,
        auth_mode=auth_mode,
        mode_error=mode_error,
        scenarios=LAB_SCENARIOS,
        csrf_token=csrf_token,
        result=result,
        result_label=result_label,
    )


@app.route(config.ROUTES["client"]["login"])
def login():
    # `nonce` ties the ID token to this session (stops ID token replay).
    # This is unrelated to Attack 2 and stays on in both modes.
    session["oauth_nonce"] = secrets.token_urlsafe(config.NONCE_RANDOM_BYTES)
    params = {
        "response_type": config.RESPONSE_TYPE,
        "client_id": config.CLIENT_ID,
        "redirect_uri": config.REGISTERED_REDIRECT_URI,
        "scope": config.SCOPE,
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
    #     session to compare against, the callback route below has no way to tell a
    #     legitimate callback from this login attempt apart from a code an
    #     attacker captured from their OWN login and handed to the victim's
    #     browser directly. Both look identical: just a GET to the callback route
    #     with a code that happens to be valid.
    if config.MODE == "fixed":
        session["oauth_state"] = secrets.token_urlsafe(config.STATE_RANDOM_BYTES)
        params["state"] = session["oauth_state"]
    # PKCE: binds the eventual token exchange to THIS login attempt, even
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
        code_verifier = secrets.token_urlsafe(config.PKCE_VERIFIER_RANDOM_BYTES)
        session["pkce_verifier"] = code_verifier
        digest = hashlib.sha256(code_verifier.encode()).digest()
        params["code_challenge"] = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
        params["code_challenge_method"] = config.PKCE_METHOD
    return redirect(f"{config.endpoint('auth', 'authorize')}?{urlencode(params)}")


@app.route(config.ROUTES["client"]["callback"])
def callback():
    if "error" in request.args:
        return show_error(f"The authorization server returned: {request.args['error']}")
    code = request.args.get("code")
    if not code:
        return show_error("Missing authorization code.")

    # fixed mode: require the state we stored in the login route to come back unchanged.
    # A missing state (nothing was ever stored, e.g. this browser never
    # called our own login route), or one that doesn't match, means this request
    # did not originate from a login attempt THIS session actually started
    # -> reject it, whether or not the code itself is otherwise valid.
    #
    # vulnerable mode: skip this check entirely (PART 4). Any syntactically
    # valid code presented to the callback route is exchanged, regardless of who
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
        resp = requests.post(
            config.endpoint("auth", "token"),
            data=token_data,
            timeout=config.HTTP_TIMEOUT,
        )
    except requests.RequestException as exc:
        return show_error(f"Could not reach the token endpoint: {exc}", 502)
    if resp.status_code != 200:
        return show_error(f"Token endpoint error: {resp.text}")
    try:
        tokens = resp.json()
    except (requests.RequestException, ValueError) as exc:
        return show_error(f"Token endpoint returned invalid JSON: {exc}", 502)
    if (
        not isinstance(tokens, dict)
        or not isinstance(tokens.get("access_token"), str)
        or not tokens["access_token"]
        or not isinstance(tokens.get("id_token"), str)
        or not tokens["id_token"]
    ):
        return show_error("Token endpoint returned an incomplete token response.", 502)

    try:
        claims = validate_id_token(tokens["id_token"], session.pop("oauth_nonce", None))
    except requests.RequestException as exc:
        return show_error(f"Could not validate ID token: {exc}", 502)
    except (jwt.PyJWTError, ValueError, KeyError) as exc:
        return show_error(f"ID token rejected: {exc}")

    try:
        userinfo_response = requests.get(
            config.endpoint("auth", "userinfo"),
            timeout=config.HTTP_TIMEOUT,
            headers={"Authorization": f"Bearer {tokens['access_token']}"},
        )
        userinfo_response.raise_for_status()
        info = userinfo_response.json()
    except (requests.RequestException, ValueError) as exc:
        return show_error(f"Could not retrieve user information: {exc}", 502)
    if not isinstance(info, dict) or info.get("sub") != claims["sub"]:
        return show_error("UserInfo subject does not match the ID token.", 502)
    if not all(isinstance(info.get(field), str) and info[field] for field in ("name", "email")):
        return show_error("UserInfo response is missing profile claims.", 502)

    session["user"] = {"sub": claims["sub"], "name": info["name"], "email": info["email"]}
    return redirect(url_for("profile"))


@app.route(config.ROUTES["client"]["profile"])
def profile():
    user = session.get("user")
    if not user:
        return redirect(url_for("index"))
    body = """<h2>Profile</h2>
    <table>
      <tr><td>Name</td><td><b>{{ user.name }}</b></td></tr>
      <tr><td>Email</td><td>{{ user.email }}</td></tr>
      <tr><td>Subject</td><td>{{ user.sub }}</td></tr>
    </table>
    <p><a href="{{ url_for('lab_dashboard') }}">Lab tests</a> |
    <a href="{{ url_for('logout') }}">Log out</a></p>"""
    return render_page(ROLE, "Profile", body, user=user)


@app.route(config.ROUTES["client"]["logout"])
def logout():
    session.clear()
    return redirect(url_for("index"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="OAuth/OIDC lab: client app")
    parser.add_argument("--mode", choices=config.MODES, help="overrides LAB_MODE")
    args = parser.parse_args()
    if args.mode:
        config.set_mode(args.mode)
    print(f"[CLIENT] mode={config.MODE}  {config.CLIENT_URL}")
    app.run(host=config.BIND_HOST, port=config.CLIENT_PORT, debug=False)