# OAuth/OIDC Attacks Lab: Project Overview

## Purpose and scope

This repository is a local educational lab for demonstrating three OAuth
authorization-code-flow weaknesses and comparing their behavior with defensive
checks enabled. It also implements a basic OpenID Connect (OIDC) identity
layer, including signed ID tokens and client-side token validation.

The project is intentionally a small demonstration, not a production identity
provider or a production-ready OAuth client. The vulnerable mode is included
to make the attacks reproducible. All services are constrained to loopback
hosts so the scenarios stay on the local machine.

## Components and source files

| File or directory | Responsibility |
|---|---|
| `config.py` | Loads and validates shared settings, applies environment-variable overrides, derives service URLs and registered callback URI, and enforces loopback-only hosts. |
| `lab_settings.json` | Default service ports, routes, OAuth client details, demo users, token lifetimes, security parameters, timeouts, and dashboard scenario registry. |
| `auth_server/app.py` | Authorization server / OpenID Provider: login, consent, authorization-code issuance, token exchange, UserInfo, JWKS, discovery, and mode health endpoint. |
| `client_app/app.py` | OAuth client: login initiation, state and PKCE behavior, callback/token validation, profile/logout routes, and the browser-based lab dashboard. |
| `attacker/listener.py` | Local demonstration listener that captures authorization codes and attempts to exchange them for tokens. |
| `ui.py` | Shared HTML page helper and styling for the Flask services. |
| `exploits/01_redirect_uri.py` | Automates the redirect URI manipulation scenario. |
| `exploits/02_csrf_state.py` | Automates the missing-state / login-CSRF scenario. |
| `exploits/03_pkce_intercept.py` | Automates the missing-PKCE / intercepted-code scenario. |
| `tests/test_config.py` | Tests configuration overrides, derived callback URLs, scenario configuration, loopback restrictions, timeout validation, and route validation. |
| `tests/test_auth_server.py` | Checks that unsafe login `next` values cannot redirect the browser off-site. |
| `tests/test_client_app.py` | Checks that UserInfo errors are reported and that the UserInfo subject must match the validated ID token. |
| `tests/smoke_test.py` | Exercises a complete normal login and checks the resulting profile. |
| `README.md` | Short setup and dashboard instructions. |
| `docs/references.md` | Collected protocol and security references. |
| `docs/research_notes/` | Draft research notes about redirect URI, PKCE, state, and OIDC validation. |
| `docs/contribution_table.md` | Team contribution table; it still has placeholders that the team must complete. |
| `docs/screenshots/` | Intended location for report screenshots; currently contains only `.gitkeep`. |

## Services and default local addresses

The default settings bind services to `127.0.0.1`; advertised URLs use
`localhost`.

| Service | Default address | Main routes |
|---|---|---|
| Authorization server | `http://localhost:5000` | `/login`, `/authorize`, `/token`, `/userinfo`, `/jwks.json`, `/.well-known/openid-configuration`, `/health` |
| Client app | `http://localhost:5001` | `/login`, `/callback`, `/profile`, `/logout`, `/lab` |
| Attacker listener | `http://localhost:5002` | `/collect`, `/exchange` |

Ports and route paths are configurable. The client dashboard is at
`http://localhost:5001/lab` with the default settings.

## Normal OAuth/OIDC login

1. A user selects **Login with OAuth** in the client.
2. The client creates an OIDC nonce and redirects the browser to the
   authorization server with the configured client ID, redirect URI, response
   type, and scopes.
3. In fixed mode, the client also creates a session-bound `state` value and an
   S256 PKCE verifier/challenge pair.
4. The authorization server prompts for login if needed and then displays a
   consent page.
5. On approval, the authorization server issues a short-lived, single-use
   authorization code and redirects the browser to the registered callback.
6. The client checks `state` in fixed mode, then exchanges the code at the
   token endpoint. If PKCE was used, it sends the verifier.
7. The authorization server checks the client, code, redirect URI, code
   expiry/use status, and any PKCE challenge attached to that code. It returns
   an access token and, when the OpenID scope is present, a signed ID token.
8. The client verifies the ID-token signature using the server's JWKS and
   checks issuer, audience, expiry, required claims, and nonce. It fetches
   UserInfo and checks that its `sub` matches the ID token before showing the
   profile.

The authorization server generates an RSA signing key when it starts.
Authorization codes and access tokens are held in memory, so restarting the
server invalidates them.

## Vulnerable and fixed behavior

The default mode in `lab_settings.json` is `vulnerable`. Start the authorization
server and client in the same mode. The dashboard reads the authorization
server's `/health` mode and refuses to run a scenario when the modes differ.

### Attack 1: redirect URI manipulation

- **Vulnerable:** the authorization server accepts a redirect URI if the
  registered callback occurs anywhere inside it. The scenario crafts a local
  listener URI containing that callback, captures the victim's code, and
  attempts an exchange.
- **Fixed:** the authorization server requires an exact match to the
  registered redirect URI, so it rejects the crafted request before consent.

### Attack 2: missing `state` / login CSRF

- **Vulnerable:** the client does not send or check `state`. The scenario
  obtains a code while signed in as the attacker account and has a separate
  victim browser visit the callback. The victim browser is logged in as the
  attacker.
- **Fixed:** the client creates a fresh `state` value for its login attempt
  and requires the same value at the callback. A callback without the
  victim's matching session value is rejected.

### Attack 3: missing PKCE

- **Vulnerable:** the client does not attach a PKCE challenge. The scenario
  captures a code issued to the real client callback and has the listener
  attempt to redeem that code without a verifier.
- **Fixed:** the client sends an S256 challenge and keeps the verifier in its
  session. The authorization server requires a matching verifier for any code
  issued with a challenge, so possession of the code alone is insufficient.

The authorization server enforces PKCE when a challenge was supplied; the
vulnerable demonstration is that the client omits the challenge. This is
deliberate so the scenario can show the client-side missing-PKCE weakness.

## Running the lab

Run commands from the repository root. Start the authorization server and
client in separate PowerShell terminals using the same mode:

```powershell
python auth_server\app.py --mode fixed
python client_app\app.py --mode fixed
```

For the vulnerable demonstrations, use `--mode vulnerable` for both
processes. Open the dashboard in a browser:

```text
http://localhost:5001/lab
```

The dashboard starts the attacker listener locally when a selected scenario
needs it. The scenario scripts can also be run directly after starting the
services:

```powershell
python exploits\01_redirect_uri.py
python exploits\02_csrf_state.py
python exploits\03_pkce_intercept.py
```

Run the unit tests from the repository root:

```powershell
python -m unittest discover -s tests -v
```

For a complete normal-login smoke test, start the authorization server and
client first, then run:

```powershell
python tests\smoke_test.py
```

## Configuration and customization

Configuration precedence is:

1. The file specified by `LAB_CONFIG_FILE`, when set.
2. Otherwise, `lab_settings.local.json` if it exists.
3. Otherwise, the default `lab_settings.json`.

Environment variables override values from the selected JSON file. The
`--mode` command-line argument overrides `LAB_MODE` for that service. Restart
services after configuration changes, and keep the configuration and mode
consistent across all processes.

Settings cover service hosts/ports, routes, application names, OAuth client and
scope values, demo accounts, token lifetimes, cryptographic parameters,
session-cookie settings, timeouts, and dashboard scenarios. The scenario
registry only accepts Python script basenames that exist in the local
`exploits` directory. Host validation permits loopback only. Core protocol
choices and security constraints such as authorization-code response type,
RS256 ID tokens, and S256 PKCE are validated rather than being arbitrary
runtime switches.

For local customization, copy `lab_settings.json` to
`lab_settings.local.json`; that local file is ignored by Git. The included
accounts and secrets are demonstration values, not real credentials. Do not
expose the services to a network or reuse these secrets outside the lab.

## Verification performed

The current implementation was checked with:

- Seven unit tests covering configuration, login redirect handling, and
  callback/UserInfo error and identity checks.
- Python bytecode compilation for the project Python files.
- `pip check` for installed dependency consistency.
- `git diff --check` for patch whitespace errors.
- The normal login smoke test in both fixed and vulnerable modes.
- All three dashboard scenarios in both modes: fixed mode blocked each
  scenario; vulnerable mode demonstrated each scenario.

These are local development checks, not a formal security certification or
proof that every possible input and configuration has been tested.

## Known scope limits and remaining project work

- This is a teaching implementation: it uses in-memory authorization codes
  and tokens, a minimal consent screen, and simple demo credentials.
- There is no separate dashboard attack scenario for OIDC token-validation
  weaknesses. The client does implement ID-token validation, and the project
  includes OIDC research notes, but a token-validation exploit demonstration
  is not one of the three registered scenarios.
- The team should review the final contribution table and research notes before
  submission and keep the screenshot set synchronized with the report.
- Check the assignment rubric before considering the submission finished; this
  guide describes the repository's implemented scope, not requirements that
  were not provided here.
