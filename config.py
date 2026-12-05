"""
Shared configuration for the OAuth/OIDC lab.
Every component (auth server, client, attacker, exploits) imports from here,
so ports, users and the vulnerable/fixed mode are defined in ONE place.

LAB USE ONLY: everything binds to localhost. Never point this at a real system.
"""
import os

HOST = "127.0.0.1"

# Agreed ports
AS_PORT = 5000        # Authorization Server
CLIENT_PORT = 5001    # Client app ("Login with OAuth" website)
ATTACKER_PORT = 5002  # Attacker listener

AS_URL = f"http://localhost:{AS_PORT}"
CLIENT_URL = f"http://localhost:{CLIENT_PORT}"
ATTACKER_URL = f"http://localhost:{ATTACKER_PORT}"

# Mode: "vulnerable" or "fixed". Set with the env var LAB_MODE or the
# --mode flag of each app. Always read it as config.MODE (not `from config import MODE`)
# so the --mode flag can change it at startup.
MODE = os.environ.get("LAB_MODE", "vulnerable").lower()


def set_mode(mode: str) -> None:
    global MODE
    mode = mode.lower()
    assert mode in ("vulnerable", "fixed"), "mode must be 'vulnerable' or 'fixed'"
    MODE = mode


set_mode(MODE)

# Registered OAuth client (used by the AS and the client app)
CLIENT_ID = "demo-client"
CLIENT_SECRET = "demo-secret"
REGISTERED_REDIRECT_URI = f"{CLIENT_URL}/callback"

# OIDC issuer (the AS)
ISSUER = AS_URL

# Demo users on the authorization server (plain text on purpose: this is a lab)
USERS = {
    "alice":   {"password": "alice123",   "name": "Alice Victim",     "email": "alice@example.test"},
    "mallory": {"password": "mallory123", "name": "Mallory Attacker", "email": "mallory@example.test"},
}

# Lifetimes (seconds)
CODE_TTL = 60
TOKEN_TTL = 3600
ID_TOKEN_TTL = 300

# Flask session secrets. NOTE: cookies on "localhost" are shared between ports,
# so each app also uses its own cookie NAME (as_session / client_session).
AS_SESSION_SECRET = "lab-only-as-secret"
CLIENT_SESSION_SECRET = "lab-only-client-secret"
