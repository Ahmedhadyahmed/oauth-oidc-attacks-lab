"""
Shared configuration for the OAuth/OIDC lab.
Every component (auth server, client, attacker, exploits) imports from here,
so ports and the vulnerable/fixed mode are defined in ONE place.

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

# Mode: "vulnerable" or "fixed". Set with the env var LAB_MODE
# (the apps will also accept a --mode flag, added in Part 2).
MODE = os.environ.get("LAB_MODE", "vulnerable").lower()
assert MODE in ("vulnerable", "fixed"), "LAB_MODE must be 'vulnerable' or 'fixed'"

# Registered OAuth client (used by the AS and the client app)
CLIENT_ID = "demo-client"
CLIENT_SECRET = "demo-secret"
REGISTERED_REDIRECT_URI = f"{CLIENT_URL}/callback"
