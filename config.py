"""Load shared lab settings from JSON, with environment-variable overrides."""
import ipaddress
import json
import math
import os


ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CONFIG_PATH = os.path.join(ROOT_DIR, "lab_settings.json")
LOCAL_CONFIG_PATH = os.path.join(ROOT_DIR, "lab_settings.local.json")


def _config_path() -> str:
    configured_path = os.environ.get("LAB_CONFIG_FILE")
    if configured_path:
        return configured_path if os.path.isabs(configured_path) else os.path.join(ROOT_DIR, configured_path)
    if os.path.isfile(LOCAL_CONFIG_PATH):
        return LOCAL_CONFIG_PATH
    return DEFAULT_CONFIG_PATH


CONFIG_PATH = _config_path()
try:
    with open(CONFIG_PATH, encoding="utf-8") as settings_file:
        _settings = json.load(settings_file)
except (OSError, json.JSONDecodeError) as exc:
    raise RuntimeError(f"Unable to load lab configuration from {CONFIG_PATH}: {exc}") from exc
if not isinstance(_settings, dict):
    raise ValueError(f"Configuration root in {CONFIG_PATH} must be a JSON object.")


def _section(name: str) -> dict:
    value = _settings.get(name)
    if not isinstance(value, dict):
        raise ValueError(f"Configuration section '{name}' must be an object.")
    return value


def _required(mapping: dict, key: str, section: str):
    if key not in mapping:
        raise ValueError(f"Missing configuration value '{section}.{key}'.")
    return mapping[key]


def _env_value(name: str, default, converter=str):
    value = os.environ.get(name, default)
    try:
        return converter(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid value for environment variable {name}: {value}") from exc


def _env_json(name: str, default):
    value = os.environ.get(name)
    if value is None:
        return default
    try:
        return json.loads(value)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Environment variable {name} must contain valid JSON.") from exc


def _is_local_host(host: str) -> bool:
    host = host.strip("[]").lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _url_host(host: str) -> str:
    host = host.strip("[]")
    address = ipaddress.ip_address(host) if ":" in host else None
    return f"[{host}]" if address and address.version == 6 else host


def _validate_port(name: str, port: int) -> int:
    if not 1 <= port <= 65535:
        raise ValueError(f"{name} must be between 1 and 65535.")
    return port


def _validate_routes(routes: dict) -> dict:
    if not isinstance(routes, dict):
        raise ValueError("Routes must be an object.")
    required = {
        "auth": ("home", "login", "authorize", "token", "userinfo", "jwks", "discovery", "health"),
        "client": ("home", "login", "callback", "profile", "logout", "lab"),
        "attacker": ("home", "collect", "exchange"),
    }
    for service, route_names in required.items():
        service_routes = routes.get(service)
        if not isinstance(service_routes, dict):
            raise ValueError(f"Routes for '{service}' must be an object.")
        seen_paths = set()
        for route_name in route_names:
            path = service_routes.get(route_name)
            if (
                not isinstance(path, str)
                or not path.startswith("/")
                or path.startswith("//")
                or any(char in path for char in ("?", "#", "\\"))
                or any(char.isspace() for char in path)
                or any(segment in (".", "..") for segment in path.split("/"))
            ):
                raise ValueError(f"Route '{service}.{route_name}' must be a valid local path.")
            if path in seen_paths:
                raise ValueError(f"Routes for '{service}' must be unique; '{path}' is repeated.")
            seen_paths.add(path)
    return routes


_network = _section("network")
BIND_HOST = _env_value("LAB_BIND_HOST", _required(_network, "bind_host", "network"))
PUBLIC_HOST = _env_value("LAB_PUBLIC_HOST", _required(_network, "public_host", "network"))
if not _is_local_host(BIND_HOST) or not _is_local_host(PUBLIC_HOST):
    raise ValueError("This educational lab only supports loopback bind and public hosts.")

_ports = _required(_network, "ports", "network")
if not isinstance(_ports, dict):
    raise ValueError("network.ports must be an object.")
AS_PORT = _validate_port("LAB_AUTH_PORT", _env_value("LAB_AUTH_PORT", _required(_ports, "auth", "network.ports"), int))
CLIENT_PORT = _validate_port("LAB_CLIENT_PORT", _env_value("LAB_CLIENT_PORT", _required(_ports, "client", "network.ports"), int))
ATTACKER_PORT = _validate_port("LAB_ATTACKER_PORT", _env_value("LAB_ATTACKER_PORT", _required(_ports, "attacker", "network.ports"), int))
if len({AS_PORT, CLIENT_PORT, ATTACKER_PORT}) != 3:
    raise ValueError("Each lab service must use a distinct port.")

AS_URL = f"http://{_url_host(PUBLIC_HOST)}:{AS_PORT}"
CLIENT_URL = f"http://{_url_host(PUBLIC_HOST)}:{CLIENT_PORT}"
ATTACKER_URL = f"http://{_url_host(PUBLIC_HOST)}:{ATTACKER_PORT}"
BASE_URLS = {"auth": AS_URL, "client": CLIENT_URL, "attacker": ATTACKER_URL}

ROUTES = _validate_routes(_env_json("LAB_ROUTES_JSON", _required(_settings, "routes", "root")))
APP_NAMES = _env_json("LAB_APP_NAMES_JSON", _required(_settings, "app_names", "root"))
if (
    not isinstance(APP_NAMES, dict)
    or not all(name in APP_NAMES for name in ("auth", "client", "attacker"))
    or not all(isinstance(APP_NAMES[name], str) and APP_NAMES[name] for name in ("auth", "client", "attacker"))
):
    raise ValueError("App names must define auth, client, and attacker.")


def endpoint(service: str, route: str) -> str:
    try:
        return f"{BASE_URLS[service]}{ROUTES[service][route]}"
    except KeyError as exc:
        raise ValueError(f"Unknown lab endpoint: {service}.{route}") from exc


_oauth = _section("oauth")
CLIENT_ID = _env_value("LAB_CLIENT_ID", _required(_oauth, "client_id", "oauth"))
CLIENT_SECRET = _env_value("LAB_CLIENT_SECRET", _required(_oauth, "client_secret", "oauth"))
CLIENT_NAME = _env_value("LAB_CLIENT_NAME", _required(_oauth, "client_name", "oauth"))
_configured_scopes = _required(_oauth, "scopes", "oauth")
if not isinstance(_configured_scopes, list) or not all(isinstance(scope, str) for scope in _configured_scopes):
    raise ValueError("oauth.scopes must be a list of strings.")
SCOPES = _env_value("LAB_SCOPES", " ".join(_configured_scopes)).replace(",", " ").split()
SCOPE = " ".join(SCOPES)
OPENID_SCOPE = _required(_oauth, "openid_scope", "oauth")
RESPONSE_TYPE = _env_value("LAB_RESPONSE_TYPE", _required(_oauth, "response_type", "oauth"))
PKCE_METHOD = _env_value("LAB_PKCE_METHOD", _required(_oauth, "pkce_method", "oauth"))
PKCE_ALLOWED_METHODS = _required(_oauth, "pkce_allowed_methods", "oauth")
ID_TOKEN_ALGORITHM = _env_value("LAB_ID_TOKEN_ALGORITHM", _required(_oauth, "id_token_algorithm", "oauth"))
OIDC_KEY_ID = _env_value("LAB_OIDC_KEY_ID", _required(_oauth, "key_id", "oauth"))
if RESPONSE_TYPE != "code":
    raise ValueError("This lab implements the OAuth authorization-code response type only.")
if ID_TOKEN_ALGORITHM != "RS256":
    raise ValueError("This lab only supports RS256 ID tokens.")
if not CLIENT_ID or not CLIENT_SECRET or not CLIENT_NAME or not SCOPES:
    raise ValueError("OAuth client settings and scopes must not be empty.")
if not isinstance(OPENID_SCOPE, str) or OPENID_SCOPE not in SCOPES:
    raise ValueError("Configured OAuth scopes must include the OpenID scope.")
if not isinstance(PKCE_ALLOWED_METHODS, list) or not all(
    isinstance(method, str) for method in PKCE_ALLOWED_METHODS
):
    raise ValueError("Configured PKCE methods must be a list.")
if (
    PKCE_METHOD != "S256"
    or PKCE_METHOD not in PKCE_ALLOWED_METHODS
    or not set(PKCE_ALLOWED_METHODS).issubset({"S256", "plain", ""})
):
    raise ValueError("This lab requires S256 and only supports S256, plain, or omitted PKCE methods.")
if not OIDC_KEY_ID:
    raise ValueError("The configured OIDC key identifier must not be empty.")

ISSUER = AS_URL
REGISTERED_REDIRECT_URI = endpoint("client", "callback")

USERS = _env_json("LAB_USERS_JSON", _required(_settings, "users", "root"))
if not isinstance(USERS, dict) or not USERS:
    raise ValueError("The configured users must be a non-empty object.")
for username, user in USERS.items():
    if (
        not isinstance(username, str)
        or not username
        or not isinstance(user, dict)
        or not all(key in user for key in ("password", "name", "email"))
        or not all(isinstance(user[key], str) and user[key] for key in ("password", "name", "email"))
    ):
        raise ValueError(f"User '{username}' must define password, name, and email.")

TEST_ACCOUNTS = _env_json("LAB_TEST_ACCOUNTS_JSON", _required(_settings, "test_accounts", "root"))
if not isinstance(TEST_ACCOUNTS, dict):
    raise ValueError("Test accounts must be an object.")
for role in ("victim", "attacker", "smoke"):
    username = TEST_ACCOUNTS.get(role)
    if not isinstance(username, str) or username not in USERS:
        raise ValueError(f"Test account '{role}' must reference a configured user.")


def test_user(role: str) -> tuple[str, dict]:
    try:
        username = TEST_ACCOUNTS[role]
        return username, USERS[username]
    except KeyError as exc:
        raise ValueError(f"Unknown test account role: {role}") from exc


_lifetimes = _section("lifetimes")
CODE_TTL = _env_value("LAB_CODE_TTL", _required(_lifetimes, "authorization_code", "lifetimes"), int)
TOKEN_TTL = _env_value("LAB_ACCESS_TOKEN_TTL", _required(_lifetimes, "access_token", "lifetimes"), int)
ID_TOKEN_TTL = _env_value("LAB_ID_TOKEN_TTL", _required(_lifetimes, "id_token", "lifetimes"), int)
if min(CODE_TTL, TOKEN_TTL, ID_TOKEN_TTL) < 1:
    raise ValueError("Configured token lifetimes must be positive.")

_security = _section("security")
RSA_KEY_SIZE = _env_value("LAB_RSA_KEY_SIZE", _required(_security, "rsa_key_size", "security"), int)
CODE_RANDOM_BYTES = _env_value(
    "LAB_CODE_RANDOM_BYTES", _required(_security, "authorization_code_random_bytes", "security"), int
)
ACCESS_TOKEN_RANDOM_BYTES = _env_value(
    "LAB_ACCESS_TOKEN_RANDOM_BYTES", _required(_security, "access_token_random_bytes", "security"), int
)
STATE_RANDOM_BYTES = _env_value(
    "LAB_STATE_RANDOM_BYTES", _required(_security, "state_random_bytes", "security"), int
)
NONCE_RANDOM_BYTES = _env_value(
    "LAB_NONCE_RANDOM_BYTES", _required(_security, "nonce_random_bytes", "security"), int
)
PKCE_VERIFIER_RANDOM_BYTES = _env_value(
    "LAB_PKCE_VERIFIER_RANDOM_BYTES", _required(_security, "pkce_verifier_random_bytes", "security"), int
)
CSRF_TOKEN_RANDOM_BYTES = _env_value(
    "LAB_CSRF_TOKEN_RANDOM_BYTES", _required(_security, "dashboard_csrf_random_bytes", "security"), int
)
if RSA_KEY_SIZE < 2048 or RSA_KEY_SIZE % 256:
    raise ValueError("RSA_KEY_SIZE must be at least 2048 and a multiple of 256.")
if min(CODE_RANDOM_BYTES, ACCESS_TOKEN_RANDOM_BYTES, STATE_RANDOM_BYTES,
       NONCE_RANDOM_BYTES, PKCE_VERIFIER_RANDOM_BYTES, CSRF_TOKEN_RANDOM_BYTES) < 16:
    raise ValueError("Random token lengths must be at least 16 bytes.")

_timeouts = _section("timeouts")
HTTP_TIMEOUT = _env_value("LAB_HTTP_TIMEOUT", _required(_timeouts, "http_seconds", "timeouts"), float)
LISTENER_PROBE_TIMEOUT = _env_value(
    "LAB_LISTENER_PROBE_TIMEOUT", _required(_timeouts, "listener_probe_seconds", "timeouts"), float
)
LISTENER_START_ATTEMPTS = _env_value(
    "LAB_LISTENER_START_ATTEMPTS", _required(_timeouts, "listener_start_attempts", "timeouts"), int
)
LISTENER_START_DELAY = _env_value(
    "LAB_LISTENER_START_DELAY", _required(_timeouts, "listener_start_delay_seconds", "timeouts"), float
)
SCENARIO_TIMEOUT = _env_value(
    "LAB_SCENARIO_TIMEOUT", _required(_timeouts, "scenario_seconds", "timeouts"), float
)
_configured_timeouts = (HTTP_TIMEOUT, LISTENER_PROBE_TIMEOUT, LISTENER_START_DELAY, SCENARIO_TIMEOUT)
if not all(math.isfinite(timeout) and timeout > 0 for timeout in _configured_timeouts):
    raise ValueError("Configured timeouts must be positive.")
if LISTENER_START_ATTEMPTS < 1:
    raise ValueError("Listener startup attempts must be positive.")

_sessions = _section("sessions")
AS_SESSION_SECRET = _env_value("LAB_AUTH_SESSION_SECRET", _required(_sessions, "auth_secret", "sessions"))
CLIENT_SESSION_SECRET = _env_value("LAB_CLIENT_SESSION_SECRET", _required(_sessions, "client_secret", "sessions"))
AS_SESSION_COOKIE = _env_value("LAB_AUTH_SESSION_COOKIE", _required(_sessions, "auth_cookie_name", "sessions"))
CLIENT_SESSION_COOKIE = _env_value("LAB_CLIENT_SESSION_COOKIE", _required(_sessions, "client_cookie_name", "sessions"))
if not all((AS_SESSION_SECRET, CLIENT_SESSION_SECRET, AS_SESSION_COOKIE, CLIENT_SESSION_COOKIE)):
    raise ValueError("Session secrets and cookie names must not be empty.")

MODES = ("vulnerable", "fixed")
MODE = _env_value("LAB_MODE", _required(_settings, "mode", "root")).lower()
if not isinstance(_required(_settings, "mode", "root"), str):
    raise ValueError("Configured mode must be a string.")
if MODE not in MODES:
    raise ValueError(f"LAB_MODE must be one of: {', '.join(MODES)}.")


def set_mode(mode: str) -> None:
    global MODE
    mode = mode.lower()
    if mode not in MODES:
        raise ValueError(f"mode must be one of: {', '.join(MODES)}.")
    MODE = mode


SCENARIOS = _env_json("LAB_SCENARIOS_JSON", _required(_settings, "scenarios", "root"))
if not isinstance(SCENARIOS, list):
    raise ValueError("Configured scenarios must be a list.")
for scenario in SCENARIOS:
    if not isinstance(scenario, dict) or not all(key in scenario for key in ("id", "title", "script", "needs_listener")):
        raise ValueError("Each scenario must define id, title, script, and needs_listener.")
    if not isinstance(scenario["id"], str) or not scenario["id"] or not isinstance(scenario["title"], str):
        raise ValueError("Scenario identifiers and titles must be strings.")
    script = scenario["script"]
    if not isinstance(script, str) or os.path.basename(script) != script or not script.endswith(".py"):
        raise ValueError(f"Scenario script must be a Python file name inside the exploits directory: {script}")
    if not os.path.isfile(os.path.join(ROOT_DIR, "exploits", script)):
        raise ValueError(f"Scenario script does not exist in the exploits directory: {script}")
    if not isinstance(scenario["needs_listener"], bool):
        raise ValueError(f"Scenario '{scenario['id']}' needs_listener must be a boolean.")

SCENARIOS_BY_ID = {scenario["id"]: scenario for scenario in SCENARIOS}
if len(SCENARIOS_BY_ID) != len(SCENARIOS):
    raise ValueError("Scenario identifiers must be unique.")


def is_loopback_address(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_loopback
    except ValueError:
        return False
