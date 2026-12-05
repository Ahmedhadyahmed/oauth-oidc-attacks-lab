# OAuth/OIDC Attacks Lab

An isolated local Flask lab demonstrating three OAuth authorization-code
weaknesses and the lab's OIDC ID-token validation checks.

## Requirements

- Python 3.10 or later
- Windows PowerShell
- A browser on the local machine

## Install

Run all commands from the repository root.

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

If PowerShell policy blocks activation, use:

```powershell
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Use `.venv\Scripts\python.exe` instead of `python` in the commands below when
the virtual environment is not activated.

## Configuration

Runtime settings are centralized in `lab_settings.json`. Copy it to
`lab_settings.local.json` to keep machine-specific changes outside Git. The
local file is ignored by `.gitignore`. `LAB_CONFIG_FILE` may instead select a
different JSON file. Environment variables override JSON values.

The default settings use loopback addresses only:

| Service | Default URL |
|---|---|
| Authorization server | `http://localhost:5000` |
| Client application | `http://localhost:5001` |
| Attacker listener | `http://localhost:5002` |

The lab dashboard is `http://localhost:5001/lab`.

## Start the lab

Run the authorization server and client in separate terminals. The listener
starts automatically when a dashboard scenario requires it.

### Vulnerable mode

Terminal 1:

```powershell
python auth_server\app.py --mode vulnerable
```

Terminal 2:

```powershell
python client_app\app.py --mode vulnerable
```

The attacker listener can also be started explicitly:

```powershell
python attacker\listener.py --mode vulnerable
```

Use the browser to open `http://localhost:5001/lab`.

### Fixed mode

Terminal 1:

```powershell
python auth_server\app.py --mode fixed
```

Terminal 2:

```powershell
python client_app\app.py --mode fixed
```

The listener is optional for fixed mode but can be started explicitly:

```powershell
python attacker\listener.py --mode fixed
```

Open `http://localhost:5001/lab`. The authorization server and client must use
the same mode or the dashboard refuses to run a scenario.

## Run the attacks

The dashboard runs each script and displays the result. The scripts can also be
run from a third terminal after the authorization server and client are running:

```powershell
python exploits\01_redirect_uri.py
python exploits\02_csrf_state.py
python exploits\03_pkce_intercept.py
```

In vulnerable mode, the three demonstrations should succeed. In fixed mode,
redirect URI exact matching, session-bound `state`, and S256 PKCE should block
them.

## Run tests

Run the unit test suite:

```powershell
python -m unittest discover -s tests -v
```

Start both servers in the same mode, then run the normal-login smoke test:

```powershell
python tests\smoke_test.py
```

Repeat with both servers in vulnerable and fixed mode to confirm that login
still works in each mode.
