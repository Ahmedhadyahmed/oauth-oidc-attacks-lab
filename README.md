# OAuth/OIDC Attacks Lab (CCY4104 Project 12)

Local lab showing three OAuth 2.0 / OIDC attacks and their fixes.
**Localhost only. Do not attack any real or third-party system.**

## Components
| Component | Folder | Port |
|---|---|---|
| Authorization Server | `auth_server/` | 5000 |
| Client app | `client_app/` | 5001 |
| Attacker listener | `attacker/` | 5002 |
| Exploit scripts | `exploits/` | n/a |

## Setup
```bash
git clone <repo-url> && cd oauth-lab
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

## Modes
Set `LAB_MODE` to `vulnerable` or `fixed` before starting the servers.
```bash
# Linux / macOS
LAB_MODE=vulnerable python auth_server/app.py
# Windows PowerShell
$env:LAB_MODE="vulnerable"; python auth_server/app.py
```

## Running the attacks
_To be completed in Part 6 (one command per exploit, vulnerable vs fixed)._

## Roadmap
- [x] Part 0: Setup
- [ ] Part 1: Research
- [ ] Part 2: Base lab
- [ ] Parts 3-5: Attacks 1-3
- [ ] Part 6-8: Integration, report, discussion
