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
| Smoke test | `tests/` | n/a |

## Setup
```bash
git clone https://github.com/Ahmedhadyahmed/oauth-oidc-attacks-lab.git
cd oauth-oidc-attacks-lab
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

## Run the lab (two terminals, from the repo root)
```bash
# Terminal 1: authorization server  (http://localhost:5000)
python auth_server/app.py --mode vulnerable

# Terminal 2: client app            (http://localhost:5001)
python client_app/app.py --mode vulnerable
```
Use `--mode fixed` for the patched behaviour. (You can also set the `LAB_MODE`
environment variable instead of the flag.) Start both apps in the same mode.

Open http://localhost:5001, click **Login with OAuth**, sign in with
`alice / alice123` (the victim) and press **Allow**. `mallory / mallory123` is the attacker account.

## Test the normal login
With both servers running:
```bash
python tests/smoke_test.py
```
Expected: `PASS: normal OAuth/OIDC login works end to end.`

## Running the attacks
_To be completed in Part 6 (one command per exploit, vulnerable vs fixed)._

## Roadmap
- [x] Part 0: Setup
- [x] Part 1: Research (drafts)
- [x] Part 2: Base lab (normal login works)
- [ ] Parts 3-5: Attacks 1-3
- [ ] Part 6-8: Integration, report, discussion
