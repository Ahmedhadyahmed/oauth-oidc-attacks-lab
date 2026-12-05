## Running Attack 1: redirect_uri manipulation
Start all three apps in the SAME mode (three terminals):
```bash
python auth_server/app.py   --mode vulnerable
python client_app/app.py    --mode vulnerable
python attacker/listener.py --mode vulnerable
```
Then, in a fourth terminal:
```bash
python exploits/01_redirect_uri.py
```
Expected in `vulnerable` mode: `ATTACK SUCCEEDED`, and http://localhost:5002 shows
the victim's stolen profile. Restart all three apps with `--mode fixed` and run the
same exploit script again: expected result is `BLOCKED at /authorize`.

## Running the other attacks
_To be completed in Parts 4-5 (one command per exploit, vulnerable vs fixed)._