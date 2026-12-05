# Research note: `state`, login CSRF, OIDC and ID token validation
**Owner:** Mazen Elfaham (231010371)  |  **Status:** DRAFT, rewrite in your own words

## What it is
`state` is a random value the client creates before redirecting to the AS and checks when the user comes back. It ties the response to the browser that started the request. If the client skips it, the callback endpoint accepts any code from anyone, which allows **login CSRF** (also called OAuth CSRF or forced account linking).

## How the attack works
1. The attacker starts a login at the client with *their own* account and stops before the callback, keeping the URL `/callback?code=ATTACKER_CODE`.
2. The attacker gets the victim to open that URL (link, image tag, hidden form).
3. The client has no `state` to compare, so it exchanges the attacker's code and logs the victim's browser into the **attacker's account**.
4. The victim then uses the app as the attacker (saving files, cards or notes), or, on apps that "link accounts", the attacker's identity gets attached to the victim's account and the attacker can sign in to it later.

## Root cause
The client never generates `state`, or generates it but does not compare it with the value saved in the user's session. The callback cannot tell whether the login was started by this user.

## Impact
Account takeover or linking, leaking of the victim's data into an attacker-controlled account, and loss of trust in login events.

## Fix
Generate a random, unguessable `state` per request, store it in the session, and on `/callback` reject the request unless it matches (then delete it so it is single-use). `SameSite` cookies help as extra protection.

## The OIDC layer (what is added on top of OAuth)
OpenID Connect adds identity: along with the access token the AS returns an **ID token**, a signed JWT. Important claims are `iss` (who issued it), `sub` (user id), `aud` (the client it is for), `exp` (expiry), `iat` and `nonce`.
- `state` protects the **request/response** from CSRF.
- `nonce` is sent in the authorize request and returned inside the ID token. The client compares it with its session value to stop **ID token replay**.
- The client must validate signature, `iss`, `aud`, `exp` and `nonce` before trusting the token.

## Where it appears in real apps
Social login and single sign-on on websites and apps. PortSwigger has a lab called "Forced OAuth profile linking" that shows this exact flaw.

## ID token validation flaws
The client receives a JWT and must verify it. Common mistakes:
- Accepting `alg: none` (unsigned token), so anyone can forge claims.
- Algorithm confusion (RS256 vs HS256), where the public key is used as an HMAC secret.
- Skipping checks of `aud`, `iss`, `exp` or `nonce`, so tokens meant for another app or an old token are accepted.
- Not verifying the signature at all.

Fix: use a maintained library (e.g. PyJWT) with a fixed list of allowed algorithms, and validate every claim.

## Where it appears in real apps
Mobile apps and single-page apps (public clients), and any app that parses JWTs. Many past CVEs in JWT libraries involve `alg: none` and algorithm confusion.


## Sources
- RFC 6749, section 10.12 (CSRF)
- RFC 9700 (Security BCP)
- OpenID Connect Core 1.0 (ID token and nonce sections)
- PortSwigger Web Security Academy: OAuth authentication
- RFC 7519 (JWT) and RFC 8725 (JWT Best Current Practices)
- OWASP JWT Cheat Sheet
