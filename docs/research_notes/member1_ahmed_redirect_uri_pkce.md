# Research note: authorization code flow, redirect_uri attacks and PKCE
**Owner:** Ahmed Hady (231010704)  |  **Status:** DRAFT, rewrite in your own words

## Part A: Authorization code flow and redirect_uri attacks
### What it is
OAuth 2.0 lets a user give a website (the *client*) limited access to their account on another service (the *authorization server*, AS) without sharing their password. The authorization code flow is the most common version. A `redirect_uri` attack abuses the step where the AS sends the user back to the client, and tricks it into sending the authorization code to the attacker.

### How the flow works
1. The client sends the user's browser to the AS `/authorize` with `client_id`, `redirect_uri`, `response_type=code`, `scope` and `state`.
2. The user logs in at the AS and approves the request.
3. The AS redirects the browser to `redirect_uri?code=...`.
4. The client sends the code (plus its secret) to `/token` and receives an access token (and an ID token in OIDC).

The code travels through the user's browser, so whoever receives it at `redirect_uri` can try to use it.

### Root cause
The AS does not strictly check `redirect_uri` against the one registered for the client. Weak checks include prefix match, substring match, wildcards, accepting any subdomain, or ignoring path tricks (`/callback/../x`). The attacker builds a normal-looking authorize link whose `redirect_uri` points to a place they control, or to an open redirect on the client's own site.

### Impact
- The victim logs in normally, but the code lands on the attacker's server.
- The attacker exchanges the code for tokens (easier when the client is public or has no PKCE) and logs in as the victim: **account takeover**.
- Only one click on a crafted link is needed, and the AS page looks legitimate.

### Where it appears in real apps
"Login with Google/Facebook/GitHub" buttons, mobile apps with custom URL schemes, and any provider that allows wildcard redirect URIs. PortSwigger documents this as a classic OAuth flaw, and many bug-bounty reports are of this type.

### Fix
Register full redirect URIs per client and require an **exact string match** at `/authorize` and `/token` (RFC 9700). Also avoid open redirects on the client, and use PKCE as defense in depth.

## Part B: PKCE and code interception
### What it is
PKCE (Proof Key for Code Exchange, RFC 7636, pronounced "pixy") binds an authorization code to the client instance that asked for it. Without it, **anyone who steals the code can exchange it**.

### How code interception works
The code travels through the browser, so it can leak via a malicious app that registers the same custom URL scheme on a phone, browser history, proxy or server logs, or the `Referer` header. If the token endpoint accepts the code from whoever presents it (typical for public clients with no secret), the attacker gets the tokens.

### How PKCE works
1. The client makes a random `code_verifier` (43 to 128 characters).
2. It sends `code_challenge = BASE64URL(SHA256(code_verifier))` and `code_challenge_method=S256` in `/authorize`.
3. The AS stores the challenge with the code.
4. At `/token` the client sends the original `code_verifier`. The AS hashes it and compares. A thief has the code but not the verifier, so the exchange fails.

### Root cause
The AS issues codes that are not bound to anything the client proves later, and does not require PKCE. (Allowing the weak `plain` method is a related weakness.)

### Impact
Stolen code leads to token theft and account takeover, even if the code was only visible for a moment.

### Fix
Require `code_challenge` with `S256` for all clients, and verify `code_verifier` at `/token`. RFC 9700 recommends PKCE for all OAuth clients.


## Sources
- RFC 6749, sections 3.1.2 and 4.1
- RFC 9700 (OAuth 2.0 Security BCP), redirect URI validation section
- PortSwigger Web Security Academy: OAuth authentication
- RFC 7636 (PKCE)
