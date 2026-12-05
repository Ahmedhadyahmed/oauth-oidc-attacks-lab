# Research Note: Redirect URIs and PKCE
**Owner:** Ahmed Hady (231010704)

## Authorization code and redirect URI weakness

OAuth lets a client obtain limited authorization without receiving the user's
password. In the lab, the authorization server first receives a `client_id`,
`redirect_uri`, and response type. After the user signs in and approves access,
the server returns a short-lived code to that redirect URI. The client exchanges
the code for tokens through the back channel [1].

The lab's vulnerable rule is not an exact match. It accepts every URI that
contains the registered callback as a substring. Consequently, the exploit
appends `?x=http://localhost:5001/callback` to the attacker listener URL,
and the authorization server considers that URI valid. The code is then sent
to the listener instead of the real client. Fixed mode compares the requested
URI with the registered URI exactly, as required by OAuth security guidance
[3]. Neither a prefix nor a substring is enough.

This flaw can expose a code to an unintended endpoint. If the code is also
redeemable and the client secret or PKCE provides little protection, an
attacker may obtain tokens and impersonate the victim [1], [3].

## PKCE weakness in this lab

PKCE prevents an intercepted code from being exchanged by a party that did not
start the authorization request. The client creates a random verifier, sends
its SHA-256 challenge during `/authorize`, and later sends the verifier during
`/token`. The authorization server stores the challenge with the code and
checks the verifier before issuing tokens [2].

The lab's PKCE weakness is narrower and more important to this exercise:
**the client omits the PKCE challenge in vulnerable mode**. It also omits the
verifier because no challenge was created. The authorization server therefore
has no challenge to verify and accepts the code exchange when anyone presents
it. Fixed mode creates the verifier/challenge pair and stores the verifier in
the client session, so a code presented without the matching verifier is
rejected [2], [3].

The lab does not mix redirect URI and PKCE in the PKCE demonstration:
the code is issued for the real callback, captured before callback processing,
and then redeemed through the token endpoint.

## Sources

[1] IETF, *RFC 6749, Sections 3.1.2 and 4.1*, https://www.rfc-editor.org/rfc/rfc6749

[2] IETF, *RFC 7636: Proof Key for Code Exchange by OAuth Public Clients*, https://www.rfc-editor.org/rfc/rfc7636

[3] IETF, *RFC 9700: Best Current Practice for OAuth 2.0 Security*, https://www.rfc-editor.org/rfc/rfc9700
