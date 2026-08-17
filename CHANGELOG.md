# Changelog

## 1.0.5 - 2026-08-17

- Bound the accessible Save button to MikoPBX's required `submitbutton`
  contract and added the shared dirty-state field used by its form handler.

## 1.0.4 - 2026-08-17

- Initialized MikoPBX's shared form handler with the module form, authenticated
  save endpoint and explicit checkbox values so settings persist correctly.
- Corrected the post-save route to the acronym-expanded MikoPBX controller URL.

## 1.0.3 - 2026-08-17

- Routed the accessible Save button through MikoPBX's authenticated form
  handler and corrected the generated controller action URL.

## 1.0.2 - 2026-08-17

- Replaced the shared split Save widget with a native form submit button so
  the configuration remains keyboard- and accessibility-friendly.

## 1.0.1 - 2026-08-17

- Fixed installation on MikoPBX 2026.2 by deferring creation of the initial
  settings record until the administrator saves the configuration form.

## 1.0.0 - 2026-08-17

- Initial Authentik OpenID Connect administrator SSO release.
- Authorization Code flow with PKCE, state, nonce, one-time transactions and
  RS256 signature verification from discovery JWKS.
- Exact Authentik group authorization and MikoPBX native JWT session exchange.
- Eight-hour refresh-session cap, emergency local login and local-only logout.
- Signed OIDC back-channel logout from Authentik, including replay protection
  and targeted MikoPBX refresh-session revocation by subject and session ID.
- Immediate rejection of older MikoPBX access tokens after an Authentik
  back-channel logout.
- Encrypted client-secret storage and audit-only SSO identities.
