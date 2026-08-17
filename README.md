# ModuleAuthentikSSO

Free, independent Authentik OpenID Connect administrator login for MikoPBX
2026.2.118 and newer.

The module uses MikoPBX's native one-time session-token exchange. An approved
Authentik user receives the built-in `admins` role, while the original local
administrator and passkey login remain available for recovery. It creates only
an audit identity in the module database; it never creates a MikoPBX employee
or SIP extension.

## Security model

- Authorization Code flow with PKCE S256, state, nonce and a browser-bound,
  five-minute, one-time transaction.
- RS256 ID-token verification against Authentik discovery JWKS.
- Exact, case-sensitive membership in `MikoPBX Admins` is required on every
  login, in addition to the Authentik application policy.
- Issuer, audience, authorized party, expiry and signing key are validated.
- Authentik tokens are discarded after the callback and are never persisted.
- The confidential client secret is encrypted with MikoPBX's platform key and
  shown only as a mask after it is saved.
- MikoPBX refresh sessions created by SSO are capped at eight hours.
- Authentik back-channel logout tokens are signature-, issuer-, audience-,
  event-, time- and replay-validated before matching PBX sessions are revoked.
  Access tokens issued before the logout are rejected immediately as well.

## Install

1. Download `ModuleAuthentikSSO.1.0.5.zip` and its `.sha256` file from the
   release.
2. Verify the checksum, then upload the ZIP in **MikoPBX > Modules**.
3. Open **Authentik SSO**, enter the client ID and client secret, test discovery,
   save, then enable automatic SSO.
4. Keep a tested local administrator account before enabling automatic login.

Emergency local login:

```text
https://sip.davidjaksa.com/admin-cabinet/session/index?local=1
```

## Authentik setup

Create a group named exactly `MikoPBX Admins` and add authorized administrators.
Then create an OAuth2/OpenID Provider and Application with these values:

| Setting | Value |
|---|---|
| Provider name | `MikoPBX Login` |
| Application/provider slug | `mikopbx-login` |
| Client type | Confidential |
| Authorization flow | Authorization Code |
| Redirect URI | `https://sip.davidjaksa.com/admin-cabinet/session/index` (strict) |
| Scopes | `openid profile email` |
| Issuer mode | Per-provider |
| Signing key | Select an RSA signing certificate/key |
| Include claims in ID token | Enabled |
| Logout URI | `https://sip.davidjaksa.com/pbxcore/api/v3/authentik-sso:backchannelLogout` |
| Logout method | Back-channel |

Bind an Authentik policy to the Application that permits only members of
`MikoPBX Admins`. The module independently checks the `groups` claim, so both
controls must allow the login.

Keep Authentik's standard `profile` scope mapping assigned to the provider; it
supplies `preferred_username`, display name and group membership in the ID token.

Configure the module with:

```text
Issuer:       https://auth.davidjaksa.com/application/o/mikopbx-login/
Group:        MikoPBX Admins
Canonical URL:https://sip.davidjaksa.com
Session limit:8 hours
```

The discovery document must advertise PKCE S256 and RS256, and all discovered
endpoints must be HTTPS URLs on the issuer host.

## Login and logout behavior

Normal visits to the MikoPBX login page start Authentik automatically. A denied,
cancelled or failed login leaves the local form visible and suppresses an
automatic retry, preventing redirect loops. `?local=1` always bypasses SSO.

MikoPBX logout ends only the PBX session. It does not log the user out of other
Authentik applications, and the next automatic redirect is suppressed so the
local login page remains visible.

When the Authentik session is ended, deleted by an administrator, expires, or
the user is deactivated, Authentik sends a signed OIDC `logout_token` to the
Back-channel Logout URI. The module validates it against discovery JWKS and
deletes only matching Authentik-created MikoPBX refresh sessions. It also rejects
older access tokens for the same MikoPBX username, so an already-open admin page
cannot continue using its bearer token. Configure the provider's Logout URI and
select **Back-channel** for this to work.

MikoPBX access tokens do not contain Authentik's `sid`. Immediate access-token
revocation is therefore conservatively applied to all older access tokens with
the same MikoPBX username; refresh-session deletion still follows the logout
token's exact `sub` and `sid` constraints.

## Build

```sh
node tests/package-check.mjs
scripts/build-release.sh dist
```

## License

GPL-3.0-or-later. This project is not affiliated with MikoPBX or Authentik.
