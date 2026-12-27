# Login through OpenID Connect

People log in to Label Studio with their account at a provider like Keycloak. Their Label Studio user is created at the
first login. Without `OIDC_ISSUER` nothing changes, and Label Studio keeps its own login.

## Settings
Environment variables:

| Variable | Default | |
| --- | --- | --- |
| `OIDC_ISSUER` | | Switches the login on. For Keycloak `https://<host>/realms/<realm>`, or `/auth/realms/<realm>` |
| `OIDC_CLIENT_ID` | | Required |
| `OIDC_CLIENT_SECRET` | | Only for a confidential client. PKCE is always used |
| `OIDC_ALLOWED_GROUPS` | everybody | Groups that may log in, separated by commas |
| `OIDC_ADMIN_GROUPS` | not managed | Members are superusers (`/admin`). **Everybody else stops being one** at their next login |
| `OIDC_GROUPS_CLAIM` | `groups` | Claim of the ID token that lists the groups |
| `OIDC_CREATE_USERS` | `true` | `false`: only people who already have a Label Studio user can log in |
| `OIDC_PASSWORD_LOGIN` | `false` | `true`: the login with email and password also works, at `/user/login/?password=1` |
| `OIDC_PROVIDER_NAME` | `Keycloak` | Name on the button and in messages |
| `OIDC_SCOPES` | `openid email profile` | |

`LABEL_STUDIO_HOST` must be the public address. The redirect address for the client is
`<LABEL_STUDIO_HOST>/oidc/callback/`. Also set `SESSION_COOKIE_SECURE=true` when that is an https address.

## Which user somebody gets
1. The one that is linked to their account at the provider. The link uses the account's fixed id, so it survives a new
   email address.
2. Otherwise the existing user with the same email address, but only if the provider says that the address is
   **verified**. People can often change their own address. Without this check they could enter somebody else's and get
   that person's user.
3. Otherwise a new user, without a password.

To connect an existing user, mark the email address as verified in Keycloak (Users > the person > Email verified).
To undo a link, delete it in `/admin` under "OIDC identities".

## Good to know
- Removing somebody from Keycloak or from a group stops the next login, not a session that is already open. For that,
  deactivate the user in `/admin`. API tokens also keep working until then.
- Creating an API token needs a login that is at most 5 minutes old. Otherwise Label Studio sends people to the provider
  to enter their password again (`users/step_up.py`).
- Logging out ends the Label Studio session only, not the one at the provider.
- If the provider is down, nobody can log in. Set `OIDC_PASSWORD_LOGIN=true` to use passwords until it is back.
