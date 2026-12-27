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
| `OIDC_ORGANIZATION_GROUPS` | one organization for all | Groups that each get their own organization, see below |
| `OIDC_GROUPS_CLAIM` | `groups` | Claim of the ID token that lists the groups |
| `OIDC_CREATE_USERS` | `true` | `false`: only people who already have a Label Studio user can log in |
| `OIDC_PASSWORD_LOGIN` | `false` | `true`: the login with email and password also works, at `/user/login/?password=1` |
| `OIDC_PROVIDER_NAME` | `Keycloak` | Name on the button and in messages |
| `OIDC_SCOPES` | `openid email profile` | |

`LABEL_STUDIO_HOST` must be the public address. The redirect address for the client is
`<LABEL_STUDIO_HOST>/oidc/callback/`. Also set `SESSION_COOKIE_SECURE=1` (a number, not `true`) when that is an https address.

## Which user somebody gets
1. The one that is linked to their account at the provider. The link uses the account's fixed id, so it survives a new
   email address.
2. Otherwise the existing user with the same email address, but only if the provider says that the address is
   **verified**. People can often change their own address. Without this check they could enter somebody else's and get
   that person's user.
3. Otherwise a new user, without a password.

To connect an existing user, mark the email address as verified in Keycloak (Users > the person > Email verified).
To undo a link, delete it in `/admin` under "OIDC identities".

## An organization for each group
With `OIDC_ORGANIZATION_GROUPS=/teams/red,/teams/blue`, each of these groups gets an organization with the name of the
group (`red`, `blue`). It is created when the first person logs in who belongs to it.

- Only members of these groups and of `OIDC_ADMIN_GROUPS` can log in. `OIDC_ALLOWED_GROUPS` isn't needed.
- Members see and edit all projects of their organization, and nothing of the others. Admins are in all of them.
- The groups decide at every login. Adding or removing somebody in Label Studio doesn't last: change the group instead.
- Label Studio shows one organization at a time. People in several switch in the account menu (top right).
- Renaming an organization is fine, it stays linked to its group. The links are in `/admin` under "OIDC organizations".
- Organizations that belong to no group are left alone.
- Don't switch this off again later: without it Label Studio assumes a single organization and doesn't keep the projects
  of several apart.

## Good to know
- Removing somebody from Keycloak or from a group takes effect at their next login. Until then, open sessions and API
  tokens keep working. To end them at once, deactivate the user in `/admin`.
- Creating an API token needs a login that is at most 5 minutes old. Otherwise Label Studio sends people to the provider
  to enter their password again (`users/step_up.py`).
- Logging out ends the Label Studio session only, not the one at the provider.
- If the provider is down, nobody can log in. Set `OIDC_PASSWORD_LOGIN=true` to use passwords until it is back.
