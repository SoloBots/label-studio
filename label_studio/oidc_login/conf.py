"""Settings of the OpenID Connect login. Called once at the end of core/settings/label_studio.py."""

from django.core.exceptions import ImproperlyConfigured

from label_studio.core.utils.params import get_bool_env, get_env, get_env_list


def configure(settings):
    """Add the login to ``settings`` (the globals of the settings module).

    The app is always installed, so the database looks the same with and without the login.
    Everything else only changes when OIDC_ISSUER is set.
    """
    settings['INSTALLED_APPS'].append('oidc_login')

    issuer = get_env('OIDC_ISSUER', '')
    settings['OIDC_ENABLED'] = bool(issuer)
    if not issuer:
        return

    client_id = get_env('OIDC_CLIENT_ID', '')
    if not client_id:
        raise ImproperlyConfigured('OIDC_CLIENT_ID must be set when OIDC_ISSUER is set')

    settings.update(
        # Exactly as the provider writes it, it is compared with the "iss" claim of every token
        OIDC_ISSUER=issuer,
        OIDC_CLIENT_ID=client_id,
        # Only for a confidential client. A public client is protected by PKCE alone.
        OIDC_CLIENT_SECRET=get_env('OIDC_CLIENT_SECRET', ''),
        OIDC_PROVIDER_NAME=get_env('OIDC_PROVIDER_NAME', 'Keycloak'),
        OIDC_SCOPES=get_env('OIDC_SCOPES', 'openid email profile'),
        # Claim of the ID token with the list of groups
        OIDC_GROUPS_CLAIM=get_env('OIDC_GROUPS_CLAIM', 'groups'),
        # Only members of one of these groups may log in. Empty: everybody the provider lets in.
        OIDC_ALLOWED_GROUPS=_group_list('OIDC_ALLOWED_GROUPS'),
        # Members become superusers, everybody else stops being one. Empty: superusers are not touched.
        OIDC_ADMIN_GROUPS=_group_list('OIDC_ADMIN_GROUPS'),
        # Create an account at the first login
        OIDC_CREATE_USERS=get_bool_env('OIDC_CREATE_USERS', True),
        # Keep the login with email and password as a second way in, at /user/login/?password=1
        OIDC_PASSWORD_LOGIN=get_bool_env('OIDC_PASSWORD_LOGIN', False),
        # Accounts come from the provider: no public sign up page
        DISABLE_SIGNUP_WITHOUT_LINK=True,
        # Otherwise the next page would start the login again, and the person would be back in at once
        LOGOUT_REDIRECT_URL=(settings.get('FORCE_SCRIPT_NAME') or '') + '/user/login/?signed_out=1',
        # Creating API tokens asks people to prove who they are (users/step_up.py)
        STEP_UP_METHOD='oidc_login.step_up.step_up_method',
        STEP_UP_REAUTHENTICATE_URL='oidc_login.step_up.reauthenticate_url',
    )


def _group_list(name):
    return [group.strip() for group in get_env_list(name, default=[]) if group.strip()]
