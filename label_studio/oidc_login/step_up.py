"""Hooks for users/step_up.py: people prove who they are at the provider, not with a password here."""

from django.conf import settings
from django.urls import reverse
from users import step_up


def step_up_method(user):
    if settings.OIDC_PASSWORD_LOGIN and not hasattr(user, 'oidc_identity'):
        return step_up.step_up_method(user)
    return step_up.METHOD_REAUTHENTICATE


def step_up_challenge(request, organization, sources):
    # One provider for all organizations, so a fresh login there counts for the whole account
    if step_up.ACCOUNT in sources:
        return None
    return {'method': step_up_method(request.user), 'reauthenticate_url': reverse('oidc-reauthenticate')}
