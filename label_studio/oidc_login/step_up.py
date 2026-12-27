"""Hooks for users/step_up.py: people prove who they are at the provider, not with a password here."""

from django.conf import settings
from django.urls import reverse
from users import step_up


def step_up_method(user):
    if settings.OIDC_PASSWORD_LOGIN and not hasattr(user, 'oidc_identity'):
        return step_up.step_up_method(user)
    return step_up.METHOD_REAUTHENTICATE


def reauthenticate_url(request):
    return reverse('oidc-reauthenticate')
