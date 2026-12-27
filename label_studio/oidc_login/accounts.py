"""Finds or creates the Label Studio user for somebody who logged in at the provider."""

import logging

from django.conf import settings
from django.db import IntegrityError, transaction
from oidc_login.models import OIDCIdentity
from organizations.models import Organization
from users.forms import normalize_user_email
from users.models import User

logger = logging.getLogger(__name__)


class LoginDenied(Exception):
    """The person is who they say, but may not log in. The message is shown to them."""


def user_for_claims(claims):
    groups = _groups(claims)
    if settings.OIDC_ALLOWED_GROUPS and not groups & set(settings.OIDC_ALLOWED_GROUPS):
        raise LoginDenied('You are not in a group that may use Label Studio. Ask an administrator to add you.')

    try:
        with transaction.atomic():
            user = _find_or_create(claims)
    except IntegrityError:
        # Two first logins at the same time (two tabs): the other one created the user, so now it is found
        with transaction.atomic():
            user = _find_or_create(claims)

    if not user.is_active:
        raise LoginDenied('Your Label Studio account is deactivated. Ask an administrator to activate it.')
    _join_organization(user)
    _sync_superuser(user, groups)
    return user


def _find_or_create(claims):
    identity = OIDCIdentity.objects.select_related('user').filter(issuer=claims['iss'], subject=claims['sub']).first()
    if identity:
        return identity.user

    email = normalize_user_email(claims.get('email'))
    if not email:
        raise LoginDenied(f'Your {settings.OIDC_PROVIDER_NAME} account has no email address. Add one and try again.')

    user = User.objects.filter(email__iexact=email).first()
    if user:
        _check_may_link(user, claims)
        logger.warning('OIDC login: linked existing user %s to subject %s', user.pk, claims['sub'])
    elif settings.OIDC_CREATE_USERS:
        user = User.objects.create_user(
            email,
            # No password: this account can only log in through the provider
            password=None,
            username=(claims.get('preferred_username') or email.split('@')[0])[:256],
            first_name=(claims.get('given_name') or '')[:256],
            last_name=(claims.get('family_name') or '')[:256],
        )
        logger.warning('OIDC login: created user %s for subject %s', user.pk, claims['sub'])
    else:
        raise LoginDenied('You have no Label Studio account yet. Ask an administrator to create one.')

    OIDCIdentity.objects.create(user=user, issuer=claims['iss'], subject=claims['sub'])
    return user


def _check_may_link(user, claims):
    """People can often change their own email at the provider. If any address were enough, they could
    enter somebody else's and get that person's account."""
    if hasattr(user, 'oidc_identity'):
        raise LoginDenied('Another login already uses the Label Studio account with your email address.')
    if claims.get('email_verified') is not True:
        raise LoginDenied(
            'There is already a Label Studio account with your email address. To connect it, an administrator has to '
            f'mark your email address as verified in {settings.OIDC_PROVIDER_NAME}.'
        )


def _join_organization(user):
    organization = Organization.objects.order_by('pk').first()
    if organization is None:
        organization = Organization.create_organization(created_by=user, title='Label Studio')
    elif organization.has_deleted(user):
        raise LoginDenied('You were removed from this Label Studio. Ask an administrator to add you again.')
    else:
        organization.add_user(user)
    if user.active_organization_id is None:
        user.active_organization = organization
        user.save(update_fields=['active_organization'])


def _sync_superuser(user, groups):
    if not settings.OIDC_ADMIN_GROUPS:
        return
    is_admin = bool(groups & set(settings.OIDC_ADMIN_GROUPS))
    if user.is_superuser != is_admin or user.is_staff != is_admin:
        user.is_superuser = user.is_staff = is_admin
        user.save(update_fields=['is_superuser', 'is_staff'])
        logger.warning('OIDC login: user %s is %s a superuser', user.pk, 'now' if is_admin else 'no longer')


def _groups(claims):
    groups = claims.get(settings.OIDC_GROUPS_CLAIM) or []
    return {group for group in groups if isinstance(group, str)} if isinstance(groups, list) else set()
