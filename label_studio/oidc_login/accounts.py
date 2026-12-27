"""Finds or creates the Label Studio user for somebody who logged in at the provider."""

import logging

from django.conf import settings
from django.db import IntegrityError, transaction
from oidc_login.conf import organization_title
from oidc_login.models import OIDCIdentity, OIDCOrganization
from organizations.models import Organization, OrganizationMember
from users.forms import normalize_user_email
from users.models import User

logger = logging.getLogger(__name__)


class LoginDenied(Exception):
    """The person is who they say, but may not log in. The message is shown to them."""


def user_for_claims(claims):
    groups = _groups(claims)
    if not _may_log_in(groups):
        _withdraw_access(claims)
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
    if settings.OIDC_ORGANIZATION_GROUPS:
        _sync_organizations(user, groups)
    else:
        _join_first_organization(user)
    _sync_superuser(user, groups)
    return user


def _may_log_in(groups):
    if settings.OIDC_ALLOWED_GROUPS and not groups & set(settings.OIDC_ALLOWED_GROUPS):
        return False
    return not settings.OIDC_ORGANIZATION_GROUPS or bool(_organization_groups(groups))


def _withdraw_access(claims):
    """Somebody who left all groups keeps no rights that an open session or an API token could still use."""
    identity = OIDCIdentity.objects.select_related('user').filter(issuer=claims['iss'], subject=claims['sub']).first()
    if identity:
        if settings.OIDC_ORGANIZATION_GROUPS:
            _sync_organizations(identity.user, set())
        _sync_superuser(identity.user, set())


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


def _is_admin(groups):
    return bool(groups & set(settings.OIDC_ADMIN_GROUPS))


def _organization_groups(groups):
    """The groups whose organizations the person belongs to. The first one is where they start."""
    own = [group for group in settings.OIDC_ORGANIZATION_GROUPS if group in groups]
    if _is_admin(groups):
        return own + [group for group in settings.OIDC_ORGANIZATION_GROUPS if group not in own]
    return own


@transaction.atomic
def _sync_organizations(user, groups):
    """Make the memberships match the groups. Organizations that belong to no group are left alone."""
    organizations = [_organization_for_group(group) for group in _organization_groups(groups)]
    for organization in organizations:
        organization.add_user(user)
    memberships = OrganizationMember.objects.filter(user=user)
    # The group decides, also for somebody who was removed in Label Studio before
    memberships.filter(organization__in=organizations, deleted_at__isnull=False).update(deleted_at=None)
    memberships.filter(organization__oidc_organization__isnull=False).exclude(organization__in=organizations).delete()

    current = memberships.filter(deleted_at__isnull=True)
    if not current.filter(organization=user.active_organization_id).exists():
        other = current.first()
        user.active_organization = organizations[0] if organizations else other and other.organization
        user.save(update_fields=['active_organization'])


def _organization_for_group(group):
    links = OIDCOrganization.objects.select_related('organization').filter(group=group)
    link = links.first()
    if link:
        return link.organization
    try:
        with transaction.atomic():
            # No owner: a user can own only one organization, and nobody should own the one of their team
            organization = Organization.objects.create(title=organization_title(group), created_by=None)
            organization.jwt.legacy_api_tokens_enabled = settings.LABEL_STUDIO_ENABLE_LEGACY_API_TOKEN
            organization.jwt.save()
            OIDCOrganization.objects.create(group=group, organization=organization)
    except IntegrityError:
        # Somebody else of the group logged in for the first time at the same moment
        return links.get().organization
    logger.warning('OIDC login: created organization %s for group %s', organization.pk, group)
    return organization


def _join_first_organization(user):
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
    is_admin = _is_admin(groups)
    if user.is_superuser != is_admin or user.is_staff != is_admin:
        user.is_superuser = user.is_staff = is_admin
        user.save(update_fields=['is_superuser', 'is_staff'])
        logger.warning('OIDC login: user %s is %s a superuser', user.pk, 'now' if is_admin else 'no longer')


def _groups(claims):
    groups = claims.get(settings.OIDC_GROUPS_CLAIM) or []
    return {group for group in groups if isinstance(group, str)} if isinstance(groups, list) else set()
