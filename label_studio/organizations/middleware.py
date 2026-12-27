"""This file and its contents are licensed under the Apache License 2.0. Please see the included NOTICE for copyright information and LICENSE for a copy of the license."""

import logging

from django.conf import settings
from organizations.models import Organization

logger = logging.getLogger(__name__)


class DummyGetSessionMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        org = Organization.objects.first()
        user = request.user
        if user and user.is_authenticated and user.active_organization is None:
            # Fork: with several organizations (oidc_login) the first one may be somebody else's
            if settings.OIDC_ORGANIZATION_GROUPS:
                org = user.organizations.filter(organizationmember__deleted_at__isnull=True).first()
            user.active_organization = org
            user.save(update_fields=['active_organization'])
        if org is not None:
            request.session['organization_pk'] = org.id
        else:
            request.session.pop('organization_pk', None)
        response = self.get_response(request)
        return response
