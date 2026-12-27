from django.conf import settings
from django.contrib import admin
from oidc_login.models import OIDCIdentity, OIDCOrganization


class OIDCIdentityAdmin(admin.ModelAdmin):
    list_display = ('user', 'subject', 'issuer', 'created_at')
    search_fields = ('user__email', 'subject')
    raw_id_fields = ('user',)


class OIDCOrganizationAdmin(admin.ModelAdmin):
    list_display = ('group', 'organization')
    raw_id_fields = ('organization',)


if settings.OIDC_ENABLED:
    admin.site.register(OIDCOrganization, OIDCOrganizationAdmin)
    admin.site.register(OIDCIdentity, OIDCIdentityAdmin)
