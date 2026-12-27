from django.conf import settings
from django.contrib import admin
from oidc_login.models import OIDCIdentity


class OIDCIdentityAdmin(admin.ModelAdmin):
    list_display = ('user', 'subject', 'issuer', 'created_at')
    search_fields = ('user__email', 'subject')
    raw_id_fields = ('user',)


if settings.OIDC_ENABLED:
    admin.site.register(OIDCIdentity, OIDCIdentityAdmin)
