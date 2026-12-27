from django.conf import settings
from django.db import models


class OIDCIdentity(models.Model):
    """Which account at the provider belongs to which Label Studio user.

    ``subject`` never changes and is never given to somebody else. An email address can be both,
    so it is only used once, to find an existing user at the first login (see accounts.py).
    """

    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='oidc_identity')
    issuer = models.CharField(max_length=255)
    subject = models.CharField(max_length=255)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = 'OIDC identity'
        verbose_name_plural = 'OIDC identities'
        constraints = [models.UniqueConstraint(fields=['issuer', 'subject'], name='oidc_identity_issuer_subject')]

    def __str__(self):
        return f'{self.subject} ({self.issuer})'
