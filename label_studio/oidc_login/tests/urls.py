"""The URLs as they are with the login switched on. core/urls.py decides that when it is imported."""

from core.urls import urlpatterns as core_urlpatterns
from django.urls import include, path

urlpatterns = [path('', include('oidc_login.urls'))] + core_urlpatterns
