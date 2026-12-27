"""Included before all other URLs, and only when the login is on, so these replace the original pages."""

from django.urls import path
from oidc_login import views

urlpatterns = [
    path('oidc/callback/', views.callback, name='oidc-callback'),
    path('oidc/reauthenticate/', views.reauthenticate, name='oidc-reauthenticate'),
    path('oidc/organization/', views.organization, name='oidc-organization'),
    path('user/login/', views.login, name='user-login'),
    path('user/signup/', views.to_login, name='user-signup'),
    path('admin/login/', views.admin_login),
]
