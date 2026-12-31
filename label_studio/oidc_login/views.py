import logging
import time
from urllib.parse import urlencode

from core.middleware import enforce_csrf_checks
from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.http import HttpResponseNotAllowed
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_http_methods
from oidc_login import provider
from oidc_login.accounts import LoginDenied, user_for_claims
from organizations.models import Organization
from users import step_up
from users.functions import login as start_session
from users.views import user_login as password_login

logger = logging.getLogger(__name__)

SESSION_KEY = 'oidc_logins'
# Several tabs can log in at the same time. The session is a cookie, so keep it small.
MAX_OPEN_LOGINS = 3
MAX_NEXT_LENGTH = 500


@never_cache
@enforce_csrf_checks
def login(request):
    if settings.OIDC_PASSWORD_LOGIN and (request.method == 'POST' or 'password' in request.GET):
        return password_login(request)
    if request.method != 'GET':
        return HttpResponseNotAllowed(['GET'])
    if request.user.is_authenticated:
        return redirect(_next_url(request))
    if 'signed_out' in request.GET:
        return _page(request, 'You are logged out.', next_url=reverse('main'))
    return _start(request)


@never_cache
@require_GET
@login_required
def reauthenticate(request):
    return _start(request, force_login=True)


@never_cache
@require_http_methods(['GET', 'POST'])
@enforce_csrf_checks
@login_required
def organization(request):
    """Choose the organization to work in. Label Studio only shows the projects of one at a time."""
    user = request.user
    organizations = Organization.objects.filter(
        organizationmember__user=user, organizationmember__deleted_at__isnull=True
    ).order_by('title')
    if request.method == 'POST':
        pk = request.POST.get('organization', '')
        user.active_organization = get_object_or_404(organizations, pk=pk if pk.isdecimal() else None)
        user.save(update_fields=['active_organization'])
        return redirect('main')
    return render(request, 'oidc_login/organization.html', {'organizations': organizations})


@never_cache
@require_GET
def to_login(request):
    return redirect(f'{reverse("user-login")}?{urlencode({"next": _next_url(request)})}')


@never_cache
@require_GET
def admin_login(request):
    # The admin sends everybody here who isn't staff. Logging in again would not change that.
    if request.user.is_authenticated and not request.user.is_staff:
        return _page(request, 'Only administrators can open this page.', status=403)
    return to_login(request)


@never_cache
@require_GET
def callback(request):
    logins = request.session.get(SESSION_KEY, {})
    attempt = logins.pop(request.GET.get('state', ''), None)
    request.session[SESSION_KEY] = logins
    if attempt is None:
        # Bookmarked, opened in another browser, or started by another website
        return _page(request, 'This login is no longer valid. Please try again.', status=400)
    next_url = attempt['next']

    if 'error' in request.GET:
        logger.warning('OIDC login: the provider answered %.200r', request.GET['error'])
        return _page(request, 'The login was cancelled or refused.', next_url=next_url, status=403)

    try:
        claims = provider.fetch_claims(request.GET.get('code', ''), attempt, _callback_url(request))
        user = user_for_claims(claims)
    except provider.ProviderError as error:
        logger.error('OIDC login failed: %s', error)
        return _unavailable(request, next_url)
    except LoginDenied as denied:
        return _page(request, str(denied), next_url=next_url, status=403)

    # The provider may have used a login from hours ago, so by itself this doesn't prove who is at the keyboard
    step_up.mark_federated_login(request)
    start_session(request, user, backend='django.contrib.auth.backends.ModelBackend')
    if _entered_credentials_recently(claims):
        step_up.record_step_up(request, step_up.ACCOUNT)
    return redirect(next_url)


def _start(request, force_login=False):
    next_url = _next_url(request)
    attempt = provider.new_login()
    try:
        url = provider.authorization_url(attempt, _callback_url(request), force_login=force_login)
    except provider.ProviderError as error:
        logger.error('OIDC login failed: %s', error)
        return _unavailable(request, next_url)
    logins = request.session.get(SESSION_KEY, {})
    logins[attempt.pop('state')] = {**attempt, 'next': next_url}
    request.session[SESSION_KEY] = dict(list(logins.items())[-MAX_OPEN_LOGINS:])
    return redirect(url)


def _entered_credentials_recently(claims):
    auth_time = claims.get('auth_time')
    return isinstance(auth_time, int) and time.time() - auth_time <= settings.STEP_UP_MAX_AGE_SECONDS


def _callback_url(request):
    if settings.HOSTNAME:
        # HOSTNAME already contains the path prefix that reverse() adds
        prefix = settings.FORCE_SCRIPT_NAME or ''
        return settings.HOSTNAME.removesuffix(prefix) + reverse('oidc-callback')
    return request.build_absolute_uri(reverse('oidc-callback'))


def _next_url(request):
    next_url = request.GET.get('next', '')
    if len(next_url) <= MAX_NEXT_LENGTH and url_has_allowed_host_and_scheme(next_url, {request.get_host()}):
        return next_url
    return reverse('main')


def _unavailable(request, next_url):
    message = f'The login with {settings.OIDC_PROVIDER_NAME} does not work right now. Please try again later.'
    return _page(request, message, next_url=next_url, status=502)


def _page(request, message, next_url=None, status=200):
    context = {
        'message': message,
        'login_url': f'{reverse("user-login")}?{urlencode({"next": next_url or reverse("main")})}',
    }
    return render(request, 'oidc_login/message.html', context, status=status)
