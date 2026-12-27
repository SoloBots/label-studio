import time
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from django.core.cache import cache
from django.core.exceptions import ImproperlyConfigured
from django.test import Client
from oidc_login import provider
from oidc_login.conf import configure
from oidc_login.models import OIDCIdentity, OIDCOrganization
from organizations.models import Organization, OrganizationMember
from organizations.tests.factories import OrganizationFactory
from projects.tests.factories import ProjectFactory
from users.models import User
from users.step_up import SESSION_KEY as STEP_UP_KEY

pytestmark = pytest.mark.django_db

ISSUER = 'https://sso.example.com/realms/test'
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


class Provider:
    """Stands in for Keycloak. ``claims`` go into the next ID token, None removes a claim."""

    def __init__(self, requests_mock):
        self.claims = {}
        self.key = KEY
        self.algorithm = 'RS256'
        self.requests = requests_mock
        requests_mock.get(
            f'{ISSUER}/.well-known/openid-configuration',
            json={
                'issuer': ISSUER,
                'authorization_endpoint': f'{ISSUER}/auth',
                'token_endpoint': f'{ISSUER}/token',
                'jwks_uri': f'{ISSUER}/certs',
            },
        )
        requests_mock.post(f'{ISSUER}/token', json=lambda request, context: {'id_token': self.id_token()})

    def id_token(self):
        now = int(time.time())
        claims = {
            'iss': ISSUER,
            'aud': 'labelstudio',
            'sub': 'subject-1',
            'iat': now,
            'exp': now + 300,
            'auth_time': now,
            'nonce': self.nonce,
            'email': 'robo@example.com',
            'email_verified': False,
            'preferred_username': 'robo',
            'given_name': 'Robo',
            'family_name': 'Keeper',
            **self.claims,
        }
        claims = {name: value for name, value in claims.items() if value is not None}
        return jwt.encode(claims, self.key, algorithm=self.algorithm, headers={'kid': '1'})

    def log_in(self, client, url='/user/login/', follow_state=None):
        """Follow the login from ``url`` to the provider and back."""
        response = client.get(url)
        assert response.status_code == 302, response.content
        self.query = {k: v[0] for k, v in parse_qs(urlparse(response['Location']).query).items()}
        self.nonce = self.query['nonce']
        return client.get('/oidc/callback/', {'code': 'abc', 'state': follow_state or self.query['state']})


@pytest.fixture(autouse=True)
def oidc_settings(settings):
    settings.ROOT_URLCONF = 'oidc_login.tests.urls'
    settings.HOSTNAME = 'https://labels.example.com'
    # Not OIDC_ENABLED: core/urls.py reads it once, so it would stay on for all tests that run later
    settings.OIDC_ISSUER = ISSUER
    settings.OIDC_CLIENT_ID = 'labelstudio'
    settings.OIDC_CLIENT_SECRET = ''
    settings.OIDC_PROVIDER_NAME = 'Keycloak'
    settings.OIDC_SCOPES = 'openid email profile'
    settings.OIDC_GROUPS_CLAIM = 'groups'
    settings.OIDC_ALLOWED_GROUPS = []
    settings.OIDC_ADMIN_GROUPS = []
    settings.OIDC_ORGANIZATION_GROUPS = []
    settings.OIDC_CREATE_USERS = True
    settings.OIDC_PASSWORD_LOGIN = False
    settings.DISABLE_SIGNUP_WITHOUT_LINK = True
    settings.LOGOUT_REDIRECT_URL = '/user/login/?signed_out=1'
    settings.STEP_UP_METHOD = 'oidc_login.step_up.step_up_method'
    settings.STEP_UP_REAUTHENTICATE_URL = 'oidc_login.step_up.reauthenticate_url'
    cache.clear()
    return settings


@pytest.fixture
def sso(requests_mock, monkeypatch):
    class Key:
        key = KEY.public_key()

    class Keys:
        def get_signing_key_from_jwt(self, token):
            return Key

    monkeypatch.setattr(provider, '_jwk_client', lambda uri: Keys())
    return Provider(requests_mock)


@pytest.fixture
def organization():
    return OrganizationFactory(created_by__email='owner@example.com')


def logged_in_user(client):
    pk = client.session.get('_auth_user_id')
    return User.objects.get(pk=pk) if pk else None


# --- The way to the provider and back


def test_redirect_uses_pkce_and_the_public_address(client, sso, organization):
    sso.log_in(client)
    assert sso.query['code_challenge_method'] == 'S256'
    assert sso.query['redirect_uri'] == 'https://labels.example.com/oidc/callback/'
    assert 'prompt' not in sso.query
    sent = parse_qs(sso.requests.request_history[-1].text)
    assert 'client_secret' not in sent
    assert len(sent['code_verifier'][0]) >= 43


def test_client_secret_is_sent_when_set(client, sso, organization, settings):
    settings.OIDC_CLIENT_SECRET = 'secret'
    sso.log_in(client)
    assert parse_qs(sso.requests.request_history[-1].text)['client_secret'] == ['secret']


def test_returns_to_the_page_that_needed_the_login(client, sso, organization):
    response = sso.log_in(client, '/user/login/?next=/projects/5/data%3Ftab%3D2')
    assert response['Location'] == '/projects/5/data?tab=2'


@pytest.mark.parametrize('target', ['https://evil.example.com/', '//evil.example.com', 'javascript:alert(1)'])
def test_never_redirects_to_another_website(client, sso, organization, target):
    assert sso.log_in(client, f'/user/login/?next={target}')['Location'] == '/'


def test_two_tabs_can_log_in(client, sso, organization):
    first = parse_qs(urlparse(client.get('/user/login/?next=/one')['Location']).query)
    second = parse_qs(urlparse(client.get('/user/login/?next=/two')['Location']).query)
    for query, page in ((first, '/one'), (second, '/two')):
        sso.nonce = query['nonce'][0]
        assert client.get('/oidc/callback/', {'code': 'abc', 'state': query['state'][0]})['Location'] == page


def test_state_of_another_browser_is_refused(client, sso, organization):
    state = parse_qs(urlparse(Client().get('/user/login/')['Location']).query)['state'][0]
    assert sso.log_in(client, follow_state=state).status_code == 400
    assert logged_in_user(client) is None


def test_state_works_only_once(client, sso, organization):
    sso.log_in(client)
    assert client.get('/oidc/callback/', {'code': 'abc', 'state': sso.query['state']}).status_code == 400


def test_error_from_the_provider(client, sso):
    state = parse_qs(urlparse(client.get('/user/login/')['Location']).query)['state'][0]
    response = client.get('/oidc/callback/', {'error': 'access_denied', 'state': state})
    assert response.status_code == 403
    assert logged_in_user(client) is None


def test_provider_is_down(client, requests_mock):
    requests_mock.get(f'{ISSUER}/.well-known/openid-configuration', status_code=503, text='down')
    response = client.get('/user/login/')
    assert response.status_code == 502
    assert 'does not work right now' in response.content.decode()


# --- Tokens that must not be accepted


@pytest.mark.parametrize(
    'claims',
    [
        {'iss': 'https://evil.example.com'},
        {'aud': 'another-client'},
        {'aud': ['labelstudio', 'another-client'], 'azp': 'another-client'},
        {'exp': int(time.time()) - 3600},
        {'exp': None},
        {'sub': None},
        {'nonce': 'wrong'},
        {'nonce': None},
    ],
)
def test_wrong_claims_are_refused(client, sso, organization, claims):
    sso.claims = claims
    assert sso.log_in(client).status_code == 502
    assert logged_in_user(client) is None
    assert not OIDCIdentity.objects.exists()


def test_wrong_signature_is_refused(client, sso, organization):
    sso.key = OTHER_KEY
    assert sso.log_in(client).status_code == 502
    assert logged_in_user(client) is None


@pytest.mark.parametrize('algorithm, key', [('none', None), ('HS256', 'x' * 32)])
def test_unsigned_and_symmetric_tokens_are_refused(client, sso, organization, algorithm, key):
    sso.algorithm, sso.key = algorithm, key
    assert sso.log_in(client).status_code == 502
    assert logged_in_user(client) is None


# --- Accounts


def test_first_login_creates_the_user(client, sso, organization):
    assert sso.log_in(client).status_code == 302
    user = logged_in_user(client)
    assert (user.email, user.username, user.get_full_name()) == ('robo@example.com', 'robo', 'Robo Keeper')
    assert not user.has_usable_password()
    assert not user.is_superuser
    assert user.active_organization == organization
    assert organization.has_permission(user)


def test_first_user_of_a_new_installation_gets_an_organization(client, sso):
    sso.log_in(client)
    assert logged_in_user(client).active_organization == Organization.objects.get()


def test_next_login_finds_the_same_user_after_an_email_change(client, sso, organization):
    sso.log_in(client)
    user = logged_in_user(client)
    sso.claims = {'email': 'new-address@example.com'}
    again = Client()
    sso.log_in(again)
    assert logged_in_user(again) == user
    assert User.objects.filter(email__startswith='new-address').count() == 0


def test_existing_user_is_linked_by_verified_email(client, sso, organization):
    sso.claims = {'email': 'Owner@Example.com', 'email_verified': True}
    sso.log_in(client)
    assert logged_in_user(client) == organization.created_by
    assert organization.created_by.oidc_identity.subject == 'subject-1'


@pytest.mark.parametrize('verified', [False, None, 'true'])
def test_unverified_email_gives_no_access_to_an_existing_account(client, sso, organization, verified):
    sso.claims = {'email': 'owner@example.com', 'email_verified': verified}
    response = sso.log_in(client)
    assert response.status_code == 403
    assert 'verified' in response.content.decode()
    assert logged_in_user(client) is None
    assert not OIDCIdentity.objects.exists()


def test_account_of_somebody_else_is_never_linked_again(client, sso, organization):
    sso.claims = {'email': 'owner@example.com', 'email_verified': True}
    sso.log_in(client)
    other = Client()
    sso.claims['sub'] = 'subject-2'
    assert sso.log_in(other).status_code == 403
    assert logged_in_user(other) is None


def test_no_email(client, sso, organization):
    sso.claims = {'email': None}
    assert sso.log_in(client).status_code == 403


def test_creating_users_can_be_switched_off(client, sso, organization, settings):
    settings.OIDC_CREATE_USERS = False
    assert sso.log_in(client).status_code == 403
    assert not User.objects.filter(email='robo@example.com').exists()


def test_deactivated_user(client, sso, organization):
    sso.log_in(client)
    User.objects.filter(email='robo@example.com').update(is_active=False)
    again = Client()
    assert sso.log_in(again).status_code == 403
    assert logged_in_user(again) is None


def test_user_removed_from_the_organization(client, sso, organization):
    sso.log_in(client)
    OrganizationMember.objects.get(user__email='robo@example.com').soft_delete()
    again = Client()
    assert sso.log_in(again).status_code == 403
    assert logged_in_user(again) is None


# --- Groups


def test_only_allowed_groups_may_log_in(client, sso, organization, settings):
    settings.OIDC_ALLOWED_GROUPS = ['/labelers', '/admin']
    for groups in (None, [], ['/visitors'], '/labelers'):
        sso.claims = {'groups': groups}
        assert sso.log_in(client).status_code == 403
        assert logged_in_user(client) is None
    assert not User.objects.filter(email='robo@example.com').exists()

    sso.claims = {'groups': ['/visitors', '/labelers']}
    sso.log_in(client)
    assert logged_in_user(client).email == 'robo@example.com'


def test_admin_group_decides_who_is_superuser(sso, organization, settings):
    settings.OIDC_ADMIN_GROUPS = ['/admin']
    for groups, expected in ((['/admin'], True), ([], False), (['/admin'], True)):
        client = Client()
        sso.claims = {'groups': groups}
        sso.log_in(client)
        user = logged_in_user(client)
        assert (user.is_superuser, user.is_staff) == (expected, expected)


def test_superusers_stay_when_no_admin_group_is_set(client, sso, organization):
    User.objects.filter(pk=organization.created_by_id).update(is_superuser=True, is_staff=True)
    sso.claims = {'email': 'owner@example.com', 'email_verified': True}
    sso.log_in(client)
    assert logged_in_user(client).is_superuser


# --- An organization for each group

RED, BLUE = '/teams/red', '/teams/blue'


@pytest.fixture
def teams(settings):
    settings.OIDC_ORGANIZATION_GROUPS = [RED, BLUE]
    settings.OIDC_ADMIN_GROUPS = ['/admin']


def log_in_as(sso, name, *groups):
    client = Client()
    sso.claims = {'sub': name, 'email': f'{name}@example.com', 'preferred_username': name, 'groups': list(groups)}
    response = sso.log_in(client)
    return client, response


def titles(user):
    members = OrganizationMember.objects.filter(user=user, deleted_at__isnull=True)
    return sorted(members.values_list('organization__title', flat=True))


def test_everybody_gets_the_organizations_of_their_groups(sso, teams):
    for name, groups, expected, active in (
        ('ada', [RED], ['red'], 'red'),
        ('bob', [BLUE, '/other'], ['blue'], 'blue'),
        ('cleo', [BLUE, RED], ['blue', 'red'], 'red'),
        ('dan', ['/admin'], ['blue', 'red'], 'red'),
        ('eve', ['/admin', BLUE], ['blue', 'red'], 'blue'),
    ):
        user = logged_in_user(log_in_as(sso, name, *groups)[0])
        assert (titles(user), user.active_organization.title) == (expected, active), name
        assert user.is_superuser == ('/admin' in groups)
    assert Organization.objects.count() == 2


@pytest.mark.parametrize('groups', [[], ['/teams'], ['/red'], ['red'], ['/teams/red/juniors']])
def test_nobody_without_a_group_gets_in(sso, teams, groups):
    client, response = log_in_as(sso, 'ada', *groups)
    assert response.status_code == 403
    assert not User.objects.filter(email='ada@example.com').exists()


def test_memberships_follow_the_groups(sso, teams):
    user = logged_in_user(log_in_as(sso, 'ada', RED)[0])
    log_in_as(sso, 'ada', BLUE)
    user.refresh_from_db()
    assert (titles(user), user.active_organization.title) == (['blue'], 'blue')


def test_leaving_all_groups_ends_access_of_open_sessions(sso, teams):
    client, _ = log_in_as(sso, 'ada', '/admin')
    user = logged_in_user(client)
    project = ProjectFactory(organization=user.active_organization)
    assert client.get(f'/api/projects/{project.pk}/').status_code == 200

    assert log_in_as(sso, 'ada')[1].status_code == 403
    user.refresh_from_db()
    assert (titles(user), user.active_organization, user.is_superuser) == ([], None, False)
    assert client.get(f'/api/projects/{project.pk}/').status_code in (403, 404)
    assert client.get('/')['Location'].startswith('/user/login/')
    user.refresh_from_db()
    assert user.active_organization is None


def test_the_group_brings_back_a_removed_member(sso, teams):
    user = logged_in_user(log_in_as(sso, 'ada', RED)[0])
    OrganizationMember.objects.get(user=user).soft_delete()
    log_in_as(sso, 'ada', RED)
    user.refresh_from_db()
    assert (titles(user), user.active_organization.title) == (['red'], 'red')


def test_a_renamed_organization_stays_with_its_group(sso, teams):
    user = logged_in_user(log_in_as(sso, 'ada', RED)[0])
    # Would let the red team in on the blue team if organizations were found by title
    Organization.objects.filter(pk=user.active_organization_id).update(title='blue')
    other = logged_in_user(log_in_as(sso, 'bob', BLUE)[0])
    assert other.active_organization_id != user.active_organization_id
    log_in_as(sso, 'ada', RED)
    user.refresh_from_db()
    assert user.active_organization.oidc_organization.group == RED
    assert OIDCOrganization.objects.count() == 2


def test_organizations_without_a_group_are_left_alone(sso, teams, organization):
    user = logged_in_user(log_in_as(sso, 'ada', RED)[0])
    organization.add_user(user)
    User.objects.filter(pk=user.pk).update(active_organization=organization)
    log_in_as(sso, 'ada', RED)
    user.refresh_from_db()
    assert titles(user) == sorted(['red', organization.title])
    assert user.active_organization == organization


def test_projects_of_other_organizations_are_closed(sso, teams):
    red, _ = log_in_as(sso, 'ada', RED)
    blue, _ = log_in_as(sso, 'bob', BLUE)
    project = ProjectFactory(organization=logged_in_user(red).active_organization)
    assert project.has_permission(logged_in_user(red))
    assert not project.has_permission(logged_in_user(blue))
    assert red.get(f'/api/projects/{project.pk}/').status_code == 200
    assert blue.get(f'/api/projects/{project.pk}/').status_code in (403, 404)
    assert blue.get('/api/projects/').json()['count'] == 0


def test_switching_the_organization(sso, teams):
    client, _ = log_in_as(sso, 'cleo', RED, BLUE)
    page = client.get('/oidc/organization/').content.decode()
    assert 'red (current)' in ' '.join(page.split()) and 'blue' in page
    blue = Organization.objects.get(title='blue')
    assert client.post('/oidc/organization/', {'organization': blue.pk}).status_code == 302
    assert logged_in_user(client).active_organization == blue
    # The choice survives the next login
    log_in_as(sso, 'cleo', RED, BLUE)
    assert logged_in_user(client).active_organization == blue


def test_switching_only_works_for_own_organizations(sso, teams):
    log_in_as(sso, 'bob', BLUE)
    client, _ = log_in_as(sso, 'ada', RED)
    blue = Organization.objects.get(title='blue')
    for value in (blue.pk, '', 'x', 999999):
        assert client.post('/oidc/organization/', {'organization': value}).status_code == 404
    assert logged_in_user(client).active_organization.title == 'red'
    assert Client().get('/oidc/organization/').status_code == 302


def test_two_groups_with_the_same_name_are_refused(monkeypatch):
    monkeypatch.setenv('OIDC_ISSUER', ISSUER)
    monkeypatch.setenv('OIDC_CLIENT_ID', 'labelstudio')
    monkeypatch.setenv('OIDC_ORGANIZATION_GROUPS', '/a/red,/b/red')
    with pytest.raises(ImproperlyConfigured):
        configure({'INSTALLED_APPS': []})


# --- The original login pages


def test_password_login_is_closed(client, sso, organization):
    owner = organization.created_by
    owner.set_password('password')
    owner.save()
    for url in ('/user/login/', '/user/login/?password=1'):
        assert client.post(url, {'email': owner.email, 'password': 'password'}).status_code == 405
    assert client.get('/user/login/?password=1')['Location'].startswith(ISSUER)
    assert client.post('/admin/login/', {'username': owner.email, 'password': 'password'}).status_code == 405
    assert client.post('/user/signup/', {'email': 'x@example.com', 'password': 'password'}).status_code == 405
    assert logged_in_user(client) is None


def test_password_login_can_be_kept_as_a_second_way(client, sso, organization, settings):
    settings.OIDC_PASSWORD_LOGIN = True
    owner = organization.created_by
    owner.set_password('password')
    owner.save()
    assert client.get('/user/login/')['Location'].startswith(ISSUER)
    assert b'name="password"' in client.get('/user/login/?password=1').content
    client.post('/user/login/', {'email': owner.email, 'password': 'password'})
    assert logged_in_user(client) == owner


def test_admin_page_does_not_loop(client, sso, organization):
    assert client.get('/admin/login/?next=/admin/')['Location'] == '/user/login/?next=%2Fadmin%2F'
    sso.log_in(client)
    assert client.get('/admin/login/?next=/admin/').status_code == 403


def test_logout_does_not_log_in_again(client, sso, organization):
    sso.log_in(client)
    client.get('/logout')  # sets the CSRF cookie
    response = client.post('/logout', {'csrfmiddlewaretoken': client.cookies['csrftoken'].value}, follow=True)
    assert response.status_code == 200
    assert 'You are logged out' in response.content.decode()
    assert logged_in_user(client) is None


# --- Creating API tokens needs a fresh login (users/step_up.py)


def test_fresh_login_counts_as_proof(client, sso, organization):
    sso.log_in(client)
    assert STEP_UP_KEY in client.session


@pytest.mark.parametrize(
    'auth_time', [int(time.time()) - 3600, None, 'now'], ids=['an hour ago', 'missing', 'not a number']
)
def test_old_login_at_the_provider_is_no_proof(client, sso, organization, auth_time):
    sso.claims = {'auth_time': auth_time}
    sso.log_in(client)
    assert logged_in_user(client) is not None
    assert STEP_UP_KEY not in client.session

    response = client.post('/api/current-user/reset-token/')
    assert response.status_code == 403
    step_up = response.json()['display_context']['step_up']
    assert step_up == {'method': 'reauthenticate', 'reauthenticate_url': '/oidc/reauthenticate/'}

    sso.claims = {}
    response = sso.log_in(client, '/oidc/reauthenticate/?next=/user/account')
    assert sso.query['prompt'] == 'login'
    assert response['Location'] == '/user/account'
    assert client.post('/api/current-user/reset-token/').status_code == 201
