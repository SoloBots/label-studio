"""Talks to the OpenID Connect provider: authorization code flow with PKCE."""

import base64
import hashlib
import secrets
from functools import lru_cache
from urllib.parse import urlencode

import jwt
import requests
from django.conf import settings
from django.core.cache import cache

TIMEOUT = 10
METADATA_CACHE_SECONDS = 3600
# Only signatures with a public key. Without this list a token could choose "none", or HMAC with a public value.
ALGORITHMS = ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512']
CLOCK_SKEW_SECONDS = 30


class ProviderError(Exception):
    """The provider can't be reached, or its answer can't be trusted."""


def metadata():
    """The provider's addresses, from its discovery document."""
    key = f'oidc_login:metadata:{settings.OIDC_ISSUER}'
    document = cache.get(key)
    if document is None:
        url = settings.OIDC_ISSUER.rstrip('/') + '/.well-known/openid-configuration'
        document = _json(lambda: requests.get(url, timeout=TIMEOUT))
        if document.get('issuer') != settings.OIDC_ISSUER:
            raise ProviderError(f'OIDC_ISSUER is {settings.OIDC_ISSUER}, the provider says {document.get("issuer")}')
        missing = [k for k in ('authorization_endpoint', 'token_endpoint', 'jwks_uri') if not document.get(k)]
        if missing:
            raise ProviderError(f'{url} has no {", ".join(missing)}')
        cache.set(key, document, METADATA_CACHE_SECONDS)
    return document


def new_login():
    """The random values of one login. They stay in the browser's session until the provider answers."""
    return {
        'state': secrets.token_urlsafe(24),
        'nonce': secrets.token_urlsafe(24),
        'verifier': secrets.token_urlsafe(48),
    }


def authorization_url(login, redirect_uri, force_login=False):
    challenge = base64.urlsafe_b64encode(hashlib.sha256(login['verifier'].encode()).digest()).rstrip(b'=').decode()
    params = {
        'response_type': 'code',
        'client_id': settings.OIDC_CLIENT_ID,
        'redirect_uri': redirect_uri,
        'scope': settings.OIDC_SCOPES,
        'state': login['state'],
        'nonce': login['nonce'],
        'code_challenge': challenge,
        'code_challenge_method': 'S256',
    }
    if force_login:
        # Ask for the password again, also when the person is still logged in at the provider
        params['prompt'] = 'login'
    endpoint = metadata()['authorization_endpoint']
    return endpoint + ('&' if '?' in endpoint else '?') + urlencode(params)


def fetch_claims(code, login, redirect_uri):
    """Exchange ``code`` for an ID token and return its verified claims."""
    data = {
        'grant_type': 'authorization_code',
        'code': code,
        'redirect_uri': redirect_uri,
        'client_id': settings.OIDC_CLIENT_ID,
        'code_verifier': login['verifier'],
    }
    if settings.OIDC_CLIENT_SECRET:
        data['client_secret'] = settings.OIDC_CLIENT_SECRET
    tokens = _json(lambda: requests.post(metadata()['token_endpoint'], data=data, timeout=TIMEOUT))
    return verify_id_token(tokens.get('id_token'), login['nonce'])


def verify_id_token(id_token, nonce):
    if not id_token:
        raise ProviderError('The provider sent no ID token')
    try:
        key = _jwk_client(metadata()['jwks_uri']).get_signing_key_from_jwt(id_token)
        claims = jwt.decode(
            id_token,
            key.key,
            algorithms=ALGORITHMS,
            audience=settings.OIDC_CLIENT_ID,
            issuer=settings.OIDC_ISSUER,
            leeway=CLOCK_SKEW_SECONDS,
            options={'require': ['iss', 'sub', 'aud', 'exp', 'iat']},
        )
    except jwt.PyJWTError as error:
        raise ProviderError(f'Invalid ID token: {error}') from error
    if not secrets.compare_digest(str(claims.get('nonce', '')).encode(), nonce.encode()):
        raise ProviderError('Invalid ID token: wrong nonce')
    if claims.get('azp', settings.OIDC_CLIENT_ID) != settings.OIDC_CLIENT_ID:
        raise ProviderError('Invalid ID token: issued to another client')
    return claims


@lru_cache(maxsize=2)
def _jwk_client(uri):
    # Caches the keys, and loads them again when a token is signed with a new one
    return jwt.PyJWKClient(uri, timeout=TIMEOUT)


def _json(send):
    try:
        response = send()
        document = response.json()
    except (requests.RequestException, ValueError) as error:
        raise ProviderError(f'No valid answer from the provider: {error}') from error
    if not isinstance(document, dict):
        raise ProviderError('No valid answer from the provider')
    if not response.ok:
        # Name and description of the error only. The answer to a token request can hold tokens.
        raise ProviderError(
            f'The provider answered {response.status_code}: '
            f'{document.get("error")} {document.get("error_description", "")}'
        )
    return document
