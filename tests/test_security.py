import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from app.config import settings
from app.security import verify_access_token


@pytest.fixture
def signing_key():
    return rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )


@pytest.fixture
def token_factory(signing_key, monkeypatch):
    public_key = signing_key.public_key()

    class FakeSigningKey:
        key = public_key

    class FakeJwksClient:
        def get_signing_key_from_jwt(self, token):
            return FakeSigningKey()

    monkeypatch.setattr(
        "app.security.jwks_client",
        FakeJwksClient(),
    )

    def create_token(audience, authorized_party):
        claims = {
            "sub": "test-user",
            "iss": settings.issuer,
            "aud": audience,
            "azp": authorized_party,
            "iat": 1700000000,
            "exp": 2000000000,
        }

        return jwt.encode(
            claims,
            signing_key,
            algorithm="RS256",
        )

    return create_token


def test_valid_audience_and_authorized_party(token_factory):
    token = token_factory(
        settings.OIDC_CLIENT_ID,
        settings.OIDC_CLIENT_ID,
    )

    claims = verify_access_token(token)

    assert claims["aud"] == settings.OIDC_CLIENT_ID
    assert claims["azp"] == settings.OIDC_CLIENT_ID


def test_wrong_audience_is_rejected(token_factory):
    token = token_factory("another-application", settings.OIDC_CLIENT_ID)

    with pytest.raises(jwt.InvalidTokenError):
        verify_access_token(token)


def test_wrong_authorized_party_is_rejected(token_factory):
    token = token_factory(settings.OIDC_CLIENT_ID, "another-application")

    with pytest.raises(jwt.InvalidTokenError):
        verify_access_token(token)
