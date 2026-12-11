import jwt
from jwt import PyJWKClient

from app.config import settings

JWKS_URL = f"{settings.internal_issuer}/protocol/openid-connect/certs"

jwks_client = PyJWKClient(
    JWKS_URL,
    cache_jwk_set=True,
    lifespan=300,
)


def verify_access_token(access_token: str) -> dict:
    signing_key = jwks_client.get_signing_key_from_jwt(access_token)

    claims = jwt.decode(
        access_token,
        signing_key.key,
        algorithms=["RS256"],
        issuer=settings.issuer,
        audience=settings.OIDC_CLIENT_ID,
        options={
            "verify_aud": True,
            "require": ["exp", "iat", "sub", "iss"],
        },
        leeway=30,
    )

    if claims.get("azp") != settings.OIDC_CLIENT_ID:
        raise jwt.InvalidTokenError("Unexpected authorized party")

    return claims
