# Enterprise SSO & IAM Lab

A hands-on Identity and Access Management (IAM) engineering lab demonstrating
centralized authentication, Single Sign-On (SSO), OpenID Connect (OIDC),
role-based access control (RBAC), token validation and security audit logging.

## Project objectives

- Integrate Keycloak as a centralized identity provider.
- Implement OIDC Authorization Code flow with PKCE (S256).
- Validate JWT signatures, issuer, audience and authorized party.
- Enforce role-based access to protected application endpoints.
- Apply secure session-cookie settings and session expiration.
- Record structured authentication and authorization audit events.
- Test authentication boundaries and authorization decisions.

## Technology stack

- **Identity provider:** Keycloak 26.8.2
- **Application:** Python, FastAPI
- **Database:** PostgreSQL 17
- **Identity protocol:** OpenID Connect (OIDC)
- **Token validation:** PyJWT and JWKS
- **Session management:** Starlette SessionMiddleware
- **Infrastructure:** Docker Compose
- **Testing:** Pytest and FastAPI TestClient

## Implementation status

This is an actively developed IAM engineering lab. The Keycloak-to-FastAPI
browser-based OIDC login flow has been manually verified in GitHub Codespaces,
including the authorization callback, application session, administrator
dashboard and paginated audit API.

## Architecture

```mermaid
flowchart TD
    U[User / Browser] -->|1. Login request| APP[FastAPI Application]
    APP -->|2. Authorization request + PKCE| KC[Keycloak Identity Provider]
    KC -->|3. User authentication| U
    U -->|4. Authorization code| APP
    APP -->|5. Code exchange| KC
    KC -->|6. ID token + access token| APP
    APP -->|7. Verify JWT using JWKS| JWKS[Keycloak JWKS Endpoint]
    APP -->|8. Create application session| S[Signed Session Cookie]
    U -->|9. Protected request| APP
    APP -->|10. RBAC decision| RBAC[Role-Based Access Control]
    APP -->|11. Structured audit event| AUDIT[Audit Logger]
    DB[(PostgreSQL)] --- KC


```

## Codespaces networking

The lab separates public browser-facing Keycloak URLs from internal
backend-to-Keycloak URLs:

- `KEYCLOAK_BASE_URL`: public Keycloak URL used as the OIDC issuer and browser
  authorization endpoint.
- `KEYCLOAK_INTERNAL_URL`: internal Keycloak URL used by FastAPI for discovery
  metadata and JWKS retrieval.
- `APP_BASE_URL`: public FastAPI URL used to construct the OIDC callback URI.

For local development, the internal Keycloak URL defaults to
`http://localhost:8080`. In GitHub Codespaces, the public Keycloak hostname
is configured through the local environment file. Keycloak's dynamic
backchannel setting allows backend token and JWKS requests to use the internal
endpoint while browser authorization uses the public HTTPS endpoint.

## Authentication and authorization flow

1. The user initiates login through the FastAPI application.
2. The application redirects the browser to Keycloak using OIDC Authorization Code flow with PKCE S256.
3. Keycloak authenticates the user and returns an authorization code.
4. The application exchanges the code for tokens.
5. The application validates the access token signature using Keycloak JWKS and checks the issuer, audience, authorized party and required claims.
6. The application compares the token subject with the OIDC user information.
7. The application creates a signed session cookie with a 30-minute maximum age.
8. Protected endpoints enforce role-based authorization.
9. Authentication and authorization outcomes are recorded as structured audit events.

## Configured application roles

| Role | Intended access |
|---|---|
| `iam-admin` | Administrator endpoint and employee area |
| `employee` | Employee area |
| `security-analyst` | Reserved for future security-analyst workflows |

## Protected and public endpoints

| Endpoint | Access |
|---|---|
| `/` | Public service information |
| `/health` | Public health check |
| `/auth/login` | Initiates OIDC login |
| `/auth/callback` | Handles OIDC callback |
| `/me` | Authenticated user profile |
| `/employee` | Employee or IAM administrator |
| `/admin` | IAM administrator only |
| `/admin/audit-dashboard` | IAM administrator only; HTML audit dashboard |
| `/admin/audit-events` | IAM administrator only; filtered and paginated audit records |
| `/auth/logout` | Clears local application session |

## Security controls

- OIDC Authorization Code flow with PKCE S256.
- JWT signature verification using Keycloak JWKS.
- Issuer, audience, authorized-party and required-claim validation.
- Role-based authorization for protected endpoints.
- Signed session cookies with a 30-minute maximum age.
- `SameSite=Lax` cookie configuration and HTTPS-only cookies when deployed with an HTTPS application URL.
- Structured audit events for authentication and authorization outcomes.
- PostgreSQL-backed audit persistence in a dedicated `iam_audit` database.
- UTC event timestamps and indexed audit event fields for querying.
- Local environment files and generated lab credentials excluded from Git.

## Verification

- Browser login through Keycloak was manually verified in GitHub Codespaces.
- The OIDC callback completed successfully and created an application session.
- The administrator audit dashboard and paginated audit API returned HTTP 200.
- Automated regression suite: **22 tests passed**.

## Known limitations and future improvements

- This is a local development lab, not a production deployment.
- Browser-based end-to-end SSO verification is still pending.
- Session cookies are signed, not encrypted. Session contents must not include tokens or secrets.
- Role information in an existing session can remain stale until the session expires or is cleared.
- Logout clears the local application session but does not perform Keycloak Single Logout.
- Audit events are persisted to PostgreSQL, with structured application logging as a secondary record.
- Audit persistence currently uses fail-open behavior: authentication and authorization continue if the audit database is unavailable, and a warning is logged. Failed writes are not automatically retried.
- Audit retention, tamper-evident storage, alerting and SIEM integration are not yet implemented.
- MFA, SAML integration and automated user provisioning/deprovisioning are planned enhancements.
