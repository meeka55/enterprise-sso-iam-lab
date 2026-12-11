
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import RedirectResponse, JSONResponse, HTMLResponse
from starlette.middleware.sessions import SessionMiddleware

from app.config import settings
from app.oidc import oauth
from app.security import verify_access_token
from app.audit import record_audit_event
from app.audit_reader import get_audit_events


if not settings.SESSION_SECRET:
    raise RuntimeError("SESSION_SECRET must be configured.")


app = FastAPI(
    title="Enterprise IAM Lab",
    description="Keycloak OIDC and RBAC demonstration",
    version="0.1.0",
)


app.add_middleware(
    SessionMiddleware,
    secret_key=settings.SESSION_SECRET,
    max_age=1800,
    same_site="lax",
    https_only=settings.APP_BASE_URL.startswith("https://"),
)


def current_user(request: Request):
    user = request.session.get("user")

    if not user:
        record_audit_event(
            event="authorization",
            outcome="denied",
            action="authentication_required",
        )
        raise HTTPException(
            status_code=401,
            detail="Authentication required",
        )

    return user


def require_role(user: dict, role: str):
    roles = user.get("roles", [])

    if role not in roles:
        record_audit_event(
            event="authorization",
            outcome="denied",
            action="role_check",
            role=role,
        )
        raise HTTPException(
            status_code=403,
            detail="Insufficient permissions",
        )

    record_audit_event(
        event="authorization",
        outcome="success",
        action="role_check",
        role=role,
    )


@app.get("/")
async def home():
    return {
        "service": "Enterprise IAM Lab",
        "status": "running",
        "authentication": "Keycloak OIDC",
    }


@app.get("/health")
async def health():
    return {"status": "healthy"}


@app.get("/auth/login")
async def login(request: Request):
    redirect_uri = settings.redirect_uri

    return await oauth.keycloak.authorize_redirect(
        request,
        redirect_uri,
    )


@app.get("/auth/callback")
async def auth_callback(request: Request):
    try:
        token = await oauth.keycloak.authorize_access_token(request)
        userinfo = token.get("userinfo")

        if not userinfo:
            raise HTTPException(
                status_code=401,
                detail="OIDC identity information missing",
            )

        claims = verify_access_token(token["access_token"])

        if claims.get("sub") != userinfo.get("sub"):
            raise HTTPException(
                status_code=401,
                detail="Identity subject mismatch",
            )

        roles = claims.get("realm_access", {}).get("roles", [])

        request.session.clear()
        request.session["user"] = {
            "sub": userinfo.get("sub"),
            "username": userinfo.get("preferred_username"),
            "email": userinfo.get("email"),
            "name": userinfo.get("name"),
            "roles": roles,
        }

        record_audit_event(
            event="authentication",
            outcome="success",
            action="oidc_login",
        )

        return RedirectResponse(
            url="/",
            status_code=303,
        )

    except HTTPException:
        record_audit_event(
            event="authentication",
            outcome="failure",
            action="oidc_callback",
        )
        raise

    except Exception:
        record_audit_event(
            event="authentication",
            outcome="failure",
            action="oidc_callback",
        )

        return JSONResponse(
            status_code=401,
            content={"detail": "Authentication failed"},
        )


@app.get("/me")
async def me(request: Request):
    return current_user(request)


@app.get("/employee")
async def employee_area(request: Request):
    user = current_user(request)

    allowed_roles = ["employee", "iam-admin"]

    if not any(
        role in user.get("roles", [])
        for role in allowed_roles
    ):
        record_audit_event(
            event="authorization",
            outcome="denied",
            action="employee_area",
        )

        raise HTTPException(
            status_code=403,
            detail="Insufficient permissions",
        )

    record_audit_event(
        event="authorization",
        outcome="success",
        action="employee_area",
    )

    return {
        "message": "Employee access granted",
        "user": user["username"],
    }


@app.get("/admin")
async def admin_area(request: Request):
    user = current_user(request)
    require_role(user, "iam-admin")

    return {
        "message": "IAM administrator access granted"
    }


@app.get(
    "/admin/audit-dashboard",
    response_class=HTMLResponse,
)
async def admin_audit_dashboard(request: Request):
    user = current_user(request)
    require_role(user, "iam-admin")

    dashboard_path = (
        Path(__file__).parent
        / "templates"
        / "audit_dashboard.html"
    )

    return HTMLResponse(
        content=dashboard_path.read_text(encoding="utf-8")
    )


@app.get("/admin/audit-events")
async def admin_audit_events(
    request: Request,
    event_type: str | None = None,
    outcome: str | None = None,
    start_date: datetime | None = None,
    end_date: datetime | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    snapshot_id: int | None = Query(default=None, ge=0),
):
    user = current_user(request)
    require_role(user, "iam-admin")

    if start_date and end_date and start_date > end_date:
        raise HTTPException(
            status_code=400,
            detail="start_date must be before or equal to end_date",
        )

    try:
        return get_audit_events(
            event_type=event_type,
            outcome=outcome,
            start_date=start_date,
            end_date=end_date,
            page=page,
            page_size=page_size,
            snapshot_id=snapshot_id,
        )

    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Audit records are temporarily unavailable",
        )


@app.get("/auth/logout")
async def logout(request: Request):
    request.session.clear()

    record_audit_event(
        event="authentication",
        outcome="success",
        action="logout",
    )

    return RedirectResponse(
        url="/",
        status_code=303,
    )
