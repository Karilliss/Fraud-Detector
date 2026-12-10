import logging
import hashlib
import secrets
import time
from collections import defaultdict, deque
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.api.auth import router as auth_router
from app.api.moderation import router as moderation_router
from app.api.submissions import router as submissions_router
from app.core.config import settings
from app.core.enums import UserRole
from app.core.metrics import HTTP_REQUESTS, HTTP_REQUEST_DURATION
from app.core.security import decode_token, get_current_user
from app.db.models import User
from app.db.session import get_db
from app.workers.celery_app import ping

logging.basicConfig(
    level=settings.log_level.upper(),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger(__name__)

RATE_LIMIT_BUCKETS = defaultdict(deque)
rate_limit_redis = Redis.from_url(
    settings.redis_url,
    decode_responses=True,
    socket_connect_timeout=1,
    socket_timeout=1,
)
RATE_LIMIT_SCRIPT = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]
redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
local count = redis.call('ZCARD', key)
if count >= limit then return 0 end
redis.call('ZADD', key, now, member)
redis.call('EXPIRE', key, math.ceil(window) + 1)
return 1
"""

BASE_DIR = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))

app = FastAPI(title="Fraud Detector", version="0.1.0")
if settings.cors_allowed_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")
app.include_router(auth_router)
app.include_router(submissions_router)
app.include_router(moderation_router)


@app.middleware("http")
async def rate_limit_middleware(request: Request, call_next):
    if request.method == "POST" and request.url.path == "/submissions":
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                request_size = int(content_length)
            except ValueError:
                return JSONResponse(status_code=400, content={"detail": "invalid Content-Length"})
            if request_size > settings.max_submission_body_bytes:
                return JSONResponse(status_code=413, content={"detail": "submission request is too large"})

    exempt_paths = {
        "/",
        "/login",
        "/register",
        "/verify-email",
        "/dashboard",
        "/report",
        "/report/{case_id}",
        "/history",
        "/moderation",
        "/health",
        "/health/ready",
        "/health/worker",
        "/metrics",
        "/docs",
        "/openapi.json",
        "/redoc",
    }
    if (
        request.url.path.startswith("/static")
        or request.url.path in exempt_paths
        or request.url.path.startswith("/report/")
    ):
        return await call_next(request)

    client_ip = request.client.host if request.client else "unknown"
    bucket_keys = [f"ip:{client_ip}"]
    if request.url.path in {"/auth/login", "/auth/browser/login"}:
        bucket_keys.append(f"login-ip:{client_ip}")
    scheme, _, bearer = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not bearer:
        bearer = request.cookies.get("access_token", "")
        scheme = "bearer" if bearer else ""
    if scheme.lower() == "bearer" and bearer:
        try:
            claims = decode_token(bearer)
        except ValueError:
            claims = {}
        if claims.get("token_type") == "access" and claims.get("sub"):
            bucket_keys.append(f"user:{claims['sub']}")

    now = time.monotonic()
    for key in bucket_keys:
        if key.startswith("login-ip:"):
            limit = settings.login_rate_limit_requests
        elif key.startswith("ip:"):
            limit = settings.rate_limit_ip_requests
        else:
            limit = settings.rate_limit_requests
        if settings.rate_limit_backend == "redis":
            redis_key = "fraud:rate-limit:" + hashlib.sha256(key.encode("utf-8")).hexdigest()
            try:
                allowed = await rate_limit_redis.eval(
                    RATE_LIMIT_SCRIPT,
                    1,
                    redis_key,
                    time.time(),
                    settings.rate_limit_window_seconds,
                    limit,
                    secrets.token_urlsafe(12),
                )
                if not allowed:
                    return JSONResponse(status_code=429, content={"detail": "rate limit exceeded"})
            except RedisError:
                logger.warning("Redis rate limiter unavailable; using process-local fallback")
                bucket = RATE_LIMIT_BUCKETS[key]
                while bucket and bucket[0] <= now - settings.rate_limit_window_seconds:
                    bucket.popleft()
                if len(bucket) >= limit:
                    return JSONResponse(status_code=429, content={"detail": "rate limit exceeded"})
                bucket.append(now)
        else:
            bucket = RATE_LIMIT_BUCKETS[key]
            while bucket and bucket[0] <= now - settings.rate_limit_window_seconds:
                bucket.popleft()
            if len(bucket) >= limit:
                return JSONResponse(status_code=429, content={"detail": "rate limit exceeded"})
            bucket.append(now)
    return await call_next(request)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return response


@app.middleware("http")
async def metrics_middleware(request: Request, call_next):
    started_at = time.perf_counter()
    response = await call_next(request)
    method = request.method if request.method in {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"} else "OTHER"
    route = getattr(request.scope.get("route"), "path", "unmatched")
    elapsed = time.perf_counter() - started_at
    HTTP_REQUESTS.labels(method, route, str(response.status_code)).inc()
    HTTP_REQUEST_DURATION.labels(method, route).observe(elapsed)
    return response


@app.get("/metrics", include_in_schema=False)
def metrics_endpoint() -> Response:
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.exception_handler(RequestValidationError)
async def handle_request_validation_error(request: Request, exc: RequestValidationError):
    if request.method == "POST" and request.url.path == "/submissions":
        return JSONResponse(status_code=400, content={"detail": "invalid submission request"})
    return JSONResponse(status_code=422, content={"detail": jsonable_encoder(exc.errors())})


@app.exception_handler(Exception)
async def handle_unexpected_error(request: Request, exc: Exception):
    logger.exception("Unhandled request error on %s", request.url.path)
    return JSONResponse(status_code=500, content={"detail": "internal server error"})


@app.get("/", include_in_schema=False)
def root():
    return RedirectResponse(url="/dashboard")


def get_page_user(request: Request, db: Session = Depends(get_db)) -> User | None:
    try:
        return get_current_user(request, db)
    except HTTPException:
        return None


@app.get("/login", include_in_schema=False)
async def login_page(request: Request, current_user: User | None = Depends(get_page_user)):
    if current_user is not None:
        return RedirectResponse(url="/dashboard", status_code=303)
    return templates.TemplateResponse(request, "auth.html", {"request": request, "mode": "login", "current_user": None})


@app.get("/register", include_in_schema=False)
async def register_page(request: Request, current_user: User | None = Depends(get_page_user)):
    if current_user is not None:
        return RedirectResponse(url="/dashboard", status_code=303)
    return templates.TemplateResponse(request, "auth.html", {"request": request, "mode": "register", "current_user": None})


@app.get("/verify-email", include_in_schema=False)
async def verify_email_page(request: Request, token: str | None = None):
    return templates.TemplateResponse(
        request, "auth.html", {"request": request, "mode": "verify", "token": token or "", "current_user": None}
    )


@app.get("/dashboard", include_in_schema=False)
async def dashboard_page(request: Request, current_user: User | None = Depends(get_page_user)):
    if current_user is None:
        return RedirectResponse(url="/login", status_code=303)
    return templates.TemplateResponse(request, "dashboard.html", {"request": request, "current_user": current_user})


@app.get("/report", include_in_schema=False)
@app.get("/report/{case_id}", include_in_schema=False)
async def report_page(request: Request, case_id: str | None = None, current_user: User | None = Depends(get_page_user)):
    if current_user is None:
        return RedirectResponse(url="/login", status_code=303)
    return templates.TemplateResponse(request, "report.html", {"request": request, "case_id": case_id or "", "current_user": current_user})


@app.get("/history", include_in_schema=False)
async def history_page(request: Request, current_user: User | None = Depends(get_page_user)):
    if current_user is None:
        return RedirectResponse(url="/login", status_code=303)
    return templates.TemplateResponse(request, "history.html", {"request": request, "current_user": current_user})


@app.get("/account", include_in_schema=False)
async def account_page(request: Request, current_user: User | None = Depends(get_page_user)):
    if current_user is None:
        return RedirectResponse(url="/login", status_code=303)
    return templates.TemplateResponse(request, "account.html", {"request": request, "current_user": current_user})


@app.get("/moderation", include_in_schema=False)
async def moderation_page(request: Request, current_user: User | None = Depends(get_page_user)):
    if current_user is None:
        return RedirectResponse(url="/login", status_code=303)
    if current_user.role not in {UserRole.ADMIN, UserRole.MODERATOR}:
        return RedirectResponse(url="/dashboard", status_code=303)
    return templates.TemplateResponse(request, "moderation.html", {"request": request, "current_user": current_user})


@app.get("/admin", include_in_schema=False)
async def admin_page(request: Request, current_user: User | None = Depends(get_page_user)):
    if current_user is None:
        return RedirectResponse(url="/login", status_code=303)
    if current_user.role != UserRole.ADMIN:
        return RedirectResponse(url="/dashboard", status_code=303)
    return templates.TemplateResponse(request, "admin.html", {"request": request, "current_user": current_user})


@app.get("/health")
def health():
    """Liveness: процес API живий."""
    return {"status": "ok"}


@app.get("/health/ready")
def ready(db: Session = Depends(get_db)):
    """Readiness: є з'єднання з PostgreSQL."""
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        raise HTTPException(status_code=503, detail="database unavailable")
    return {"status": "ok", "database": "up"}


@app.get("/health/worker")
def worker():
    """Перевіряє весь ланцюг API -> RabbitMQ -> Celery worker -> Redis."""
    try:
        result = ping.delay().get(timeout=5)
    except Exception:
        raise HTTPException(status_code=503, detail="worker unavailable")
    return {"status": "ok", "worker": result}
