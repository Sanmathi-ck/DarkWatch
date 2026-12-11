import logging
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, BeforeValidator, EmailStr, Field, field_validator
from typing_extensions import Annotated

CleanEmail = Annotated[EmailStr, BeforeValidator(lambda v: v.strip() if isinstance(v, str) else v)]
from sqlalchemy.orm import Session

from app.auth.security import (
    check_rate_limit,
    create_access_token,
    generate_secure_token,
    get_current_user,
    hash_password,
    hash_token,
    record_audit_log,
    verify_password,
)
from app.config import get_settings
from app.database.session import get_db
from app.models.models import Organization, PasswordResetToken, RecoveryKey, User, UserPreference

logger = logging.getLogger("darkwatch.auth")
router = APIRouter(prefix="/api/auth", tags=["Authentication"])
settings = get_settings()


class RegisterRequest(BaseModel):
    full_name: str = Field(min_length=2, max_length=150)
    email: CleanEmail
    password: str = Field(min_length=8, max_length=128)
    confirm_password: str = Field(min_length=8, max_length=128)
    accepted_terms: bool

    @field_validator("password")
    @classmethod
    def validate_password_strength(cls, v: str) -> str:
        if not any(c.isupper() for c in v):
            raise ValueError("Password must include at least one uppercase letter.")
        if not any(c.islower() for c in v):
            raise ValueError("Password must include at least one lowercase letter.")
        if not any(c.isdigit() for c in v):
            raise ValueError("Password must include at least one digit.")
        return v


class LoginRequest(BaseModel):
    email: EmailStr
    password: str
    remember_me: bool = False


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    token: str
    new_password: str = Field(min_length=8, max_length=128)


class ResetWithRecoveryKeyRequest(BaseModel):
    email: EmailStr
    recovery_key: str = Field(min_length=6, max_length=64)
    new_password: str = Field(min_length=8, max_length=128)


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str = Field(min_length=8, max_length=128)


class UpdateProfileRequest(BaseModel):
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=150)


def _serialize_user(user: User) -> dict:
    prefs = user.preferences
    return {
        "id": user.id,
        "full_name": user.full_name,
        "email": user.email,
        "role": user.role,
        "organization": {
            "id": user.organization.id,
            "name": user.organization.name,
            "tier": user.organization.tier,
        } if user.organization else None,
        "preferences": {
            "theme": prefs.theme if prefs else "dark",
            "email_alerts": prefs.email_alerts if prefs else True,
            "weekly_digest": prefs.weekly_digest if prefs else True,
            "default_monitoring_interval_hours": prefs.default_monitoring_interval_hours if prefs else 24,
        },
        "created_at": user.created_at.isoformat() if user.created_at else None,
    }


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, request: Request, db: Session = Depends(get_db)):
    check_rate_limit(f"register:{request.client.host if request.client else 'unknown'}", limit=20)
    if not payload.accepted_terms:
        raise HTTPException(status_code=400, detail="You must agree to the Terms of Service and Privacy Policy.")
    if payload.password != payload.confirm_password:
        raise HTTPException(status_code=400, detail="Passwords do not match.")

    existing = db.query(User).filter(User.email == payload.email.lower()).first()
    if existing:
        raise HTTPException(status_code=409, detail="An account with this email already exists.")

    org = Organization(name=f"{payload.full_name.strip()}'s Workspace", tier="free")
    db.add(org)
    db.flush()

    user = User(
        full_name=payload.full_name.strip(),
        email=payload.email.lower(),
        password_hash=hash_password(payload.password),
        organization_id=org.id,
        last_login_at=datetime.now(timezone.utc),
    )
    db.add(user)
    db.flush()

    prefs = UserPreference(user_id=user.id, theme="dark")
    db.add(prefs)

    # Generate 10 one-time recovery keys
    raw_keys: list[str] = []
    for _ in range(10):
        part1 = secrets.token_hex(2).upper()
        part2 = secrets.token_hex(2).upper()
        code = f"DW-{part1}-{part2}"
        raw_keys.append(code)
        db.add(RecoveryKey(user_id=user.id, key_hash=hash_token(code)))

    db.commit()
    db.refresh(user)

    record_audit_log(db, "user.register", user_id=user.id, resource_type="user", resource_id=user.id, request=request)
    token = create_access_token(user.id, user.email, remember_me=False)
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": _serialize_user(user),
        "recovery_keys": raw_keys,
    }


@router.post("/login")
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    check_rate_limit(f"login:{request.client.host if request.client else 'unknown'}", limit=30)
    user = db.query(User).filter(User.email == payload.email.lower()).first()
    if not user or not verify_password(payload.password, user.password_hash):
        record_audit_log(db, "user.login_failed", details={"email": payload.email.lower()}, request=request)
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    user.last_login_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(user)

    record_audit_log(db, "user.login", user_id=user.id, resource_type="user", resource_id=user.id, request=request)
    token = create_access_token(user.id, user.email, remember_me=payload.remember_me)
    return {"access_token": token, "token_type": "bearer", "user": _serialize_user(user)}


@router.post("/logout")
def logout(request: Request, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    record_audit_log(db, "user.logout", user_id=current_user.id, resource_type="user", resource_id=current_user.id, request=request)
    return {"message": "Logged out successfully."}


@router.get("/me")
def me(current_user: User = Depends(get_current_user)):
    return {"user": _serialize_user(current_user)}


@router.patch("/profile")
def update_profile(
    payload: UpdateProfileRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if payload.full_name is not None:
        current_user.full_name = payload.full_name.strip()
    db.commit()
    db.refresh(current_user)
    return {"user": _serialize_user(current_user)}


@router.post("/change-password")
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not verify_password(payload.current_password, current_user.password_hash):
        raise HTTPException(status_code=400, detail="Current password is incorrect.")
    if len(payload.new_password) < 8:
        raise HTTPException(status_code=400, detail="New password must be at least 8 characters.")
    current_user.password_hash = hash_password(payload.new_password)
    db.commit()
    record_audit_log(db, "user.password_changed", user_id=current_user.id, request=request)
    return {"message": "Password updated successfully."}


@router.post("/forgot-password")
def forgot_password(payload: ForgotPasswordRequest, request: Request, db: Session = Depends(get_db)):
    check_rate_limit(f"forgot:{request.client.host if request.client else 'unknown'}", limit=10)
    user = db.query(User).filter(User.email == payload.email.lower()).first()
    dev_reset_token = None
    if user:
        raw_token = generate_secure_token("dw_rst_")
        reset_entry = PasswordResetToken(
            user_id=user.id,
            token_hash=hash_token(raw_token),
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=30),
        )
        db.add(reset_entry)
        db.commit()
        if settings.DEV_EMAIL_MODE:
            logger.info("[DEV EMAIL] Password reset token for %s: %s", user.email, raw_token)
            dev_reset_token = raw_token

    response = {
        "message": "If an account with that email exists, password reset instructions have been issued.",
        "dev_mode": settings.DEV_EMAIL_MODE,
    }
    if settings.DEV_EMAIL_MODE and dev_reset_token:
        response["dev_reset_token"] = dev_reset_token
    return response


@router.post("/reset-password")
def reset_password(payload: ResetPasswordRequest, request: Request, db: Session = Depends(get_db)):
    token_hash = hash_token(payload.token)
    entry = (
        db.query(PasswordResetToken)
        .filter(PasswordResetToken.token_hash == token_hash, PasswordResetToken.used.is_(False))
        .first()
    )
    if not entry:
        raise HTTPException(status_code=400, detail="Invalid or already used reset token.")
    expires_at = entry.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at < datetime.now(timezone.utc):
        raise HTTPException(status_code=400, detail="Reset token has expired.")

    user = db.query(User).filter(User.id == entry.user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")

    user.password_hash = hash_password(payload.new_password)
    entry.used = True
    db.commit()
    record_audit_log(db, "user.password_reset", user_id=user.id, request=request)
    return {"message": "Password has been reset successfully. You can now log in."}


@router.post("/reset-with-recovery-key")
def reset_with_recovery_key(payload: ResetWithRecoveryKeyRequest, request: Request, db: Session = Depends(get_db)):
    check_rate_limit(f"recovery:{request.client.host if request.client else 'unknown'}", limit=15)
    user = db.query(User).filter(User.email == payload.email.lower()).first()
    if not user:
        raise HTTPException(status_code=400, detail="Invalid email or recovery key.")

    normalized_key = payload.recovery_key.strip().upper()
    key_hash = hash_token(normalized_key)
    rec = (
        db.query(RecoveryKey)
        .filter(RecoveryKey.user_id == user.id, RecoveryKey.key_hash == key_hash, RecoveryKey.used.is_(False))
        .first()
    )
    if not rec:
        raise HTTPException(status_code=400, detail="Invalid or already used recovery key.")

    user.password_hash = hash_password(payload.new_password)
    rec.used = True
    db.commit()
    record_audit_log(db, "user.password_reset_recovery_key", user_id=user.id, request=request)
    return {"message": "Password reset successfully using recovery key. You can now log in."}
