from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship
from app.database.session import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Organization(Base):
    __tablename__ = "organizations"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(150), nullable=False)
    tier = Column(String(30), default="free", nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    users = relationship("User", back_populates="organization")
    websites = relationship("Website", back_populates="organization", cascade="all, delete-orphan")


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    full_name = Column(String(150), nullable=False)
    email = Column(String(255), unique=True, index=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(30), default="owner", nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_login_at = Column(DateTime(timezone=True), nullable=True)

    organization = relationship("Organization", back_populates="users")
    preferences = relationship("UserPreference", back_populates="user", uselist=False, cascade="all, delete-orphan")
    websites = relationship("Website", back_populates="user", cascade="all, delete-orphan")
    alerts = relationship("Alert", back_populates="user", cascade="all, delete-orphan")


class UserPreference(Base):
    __tablename__ = "user_preferences"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False)
    theme = Column(String(20), default="dark", nullable=False)
    email_alerts = Column(Boolean, default=True, nullable=False)
    weekly_digest = Column(Boolean, default=True, nullable=False)
    default_scan_categories = Column(JSON, default=lambda: ["tls", "headers", "dns", "subdomains", "misconfig"])
    default_monitoring_interval_hours = Column(Integer, default=24, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    user = relationship("User", back_populates="preferences")


class PasswordResetToken(Base):
    __tablename__ = "password_reset_tokens"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    token_hash = Column(String(128), unique=True, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    used = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class RecoveryKey(Base):
    __tablename__ = "recovery_keys"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    key_hash = Column(String(128), nullable=False, index=True)
    used = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class Website(Base):
    __tablename__ = "websites"
    __table_args__ = (UniqueConstraint("user_id", "domain", name="uq_user_domain"),)

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=True)
    domain = Column(String(255), nullable=False, index=True)
    display_name = Column(String(255), nullable=True)
    url = Column(String(512), nullable=False)
    is_verified = Column(Boolean, default=False, nullable=False)
    verification_method = Column(String(20), nullable=True)  # dns_txt | html_file
    verification_token = Column(String(128), nullable=False)
    verified_at = Column(DateTime(timezone=True), nullable=True)
    last_score = Column(Integer, nullable=True)
    last_status = Column(String(50), nullable=True)
    last_scanned_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    user = relationship("User", back_populates="websites")
    organization = relationship("Organization", back_populates="websites")
    verifications = relationship("DomainVerification", back_populates="website", cascade="all, delete-orphan")
    assets = relationship("Asset", back_populates="website", cascade="all, delete-orphan")
    scans = relationship("Scan", back_populates="website", cascade="all, delete-orphan")
    monitoring_schedule = relationship("MonitoringSchedule", back_populates="website", uselist=False, cascade="all, delete-orphan")


class DomainVerification(Base):
    __tablename__ = "domain_verifications"

    id = Column(Integer, primary_key=True, index=True)
    website_id = Column(Integer, ForeignKey("websites.id", ondelete="CASCADE"), nullable=False)
    method = Column(String(20), nullable=False)  # dns_txt | html_file
    token = Column(String(128), nullable=False)
    status = Column(String(30), default="pending", nullable=False)  # pending | verified | failed
    checked_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    details = Column(Text, nullable=True)

    website = relationship("Website", back_populates="verifications")


class Asset(Base):
    __tablename__ = "assets"

    id = Column(Integer, primary_key=True, index=True)
    website_id = Column(Integer, ForeignKey("websites.id", ondelete="CASCADE"), nullable=False, index=True)
    asset_type = Column(String(30), nullable=False)  # domain | subdomain | ip | endpoint
    value = Column(String(255), nullable=False, index=True)
    resolved_ip = Column(String(64), nullable=True)
    source = Column(String(50), default="discovery", nullable=False)
    first_seen_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    website = relationship("Website", back_populates="assets")


class Scan(Base):
    __tablename__ = "scans"

    id = Column(Integer, primary_key=True, index=True)
    website_id = Column(Integer, ForeignKey("websites.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    status = Column(String(30), default="pending", nullable=False)  # pending | running | completed | failed
    categories = Column(JSON, default=list)
    security_score = Column(Integer, nullable=True)
    overall_status = Column(String(40), nullable=True)  # Secure | Needs Attention | At Risk
    summary = Column(JSON, default=dict)
    error_message = Column(Text, nullable=True)
    started_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    completed_at = Column(DateTime(timezone=True), nullable=True)

    website = relationship("Website", back_populates="scans")
    observations = relationship("ScanObservation", back_populates="scan", cascade="all, delete-orphan")
    findings = relationship("SecurityFinding", back_populates="scan", cascade="all, delete-orphan")


class ScanObservation(Base):
    __tablename__ = "scan_observations"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    category = Column(String(50), nullable=False)
    key = Column(String(120), nullable=False)
    value = Column(JSON, nullable=True)
    observed_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    scan = relationship("Scan", back_populates="observations")


class SecurityFinding(Base):
    __tablename__ = "security_findings"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    website_id = Column(Integer, ForeignKey("websites.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_key = Column(String(120), nullable=False)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(String(20), nullable=False)  # critical | high | medium | low | info
    confidence = Column(Float, default=0.9, nullable=False)
    evidence = Column(Text, nullable=False)
    affected_asset = Column(String(255), nullable=False)
    why_it_matters = Column(Text, nullable=False)
    remediation = Column(Text, nullable=False)
    example_config = Column(Text, nullable=True)
    verification_steps = Column(Text, nullable=True)
    status = Column(String(30), default="open", nullable=False)  # open | resolved | accepted
    detected_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    scan = relationship("Scan", back_populates="findings")


class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"
    __table_args__ = (UniqueConstraint("indicator_type", "indicator_value", "source", name="uq_ioc_source"),)

    id = Column(Integer, primary_key=True, index=True)
    indicator_type = Column(String(30), nullable=False, index=True)  # ip | domain | url | cve
    indicator_value = Column(String(512), nullable=False, index=True)
    source = Column(String(80), nullable=False)  # urlhaus | threatfox | feodo | cisa_kev | nvd
    threat_type = Column(String(120), nullable=True)
    malware_family = Column(String(120), nullable=True)
    confidence = Column(Float, default=0.8, nullable=False)
    severity = Column(String(20), default="high", nullable=False)
    reference_url = Column(String(512), nullable=True)
    raw_metadata = Column(JSON, default=dict)
    first_seen_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class ExposureRecord(Base):
    __tablename__ = "exposure_records"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    website_id = Column(Integer, ForeignKey("websites.id", ondelete="SET NULL"), nullable=True)
    query_type = Column(String(30), nullable=False)  # email | domain
    query_value = Column(String(255), nullable=False, index=True)
    breach_name = Column(String(255), nullable=False)
    breach_date = Column(String(50), nullable=True)
    data_classes = Column(JSON, default=list)
    source = Column(String(80), nullable=False)
    verification_status = Column(String(40), default="unverified_association", nullable=False)
    is_synthetic = Column(Boolean, default=False, nullable=False)
    details = Column(Text, nullable=True)
    checked_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class Correlation(Base):
    __tablename__ = "correlations"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    website_id = Column(Integer, ForeignKey("websites.id", ondelete="CASCADE"), nullable=False, index=True)
    correlation_key = Column(String(200), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    summary = Column(Text, nullable=False)
    severity = Column(String(20), nullable=False)
    confidence = Column(Float, nullable=False)
    risk_score = Column(Integer, nullable=False)
    evidence_items = Column(JSON, default=list)
    sources = Column(JSON, default=list)
    status = Column(String(30), default="open", nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class Investigation(Base):
    __tablename__ = "investigations"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    website_id = Column(Integer, ForeignKey("websites.id", ondelete="CASCADE"), nullable=True)
    correlation_id = Column(Integer, ForeignKey("correlations.id", ondelete="SET NULL"), nullable=True)
    title = Column(String(255), nullable=False)
    status = Column(String(30), default="open", nullable=False)
    priority = Column(String(20), default="medium", nullable=False)
    notes = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    website_id = Column(Integer, ForeignKey("websites.id", ondelete="CASCADE"), nullable=True)
    category = Column(String(50), nullable=False)  # scan | threat_intel | exposure | log_activity | monitoring
    severity = Column(String(20), nullable=False)
    title = Column(String(255), nullable=False)
    message = Column(Text, nullable=False)
    evidence = Column(JSON, default=dict)
    is_read = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    user = relationship("User", back_populates="alerts")


class MonitoringSchedule(Base):
    __tablename__ = "monitoring_schedules"

    id = Column(Integer, primary_key=True, index=True)
    website_id = Column(Integer, ForeignKey("websites.id", ondelete="CASCADE"), unique=True, nullable=False)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    enabled = Column(Boolean, default=True, nullable=False)
    interval_hours = Column(Integer, default=24, nullable=False)
    last_run_at = Column(DateTime(timezone=True), nullable=True)
    next_run_at = Column(DateTime(timezone=True), nullable=True)
    last_change_summary = Column(JSON, default=dict)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    website = relationship("Website", back_populates="monitoring_schedule")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    action = Column(String(100), nullable=False)
    resource_type = Column(String(50), nullable=True)
    resource_id = Column(String(50), nullable=True)
    details = Column(JSON, default=dict)
    ip_address = Column(String(64), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
