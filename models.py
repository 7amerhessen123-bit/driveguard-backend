import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Column, String, Boolean, DateTime, ForeignKey, Integer, Float
)
from sqlalchemy.dialects.postgresql import UUID

from database import Base


def now():
    return datetime.now(timezone.utc)


class Company(Base):
    __tablename__ = "companies"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = Column(String, nullable=False)
    created_at = Column(DateTime(timezone=True), default=now)


class User(Base):
    __tablename__ = "users"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id"), nullable=True)
    name = Column(String, nullable=False)
    email = Column(String, unique=True, nullable=False, index=True)
    password_hash = Column(String, nullable=False)
    role = Column(String, nullable=False)
    is_active = Column(Boolean, default=True)
    shift = Column(String, nullable=True)
    consent_given = Column(Boolean, default=False)
    consent_date = Column(DateTime(timezone=True), nullable=True)
    has_face_profile = Column(Boolean, default=False)
    invite_status = Column(String, default="ACTIVE")
    phone = Column(String, nullable=True)
    vehicle = Column(String, nullable=True)
    plate = Column(String, nullable=True)
    invite_code = Column(String, unique=True, nullable=True, index=True)
    created_at = Column(DateTime(timezone=True), default=now)


class PasswordResetToken(Base):
    __tablename__ = "password_reset_tokens"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"))
    token_hash = Column(String, nullable=False, index=True)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    used_at = Column(DateTime(timezone=True), nullable=True)


class Trip(Base):
    __tablename__ = "trips"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    client_trip_id = Column(String, unique=True, nullable=False)
    driver_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    status = Column(String, nullable=False)
    start_time = Column(DateTime(timezone=True), nullable=False)
    end_time = Column(DateTime(timezone=True), nullable=True)
    distance_km = Column(Float, nullable=True)
    risk_value = Column(Integer, nullable=True)
    risk_level = Column(String, nullable=True)
    drowsy_count = Column(Integer, default=0)
    phone_count = Column(Integer, default=0)


class RiskEvent(Base):
    __tablename__ = "risk_events"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    trip_id = Column(UUID(as_uuid=True), ForeignKey("trips.id"), nullable=False)
    type = Column(String, nullable=False)
    start_time = Column(DateTime(timezone=True), nullable=False)
    duration_sec = Column(Float, nullable=True)
    severity = Column(String, nullable=True)

class CompanySettings(Base):
    """One row per company: detection thresholds + notification channels."""
    __tablename__ = "company_settings"

    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), primary_key=True)
    drowsiness = Column(Boolean, nullable=False, default=True)
    phone = Column(Boolean, nullable=False, default=True)
    eyes_closed = Column(Float, nullable=False, default=2.0)
    phone_moving = Column(Integer, nullable=False, default=3)
    popup = Column(Boolean, nullable=False, default=True)
    daily = Column(Boolean, nullable=False, default=True)
    weekly = Column(Boolean, nullable=False, default=True)
    updated_at = Column(DateTime(timezone=True), default=now, onupdate=now)


class CompanySettings(Base):
    """One row per company: detection thresholds + notification channels."""
    __tablename__ = "company_settings"

    company_id = Column(UUID(as_uuid=True), ForeignKey("companies.id", ondelete="CASCADE"), primary_key=True)
    drowsiness = Column(Boolean, nullable=False, default=True)
    phone = Column(Boolean, nullable=False, default=True)
    eyes_closed = Column(Float, nullable=False, default=2.0)
    phone_moving = Column(Integer, nullable=False, default=3)
    popup = Column(Boolean, nullable=False, default=True)
    daily = Column(Boolean, nullable=False, default=True)
    weekly = Column(Boolean, nullable=False, default=True)
    updated_at = Column(DateTime(timezone=True), default=now, onupdate=now)
