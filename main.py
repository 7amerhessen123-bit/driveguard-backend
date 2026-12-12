from fastapi import FastAPI, Depends, Header
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from fastapi import HTTPException
from database import get_db
from models import User, Company, Trip, RiskEvent
from security import verify_password, create_token
from errors import AppError, register_handlers
from sqlalchemy import func
from models import User, Company, Trip, RiskEvent
import os
from datetime import datetime, timedelta, timezone
from fastapi import BackgroundTasks
from models import PasswordResetToken
from security import new_reset_token, hash_reset_token, hash_password
from emailer import send_reset_email
import jwt
from security import decode_token
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
DASHBOARD_URL = os.getenv("DASHBOARD_URL", "http://localhost:5173")

app = FastAPI(title="Drive Guard API")
register_handlers(app)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[DASHBOARD_URL],
    allow_methods=["*"],
    allow_headers=["*"],
)

class LoginIn(BaseModel):
    email: str = Field(min_length=3)
    password: str = Field(min_length=1)


def user_json(user: User, db: Session):
    company = db.get(Company, user.company_id) if user.company_id else None
    return {
        "id": str(user.id),
        "name": user.name,
        "email": user.email,
        "role": user.role,
        "companyId": str(user.company_id) if user.company_id else None,
        "companyName": company.name if company else None,
        "shift": user.shift,
        "consentGiven": user.consent_given,
        "hasFaceProfile": user.has_face_profile,
    }


@app.get("/")
def hello():
    return {"message": "Drive Guard backend is working"}


@app.post("/auth/login")
def login(body: LoginIn, x_client: str = Header(...), db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == body.email.lower()).first()

    if not user or not verify_password(body.password, user.password_hash):
        raise AppError(401, "INVALID_CREDENTIALS",
                       "Wrong password. Check Caps Lock and try again.", "password")

    if not user.is_active:
        raise AppError(403, "ACCOUNT_DISABLED",
                       "Your account is turned off. Contact your company.")

    if (x_client == "dashboard" and user.role != "ADMIN") or \
       (x_client == "mobile" and user.role != "DRIVER"):
        raise AppError(403, "WRONG_CLIENT", "This account can't be used here.")

    return {"token": create_token(user), "user": user_json(user, db)}
class ForgotIn(BaseModel):
    email: str = Field(min_length=3)


@app.post("/auth/forgot-password")
def forgot_password(body: ForgotIn, background: BackgroundTasks, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == body.email.lower()).first()

    if user and user.is_active:
        raw, hashed = new_reset_token()
        db.add(PasswordResetToken(
            user_id=user.id,
            token_hash=hashed,
            expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
        ))
        db.commit()
        link = f"{DASHBOARD_URL}/password-reset?token={raw}"
        background.add_task(send_reset_email, user.email, link)

    return {"ok": True}

class ResetIn(BaseModel):
    token: str = Field(min_length=1)
    newPassword: str = Field(min_length=8)


@app.post("/auth/reset-password")
def reset_password(body: ResetIn, db: Session = Depends(get_db)):
    record = db.query(PasswordResetToken).filter(
        PasswordResetToken.token_hash == hash_reset_token(body.token)
    ).first()

    if not record or record.used_at or record.expires_at < datetime.now(timezone.utc):
        raise AppError(400, "RESET_LINK_INVALID",
                       "This link has expired. Request a new one.")

    user = db.get(User, record.user_id)
    user.password_hash = hash_password(body.newPassword)
    record.used_at = datetime.now(timezone.utc)
    db.commit()

    return {"ok": True}

bearer = HTTPBearer(auto_error=False)


def current_user(creds: HTTPAuthorizationCredentials = Depends(bearer),
                 db: Session = Depends(get_db)) -> User:
    if not creds:
        raise AppError(401, "UNAUTHORIZED", "Unauthorized")
    try:
        data = decode_token(creds.credentials)
    except jwt.PyJWTError:
        raise AppError(401, "UNAUTHORIZED", "Unauthorized")

    user = db.get(User, data["userId"])
    if not user or not user.is_active:
        raise AppError(401, "UNAUTHORIZED", "Unauthorized")
    return user

@app.get("/me")
def me(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return user_json(user, db)   

class RegisterIn(BaseModel):
    name: str = Field(min_length=1)
    email: str = Field(min_length=3)
    password: str = Field(min_length=8)

def admin_user(user: User = Depends(current_user)) -> User:
    if user.role != "ADMIN":
        raise AppError(403, "FORBIDDEN", "You don't have access to this.")
    return user

@app.get("/drivers")
def list_drivers(search: str = "", view: str = "all",
                 admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    since = datetime.now(timezone.utc) - timedelta(days=30)

    q = db.query(User).filter(User.company_id == admin.company_id, User.role == "DRIVER")
    if search:
        q = q.filter(User.name.ilike(f"%{search}%"))

    result = []
    for d in q.all():
        trips = db.query(Trip).filter(Trip.driver_id == d.id, Trip.start_time >= since)
        avg = db.query(func.avg(Trip.risk_value)).filter(
            Trip.driver_id == d.id, Trip.status == "ENDED", Trip.start_time >= since).scalar()
        alerts = db.query(RiskEvent).join(Trip, RiskEvent.trip_id == Trip.id).filter(
            Trip.driver_id == d.id, Trip.start_time >= since).count()
        last = db.query(func.max(Trip.start_time)).filter(Trip.driver_id == d.id).scalar()

        score = round(avg) if avg is not None else None
        level = None if score is None else "LOW" if score < 40 else "MEDIUM" if score < 70 else "HIGH"

        result.append({
            "id": str(d.id), "name": d.name, "email": d.email, "shift": d.shift,
            "inviteStatus": d.invite_status,
            "lastTripTime": last.isoformat() if last else None,
            "trips30d": trips.count(), "alerts30d": alerts,
            "riskScore": score, "riskLevel": level,
            "onTheRoad": trips.filter(Trip.status == "IN_PROGRESS").count() > 0,
        })

    if view == "high_risk":
        result = [r for r in result if r["riskLevel"] == "HIGH"]
    elif view == "on_road":
        result = [r for r in result if r["onTheRoad"]]

    result.sort(key=lambda r: r["riskScore"] if r["riskScore"] is not None else -1, reverse=True)
    return {"drivers": result, "total": len(result)}
@app.post("/auth/register", status_code=201)
def register(body: RegisterIn, db: Session = Depends(get_db)):
    email = body.email.lower()

    if db.query(User).filter(User.email == email).first():
        raise AppError(409, "EMAIL_TAKEN", "This email already has an account.", "email")

    user = User(
        name=body.name,
        email=email,
        password_hash=hash_password(body.password),
        role="DRIVER",
        company_id=None,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    return {"token": create_token(user), "user": user_json(user, db)}
# ==============================
# TRIPS APIs
# ==============================

from uuid import UUID


def visible_trips_query(db: Session, user: User):
    query = db.query(Trip)

    if user.role == "DRIVER":
        return query.filter(Trip.driver_id == user.id)

    elif user.role == "ADMIN":
        if not user.company_id:
            return query.filter(False)

        return (
            query.join(User, Trip.driver_id == User.id)
            .filter(User.company_id == user.company_id)
        )

    raise AppError(403, "FORBIDDEN", "Access denied.")


def trip_json(trip: Trip):
    return {
        "id": str(trip.id),
        "clientTripId": trip.client_trip_id,
        "driverId": str(trip.driver_id),
        "status": trip.status,
        "startTime": trip.start_time,
        "endTime": trip.end_time,
        "distanceKm": trip.distance_km,
        "riskValue": trip.risk_value,
        "riskLevel": trip.risk_level,
        "drowsyCount": trip.drowsy_count,
        "phoneCount": trip.phone_count,
    }


def event_json(event: RiskEvent):
    return {
        "id": str(event.id),
        "tripId": str(event.trip_id),
        "type": event.type,
        "startTime": event.start_time,
        "durationSec": event.duration_sec,
        "severity": event.severity,
    }


@app.get("/trips")
def get_trips(
    user: User = Depends(current_user),
    db: Session = Depends(get_db)
):
    trips = (
        visible_trips_query(db, user)
        .order_by(Trip.start_time.desc())
        .all()
    )

    return {
        "count": len(trips),
        "trips": [trip_json(trip) for trip in trips]
    }


@app.get("/trips/{trip_id}")
def get_trip(
    trip_id: UUID,
    user: User = Depends(current_user),
    db: Session = Depends(get_db)
):
    trip = visible_trips_query(db, user).filter(
        Trip.id == trip_id
    ).first()

    if not trip:
        raise AppError(404, "TRIP_NOT_FOUND", "Trip not found.")

    return trip_json(trip)


@app.get("/trips/{trip_id}/events")
def get_trip_events(
    trip_id: UUID,
    user: User = Depends(current_user),
    db: Session = Depends(get_db)
):
    trip = visible_trips_query(db, user).filter(
        Trip.id == trip_id
    ).first()

    if not trip:
        raise AppError(404, "TRIP_NOT_FOUND", "Trip not found.")

    events = (
        db.query(RiskEvent)
        .filter(RiskEvent.trip_id == trip.id)
        .order_by(RiskEvent.start_time.asc())
        .all()
    )

    return {
        "tripId": str(trip.id),
        "count": len(events),
        "events": [event_json(event) for event in events]
    }
from zoneinfo import ZoneInfo
CAIRO = ZoneInfo("Africa/Cairo")


def lvl(v):
    return "LOW" if v < 40 else "MEDIUM" if v < 70 else "HIGH"


@app.get("/dashboard/overview")
def overview(admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    now = datetime.now(CAIRO)
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    day = timedelta(days=1)
    cid = admin.company_id

    trips = db.query(Trip).join(User, Trip.driver_id == User.id).filter(User.company_id == cid)
    events = (db.query(RiskEvent).join(Trip, RiskEvent.trip_id == Trip.id)
              .join(User, Trip.driver_id == User.id).filter(User.company_id == cid))

    def n_trips(a, b):
        return trips.filter(Trip.start_time >= a, Trip.start_time < b).count()

    def n_alerts(a, b):
        return events.filter(RiskEvent.start_time >= a, RiskEvent.start_time < b).count()

    def avg_risk(a, b):
        v = (trips.with_entities(func.avg(Trip.risk_value))
             .filter(Trip.status == "ENDED", Trip.start_time >= a, Trip.start_time < b).scalar())
        return None if v is None else round(v)

    total_drivers = db.query(User).filter(User.company_id == cid, User.role == "DRIVER").count()

    trips_today = n_trips(today, today + day)
    alerts_today = n_alerts(today, today + day)
    avg_now = avg_risk(now - 7 * day, now) or 0
    avg_prev = avg_risk(now - 14 * day, now - 7 * day)

    monday = today - timedelta(days=today.weekday())
    trend = []
    for i in range(7, -1, -1):
        start = monday - timedelta(weeks=i)
        trend.append({"weekStart": start.date().isoformat(),
                      "avgRiskScore": avg_risk(start, start + timedelta(weeks=1))})

    since = today - 30 * day
    rows = (db.query(User.id, User.name, func.avg(Trip.risk_value), func.count(Trip.id))
            .join(Trip, Trip.driver_id == User.id)
            .filter(User.company_id == cid, Trip.status == "ENDED", Trip.start_time >= since)
            .group_by(User.id, User.name)
            .order_by(func.avg(Trip.risk_value).desc()).limit(4).all())
    top = []
    for uid, name, avg, n in rows:
        score = round(avg)
        top.append({"id": str(uid), "name": name, "trips": n,
                    "alerts": events.filter(Trip.driver_id == uid, RiskEvent.start_time >= since).count(),
                    "riskScore": score, "riskLevel": lvl(score)})

    recent = []
    for ev, did, dname in (events.with_entities(RiskEvent, User.id, User.name)
                           .order_by(RiskEvent.start_time.desc()).limit(5).all()):
        recent.append({
            "id": str(ev.id),
            "time": ev.start_time.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "driverId": str(did), "driverName": dname,
            "category": "PHONE_USE" if ev.type == "PHONE_USE" else "DROWSINESS",
            "type": ev.type, "severity": ev.severity, "tripId": str(ev.trip_id)})

    return {
        "kpis": {
            "tripsToday": {"value": trips_today,
                           "changeVsSameDayLastWeek": trips_today - n_trips(today - 7 * day, today - 6 * day)},
            "averageRisk": {"value": avg_now, "level": lvl(avg_now),
                            "changeVsLastWeek": avg_now - avg_prev if avg_prev is not None else 0},
            "alertsToday": {"value": alerts_today,
                            "changeVsYesterday": alerts_today - n_alerts(today - day, today)},
            "driversOnTheRoad": {"value": trips.filter(Trip.status == "IN_PROGRESS").count(),
                                 "totalDrivers": total_drivers},
        },
        "riskTrend": trend,
        "highRiskThreshold": 70,
        "topRiskDrivers": top,
        "recentAlerts": recent,
        "setup": {"driversCount": total_drivers, "hasAnyTrip": trips.first() is not None},
    }

@app.get("/alerts")
def list_alerts(days: int = 30, admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    """Alert history for the admin's company. The dashboard filters/paginates client-side."""
    days = max(1, min(days, 90))
    now = datetime.now(timezone.utc)
    since = now - timedelta(days=days)

    rows = (db.query(RiskEvent, Trip, User)
            .join(Trip, RiskEvent.trip_id == Trip.id)
            .join(User, Trip.driver_id == User.id)
            .filter(User.company_id == admin.company_id, RiskEvent.start_time >= since)
            .order_by(RiskEvent.start_time.desc())
            .all())

    drivers = (db.query(User).filter(User.company_id == admin.company_id, User.role == "DRIVER")
               .order_by(User.name).all())

    return {
        "today": now.isoformat(),
        "count": len(rows),
        "alerts": [{
            "id": str(ev.id),
            "at": ev.start_time.isoformat(),
            "driverId": str(u.id),
            "driverName": u.name,
            "type": "PHONE_USE" if ev.type == "PHONE_USE" else "DROWSINESS",
            "rawType": ev.type,
            "severity": ev.severity,
            "tripId": str(trip.id),
            "clientTripId": trip.client_trip_id,
        } for ev, trip, u in rows],
        "drivers": [{"id": str(d.id), "name": d.name} for d in drivers],
    }