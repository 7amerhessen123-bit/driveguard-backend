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

# ==============================
# ADD DRIVER + INVITE
# ==============================
import secrets
from sqlalchemy import text
from database import engine

INVITE_BASE_URL = os.getenv("INVITE_BASE_URL", "https://driveguard.app/join")
SHIFTS = ("MORNING", "EVENING", "NIGHT")
CODE_CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


@app.on_event("startup")
def add_invite_columns():
    # The project has no migration tool, so new columns are added here (safe to run every start).
    with engine.begin() as conn:
        for col in ("phone", "vehicle", "plate", "invite_code"):
            conn.execute(text(f"ALTER TABLE users ADD COLUMN IF NOT EXISTS {col} VARCHAR"))
        conn.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS ix_users_invite_code ON users (invite_code)"))


def new_invite_code(db: Session) -> str:
    while True:
        raw = "".join(secrets.choice(CODE_CHARS) for _ in range(6))
        code = f"{raw[:4]}-{raw[4:]}"
        if not db.query(User).filter(User.invite_code == code).first():
            return code


class DriverIn(BaseModel):
    name: str = Field(min_length=1)
    phone: str = Field(min_length=5)
    vehicle: str = ""
    plate: str = ""
    shift: str = "MORNING"


@app.post("/drivers", status_code=201)
def add_driver(body: DriverIn, admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    if body.shift not in SHIFTS:
        raise AppError(422, "ERROR_VALIDATION", "Choose a valid shift.", "shift")

    phone = body.phone.strip()
    taken = db.query(User).filter(User.company_id == admin.company_id, User.phone == phone).first()
    if taken:
        raise AppError(409, "PHONE_TAKEN", "A driver with this mobile number already exists.", "phone")

    code = new_invite_code(db)
    driver = User(
        company_id=admin.company_id,
        name=body.name.strip(),
        # Placeholder login: nobody can sign in with it until the driver accepts the invite.
        email=f"pending-{code.lower()}@invite.driveguard.local",
        password_hash=hash_password(secrets.token_urlsafe(24)),
        role="DRIVER",
        shift=body.shift,
        phone=phone,
        vehicle=body.vehicle.strip() or None,
        plate=body.plate.strip() or None,
        invite_status="INVITE_PENDING",
        invite_code=code,
        consent_given=False,
    )

    db.add(driver)
    db.commit()
    db.refresh(driver)

    return {
        "driver": {
            "id": str(driver.id), "name": driver.name, "shift": driver.shift,
            "phone": driver.phone, "vehicle": driver.vehicle, "plate": driver.plate,
            "inviteStatus": driver.invite_status,
        },
        "inviteCode": code,
        "inviteLink": f"{INVITE_BASE_URL}/{code}",
    }


class AcceptInviteIn(BaseModel):
    code: str = Field(min_length=1)
    email: str = Field(min_length=3)
    password: str = Field(min_length=8)


@app.post("/auth/accept-invite")
def accept_invite(body: AcceptInviteIn, db: Session = Depends(get_db)):
    """Called by the driver's phone app with the code from the invite link."""
    user = db.query(User).filter(
        User.invite_code == body.code.strip().upper(),
        User.invite_status == "INVITE_PENDING",
    ).first()
    if not user:
        raise AppError(404, "INVITE_INVALID", "This invite link is not valid anymore.", "code")

    email = body.email.lower()
    if db.query(User).filter(User.email == email, User.id != user.id).first():
        raise AppError(409, "EMAIL_TAKEN", "This email already has an account.", "email")

    user.email = email
    user.password_hash = hash_password(body.password)
    user.invite_status = "ACTIVE"
    user.invite_code = None
    db.commit()
    db.refresh(user)
    return {"token": create_token(user), "user": user_json(user, db)}


# ==============================
# REPORTS
# ==============================
from typing import Optional


def report_windows(period: str, date_str: Optional[str]):
    """Returns (start, end, prev_start, prev_end) in Cairo time. end is exclusive."""
    now = datetime.now(CAIRO)
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)

    if period == "MONTH":
        start = today.replace(day=1)
        end = (start + timedelta(days=32)).replace(day=1)
        prev_start = (start - timedelta(days=1)).replace(day=1)
    elif period == "CUSTOM":
        try:
            picked = datetime.strptime(date_str or "", "%Y-%m-%d")
        except ValueError:
            raise AppError(400, "INVALID_DATE", "Choose a valid date.", "date")
        start = picked.replace(tzinfo=CAIRO)
        end = start + timedelta(days=1)
        prev_start = start - timedelta(days=1)
    else:  # WEEK: Monday to Sunday
        start = today - timedelta(days=today.weekday())
        end = start + timedelta(days=7)
        prev_start = start - timedelta(days=7)

    # If the period is still running, compare only the same elapsed time.
    elapsed = max(min(now, end) - start, timedelta(0))
    return start, end, prev_start, prev_start + elapsed


def pct_change(now_value, prev_value):
    if not prev_value:
        return None
    return round((now_value - prev_value) / prev_value * 100)


@app.get("/reports")
def get_report(period: str = "WEEK", date: Optional[str] = None,
               admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    period = period.upper()
    if period not in ("WEEK", "MONTH", "CUSTOM"):
        period = "WEEK"
    start, end, prev_start, prev_end = report_windows(period, date)
    cid = admin.company_id

    def load(a, b):
        trips = (db.query(Trip).join(User, Trip.driver_id == User.id)
                 .filter(User.company_id == cid, Trip.start_time >= a, Trip.start_time < b).all())
        events = (db.query(RiskEvent, Trip.driver_id)
                  .join(Trip, RiskEvent.trip_id == Trip.id)
                  .join(User, Trip.driver_id == User.id)
                  .filter(User.company_id == cid, RiskEvent.start_time >= a, RiskEvent.start_time < b).all())
        return trips, events

    def avg_risk(trips):
        vals = [t.risk_value for t in trips if t.status == "ENDED" and t.risk_value is not None]
        return round(sum(vals) / len(vals)) if vals else None

    def totals(trips, events):
        distance = round(sum(t.distance_km or 0 for t in trips), 1)
        return {"trips": len(trips), "distance": distance,
                "per100": round(len(events) / distance * 100, 2) if distance else 0,
                "risk": avg_risk(trips)}

    trips, events = load(start, end)
    prev_trips, prev_events = load(prev_start, prev_end)
    cur, prev = totals(trips, events), totals(prev_trips, prev_events)

    is_drowsy = lambda ev: ev.type != "PHONE_USE"

    by_day = {}
    d = start
    while d < end:
        by_day[d.date()] = {"date": d.date().isoformat(), "drowsiness": 0, "phone": 0}
        d += timedelta(days=1)
    for ev, _ in events:
        row = by_day.get(ev.start_time.astimezone(CAIRO).date())
        if row:
            row["drowsiness" if is_drowsy(ev) else "phone"] += 1

    drowsy_total = sum(1 for ev, _ in events if is_drowsy(ev))

    buckets = {}
    for ev, _ in events:
        if is_drowsy(ev):
            h = ev.start_time.astimezone(CAIRO).hour // 2 * 2
            buckets[h] = buckets.get(h, 0) + 1
    peak = None
    if buckets:
        h = max(buckets, key=buckets.get)
        peak = {"from": f"{h:02d}:00", "to": f"{h + 2:02d}:00",
                "sharePct": round(buckets[h] / drowsy_total * 100)}

    names = {u.id: u.name for u in db.query(User).filter(User.company_id == cid, User.role == "DRIVER").all()}

    def driver_scores(ts):
        acc = {}
        for t in ts:
            if t.status == "ENDED" and t.risk_value is not None:
                acc.setdefault(t.driver_id, []).append(t.risk_value)
        return {k: round(sum(v) / len(v)) for k, v in acc.items()}

    now_scores, prev_scores = driver_scores(trips), driver_scores(prev_trips)
    counts = {}
    for ev, did in events:
        c = counts.setdefault(did, {"drowsiness": 0, "phone": 0})
        c["drowsiness" if is_drowsy(ev) else "phone"] += 1

    coaching = []
    for did, score in now_scores.items():
        before = prev_scores.get(did)
        delta = score - before if before is not None else None
        if (delta is not None and delta > 0) or (delta is None and score >= 70):
            c = counts.get(did, {"drowsiness": 0, "phone": 0})
            coaching.append({
                "id": str(did), "name": names.get(did, "Driver"), "score": score, "level": lvl(score),
                "delta": delta,
                "note": f"{c['drowsiness']} drowsiness and {c['phone']} phone alerts",
                "_rank": delta if delta is not None else score,
            })
    coaching.sort(key=lambda r: r["_rank"], reverse=True)
    for r in coaching:
        r.pop("_rank")

    return {
        "period": period,
        "from": start.date().isoformat(),
        "to": (end - timedelta(days=1)).date().isoformat(),
        "kpis": {
            "trips": {"value": cur["trips"], "changePct": pct_change(cur["trips"], prev["trips"])},
            "distanceKm": {"value": cur["distance"], "changePct": pct_change(cur["distance"], prev["distance"])},
            "alertsPer100Km": {"value": cur["per100"], "changePct": pct_change(cur["per100"], prev["per100"])},
            "fleetRisk": {"value": cur["risk"],
                          "level": lvl(cur["risk"]) if cur["risk"] is not None else None,
                          "change": cur["risk"] - prev["risk"]
                          if cur["risk"] is not None and prev["risk"] is not None else None},
        },
        "alertsByDay": list(by_day.values()),
        "alertsByType": {"drowsiness": drowsy_total, "phone": len(events) - drowsy_total},
        "peakTime": peak,
        "coaching": coaching[:3],
    }


# ==============================
# SETTINGS
# ==============================
from models import CompanySettings


@app.on_event("startup")
def create_settings_table():
    # No migration tool in this project: create the new table on start (no-op if it exists).
    CompanySettings.__table__.create(bind=engine, checkfirst=True)


def settings_json(s: CompanySettings):
    return {
        "drowsiness": s.drowsiness,
        "phone": s.phone,
        "eyesClosed": s.eyes_closed,
        "phoneMoving": s.phone_moving,
        "popup": s.popup,
        "daily": s.daily,
        "weekly": s.weekly,
    }


def company_settings(db: Session, company_id) -> CompanySettings:
    s = db.get(CompanySettings, company_id)
    if s is None:
        s = CompanySettings(company_id=company_id)
        db.add(s)
        try:
            db.commit()
        except Exception:  # two requests created it at the same time
            db.rollback()
            s = db.get(CompanySettings, company_id)
        else:
            db.refresh(s)
    return s


class SettingsIn(BaseModel):
    # Every field is optional: each Settings page sends only its own fields.
    drowsiness: Optional[bool] = None
    phone: Optional[bool] = None
    eyesClosed: Optional[float] = Field(default=None, ge=0.5, le=5)
    phoneMoving: Optional[int] = Field(default=None, ge=1, le=10)
    popup: Optional[bool] = None
    daily: Optional[bool] = None
    weekly: Optional[bool] = None


SETTINGS_COLUMNS = {
    "drowsiness": "drowsiness", "phone": "phone",
    "eyesClosed": "eyes_closed", "phoneMoving": "phone_moving",
    "popup": "popup", "daily": "daily", "weekly": "weekly",
}


@app.get("/settings")
def get_settings(user: User = Depends(current_user), db: Session = Depends(get_db)):
    if not user.company_id:
        raise AppError(404, "NO_COMPANY", "This account is not linked to a company.")
    return settings_json(company_settings(db, user.company_id))


@app.patch("/settings")
def update_settings(body: SettingsIn, admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    if not admin.company_id:
        raise AppError(404, "NO_COMPANY", "This account is not linked to a company.")
    s = company_settings(db, admin.company_id)
    for api_name, column in SETTINGS_COLUMNS.items():
        value = getattr(body, api_name)
        if value is not None:
            setattr(s, column, value)
    db.commit()
    db.refresh(s)
    return settings_json(s)


# ==============================
# SETTINGS
# ==============================
from models import CompanySettings


@app.on_event("startup")
def create_settings_table():
    # No migration tool in this project: create the new table on start (no-op if it exists).
    CompanySettings.__table__.create(bind=engine, checkfirst=True)


def settings_json(s: CompanySettings):
    return {
        "drowsiness": s.drowsiness,
        "phone": s.phone,
        "eyesClosed": s.eyes_closed,
        "phoneMoving": s.phone_moving,
        "popup": s.popup,
        "daily": s.daily,
        "weekly": s.weekly,
    }


def company_settings(db: Session, company_id) -> CompanySettings:
    s = db.get(CompanySettings, company_id)
    if s is None:
        s = CompanySettings(company_id=company_id)
        db.add(s)
        try:
            db.commit()
        except Exception:  # two requests created it at the same time
            db.rollback()
            s = db.get(CompanySettings, company_id)
        else:
            db.refresh(s)
    return s


class SettingsIn(BaseModel):
    # Every field is optional: each Settings page sends only its own fields.
    drowsiness: Optional[bool] = None
    phone: Optional[bool] = None
    eyesClosed: Optional[float] = Field(default=None, ge=0.5, le=5)
    phoneMoving: Optional[int] = Field(default=None, ge=1, le=10)
    popup: Optional[bool] = None
    daily: Optional[bool] = None
    weekly: Optional[bool] = None


SETTINGS_COLUMNS = {
    "drowsiness": "drowsiness", "phone": "phone",
    "eyesClosed": "eyes_closed", "phoneMoving": "phone_moving",
    "popup": "popup", "daily": "daily", "weekly": "weekly",
}


@app.get("/settings")
def get_settings(user: User = Depends(current_user), db: Session = Depends(get_db)):
    if not user.company_id:
        raise AppError(404, "NO_COMPANY", "This account is not linked to a company.")
    return settings_json(company_settings(db, user.company_id))


@app.patch("/settings")
def update_settings(body: SettingsIn, admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    if not admin.company_id:
        raise AppError(404, "NO_COMPANY", "This account is not linked to a company.")
    s = company_settings(db, admin.company_id)
    for api_name, column in SETTINGS_COLUMNS.items():
        value = getattr(body, api_name)
        if value is not None:
            setattr(s, column, value)
    db.commit()
    db.refresh(s)
    return settings_json(s)
