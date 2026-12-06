import random
from datetime import datetime, timedelta, timezone

from database import SessionLocal
from models import Company, User, Trip, RiskEvent
from security import hash_password

random.seed(7)
db = SessionLocal()
cairo = timezone(timedelta(hours=2))

if db.query(Trip).filter(Trip.client_trip_id.like("seed-%")).first():
    print("trips already seeded")
    raise SystemExit

company = db.query(Company).filter(Company.name == "Nile Fleet").first()

names = ["Youssef Ali", "Sara Mahmoud", "Karim Nabil", "Ahmed Hassan", "Nour El-Din",
         "Laila Samir", "Hany Fawzy", "Mariam Fathy", "Tarek Adel", "Dina Kamal"]

drivers = []
for i, name in enumerate(names):
    email = f"driver{i + 1}@driveguard.test"
    u = db.query(User).filter(User.email == email).first()
    if not u:
        u = User(company_id=company.id, name=name, email=email,
                 password_hash=hash_password("Test@1234"), role="DRIVER",
                 shift=random.choice(["MORNING", "EVENING", "NIGHT"]),
                 consent_given=True, has_face_profile=True)
        db.add(u)
    drivers.append(u)

omar = db.query(User).filter(User.email == "driver.ready@driveguard.test").first()
if omar:
    drivers.append(omar)
db.commit()

base = {d.id: random.randint(20, 80) for d in drivers}
now = datetime.now(cairo)
midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
minutes_since = int((now - midnight).total_seconds() / 60)
n = 0


def level(v):
    return "LOW" if v < 40 else "MEDIUM" if v < 70 else "HIGH"


def add_trip(driver, start, ended):
    global n
    n += 1
    risk = max(5, min(95, int(random.gauss(base[driver.id], 12))))
    drowsy = random.randint(0, 4) if risk > 30 else random.randint(0, 1)
    phone = random.randint(0, 2) if risk > 40 else 0
    minutes = random.randint(15, 70)
    trip = Trip(
        client_trip_id=f"seed-{n}", driver_id=driver.id,
        status="ENDED" if ended else "IN_PROGRESS", start_time=start,
        end_time=start + timedelta(minutes=minutes) if ended else None,
        distance_km=round(minutes * 0.6, 1) if ended else None,
        risk_value=risk if ended else None,
        risk_level=level(risk) if ended else None,
        drowsy_count=drowsy if ended else 0,
        phone_count=phone if ended else 0,
    )
    db.add(trip)
    db.flush()
    if not ended:
        return
    kinds = ["EYE_CLOSURE"] * 2 + ["YAWN", "HEAD_NOD"]
    types = [random.choice(kinds) for _ in range(drowsy)] + ["PHONE_USE"] * phone
    for t in types:
        db.add(RiskEvent(
            trip_id=trip.id, type=t,
            start_time=start + timedelta(minutes=random.randint(1, minutes - 1)),
            duration_sec=round(random.uniform(1.5, 6), 1), severity=level(risk)))


# رحلات آخر 8 أسابيع
for week in range(8):
    for d in drivers:
        for _ in range(random.randint(2, 4)):
            days_ago = week * 7 + random.randint(1, 6)
            start = midnight - timedelta(days=days_ago) + timedelta(hours=random.randint(5, 20))
            add_trip(d, start, True)

# رحلات النهارده
for d in random.sample(drivers, 6):
    start = midnight + timedelta(minutes=random.randint(0, max(1, minutes_since - 60)))
    add_trip(d, start, True)

# رحلات شغالة دلوقتي
for d in random.sample(drivers, 3):
    add_trip(d, now - timedelta(minutes=random.randint(5, 30)), False)

db.commit()
print("trips seeded:", n)