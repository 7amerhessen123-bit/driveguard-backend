import uuid
from datetime import datetime, timedelta, timezone

from database import SessionLocal
from models import User, Trip, RiskEvent

DRIVER_ID = uuid.UUID("c4e40169-8a95-4a39-b46b-f866a70ac65e")


def seed_trips():
    db = SessionLocal()

    try:
        driver = db.query(User).filter(
            User.id == DRIVER_ID,
            User.role == "DRIVER"
        ).first()

        if not driver:
            raise Exception("Driver not found")

        trip_data = [
            {
                "client_trip_id": "DEMO-TRIP-001",
                "status": "COMPLETED",
                "hours_ago": 72,
                "distance_km": 125.5,
                "risk_value": 25,
                "risk_level": "LOW",
                "drowsy_count": 1,
                "phone_count": 0,
            },
            {
                "client_trip_id": "DEMO-TRIP-002",
                "status": "COMPLETED",
                "hours_ago": 48,
                "distance_km": 210.0,
                "risk_value": 65,
                "risk_level": "HIGH",
                "drowsy_count": 4,
                "phone_count": 2,
            },
            {
                "client_trip_id": "DEMO-TRIP-003",
                "status": "COMPLETED",
                "hours_ago": 24,
                "distance_km": 85.3,
                "risk_value": 10,
                "risk_level": "LOW",
                "drowsy_count": 0,
                "phone_count": 0,
            },
        ]

        for item in trip_data:

            existing = db.query(Trip).filter(
                Trip.client_trip_id == item["client_trip_id"]
            ).first()

            if existing:
                print(f"Already exists: {item['client_trip_id']}")
                continue

            start = datetime.now(timezone.utc) - timedelta(
                hours=item["hours_ago"]
            )

            trip = Trip(
                client_trip_id=item["client_trip_id"],
                driver_id=DRIVER_ID,
                status=item["status"],
                start_time=start,
                end_time=start + timedelta(hours=2),
                distance_km=item["distance_km"],
                risk_value=item["risk_value"],
                risk_level=item["risk_level"],
                drowsy_count=item["drowsy_count"],
                phone_count=item["phone_count"],
            )

            db.add(trip)
            db.flush()

            if item["drowsy_count"] > 0:
                db.add(RiskEvent(
                    trip_id=trip.id,
                    type="DROWSINESS",
                    start_time=start + timedelta(minutes=30),
                    duration_sec=2.5,
                    severity="HIGH",
                ))

            if item["phone_count"] > 0:
                db.add(RiskEvent(
                    trip_id=trip.id,
                    type="PHONE_USAGE",
                    start_time=start + timedelta(minutes=60),
                    duration_sec=5.0,
                    severity="MEDIUM",
                ))

        db.commit()
        print("Demo trips added successfully!")

    except Exception:
        db.rollback()
        raise

    finally:
        db.close()


if __name__ == "__main__":
    seed_trips()