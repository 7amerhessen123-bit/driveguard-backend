import os
import requests


def send_reset_email(to: str, link: str):
    api_key = os.getenv("RESEND_API_KEY")

    if not api_key:
        print("EMAIL ERROR: RESEND_API_KEY is missing")
        return

    payload = {
        "from": "DriveGuard <onboarding@resend.dev>",
        "to": [to],
        "subject": "Reset your Drive Guard password",
        "text": (
            f"Use this link to set a new password:\n{link}\n\n"
            "It expires in 1 hour."
        )
    }

    try:
        response = requests.post(
            "https://api.resend.com/emails",
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json"
            },
            json=payload,
            timeout=20
        )

        if response.status_code in (200, 201):
            print("EMAIL SUCCESS:", response.text)
        else:
            print("EMAIL ERROR:", response.status_code, response.text)

    except Exception as e:
        print("EMAIL ERROR:", type(e).__name__, str(e))