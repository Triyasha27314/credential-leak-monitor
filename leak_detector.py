import re
from datetime import datetime
from database import find_breaches, save_result, add_alert
from risk_engine import calculate_risk, recommended_action

EMAIL_RE=re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")

def valid_email(email):
    return bool(EMAIL_RE.fullmatch(email.strip()))

def scan_email(email):
    email=email.strip().lower()
    if not valid_email(email):
        raise ValueError(f"Invalid email address: {email}")
    matches=find_breaches(email)
    risk=calculate_risk(matches)
    when=datetime.now().astimezone().isoformat(timespec="seconds")
    summary=risk["summary"]
    scan_id=save_result(email,when,matches,risk["score"],risk["level"],summary)
    alert_id=None
    if risk["level"] in {"Medium","High","Critical"}:
        alert_id=add_alert(scan_id,email,risk["level"],
                           recommended_action(risk["level"]),when)
    return {"scan_id":scan_id,"email":email,"matching_breaches":matches,
            "matching_breach_count":len(matches),"risk_score":risk["score"],
            "risk_level":risk["level"],"risk_factors":risk["factors"],
            "summary":summary,"recommended_action":recommended_action(risk["level"]),
            "alert_id":alert_id,"scan_time":when}
