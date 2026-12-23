from datetime import date

WEIGHTS = {"email":10, "password":40, "sensitive":20, "recent":30}

def calculate_risk(records, today=None):
    """Classroom scoring rule; each factor is counted once per email."""
    today = today or date.today()
    if isinstance(today,str):
        today=date.fromisoformat(today)
    if not records:
        return {"score":0,"level":"Low","factors":[],
                "summary":"No match in the simulated lab dataset."}
    email_flag=any(int(r["email_exposed"]) for r in records)
    password_flag=any(int(r["password_exposed"]) for r in records)
    sensitive_flag=any(int(r["sensitive_data_exposed"]) for r in records)
    recent_flag=False
    for r in records:
        try:
            age=(today-date.fromisoformat(r["breach_date"])).days
            if 0 <= age <= 30:
                recent_flag=True
        except (ValueError,TypeError,KeyError):
            pass
    score=0
    factors=[]
    for flag,key,label in [
        (email_flag,"email","Email exposed"),
        (password_flag,"password","Password exposure indicated"),
        (sensitive_flag,"sensitive","Sensitive details exposed"),
        (recent_flag,"recent","Breach within last 30 days")]:
        if flag:
            score += WEIGHTS[key]
            factors.append(f"{label} (+{WEIGHTS[key]})")
    score=min(score,100)
    level="Critical" if score>=70 else "High" if score>=40 else "Medium" if score>=20 else "Low"
    return {"score":score,"level":level,"factors":factors,
            "summary":f"{len(records)} matching simulated record(s); score {score}/100 ({level})."}

def recommended_action(level):
    return {
        "Low":"Log the result and continue routine monitoring.",
        "Medium":"Notify the account holder; review password reuse and account security.",
        "High":"Send an urgent notification and require an authorized password reset under college policy.",
        "Critical":"Escalate immediately to the college IT/security team; protect the account and coordinate an urgent password reset."
    }[level]
