import io
import re
from datetime import date, datetime, timedelta

import pandas as pd
import streamlit as st

import database as db
from leak_detector import scan_email, valid_email
from risk_engine import calculate_risk, recommended_action
from alert_manager import update_alert

FIRST = "aarav diya kabir meera rohan sana vikram ishita arjun neha dev tara yash anika karan riya".split()
LAST = "sharma verma nair gupta rao khan joshi mehta bose iyer das singh".split()
BREACHES = ["LabForum-2026", "CampusShop-Leak", "EduPortal-Dump", "StudyHub-Breach", "MailList-Archive", "GameZone-Credentials"]
RISK_ORDER = ["Critical", "High", "Medium", "Low"]


def q(sql, *args):
    with db.connect() as connection:
        return [dict(row) for row in connection.execute(sql, args).fetchall()]


def seed():
    """Create fictional classroom data only when the database is empty."""
    import random

    db.initialize()
    if db.stats()["users"]:
        return

    rnd = random.Random(7)
    today = date.today()
    emails = []

    for i in range(70):
        email = f"{rnd.choice(FIRST)}.{rnd.choice(LAST)}{i}@college.example"
        db.add_user(email, "Faculty" if i % 9 == 0 else "Student")
        emails.append(email)

    for email in rnd.sample(emails, 38):
        for _ in range(rnd.choice([1, 1, 2, 3])):
            db.add_breach({
                "email": email,
                "breach_name": rnd.choice(BREACHES),
                "breach_date": (today - timedelta(days=rnd.choice([3, 9, 20, 45, 120, 300, 600]))).isoformat(),
                "password_exposed": int(rnd.random() < 0.5),
                "sensitive_data_exposed": int(rnd.random() < 0.35),
            })

    for back in range(13, -1, -1):
        day = today - timedelta(days=back)
        for email in rnd.sample(emails, rnd.randint(6, 16)):
            matches = db.find_breaches(email)
            risk = calculate_risk(matches, day)
            when = datetime.combine(day, datetime.min.time()).replace(
                hour=rnd.randint(8, 18), minute=rnd.randint(0, 59)
            ).astimezone().isoformat(timespec="seconds")
            scan_id = db.save_result(email, when, matches, risk["score"], risk["level"], risk["summary"])
            if risk["level"] != "Low":
                alert_id = db.add_alert(scan_id, email, risk["level"], recommended_action(risk["level"]), when)
                if back > 2:
                    db.set_alert_status(alert_id, rnd.choice(["RESOLVED", "RESOLVED", "IN_PROGRESS"]))


def dashboard_data():
    stats = db.stats()
    statuses = {r["status"]: r["n"] for r in q("SELECT status, COUNT(*) n FROM alerts GROUP BY status")}
    scanned = q("SELECT COUNT(DISTINCT email) n FROM scan_results")[0]["n"]
    matched = q("SELECT COUNT(DISTINCT email) n FROM scan_results WHERE matching_breaches > 0")[0]["n"]
    return {
        "stats": stats,
        "statuses": statuses,
        "timeline": q("SELECT substr(scan_time,1,10) day, risk_level, COUNT(*) n FROM scan_results GROUP BY day,risk_level ORDER BY day"),
        "recent_alerts": q("SELECT a.*, s.risk_score FROM alerts a JOIN scan_results s ON s.id=a.scan_result_id ORDER BY a.id DESC LIMIT 7"),
        "top_breaches": q("SELECT breach_name, COUNT(*) n, SUM(password_exposed) pw, MAX(breach_date) latest FROM breach_records GROUP BY breach_name ORDER BY n DESC LIMIT 6"),
        "top_risk": q("""
            SELECT email, MAX(risk_score) AS score,
                CASE WHEN MAX(risk_score) >= 70 THEN 'Critical'
                     WHEN MAX(risk_score) >= 40 THEN 'High'
                     WHEN MAX(risk_score) >= 20 THEN 'Medium'
                     ELSE 'Low' END AS risk_level,
                MAX(scan_time) AS last
            FROM scan_results GROUP BY email
            ORDER BY score DESC, last DESC LIMIT 6
        """),
        "avg_risk": q("SELECT COALESCE(ROUND(AVG(risk_score),1),0) v FROM scan_results")[0]["v"],
        "funnel": [["Users monitored", stats["users"]], ["Emails scanned", scanned], ["Matched in leaks", matched], ["Alerts raised", sum(statuses.values())], ["Resolved", statuses.get("RESOLVED", 0)]],
    }


def show_dashboard():
    d = dashboard_data()
    s = d["stats"]
    st.title("Security Operations Center")
    st.caption("Dark Web & Credential Leak Monitoring Simulator - fictional lab dataset only")

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Users monitored", s["users"])
    c2.metric("Scans run", s["scans"])
    c3.metric("Open alerts", s["open_alerts"])
    c4.metric("Lab breach records", s["lab_records"])

    left, right = st.columns(2)
    with left:
        st.subheader("Risk distribution")
        risk_df = pd.DataFrame([{"Risk level": level, "Scans": s["risk_counts"].get(level, 0)} for level in RISK_ORDER])
        st.bar_chart(risk_df.set_index("Risk level"))
    with right:
        st.subheader("Institutional Exposure Index")
        st.metric("Average risk score", f'{d["avg_risk"]}/100')
        st.progress(min(float(d["avg_risk"]) / 100, 1.0))
        status_df = pd.DataFrame([{"Status": k.replace("_", " ").title(), "Alerts": v} for k, v in d["statuses"].items()])
        if not status_df.empty:
            st.bar_chart(status_df.set_index("Status"))

    st.subheader("Threat activity timeline")
    timeline = pd.DataFrame(d["timeline"])
    if not timeline.empty:
        timeline["High + Critical"] = timeline.apply(lambda r: r["n"] if r["risk_level"] in {"High", "Critical"} else 0, axis=1)
        all_scans = timeline.groupby("day", as_index=False)["n"].sum().rename(columns={"n": "All scans"})
        risky = timeline.groupby("day", as_index=False)["High + Critical"].sum()
        chart = all_scans.merge(risky, on="day").set_index("day")
        st.line_chart(chart)

    col_a, col_b = st.columns(2)
    with col_a:
        st.subheader("Monitoring summary")
        st.caption("Counts use different units: distinct accounts, scans and alert records.")
        st.dataframe(pd.DataFrame(d["funnel"], columns=["Stage", "Count"]), hide_index=True, width="stretch")
    with col_b:
        st.subheader("Top risk entities")
        st.dataframe(pd.DataFrame(d["top_risk"]), hide_index=True, width="stretch")

    st.subheader("Recent security incidents")
    st.dataframe(pd.DataFrame(d["recent_alerts"]), hide_index=True, width="stretch")
    st.subheader("Top breach sources in lab dataset")
    st.dataframe(pd.DataFrame(d["top_breaches"]), hide_index=True, width="stretch")


def show_scanner():
    st.title("Credential Leak Scanner")
    st.warning("Simulation only: lookups use a local fictional lab dataset. No real dark-web source is accessed and no stolen data is downloaded. Use only fictional email addresses; scans are stored locally.")

    samples = q("SELECT email FROM users ORDER BY id LIMIT 6")
    sample_emails = [r["email"] for r in samples]
    email = st.text_input("Institutional email", placeholder="name@college.example")
    if sample_emails:
        st.caption("Sample accounts: " + " | ".join(sample_emails))

    if st.button("Scan email", type="primary"):
        try:
            with st.spinner("Validating, matching breach records and calculating risk..."):
                result = scan_email(email)
            st.session_state["last_scan"] = result
        except ValueError as exc:
            st.error(str(exc))

    result = st.session_state.get("last_scan")
    if result:
        st.success(f'Scan #{result["scan_id"]} completed')
        a, b, c = st.columns(3)
        a.metric("Risk score", f'{result["risk_score"]}/100')
        b.metric("Risk level", result["risk_level"])
        c.metric("Matching breaches", result["matching_breach_count"])
        st.progress(result["risk_score"] / 100)

        st.subheader("Risk factors")
        if result["risk_factors"]:
            for factor in result["risk_factors"]:
                st.write("-", factor)
        else:
            st.info("No risk factors found in the simulated dataset.")

        st.subheader("Recommended action")
        st.info(result["recommended_action"])
        if result["alert_id"]:
            st.warning(f'Alert #{result["alert_id"]} was raised.')

        if result["matching_breaches"]:
            st.subheader("Matching breach records")
            st.dataframe(pd.DataFrame(result["matching_breaches"]), hide_index=True, width="stretch")


def parse_bulk(uploaded, pasted):
    values = []
    if pasted.strip():
        values.extend(re.split(r"[\n,;]+", pasted))
    if uploaded is not None:
        raw = uploaded.getvalue().decode("utf-8", errors="replace")
        if uploaded.name.lower().endswith(".csv"):
            frame = pd.read_csv(io.StringIO(raw))
            email_col = next((c for c in frame.columns if str(c).strip().lower() == "email"), None)
            if email_col is not None:
                values.extend(frame[email_col].dropna().astype(str).tolist())
            elif len(frame.columns):
                values.extend(frame.iloc[:, 0].dropna().astype(str).tolist())
        else:
            values.extend(re.split(r"[\n,;]+", raw))
    return [str(v).strip().lower() for v in values if str(v).strip()]


def show_bulk():
    st.title("Bulk Institutional Scan")
    st.caption("Use fictional sample addresses only. Scans are stored in the local database.")
    pasted = st.text_area("Paste emails", height=180, placeholder="one email per line, comma or semicolon separated")
    uploaded = st.file_uploader("Or upload CSV/TXT", type=["csv", "txt"])

    if st.button("Scan all", type="primary"):
        try:
            emails = parse_bulk(uploaded, pasted)
        except (pd.errors.ParserError, pd.errors.EmptyDataError):
            st.error("Could not read the CSV. Use a nonempty file with an email column.")
            return
        if not emails:
            st.warning("Add at least one email.")
            return
        results, invalid, seen = [], [], set()
        for row, email in enumerate(emails, 1):
            if not valid_email(email):
                invalid.append({"row": row, "email": email, "reason": "Invalid or missing email"})
            elif email not in seen:
                seen.add(email)
                results.append(scan_email(email))
        st.session_state["bulk_results"] = results
        st.session_state["bulk_invalid"] = invalid

    results = st.session_state.get("bulk_results", [])
    invalid = st.session_state.get("bulk_invalid", [])
    if results:
        compact = pd.DataFrame([{
            "email": r["email"],
            "breaches": r["matching_breach_count"],
            "risk_score": r["risk_score"],
            "risk_level": r["risk_level"],
        } for r in results])
        st.dataframe(compact, hide_index=True, width="stretch")
        st.download_button("Download CSV", compact.to_csv(index=False), "bulk_scan_results.csv", "text/csv")
    if invalid:
        st.warning(f"{len(invalid)} invalid row(s)")
        st.dataframe(pd.DataFrame(invalid), hide_index=True, width="stretch")


def show_alerts():
    st.title("Alert Management")
    status = st.selectbox("Filter", ["ALL", "OPEN", "IN_PROGRESS", "RESOLVED"])
    rows = db.alerts(None if status == "ALL" else status)
    if not rows:
        st.info("No alerts for this filter.")
        return

    st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
    ids = [r["id"] for r in rows]
    selected = st.selectbox("Alert to update", ids)
    current = next(r for r in rows if r["id"] == selected)
    new_status = st.selectbox("New status", ["OPEN", "IN_PROGRESS", "RESOLVED"], index=["OPEN", "IN_PROGRESS", "RESOLVED"].index(current["status"]))
    if st.button("Update alert"):
        try:
            update_alert(selected, new_status)
            st.success(f"Alert #{selected} updated to {new_status}.")
            st.rerun()
        except ValueError as exc:
            st.error(str(exc))


# Streamlit application setup
st.set_page_config(page_title="Dark Web & Credential Leak Monitor", page_icon="🛡️", layout="wide")
seed()

st.sidebar.title("🛡️ Credential Monitor")
page = st.sidebar.radio("Navigate", ["Dashboard", "Scanner", "Bulk Scan", "Alerts"])
st.sidebar.caption("Educational simulator - fictional dataset only")

if page == "Dashboard":
    show_dashboard()
elif page == "Scanner":
    show_scanner()
elif page == "Bulk Scan":
    show_bulk()
else:
    show_alerts()
