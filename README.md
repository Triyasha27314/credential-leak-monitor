<div align="center">

# 🛡️ Dark Web & Credential Leak Monitoring Simulator

**An educational Security Operations Center (SOC) dashboard for simulated institutional credential exposure.**

![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-UI-FF4B4B?style=flat-square&logo=streamlit&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-Database-003B57?style=flat-square&logo=sqlite&logoColor=white)
![Pandas](https://img.shields.io/badge/Pandas-Analytics-150458?style=flat-square&logo=pandas&logoColor=white)
![Scope](https://img.shields.io/badge/Scope-Educational%20simulation-526D82?style=flat-square)

</div>

## Overview

Built as a B.Tech Computer Science & Engineering academic project at UPES, this simulator demonstrates how a security team might detect credential exposure, prioritize affected accounts, track incidents, and visualize security activity.

It uses automatically generated fictional breach records in a local SQLite database. It does **not** access real dark-web services, retrieve stolen credentials, contact breach APIs, or verify whether a real account has been compromised. All email addresses in the generated data use the reserved `college.example` domain.

## Features

| Module | Capability |
| --- | --- |
| SOC dashboard | Monitor fictional users, breach records, scans and open alerts; visualize risk distribution, activity timeline and average risk. |
| Individual scan | Validate an email, match it against the local breach dataset, calculate its risk score, recommend next steps and save the result. |
| Bulk scan | Accept pasted addresses or a CSV/TXT file, skip duplicate valid entries, report invalid inputs and export valid scan results to CSV. |
| Risk engine | Assign explainable risk scores using exposure indicators and breach recency. |
| Alert management | Automatically log an alert for Medium, High or Critical scans; filter alerts and update their status. |
| Data persistence | Store generated users, fictional breach records, scan history and alerts in SQLite with parameterized queries. |

## Architecture

```mermaid
flowchart TD
    A[Streamlit dashboard or scanner] --> B[Validate email input]
    B -->|Valid| C[Query fictional breach records in SQLite]
    B -->|Invalid| D[Show validation error]
    C --> E[Calculate risk score and level]
    E --> F[Save scan result in SQLite]
    E --> G[Show risk factors and recommended action]
    F --> H{Medium, High or Critical?}
    H -->|Yes| I[Create local alert]
    H -->|No| J[Log low-risk result only]
    I --> K[Alert management: Open, In Progress, Resolved]
    F --> L[Dashboard analytics]
    K --> L
```

The application uses Python modules for separation of concerns:

- `app.py` — Streamlit interface, synthetic data seeding, bulk processing and analytics.
- `database.py` — SQLite schema and parameterized data operations.
- `leak_detector.py` — validation, lookup, risk evaluation, scan persistence and alert creation.
- `risk_engine.py` — weighted risk scoring, severity and action recommendations.
- `alert_manager.py` — filtering and updating alert records.

## Risk scoring model

The following is a classroom heuristic, not a validated cybersecurity risk assessment standard. Each factor is counted at most once per scan, even when several breach records match.

| Indicator | Points |
| --- | ---: |
| Email exposure indicated | +10 |
| Password exposure indicated | +40 |
| Sensitive information exposure indicated | +20 |
| A matching breach dated within the previous 30 days | +30 |

The score is capped at 100.

| Score | Severity | Alert |
| --- | --- | --- |
| 0–19 | Low | No |
| 20–39 | Medium | Yes |
| 40–69 | High | Yes |
| 70–100 | Critical | Yes |

No matching records produce a score of 0 in the simulated dataset; this does **not** establish the safety of a real account. Alerts are stored locally, and no actual notifications are sent or passwords reset.

## Getting started

### Prerequisites

- Python 3.12 (tested; other compatible Python versions may work)
- pip
- A terminal and a web browser

### Run locally

Clone this repository or download and extract the source files, then open a terminal in the folder containing `app.py`.

**Windows PowerShell**

```powershell
py -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe -m streamlit run app.py
```

**macOS / Linux**

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m streamlit run app.py
```

Open the local address printed in the terminal (normally http://localhost:8501).

The first run creates `college_monitor.db` and generates a reproducible fictional dataset of 70 sample users and 14 days of example scan activity. No database download, API key or dark-web access is required.

### Try the demo

1. Open **Dashboard** to explore the simulated security metrics.
2. Select **Scanner** and copy one of the fictional sample addresses displayed in the interface.
3. Scan the address and review the risk score, matching records and action recommendation.
4. Select **Bulk Scan** and paste several sample addresses or upload a CSV with an `email` column. Use fictional data only.
5. Select **Alerts** to review and update local alert records.

To reset the demo, stop Streamlit and delete the locally generated `college_monitor.db` file; the next start recreates it. This deletes saved scan and alert history, so do not reset data you need to retain.

## Repository structure

```text
credential-leak-monitor/
├── app.py
├── database.py
├── leak_detector.py
├── risk_engine.py
├── alert_manager.py
├── requirements.txt
├── tests/
│   ├── test_monitor.py
│   └── test_app.py
├── docs/
│   └── screenshots/
├── .gitignore
└── README.md
```

The SQLite file and Python cache files are generated locally and intentionally excluded from version control.

## Testing

After installing dependencies, run:

```bash
python -m unittest discover -s tests -v
```

The suite checks validation, case-insensitive matching, risk thresholds, duplicate risk factors, date boundaries, no-match handling, alert creation and status transitions. It also uses Streamlit's AppTest to verify the Dashboard, Scanner, Bulk Scan and Alerts screens, including duplicate and invalid bulk inputs.

## Privacy and limitations

- The simulator is for local educational demonstrations with fictional data.
- The database stores scanned email addresses and risk history; real addresses, credential dumps and secrets must not be entered or published.
- Exposure is represented by Boolean flags; passwords themselves are never requested or stored.
- The application has no authentication or access-control layer, so it is not appropriate for public deployment with sensitive data.
- Risk levels are computed from a small synthetic dataset and fixed scoring weights; they are not live threat intelligence.

## Screenshots

Genuine application screenshots from the original academic project report (Figures 2–7). The values shown are from the fictional lab dataset, not live threat intelligence. The current version uses reserved `college.example` sample addresses and slightly updated labels.

### Security Operations Center dashboard

![Security Operations Center dashboard with simulated security metrics and risk distribution](docs/screenshots/dashboard.png)

### Credential leak scan result

![Completed simulated credential scan showing a low risk score and no matching breach records](docs/screenshots/scanner-result.png)

*The email entry area is intentionally omitted to protect personal information.*

### Alert management

![Local alert-management dashboard showing fictional incidents and alert status](docs/screenshots/alerts.png)

<details>
<summary>More dashboard views: activity timeline, monitoring summary and breach sources</summary>

#### Threat activity timeline

![Timeline of simulated scan activity and high-risk detections](docs/screenshots/threat-timeline.png)

#### Monitoring summary and top risk entities

![Monitoring summary, fictional high-risk entities and recent incidents](docs/screenshots/monitoring-summary.png)

#### Breach source analysis

![Top fictional laboratory breach sources](docs/screenshots/breach-sources.png)

</details>

## Team contributions

B.Tech CSE academic project, UPES. Contribution roles are based on the original project report.

| Team member | Contribution |
| --- | --- |
| **Triyasha Varshney** | Testing and debugging, verification of credential search and leak detection, dashboard validation and integration testing. |
| Gursimrat Kaur | Frontend development, dashboard and user-interface design, and result visualization. |
| Manvi Nautiyal | Backend development, leak-detection logic, database integration, risk analysis and alert generation. |

[Triyasha's GitHub profile](https://github.com/Triyasha27314)
