from database import alerts, set_alert_status

def list_alerts(status=None):
    return alerts(status)

def update_alert(alert_id,status):
    set_alert_status(alert_id,status)
    return {"alert_id":alert_id,"status":status.upper()}
