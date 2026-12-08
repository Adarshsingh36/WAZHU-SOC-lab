from app.services.alert_collector import fetch_alerts
from app.services.alert_normalizer import normalize_alert

result = fetch_alerts(size=5)

for alert in result["alerts"]:
    event = normalize_alert(alert)

    print("\n" + "=" * 50)
    print("Hostname:", event.hostname)
    print("Rule ID:", event.rule_id)
    print("Description:", event.description)
    print("Severity:", event.rule_level)
    print("Windows Event ID:", event.windows_event_id)
    print("Process:", event.process_name)
    print("Parent Process:", event.parent_process)
    print("Command Line:", event.command_line)
    print("Username:", event.username)
    print("MITRE IDs:", event.mitre_ids)
