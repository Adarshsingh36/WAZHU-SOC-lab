from app.services.alert_collector import fetch_alerts
from app.services.alert_normalizer import normalize_alert
from app.services.detection_engine import analyze_event


result = fetch_alerts(size=5)

print(f"Total alerts in Wazuh: {result['total']}")
print(f"Alerts retrieved: {result['count']}")

for alert in result["alerts"]:
    event = normalize_alert(alert)
    analysis = analyze_event(event)

    print("\n" + "=" * 55)
    print("Host:", analysis["hostname"])
    print("Rule ID:", analysis["rule_id"])
    print("Description:", analysis["description"])
    print("Wazuh Severity:", analysis["wazuh_severity"])
    print("Risk Score:", analysis["risk_score"])
    print("Risk Level:", analysis["risk_level"])
    print("Verdict:", analysis["verdict"])

    print("Findings:")
    for finding in analysis["findings"]:
        print("-", finding["name"])
        print(" ", finding["description"])
