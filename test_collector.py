from app.services.alert_collector import fetch_alerts

if __name__ == "__main__":
    result = fetch_alerts(size=5)

    print("Total alerts:", result["total"])
    print("Retrieved:", result["count"])

    for alert in result["alerts"]:
        rule = alert.get("rule", {})
        agent = alert.get("agent", {})

        print("\nRule ID:", rule.get("id"))
        print("Description:", rule.get("description"))
        print("Severity:", rule.get("level"))
        print("Agent:", agent.get("name"))
