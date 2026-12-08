from app.core.indexer import INDEXER_URL, get_indexer_session


def fetch_alerts(size: int = 10):
    if size < 1 or size > 1000:
        raise ValueError("Alert size must be between 1 and 1000.")

    query = {
        "size": size,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"match_all": {}},
    }

    session = get_indexer_session()

    response = session.get(
        f"{INDEXER_URL}/wazuh-alerts-4.x-*/_search",
        params={"pretty": "true"},
        json=query,
        timeout=20,
    )

    response.raise_for_status()

    result = response.json()
    hits = result.get("hits", {}).get("hits", [])
    total = result.get("hits", {}).get("total", 0)

    if isinstance(total, dict):
        total = total.get("value", 0)

    return {
        "total": total,
        "count": len(hits),
        "alerts": [hit.get("_source", {}) for hit in hits],
    }


def fetch_process_creation_event(process_guid: str, agent_id: str):
    """Find the Sysmon Event ID 1 that created a process using raw archives."""

    if not process_guid or not agent_id:
        return None

    query = {
        "size": 1,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {
            "bool": {
                "filter": [
                    {"term": {"data.win.eventdata.processGuid": process_guid}},
                    {"term": {"agent.id": agent_id}},
                    {"term": {"data.win.system.eventID": "1"}},
                ]
            }
        },
    }

    session = get_indexer_session()
    response = session.get(
        f"{INDEXER_URL}/wazuh-archives-4.x-*/_search",
        params={"pretty": "true"},
        json=query,
        timeout=20,
    )
    response.raise_for_status()

    hits = response.json().get("hits", {}).get("hits", [])
    if not hits:
        return None

    return hits[0].get("_source", {})
