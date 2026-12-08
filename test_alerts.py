
import requests
import ssl
from dotenv import dotenv_values
from requests.adapters import HTTPAdapter
from urllib3.poolmanager import PoolManager

config = dotenv_values(".env")

url = config["INDEXER_URL"].rstrip("/")
auth = (
    config["INDEXER_USERNAME"],
    config["INDEXER_PASSWORD"],
)

CA_PATH = "certs/wazuh-root-ca.pem"


class WazuhTLSAdapter(HTTPAdapter):
    def init_poolmanager(self, connections, maxsize, block=False, **kwargs):
        context = ssl.create_default_context(cafile=CA_PATH)

        strict_flag = getattr(ssl, "VERIFY_X509_STRICT", 0)
        if strict_flag:
            context.verify_flags &= ~strict_flag

        self.poolmanager = PoolManager(
            num_pools=connections,
            maxsize=maxsize,
            block=block,
            ssl_context=context,
            **kwargs,
        )


query = {
    "size": 5,
    "sort": [{"timestamp": {"order": "desc"}}],
    "query": {"match_all": {}},
}

session = requests.Session()
session.mount("https://", WazuhTLSAdapter())

try:
    response = session.get(
        f"{url}/wazuh-alerts-4.x-*/_search",
        auth=auth,
        params={"pretty": "true"},
        json=query,
        timeout=20,
    )

    print("HTTP Status:", response.status_code)

    if response.status_code != 200:
        print("Indexer returned an error:")
        print(response.text[:2000])
        raise SystemExit(1)

    result = response.json()
    hits = result.get("hits", {}).get("hits", [])
    total = result.get("hits", {}).get("total", 0)

    if isinstance(total, dict):
        total = total.get("value", 0)

    print("Total matching alerts:", total)
    print("Alerts retrieved:", len(hits))

    for index, hit in enumerate(hits, start=1):
        source = hit.get("_source", {})
        rule = source.get("rule", {})
        agent = source.get("agent", {})

        print(f"\nAlert {index}")
        print("Timestamp:", source.get("timestamp", "N/A"))
        print("Rule ID:", rule.get("id", "N/A"))
        print("Description:", rule.get("description", "N/A"))
        print("Severity:", rule.get("level", "N/A"))
        print("Agent:", agent.get("name", "N/A"))

except requests.exceptions.RequestException as error:
    print("Connection error:", type(error).__name__, str(error))

