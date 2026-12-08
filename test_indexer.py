import os
import ssl
import requests
from dotenv import load_dotenv
from requests.adapters import HTTPAdapter
from urllib3.poolmanager import PoolManager

load_dotenv()

INDEXER_URL = os.getenv("INDEXER_URL")
USERNAME = os.getenv("INDEXER_USERNAME")
PASSWORD = os.getenv("INDEXER_PASSWORD")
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


def test_indexer():
    session = requests.Session()
    session.mount("https://", WazuhTLSAdapter())

    try:
        response = session.get(
            f"{INDEXER_URL}/",
            auth=(USERNAME, PASSWORD),
            timeout=10,
        )

        print("HTTP Status:", response.status_code)

        if response.status_code == 200:
            data = response.json()
            print("Authentication: Successful")
            print("Cluster:", data.get("cluster_name"))
            print("Version:", data.get("version", {}).get("number"))
        else:
            print("Indexer response:", response.text[:300])

    except requests.exceptions.SSLError as error:
        print("TLS verification failed:", error)

    except requests.exceptions.RequestException as error:
        print("Connection failed:", error)


if __name__ == "__main__":
    test_indexer()
