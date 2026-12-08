
import os
import ssl
import requests

from dotenv import load_dotenv
from requests.adapters import HTTPAdapter
from urllib3.poolmanager import PoolManager

load_dotenv()

INDEXER_URL = os.getenv("INDEXER_URL", "").rstrip("/")
INDEXER_USERNAME = os.getenv("INDEXER_USERNAME")
INDEXER_PASSWORD = os.getenv("INDEXER_PASSWORD")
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


def get_indexer_session():
    if not INDEXER_URL or not INDEXER_USERNAME or not INDEXER_PASSWORD:
        raise RuntimeError("Indexer configuration is incomplete.")

    session = requests.Session()
    session.auth = (INDEXER_USERNAME, INDEXER_PASSWORD)
    session.mount("https://", WazuhTLSAdapter())

    return session
