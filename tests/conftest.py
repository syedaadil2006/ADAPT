import os
import sys
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
# Must be set before `server` is imported: the app opens its database at import time.
os.environ["SRDP_DB"] = os.path.join(tempfile.mkdtemp(prefix="srdp-test-"), "test.db")
os.environ["SRDP_BOOTSTRAP_ADMIN_KEY"] = "test-admin-key"
os.environ["SRDP_DISABLE_LLM"] = "1"
os.environ.setdefault("SRDP_RATE_LIMIT", "1000000")
os.environ.setdefault("SRDP_CONTAIN_AFTER", "1000000")  # the suite reuses one analyst key for many attack tests  # the suite fires thousands of requests from one test client


@pytest.fixture(scope="session")
def app_ctx():
    from fastapi.testclient import TestClient

    import server
    from auth import create_key

    keys = {"admin": "test-admin-key",
            "analyst": create_key(server.storage, "t-analyst", "analyst"),
            "viewer": create_key(server.storage, "t-viewer", "viewer")}
    with TestClient(server.app) as client:
        yield client, keys, server


@pytest.fixture()
def client(app_ctx):
    return app_ctx[0]


@pytest.fixture()
def keys(app_ctx):
    return app_ctx[1]
