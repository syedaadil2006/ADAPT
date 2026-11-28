"""The vault chain is keyed (HMAC-SHA256): an attacker with raw DB access who edits a record and recomputes every
plain SHA-256 hash after it must still be caught. Pre-upgrade plain records are accepted only as a leading prefix."""
import os
import sqlite3
import tempfile
import time
import uuid

from storage import GENESIS, Storage, serialize, sha256


def _rechain_plain(path, from_seq):
    """What an attacker without the key can do: recompute the payload hash and the plain chain from from_seq on."""
    db = sqlite3.connect(path)
    db.execute("DROP TRIGGER IF EXISTS vault_no_update")
    rows = db.execute("SELECT seq, payload FROM raw_ingress_vault ORDER BY seq").fetchall()
    prev = db.execute("SELECT chain_hash FROM raw_ingress_vault WHERE seq<? ORDER BY seq DESC LIMIT 1", (from_seq,)).fetchone()
    prev = prev[0] if prev else GENESIS
    for seq, payload in rows:
        if seq < from_seq:
            continue
        digest = sha256(payload)
        chain = sha256(prev + digest)
        db.execute("UPDATE raw_ingress_vault SET payload_sha256=?, previous_hash=?, chain_hash=? WHERE seq=?", (digest, prev, chain, seq))
        prev = chain
    db.commit()
    db.close()


def test_rewritten_and_rechained_vault_is_still_tampered():
    path = os.path.join(tempfile.mkdtemp(), "v.db")
    st = Storage(path)
    for i in range(5):
        st.vault_append({"n": i, "event": "login_success"}, "t")
    assert st.verify_chain()["status"] == "SECURE"
    db = sqlite3.connect(path)
    db.execute("DROP TRIGGER vault_no_update")
    db.execute("UPDATE raw_ingress_vault SET payload=replace(payload,'login_success','login_failure') WHERE seq=3")
    db.commit()
    db.close()
    _rechain_plain(path, 3)  # under plain SHA-256 this edit would now verify as SECURE
    v = Storage(path).verify_chain()
    assert v["status"] == "TAMPERED" and v["broken"][0]["seq"] == 3, v


def test_legacy_plain_prefix_verifies_but_cannot_be_rewritten():
    path = os.path.join(tempfile.mkdtemp(), "legacy.db")
    st = Storage(path)
    prev = GENESIS
    with st.lock:  # three records as the pre-upgrade code wrote them (plain SHA-256 links)
        for i in range(3):
            text = serialize({"old": i})
            digest = sha256(text)
            chain = sha256(prev + digest)
            st.conn.execute("INSERT INTO raw_ingress_vault(record_id,received_at,source,payload,payload_sha256,previous_hash,chain_hash)"
                            " VALUES (?,?,?,?,?,?,?)", (uuid.uuid4().hex, time.time(), "old", text, digest, prev, chain))
            prev = chain
    assert st.verify_chain()["status"] == "TAMPERED"  # unsealed plain records are not trusted
    assert st.vault_register_legacy() == 3
    st.vault_append({"new": 1}, "t")  # first keyed record links onto the legacy head
    v = st.verify_chain()
    assert v["status"] == "SECURE" and v["legacy_unkeyed"] == 3, v
    try:
        st.vault_register_legacy()
        raise AssertionError("re-registering must be refused")
    except ValueError:
        pass
    db = sqlite3.connect(path)
    db.execute("DROP TRIGGER vault_no_update")
    db.execute("UPDATE raw_ingress_vault SET payload=? WHERE seq=2", (serialize({"old": 99}),))
    db.commit()
    db.close()
    _rechain_plain(path, 2)  # rechains through the keyed record too, downgrading it to a plain link
    v = Storage(path).verify_chain()
    assert v["status"] == "TAMPERED" and 4 in [b["seq"] for b in v["broken"]], v
    db = sqlite3.connect(path)  # forging a larger boundary needs the key
    db.execute("UPDATE vault_meta SET v='99' WHERE k='legacy_upto'")
    db.commit()
    db.close()
    assert Storage(path).legacy_upto() == 0
