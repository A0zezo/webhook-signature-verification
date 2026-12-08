import pytest
from fastapi.testclient import TestClient

from webhooks import SignatureError, create_app, parse_header, sign, verify
from webhooks.app import SECRET

PAYLOAD = b'{"id":"evt_1","type":"order.paid","amount":42}'
NOW = 1_700_000_000


def test_sign_and_verify_roundtrip():
    header = sign(PAYLOAD, SECRET, timestamp=NOW)
    assert verify(PAYLOAD, SECRET, header, now=NOW) == NOW
    ts, sigs = parse_header(header)
    assert ts == NOW and len(sigs) == 1


def test_tampered_payload_is_rejected():
    header = sign(PAYLOAD, SECRET, timestamp=NOW)
    with pytest.raises(SignatureError) as exc:
        verify(PAYLOAD.replace(b"42", b"43"), SECRET, header, now=NOW)
    assert exc.value.reason == "mismatch"


def test_wrong_secret_is_rejected():
    header = sign(PAYLOAD, "other_secret", timestamp=NOW)
    with pytest.raises(SignatureError) as exc:
        verify(PAYLOAD, SECRET, header, now=NOW)
    assert exc.value.reason == "mismatch"


def test_stale_and_future_timestamps():
    header = sign(PAYLOAD, SECRET, timestamp=NOW)
    assert verify(PAYLOAD, SECRET, header, now=NOW + 300) == NOW          # exactly at the edge
    with pytest.raises(SignatureError) as exc:
        verify(PAYLOAD, SECRET, header, now=NOW + 301)
    assert exc.value.reason == "stale"
    with pytest.raises(SignatureError) as exc:
        verify(PAYLOAD, SECRET, header, now=NOW - 301)
    assert exc.value.reason == "future"


def test_malformed_headers():
    for header in (None, "", "v1=abc", "t=abc,v1=abc", "t=123", "t=123,v1="):
        with pytest.raises(SignatureError) as exc:
            verify(PAYLOAD, SECRET, header, now=NOW)
        assert exc.value.reason in ("missing", "malformed")


def test_secret_rotation_accepts_any_valid_signature():
    old_sig = parse_header(sign(PAYLOAD, "old_secret", timestamp=NOW))[1][0]
    new_sig = parse_header(sign(PAYLOAD, "new_secret", timestamp=NOW))[1][0]
    header = f"t={NOW},v1={old_sig},v1={new_sig}"
    assert verify(PAYLOAD, "new_secret", header, now=NOW) == NOW
    assert verify(PAYLOAD, "old_secret", header, now=NOW) == NOW
    with pytest.raises(SignatureError):
        verify(PAYLOAD, "third_secret", header, now=NOW)


def test_payload_must_be_bytes():
    with pytest.raises(TypeError):
        sign('{"a":1}', SECRET)              # a str would invite re-encoding bugs
    with pytest.raises(TypeError):
        verify('{"a":1}', SECRET, "t=1,v1=x")


@pytest.fixture()
def client():
    return TestClient(create_app(SECRET))


def post(client, payload: bytes, header: str | None = None):
    headers = {"content-type": "application/json"}
    if header is not None:
        headers["x-signature"] = header
    return client.post("/webhook", content=payload, headers=headers)


def test_app_accepts_a_signed_event(client):
    r = post(client, PAYLOAD, sign(PAYLOAD, SECRET))
    assert r.status_code == 200
    assert r.json() == {"status": "processed", "id": "evt_1"}


def test_app_rejects_a_bad_signature(client):
    import time

    header = f"t={int(time.time())},v1=deadbeef"   # fresh timestamp, wrong signature
    r = post(client, PAYLOAD, header)
    assert r.status_code == 400
    assert r.json()["error"] == "mismatch"


def test_app_rejects_a_stale_signature(client):
    r = post(client, PAYLOAD, "t=1700000000,v1=deadbeef")
    assert r.status_code == 400
    assert r.json()["error"] == "stale"


def test_app_rejects_a_missing_header(client):
    r = post(client, PAYLOAD, None)
    assert r.status_code == 400
    assert r.json()["error"] == "missing"


def test_replays_are_deduplicated(client):
    header = sign(PAYLOAD, SECRET)
    first = post(client, PAYLOAD, header)
    second = post(client, PAYLOAD, header)
    assert first.json()["status"] == "processed"
    assert second.json()["status"] == "duplicate"
    assert len(client.app.state.processed) == 1


def test_reformatted_body_breaks_the_signature(client):
    """The classic bug: sign the bytes you received, not a re-serialisation."""
    payload = b'{"id":"evt_2","type":"x","n":1}'
    header = sign(payload, SECRET)
    assert post(client, payload, header).status_code == 200
    respaced = b'{"id": "evt_2", "type": "x", "n": 1}'
    r = post(client, respaced, header)
    assert r.status_code == 400
    assert r.json()["error"] == "mismatch"


def test_naive_endpoint_fails_where_the_correct_one_passes(client):
    payload = b'{"b":1,"a":2}'
    header = sign(payload, SECRET)
    headers = {"content-type": "application/json", "x-signature": header}
    assert client.post("/webhook", content=payload, headers=headers).status_code == 200
    r = client.post("/webhook/naive", content=payload, headers=headers)
    assert r.status_code == 400
    assert r.json()["error"] == "mismatch"
