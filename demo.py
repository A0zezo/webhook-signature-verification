import time

from fastapi.testclient import TestClient

from webhooks import SignatureError, create_app, parse_header, sign, verify
from webhooks.app import SECRET

EVENT = b'{"id":"evt_100","type":"order.paid","amount":4200}'
NOW = 1_700_000_000

header = sign(EVENT, SECRET, timestamp=NOW)
ts, sigs = parse_header(header)
print(f"event body: {EVENT.decode()}")
print(f"signature header: t={ts},v1={sigs[0][:24]}...")
print(f"it covers: 't=.' + raw body, HMAC-SHA256 with the shared secret\n")

cases = [
    ("valid, now", EVENT, SECRET, header, NOW),
    ("body edited by one byte", EVENT.replace(b"4200", b"4201"), SECRET, header, NOW),
    ("wrong secret", EVENT, "whsec_other", header, NOW),
    ("replayed 301s later", EVENT, SECRET, header, NOW + 301),
    ("replayed 300s later", EVENT, SECRET, header, NOW + 300),
    ("timestamp 400s in the future", EVENT, SECRET, header, NOW - 400),
    ("header missing", EVENT, SECRET, None, NOW),
]
print(f"{'case':<30} {'result':<10} reason")
for label, payload, secret, hdr, now in cases:
    try:
        verify(payload, secret, hdr, now=now)
        print(f"{label:<30} {'accepted':<10}")
    except SignatureError as exc:
        print(f"{label:<30} {'rejected':<10} {exc.reason}")

old_sig = parse_header(sign(EVENT, "whsec_old", timestamp=NOW))[1][0]
rotated = f"t={NOW},v1={old_sig},v1={sigs[0]}"
print(f"\nsecret rotation: header carries 2 signatures -> "
      f"old secret {verify(EVENT, 'whsec_old', rotated, now=NOW) and 'accepted'}, "
      f"new secret {verify(EVENT, SECRET, rotated, now=NOW) and 'accepted'}")

client = TestClient(create_app(SECRET))
fresh = sign(EVENT, SECRET)


def post(payload, hdr, path="/webhook"):
    headers = {"content-type": "application/json"}
    if hdr:
        headers["x-signature"] = hdr
    return client.post(path, content=payload, headers=headers)


print("\nendpoint behaviour")
r1 = post(EVENT, fresh)
r2 = post(EVENT, fresh)
r3 = post(EVENT, f"t={int(time.time())},v1=deadbeef")
print(f"  first delivery   -> {r1.status_code} {r1.json()}")
print(f"  replay           -> {r2.status_code} {r2.json()}")
print(f"  bad signature    -> {r3.status_code} {r3.json()}")
print(f"  events processed: {len(client.app.state.processed)}")

tricky = b'{"b":1,"a":2}'
hdr = sign(tricky, SECRET)
print("\nwhy the raw bytes matter (body without spaces):")
print(f"  /webhook (raw bytes)          -> {post(tricky, hdr).status_code}")
print(f"  /webhook/naive (json.dumps)   -> {post(tricky, hdr, '/webhook/naive').status_code} "
      f"{post(tricky, hdr, '/webhook/naive').json()}")

n = 2000
t0 = time.perf_counter()
for _ in range(n):
    verify(EVENT, SECRET, header, now=NOW)
us = (time.perf_counter() - t0) / n * 1e6
print(f"\nverify cost: {us:.1f} us per call over {n} calls (HMAC-SHA256 + constant-time compare)")
