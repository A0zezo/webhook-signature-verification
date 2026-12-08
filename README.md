# webhook-signature-verification

HMAC-SHA256 webhook signatures with a timestamp tolerance window, secret rotation, replay de-duplication, and the raw-body rule that most integrations get wrong.

## What is here

- `webhooks/signing.py` - `sign` (header `t=<unix>,v1=<hex>` over `"<t>." + raw_body`), `parse_header`, `verify` with `stale` / `future` / `mismatch` / `missing` / `malformed` reasons, constant-time comparison, and acceptance of several `v1` values for rotation.
- `webhooks/app.py` - `POST /webhook` verifies the exact bytes received and de-duplicates by event id; `POST /webhook/naive` re-serialises the parsed JSON first and demonstrates the bug.
- `tests/test_webhooks.py` - roundtrip, tampered body, wrong secret, both timestamp directions and the exact tolerance boundary, malformed headers, rotation, type checks, and the endpoint behaviour including replay and the reformatted-body failure.
- `demo.py` - the accept/reject table, rotation, the endpoint behaviour, the naive-versus-correct comparison and verification cost.

## Run it

```
pip install fastapi httpx pytest
python3 -m pytest -q
python3 demo.py
```

## Real output (`python3 demo.py`, this machine)

```
event body: {"id":"evt_100","type":"order.paid","amount":4200}
signature header: t=1700000000,v1=863187566abdf30600f24088...
it covers: 't=.' + raw body, HMAC-SHA256 with the shared secret

case                           result     reason
valid, now                     accepted  
body edited by one byte        rejected   mismatch
wrong secret                   rejected   mismatch
replayed 301s later            rejected   stale
replayed 300s later            accepted  
timestamp 400s in the future   rejected   future
header missing                 rejected   missing

secret rotation: header carries 2 signatures -> old secret accepted, new secret accepted

endpoint behaviour
  first delivery   -> 200 {'status': 'processed', 'id': 'evt_100'}
  replay           -> 200 {'status': 'duplicate', 'id': 'evt_100'}
  bad signature    -> 400 {'error': 'mismatch'}
  events processed: 1

why the raw bytes matter (body without spaces):
  /webhook (raw bytes)          -> 200
  /webhook/naive (json.dumps)   -> 400 {'error': 'mismatch'}

verify cost: 3.0 us per call over 2000 calls (HMAC-SHA256 + constant-time compare)
```

Tests: `14 passed, 1 warning in 0.21s` (the suite prints one Starlette deprecation warning about `httpx` in this environment; it does not affect results)

## What the numbers say

- Every rejection carries a reason: one edited byte or the wrong secret gives `mismatch`, 301 seconds of delay gives `stale`, 400 seconds of clock skew gives `future`, and a missing header gives `missing`. At exactly 300 seconds the request is still accepted, which is the boundary the tests pin down.
- Rotation works because the header can carry two `v1` values: the same request verifies under the old and the new secret, so a secret can be changed without a window of failures.
- Replays are de-duplicated by event id: the second delivery returns `{"status": "duplicate"}` and the processed list stays at one entry.
- The naive endpoint shows the classic bug: a body written without spaces (`{"b":1,"a":2}`) verifies at `/webhook` (200) and fails at `/webhook/naive` (400) because `json.dumps` re-serialises it with spaces. Sign and verify the bytes you received.
- Verification costs about 3 microseconds, so signature checking is never the reason a webhook endpoint is slow.

## Limits

- The de-duplication store is an in-memory set: it is per process, lost on restart, and does not coordinate across replicas. Production needs a shared store with a TTL.
- One shared secret, no key ids, no asymmetric signatures, no nonce.
- No body size limit, no rate limiting, no queue in front of the handler, so a burst of deliveries is handled inline.
- The signature scheme is compatible with the common `t=,v1=` format but is not verified against any specific vendor's implementation.
