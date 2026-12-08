"""FastAPI endpoints that verify webhook signatures on the raw body.

/webhook        verifies the exact bytes received, then de-duplicates by event id
/webhook/naive  parses JSON first and re-serialises it, which breaks the signature
"""
from __future__ import annotations

import json

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .signing import SignatureError, verify

SECRET = "whsec_test_secret"


def create_app(secret: str = SECRET) -> FastAPI:
    app = FastAPI(title="Webhook signature verification", version="1.0.0")
    app.state.secret = secret
    app.state.seen: set[str] = set()
    app.state.processed: list[dict] = []

    @app.post("/webhook")
    async def webhook(request: Request):
        body = await request.body()          # raw bytes, never re-encoded
        header = request.headers.get("x-signature")
        try:
            verify(body, app.state.secret, header)
        except SignatureError as exc:
            return JSONResponse({"error": exc.reason}, status_code=400)
        event = json.loads(body)
        event_id = event.get("id")
        if event_id in app.state.seen:
            return {"status": "duplicate", "id": event_id}
        app.state.seen.add(event_id)
        app.state.processed.append(event)
        return {"status": "processed", "id": event_id}

    @app.post("/webhook/naive")
    async def naive(request: Request):
        body = await request.body()
        header = request.headers.get("x-signature")
        payload = json.loads(body)
        reserialised = json.dumps(payload).encode()   # the bug this endpoint demonstrates
        try:
            verify(reserialised, app.state.secret, header)
        except SignatureError as exc:
            return JSONResponse({"error": exc.reason}, status_code=400)
        return {"status": "processed"}

    return app


app = create_app()
