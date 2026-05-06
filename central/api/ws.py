from __future__ import annotations

import logging

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from central.auth import decode_access_token

log = logging.getLogger("slaid.central.api.ws")

router = APIRouter(tags=["ws"])


@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket) -> None:
    await websocket.accept()
    try:
        # First message must carry the auth token
        try:
            auth_message = await websocket.receive_json()
        except WebSocketDisconnect:
            return
        except Exception:
            try:
                await websocket.close(code=1002, reason="Bad handshake")
            except Exception:
                pass
            return

        token = auth_message.get("token", "")
        try:
            decode_access_token(token)
        except (ValueError, Exception):
            log.warning("WebSocket auth rejected – invalid token")
            await websocket.close(code=1008, reason="Unauthorized")
            return

        log.debug("WebSocket client authenticated")

        # Stream events until the client disconnects
        async for message in websocket.app.state.events.stream():
            await websocket.send_text(message)

    except WebSocketDisconnect:
        log.debug("WebSocket client disconnected normally")
    except Exception:
        log.exception("WebSocket handler error")
        try:
            await websocket.close(code=1011)
        except Exception:
            pass
