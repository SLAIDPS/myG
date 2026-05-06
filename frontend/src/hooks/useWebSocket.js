/**
 * useWebSocket – custom hook that manages a WebSocket connection to /ws.
 *
 * Features:
 *  - Token-based auth handshake on open
 *  - Exponential back-off reconnect (max 30 s)
 *  - Emits structured events to the onMessage callback
 *  - Exposes connection status: 'connecting' | 'connected' | 'reconnecting' | 'polling'
 */
import { useEffect, useRef, useCallback, useState } from "react";
import { getLiveStreamUrl, getAuthToken } from "../services/api";

const MIN_BACKOFF_MS = 1_000;
const MAX_BACKOFF_MS = 30_000;

export function useWebSocket({ onMessage, enabled = true }) {
  const [status, setStatus] = useState("connecting");
  const wsRef = useRef(null);
  const backoffRef = useRef(MIN_BACKOFF_MS);
  const reconnectTimer = useRef(null);
  const mountedRef = useRef(true);

  const connect = useCallback(function connectSocket() {
    if (!mountedRef.current || !enabled) return;

    if (typeof window === "undefined" || typeof window.WebSocket !== "function") {
      setStatus("polling");
      return;
    }

    const url = getLiveStreamUrl();
    const ws = new window.WebSocket(url);
    wsRef.current = ws;
    setStatus("connecting");

    ws.onopen = () => {
      ws.send(JSON.stringify({ token: getAuthToken() || "" }));
    };

    ws.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        if (msg.type === "ready") {
          if (mountedRef.current) {
            setStatus("connected");
            backoffRef.current = MIN_BACKOFF_MS; // reset back-off on success
          }
        }
        if (mountedRef.current) {
          onMessage(msg);
        }
      } catch {
        // ignore parse errors
      }
    };

    ws.onerror = () => {
      if (mountedRef.current) setStatus("reconnecting");
    };

    ws.onclose = () => {
      if (!mountedRef.current) return;
      setStatus("reconnecting");
      const delay = backoffRef.current;
      backoffRef.current = Math.min(delay * 2, MAX_BACKOFF_MS);
      reconnectTimer.current = setTimeout(connectSocket, delay);
    };
  }, [enabled, onMessage]);

  useEffect(() => {
    mountedRef.current = true;
    connect();
    return () => {
      mountedRef.current = false;
      clearTimeout(reconnectTimer.current);
      if (wsRef.current) {
        wsRef.current.onclose = null; // prevent reconnect on intentional close
        wsRef.current.close();
      }
    };
  }, [connect]);

  return status;
}
