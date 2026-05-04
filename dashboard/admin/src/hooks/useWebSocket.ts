import { useEffect, useState } from "react";

export function useWebSocket(token: string | null) {
  const [events, setEvents] = useState<any[]>([]);

  useEffect(() => {
    if (!token) {
      return;
    }
    let active = true;
    let socket: WebSocket | null = null;
    let attempts = 0;
    let unauthorized = false;

    const connect = () => {
      if (!active || unauthorized) return;
      socket = new WebSocket(`${window.location.protocol === "https:" ? "wss" : "ws"}://${window.location.host}/ws`);
      socket.onopen = () => {
        attempts = 0;
        socket?.send(JSON.stringify({ token }));
      };
      socket.onmessage = (event) => {
        if (!active) return;
        const parsed = JSON.parse(event.data);
        setEvents((current) => [parsed, ...current].slice(0, 100));
      };
      socket.onclose = (event) => {
        if (!active) return;
        if (event.code === 1008) {
          unauthorized = true;
          localStorage.removeItem("slaid_admin_token");
          window.location.href = "/";
          return;
        }
        const delay = Math.min(1000 * (2 ** attempts), 10000);
        attempts += 1;
        window.setTimeout(connect, delay);
      };
    };

    connect();
    return () => {
      active = false;
      socket?.close();
    };
  }, [token]);

  return events;
}
