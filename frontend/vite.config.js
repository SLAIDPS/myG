import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const apiTarget = process.env.VITE_API_PROXY_TARGET || "http://127.0.0.1:8443";
const apiPrefixes = [
  "/agents",
  "/alerts",
  "/audit",
  "/auth",
  "/block",
  "/blocked",
  "/commands",
  "/events",
  "/health",
  "/logs",
  "/raw-logs",
  "/stats",
  "/unblock",
  "/v1",
  "/api",
];

const wsTarget = apiTarget.replace(/^http/, "ws");

const proxy = {
  ...Object.fromEntries(
    apiPrefixes.map((prefix) => [
      prefix,
      {
        target: apiTarget,
        changeOrigin: true,
        secure: false,
      },
    ]),
  ),
  "/ws": {
    target: wsTarget,
    changeOrigin: true,
    ws: true,
    secure: false,
  },
};

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    proxy,
  },
  test: {
    environment: "jsdom",
    globals: true,
    testTimeout: 10000,
    hookTimeout: 10000,
  },
});
