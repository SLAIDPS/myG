import axios from "axios";

const client = axios.create({
  baseURL: "/api/v1"
});

client.interceptors.request.use((config) => {
  const token = localStorage.getItem("slaid_security_token");
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

export default client;

export async function getStats() {
  const { data } = await client.get("/stats");
  return data;
}

export async function getDashboardStats() {
  const { data } = await client.get("/stats/dashboard");
  return data;
}

export async function getAlerts(params: Record<string, string | number | undefined> = {}) {
  const { data } = await client.get("/alerts", { params });
  return data;
}

export async function updateAlert(alertId: string, status: string, notes?: string) {
  const { data } = await client.post(`/alerts/${alertId}`, { status, notes });
  return data;
}

export async function getLogs(params: Record<string, string | number | undefined> = {}) {
  const { data } = await client.get("/logs", { params });
  return data;
}

export async function getRawLogs(params: Record<string, string | number | undefined> = {}) {
  const { data } = await client.get("/raw-logs", { params });
  return data;
}

export async function analyzeLog(payload: Record<string, unknown>) {
  const { data } = await client.post("/ai/analyze", payload);
  return data;
}
