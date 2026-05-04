import axios from "axios";

const client = axios.create({
  baseURL: "/api/v1"
});

client.interceptors.request.use((config) => {
  const token = localStorage.getItem("slaid_admin_token");
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

client.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      localStorage.removeItem("slaid_admin_token");
      window.location.href = "/";
    }
    return Promise.reject(error);
  }
);

export default client;

export async function getStats() {
  const { data } = await client.get("/stats");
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

export async function getCommands(params: Record<string, string | number | undefined> = {}) {
  const { data } = await client.get("/commands", { params });
  return data;
}

export async function createCommand(payload: Record<string, unknown>) {
  const { data } = await client.post("/commands", payload);
  return data;
}

export async function getConfig() {
  const { data } = await client.get("/config");
  return data;
}

export async function updateThresholds(payload: Record<string, unknown>) {
  const { data } = await client.post("/config/thresholds", payload);
  return data;
}

export async function getUsers() {
  const { data } = await client.get("/users");
  return data;
}

export async function createUser(payload: Record<string, unknown>) {
  const { data } = await client.post("/users", payload);
  return data;
}

export async function getAudit() {
  const { data } = await client.get("/audit");
  return data;
}

export async function getMLModel() {
  const { data } = await client.get("/ml-model");
  return data;
}

export async function getNetwork() {
  const { data } = await client.get("/network");
  return data;
}

export async function getBlockedIPs() {
  const { data } = await client.get("/blocked-ips");
  return data;
}

export async function blockIP(payload: Record<string, unknown>) {
  const { data } = await client.post("/blocked-ips", payload);
  return data;
}

export async function unblockIP(ip: string, reason?: string) {
  const { data } = await client.delete(`/blocked-ips/${encodeURIComponent(ip)}`, { params: { reason } });
  return data;
}

export async function getAgents() {
  const { data } = await client.get("/agents");
  return data;
}

export async function registerAgent(payload: Record<string, unknown>) {
  const { data } = await client.post("/agents/register", payload);
  return data;
}

export async function revokeAgent(agentId: string, reason?: string) {
  const { data } = await client.post(`/agents/${encodeURIComponent(agentId)}/revoke`, { reason });
  return data;
}

export async function rotateAgentSecret(agentId: string) {
  const { data } = await client.post(`/agents/${encodeURIComponent(agentId)}/rotate-secret`);
  return data;
}

export async function createExport(resource: string, format = "json", filters: Record<string, unknown> = {}) {
  const { data } = await client.post(`/export/${resource}`, { format, filters });
  return data;
}
