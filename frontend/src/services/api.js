function normalizeApiBase(value) {
  if (!value) {
    return "";
  }
  return value.replace(/\/+$/, "");
}

function resolveApiBase() {
  const configuredBase = normalizeApiBase(import.meta.env.VITE_API_BASE);
  if (configuredBase) {
    return configuredBase;
  }
  if (import.meta.env.DEV) {
    return "";
  }
  if (typeof window !== "undefined" && window.location?.hostname) {
    return `${window.location.protocol}//${window.location.hostname}:8000`;
  }
  return "http://127.0.0.1:8000";
}

const API_BASE = resolveApiBase();
const REQUEST_TIMEOUT_MS = 5000;
let AUTH_TOKEN = null;

export function setAuthToken(token) {
  AUTH_TOKEN = token || null;
}

export function clearAuthToken() {
  AUTH_TOKEN = null;
}

async function request(path, options = {}) {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  const headers = new Headers(options.headers || {});
  if (AUTH_TOKEN) {
    headers.set("Authorization", `Bearer ${AUTH_TOKEN}`);
  }

  try {
    const response = await fetch(`${API_BASE}${path}`, {
      ...options,
      headers,
      credentials: "include",
      signal: controller.signal,
      });
    if (!response.ok) {
      let parsedError = null;
      const contentType = response.headers.get("content-type") || "";
      try {
        if (contentType.includes("application/json")) {
          parsedError = await response.json();
        } else {
          const text = await response.text();
          parsedError = text || null;
        }
      } catch {
        parsedError = null;
      }

      let message = `Request failed: ${response.status}`;
      if (typeof parsedError === "string" && parsedError.trim()) {
        message = parsedError.trim();
      } else if (parsedError && typeof parsedError === "object") {
        if (typeof parsedError.detail === "string") {
          message = parsedError.detail;
        } else if (parsedError.detail && typeof parsedError.detail === "object") {
          message = parsedError.detail.message || parsedError.detail.error || message;
        } else if (typeof parsedError.message === "string") {
          message = parsedError.message;
        }
      }

      const error = new Error(message);
      error.status = response.status;
      error.body = parsedError;
      throw error;
    }
    return response.json();
  } catch (error) {
    if (error.name === "AbortError") {
      throw new Error(`Request timed out after ${REQUEST_TIMEOUT_MS}ms`);
    }
    if (error instanceof TypeError && /failed to fetch/i.test(error.message || "")) {
      const target =
        API_BASE || (typeof window !== "undefined" && window.location?.origin) || "the current origin";
      throw new Error(
        `Unable to reach the SLAID API at ${target}. Check that the backend is running and that browser access to the API is allowed.`,
      );
    }
    throw error;
  } finally {
    clearTimeout(timeoutId);
  }
}

export function getLogs() {
  return request("/logs");
}

export function clearLogs() {
  return request("/logs", {
    method: "DELETE",
  });
}

export function getAlerts() {
  return request("/alerts");
}

export function getAlertExportUrl(reviewStatus) {
  const params = new URLSearchParams();
  if (reviewStatus) params.set("review_status", reviewStatus);
  const query = params.toString();
  return `${API_BASE}${query ? `/alerts/export?${query}` : "/alerts/export"}`;
}

export function getLogExportUrl(status) {
  const params = new URLSearchParams();
  if (status && status !== "all") params.set("status", status);
  const query = params.toString();
  return `${API_BASE}${query ? `/logs/export?${query}` : "/logs/export"}`;
}

export function getRawLogExportUrl(logType) {
  const params = new URLSearchParams();
  if (logType && logType !== "all") params.set("log_type", logType);
  const query = params.toString();
  return `${API_BASE}${query ? `/raw-logs/export?${query}` : "/raw-logs/export"}`;
}

export function getCommandExportUrl(agentName, status) {
  const params = new URLSearchParams();
  if (agentName) params.set("agent_name", agentName);
  if (status && status !== "all") params.set("status", status);
  const query = params.toString();
  return `${API_BASE}${query ? `/commands/export?${query}` : "/commands/export"}`;
}

export function getBlockedExportUrl() {
  return `${API_BASE}/blocked/export`;
}

export function getAgentExportUrl() {
  return `${API_BASE}/agents/export`;
}

export function revokeAgent(agentName, reason) {
  return request(`/agents/${agentName}/revoke`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ reason: reason || null }),
  });
}

export function rotateAgentSecret(agentName, reason) {
  return request(`/agents/${agentName}/rotate-secret`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ reason: reason || null }),
  });
}

export function reviewAlert(alertId, payload) {
  return request(`/alerts/${alertId}/review`, {
    method: "PATCH",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
  });
}

export function getStats() {
  return request("/stats");
}

export function getHealth() {
  return request("/health");
}

export function getAuthToken() {
  return AUTH_TOKEN;
}

export function getLiveStreamUrl() {
  let base = API_BASE;
  if (!base) {
    base = typeof window !== "undefined" && window.location?.origin && window.location.origin !== "null" ? window.location.origin : "http://127.0.0.1:8000";
  }
  if (!base || base.startsWith("about:")) base = "http://127.0.0.1:8000";
  const wsBase = base.replace(/^https?/, (match) => match === "https" ? "wss" : "ws");
  return `${wsBase}/ws`;
}

export function getAuthProviders() {
  return request("/auth/providers");
}

export function getCurrentUser() {
  return request("/auth/me");
}

export function getAgents() {
  return request("/agents");
}

export function getBlockedIPs() {
  return request("/blocked");
}

export function getRawLogs() {
  return request("/raw-logs");
}

export function getEnterpriseAlerts(params = {}) {
  const search = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== "") search.set(key, String(value));
  });
  const query = search.toString();
  return request(query ? `/v1/alerts?${query}` : "/v1/alerts");
}

export function searchEnterpriseEvents(params = {}) {
  const search = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== "") search.set(key, String(value));
  });
  const query = search.toString();
  return request(query ? `/v1/events/search?${query}` : "/v1/events/search");
}

export function getRawArchives(params = {}) {
  const search = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== "") search.set(key, String(value));
  });
  const query = search.toString();
  return request(query ? `/v1/raw-archives?${query}` : "/v1/raw-archives");
}

export function getCollectors(params = {}) {
  const search = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== "") search.set(key, String(value));
  });
  const query = search.toString();
  return request(query ? `/v1/collectors?${query}` : "/v1/collectors");
}

export function getAuditEvents(limit = 200) {
  const params = new URLSearchParams();
  if (limit) params.set("limit", String(limit));
  const query = params.toString();
  return request(query ? `/audit?${query}` : "/audit");
}

export function getCommands(agentName, status) {
  const params = new URLSearchParams();
  if (agentName) params.set("agent_name", agentName);
  if (status) params.set("status", status);
  const query = params.toString();
  return request(query ? `/commands?${query}` : "/commands");
}

export function createCommand(payload) {
  return request("/commands", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
  });
}

export function blockIP(payload) {
  return request("/block", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
  });
}

export function unblockIP(ip, agentName, reason) {
  return request("/unblock", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ ip, agent_name: agentName || null, reason: reason || null }),
  });
}

export function login(payload) {
  return request("/auth/login", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
  });
}

export function logout() {
  return request("/auth/logout", {
    method: "POST",
  });
}

export function getOidcStartUrl() {
  return `${API_BASE}/auth/oidc/start`;
}
