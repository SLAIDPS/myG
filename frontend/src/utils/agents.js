const OFFLINE_AFTER_MS = 600_000;

export const SYSTEM_ROLES = new Set(["traffic_monitor", "anomaly_detector", "signature_detector", "orchestrator"]);

function parseTimestamp(value) {
  const epoch = new Date(value).getTime();
  return Number.isNaN(epoch) ? null : epoch;
}

export function getAgentDisplayStatus(agent) {
  if (!agent) return "offline";
  if (agent.revoked_at || agent.status === "revoked") return "revoked";
  if (agent.last_error || agent.status === "error") return "error";
  if (agent.status === "offline") return "offline";

  const lastSeenAt = parseTimestamp(agent.last_seen);
  if (lastSeenAt === null) {
    return "active";
  }

  const age = Date.now() - lastSeenAt;
  if (age > OFFLINE_AFTER_MS) return "offline";
  return "active";
}

export function getAgentStatusBadgeClass(status) {
  switch (status) {
    case "active":
    case "stale":
      return "badge-success";
    case "offline":
    case "revoked":
      return "badge-neutral";
    case "error":
      return "badge-danger";
    default:
      return "badge-info";
  }
}

export function summarizeAgentHealth(agents = []) {
  return agents.reduce(
    (acc, agent) => {
      const status = getAgentDisplayStatus(agent);
      acc[status] = (acc[status] || 0) + 1;
      return acc;
    },
    { active: 0, offline: 0, revoked: 0, error: 0 },
  );
}
