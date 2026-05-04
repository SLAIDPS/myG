import { useState } from "react";
import { formatUTC } from "../utils/utc";
import { formatRelativeTimestamp } from "../utils/time";
import { getAgentExportUrl, revokeAgent, rotateAgentSecret } from "../services/api";
import { SYSTEM_ROLES, getAgentDisplayStatus, getAgentStatusBadgeClass, summarizeAgentHealth } from "../utils/agents";

function TimeStack({ value }) {
  if (!value) {
    return <span className="mono">—</span>;
  }

  return (
    <div style={{ display: "grid", gap: 3 }}>
      <span>{formatUTC(value)}</span>
      <span style={{ fontSize: 11, color: "var(--color-text-muted)" }}>{formatRelativeTimestamp(value)}</span>
    </div>
  );
}

function AgentsPanel({ agents = [], canManageAgents = true }) {
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const [busyAgentId, setBusyAgentId] = useState(null);
  const [notice, setNotice] = useState("");
  const exportUrl = canManageAgents ? getAgentExportUrl() : null;
  const systemAgentCount = agents.filter((agent) => SYSTEM_ROLES.has(agent.role)).length;
  const hostAgents = agents.filter((agent) => !SYSTEM_ROLES.has(agent.role));
  const hostAgentCount = hostAgents.length;
  const statusCounts = summarizeAgentHealth(hostAgents);
  const displayedAgents = agents.filter((agent) => {
    const displayStatus = getAgentDisplayStatus(agent);
    const matchesStatus = statusFilter === "all" ? true : displayStatus === statusFilter;
    const searchTerm = query.trim().toLowerCase();
    const haystack = `${agent.name} ${agent.host || ""} ${agent.role} ${agent.os_type || ""} ${agent.campus_id || ""} ${agent.site_id || ""} ${agent.collector_id || ""} ${agent.state_reason || ""}`.toLowerCase();
    const matchesQuery = searchTerm ? haystack.includes(searchTerm) : true;
    return matchesStatus && matchesQuery;
  });

  async function handleRevoke(agent) {
    setBusyAgentId(agent.id);
    setNotice("");
    try {
      await revokeAgent(agent.name, "Revoked from dashboard");
      setNotice(`Revoked ${agent.name}. The host must be re-enrolled with a fresh secret.`);
    } catch {
      setNotice(`Failed to revoke ${agent.name}`);
    } finally {
      setBusyAgentId(null);
    }
  }

  async function handleRotate(agent) {
    setBusyAgentId(agent.id);
    setNotice("");
    try {
      const result = await rotateAgentSecret(agent.name, "Rotated from dashboard");
      setNotice(`New secret for ${agent.name}: ${result.agent_secret}`);
    } catch {
      setNotice(`Failed to rotate secret for ${agent.name}`);
    } finally {
      setBusyAgentId(null);
    }
  }

  const columns = [
    "Name",
    "Host",
    "Role",
    "Status",
    "Reason",
    "Started",
    "Last Seen",
    "Events",
    ...(canManageAgents ? ["Action"] : []),
  ];

  return (
    <div className="glass-card" style={{ overflow: "hidden" }}>
      <div style={{ padding: "20px 24px", borderBottom: "1px solid var(--color-border-subtle)", display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
        <div style={{ display: "grid", gap: 8 }}>
          <h2 style={{ fontWeight: 700, fontSize: 16, color: "var(--color-text-primary)" }}>Agent Health</h2>
          <div style={{ fontSize: 12, color: "var(--color-text-muted)", lineHeight: 1.5, maxWidth: 520 }}>
            System components are backend services. Host agents are the enrolled devices collecting logs from other machines.
            These counts track enrolled host agents; system components are listed separately.
            Active means the frontend treats the host as online, including agents with older heartbeats; offline means the agent has gone silent, and error means the agent reported a problem.
          </div>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <span className="badge badge-success">active: {statusCounts.active || 0}</span>
            <span className="badge badge-neutral">offline: {statusCounts.offline || 0}</span>
            <span className="badge badge-neutral">revoked: {statusCounts.revoked || 0}</span>
            <span className="badge badge-danger">error: {statusCounts.error || 0}</span>
            <span className="badge badge-info">system: {systemAgentCount}</span>
            <span className="badge badge-info">host: {hostAgentCount}</span>
            {!canManageAgents && <span className="badge badge-info">read-only</span>}
          </div>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <input
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            className="form-input"
            placeholder="Search agents"
            style={{ minWidth: 200 }}
          />
          <select value={statusFilter} onChange={(event) => setStatusFilter(event.target.value)} className="form-input" style={{ minWidth: 120 }}>
            {["all", "active", "offline", "revoked", "error"].map((value) => (
              <option key={value} value={value}>{value}</option>
            ))}
          </select>
          {canManageAgents ? (
            <a href={exportUrl} target="_blank" rel="noreferrer" className="filter-chip" style={{ textDecoration: "none" }}>
              export
            </a>
          ) : (
            <span className="filter-chip" aria-hidden="true">
              roster only
            </span>
          )}
        </div>
      </div>
      {notice && (
        <div style={{ padding: "12px 24px", fontSize: 12, color: "var(--color-text-secondary)", borderBottom: "1px solid var(--color-border-subtle)" }}>
          <span className="mono">{notice}</span>
        </div>
      )}
      <div className="table-scroll">
        <table style={{ width: "100%", borderCollapse: "collapse" }}>
          <thead>
            <tr style={{ borderBottom: "1px solid var(--color-border-subtle)" }}>
              {columns.map((label) => (
                <th key={label} style={{ padding: "12px 16px", textAlign: "left", fontSize: 11, color: "var(--color-text-muted)", textTransform: "uppercase", whiteSpace: "nowrap" }}>
                  {label}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {displayedAgents.length === 0 ? (
              <tr>
                <td colSpan={columns.length} style={{ padding: 32, textAlign: "center", color: "var(--color-text-muted)" }}>
                  No agents registered
                </td>
              </tr>
            ) : displayedAgents.map((agent) => {
              const displayStatus = getAgentDisplayStatus(agent);
              return (
                <tr key={agent.id} className="log-row">
                  <td style={{ padding: "12px 16px" }}>{agent.name}</td>
                  <td style={{ padding: "12px 16px" }}>{agent.host || "-"}</td>
                  <td style={{ padding: "12px 16px" }}>
                    <div style={{ display: "grid", gap: 4 }}>
                      <span>{agent.role}</span>
                      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                        <span className={`badge ${SYSTEM_ROLES.has(agent.role) ? "badge-info" : "badge-success"}`}>
                          {SYSTEM_ROLES.has(agent.role) ? "system component" : "host agent"}
                        </span>
                        {agent.os_type && <span className="badge badge-info">{agent.os_type}</span>}
                        {agent.campus_id && <span className="badge badge-info">{agent.campus_id}</span>}
                        {agent.site_id && <span className="badge badge-info">{agent.site_id}</span>}
                        {agent.collector_id && <span className="badge badge-info">{agent.collector_id}</span>}
                        {agent.detect_only && <span className="badge badge-warning">detect-only</span>}
                      </div>
                    </div>
                  </td>
                  <td style={{ padding: "12px 16px" }}>
                    <span className={`badge ${getAgentStatusBadgeClass(displayStatus)}`}>{displayStatus}</span>
                  </td>
                  <td style={{ padding: "12px 16px" }}>
                    <div style={{ display: "grid", gap: 4, maxWidth: 260 }}>
                      <span style={{ fontSize: 12, color: "var(--color-text-primary)" }}>{agent.state_reason || "Heartbeat healthy"}</span>
                      {agent.last_error && <span style={{ fontSize: 11, color: "var(--color-text-muted)" }}>{agent.last_error}</span>}
                    </div>
                  </td>
                  <td style={{ padding: "12px 16px" }}><TimeStack value={agent.started_at} /></td>
                  <td style={{ padding: "12px 16px" }}><TimeStack value={agent.last_seen} /></td>
                  <td style={{ padding: "12px 16px" }}><span className="mono">{agent.events_proc}</span></td>
                  {canManageAgents && (
                    <td style={{ padding: "12px 16px" }}>
                      <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                        <button
                          className="filter-chip"
                          type="button"
                          onClick={() => handleRotate(agent)}
                          disabled={busyAgentId === agent.id}
                        >
                          {busyAgentId === agent.id ? "Working..." : "Rotate Secret"}
                        </button>
                        <button
                          className="btn-danger"
                          type="button"
                          onClick={() => handleRevoke(agent)}
                          disabled={busyAgentId === agent.id || displayStatus === "revoked"}
                        >
                          Revoke
                        </button>
                      </div>
                    </td>
                  )}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export default AgentsPanel;
