import { useEffect, useState } from "react";
import { formatUTC } from "../utils/utc";

import { createCommand, getCommandExportUrl } from "../services/api";

const ADMIN_ACTIONS = ["kill_process", "block_ip", "unblock_ip"];
const SECURITY_ACTIONS = ["block_ip", "unblock_ip"];

function formatTime(value) {
  return value ? formatUTC(value) : null;
}

function CommandsPanel({ commands = [], agents = [], onRefresh, userRole = "admin", userName = "" }) {
  const allowedActions = userRole === "admin" ? ADMIN_ACTIONS : SECURITY_ACTIONS;
  const [agentName, setAgentName] = useState(agents[0]?.name || "");
  const [createdBy, setCreatedBy] = useState(userName || "dashboard");
  const [action, setAction] = useState(() => (userRole === "admin" ? "kill_process" : "block_ip"));
  const [target, setTarget] = useState("");
  const [reason, setReason] = useState("");
  const [confirmDangerous, setConfirmDangerous] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const [actionFilter, setActionFilter] = useState("all");
  const [query, setQuery] = useState("");
  const requiresConfirmation = action === "kill_process" || action === "block_ip";

  useEffect(() => {
    if (userName) {
      setCreatedBy(userName);
    }
  }, [userName]);

  useEffect(() => {
    if (!allowedActions.includes(action)) {
      setAction(allowedActions[0]);
    }
  }, [allowedActions, action]);

  useEffect(() => {
    if (!agents.length) {
      return;
    }
    if (!agentName || !agents.some((agent) => agent.name === agentName)) {
      setAgentName(agents[0].name);
    }
  }, [agents, agentName]);

  async function handleSubmit(event) {
    event.preventDefault();
    if (requiresConfirmation && !confirmDangerous) {
      setError("Confirm the command before queueing it");
      return;
    }
    setSubmitting(true);
    setError("");
    try {
      await createCommand({
        agent_name: agentName,
        action,
        target,
        payload: action === "kill_process" ? `pkill -f ${target}` : undefined,
        created_by: createdBy,
        reason: reason || undefined,
        source: "dashboard",
      });
      setTarget("");
      setReason("");
      setConfirmDangerous(false);
      onRefresh?.();
    } catch (submitError) {
      setError("Failed to queue command");
    } finally {
      setSubmitting(false);
    }
  }

  const searchTerm = query.trim().toLowerCase();
  const exportUrl = getCommandExportUrl("", statusFilter);
  const displayedCommands = commands.filter((command) => {
    const matchesStatus = statusFilter === "all" ? true : command.status === statusFilter;
    const matchesAction = actionFilter === "all" ? true : command.action === actionFilter;
    const haystack = `${command.agent_name} ${command.action} ${command.target || ""} ${command.created_by || ""} ${command.reason || ""}`.toLowerCase();
    const matchesQuery = searchTerm ? haystack.includes(searchTerm) : true;
    return matchesStatus && matchesAction && matchesQuery;
  });
  const pendingCount = commands.filter((command) => command.status === "pending" || command.status === "dispatched").length;
  const completedCount = commands.filter((command) => command.status === "completed").length;
  const failedCount = commands.filter((command) => command.status === "failed").length;
  const submitButtonClass = action === "unblock_ip" ? "btn-secondary" : "btn-danger";

  return (
    <div style={{ display: "grid", gap: 24 }}>
      <div className="glass-card" style={{ overflow: "hidden" }}>
        <div style={{ padding: "20px 24px", borderBottom: "1px solid var(--color-border-subtle)" }}>
          <h2 style={{ fontWeight: 700, fontSize: 16, color: "var(--color-text-primary)" }}>Manual Command</h2>
          <p style={{ marginTop: 4, fontSize: 12, color: "var(--color-text-muted)" }}>
            Allowed actions are constrained by the backend allowlist
          </p>
        </div>
        <form onSubmit={handleSubmit} style={{ padding: 24, display: "grid", gap: 16 }}>
          <div className="form-grid">
            <label className="form-field">
              <span>Created By</span>
              <input value={createdBy} onChange={(event) => setCreatedBy(event.target.value)} className="form-input" placeholder="dashboard" />
            </label>

            <label className="form-field">
              <span>Agent</span>
              <select value={agentName} onChange={(event) => setAgentName(event.target.value)} className="form-input">
                <option value="">Select agent</option>
                {agents.map((agent) => (
                  <option key={agent.id} value={agent.name}>{agent.name}</option>
                ))}
              </select>
            </label>

            <label className="form-field">
              <span>Action</span>
              <select value={action} onChange={(event) => setAction(event.target.value)} className="form-input">
                {allowedActions.map((value) => (
                  <option key={value} value={value}>{value}</option>
                ))}
              </select>
            </label>
          </div>

          <label className="form-field">
            <span>Target</span>
            <input
              value={target}
              onChange={(event) => setTarget(event.target.value)}
              className="form-input"
              placeholder={action === "kill_process" ? "process-name" : "203.0.113.44"}
            />
          </label>

          <label className="form-field">
            <span>Reason</span>
            <input
              value={reason}
              onChange={(event) => setReason(event.target.value)}
              className="form-input"
              placeholder="Why this command is being sent"
            />
          </label>

          {requiresConfirmation && (
            <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12, color: "var(--color-text-secondary)" }}>
              <input type="checkbox" checked={confirmDangerous} onChange={(event) => setConfirmDangerous(event.target.checked)} />
              I confirm this command can affect the monitored host
            </label>
          )}

          {error && <div style={{ color: "var(--color-danger)", fontSize: 12 }}>{error}</div>}

          <div>
            <button type="submit" className={submitButtonClass} disabled={submitting || !agentName || !target}>
              {submitting ? "Queueing..." : "Queue Command"}
            </button>
          </div>
        </form>
      </div>

      <div className="glass-card" style={{ overflow: "hidden" }}>
        <div style={{ padding: "20px 24px", borderBottom: "1px solid var(--color-border-subtle)", display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
          <div style={{ display: "grid", gap: 8 }}>
            <h2 style={{ fontWeight: 700, fontSize: 16, color: "var(--color-text-primary)" }}>Command Queue</h2>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              <span className="badge badge-warning">pending: {pendingCount}</span>
              <span className="badge badge-success">completed: {completedCount}</span>
              <span className="badge badge-danger">failed: {failedCount}</span>
            </div>
          </div>
          <div style={{ display: "grid", gap: 8, justifyItems: "end" }}>
            <div style={{ display: "flex", gap: 6 }}>
              {["all", "pending", "dispatched", "completed", "failed"].map((value) => (
                <button
                  key={value}
                  type="button"
                  onClick={() => setStatusFilter(value)}
                  className={statusFilter === value ? "btn-secondary" : "filter-chip"}
                >
                  {value}
                </button>
              ))}
            </div>
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              className="form-input"
              placeholder="Search agent, action, target"
              style={{ minWidth: 240 }}
            />
            <select value={actionFilter} onChange={(event) => setActionFilter(event.target.value)} className="form-input" style={{ minWidth: 160 }}>
              {["all", "block_ip", "unblock_ip", "kill_process"].map((value) => (
                <option key={value} value={value}>{value}</option>
              ))}
            </select>
            <a href={exportUrl} target="_blank" rel="noreferrer" className="filter-chip" style={{ textDecoration: "none" }}>
              export
            </a>
          </div>
        </div>
        <div className="table-scroll">
          <table style={{ width: "100%", borderCollapse: "collapse" }}>
            <thead>
              <tr style={{ borderBottom: "1px solid var(--color-border-subtle)" }}>
                {["ID", "Agent", "Action", "Target", "Created By", "Reason", "Status", "Timeline", "Result"].map((label) => (
                  <th key={label} style={{ padding: "12px 16px", textAlign: "left", fontSize: 11, color: "var(--color-text-muted)", textTransform: "uppercase" }}>{label}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {displayedCommands.length === 0 ? (
                <tr><td colSpan={9} style={{ padding: 32, textAlign: "center", color: "var(--color-text-muted)" }}>No commands yet</td></tr>
              ) : displayedCommands.map((command) => (
                <tr key={command.id} className="log-row">
                  <td style={{ padding: "12px 16px" }}><span className="mono">{command.id}</span></td>
                  <td style={{ padding: "12px 16px" }}>{command.agent_name}</td>
                  <td style={{ padding: "12px 16px" }}>{command.action}</td>
                  <td style={{ padding: "12px 16px" }}><span className="mono">{command.target || "-"}</span></td>
                  <td style={{ padding: "12px 16px" }}>{command.created_by || "-"}</td>
                  <td style={{ padding: "12px 16px", color: "var(--color-text-secondary)", maxWidth: 260 }}>{command.reason || "-"}</td>
                  <td style={{ padding: "12px 16px" }}>
                    <span className={`badge ${command.status === "completed" ? "badge-success" : command.status === "failed" ? "badge-danger" : "badge-warning"}`}>
                      {command.status}
                    </span>
                  </td>
                  <td style={{ padding: "12px 16px", color: "var(--color-text-secondary)" }}>
                    <div style={{ display: "grid", gap: 4, fontSize: 12 }}>
                      <span>{formatTime(command.created_at) ? `Created ${formatTime(command.created_at)}` : "Creation time unavailable"}</span>
                      <span>{command.executed_at ? `Executed ${formatTime(command.executed_at)}` : command.dispatched_at ? `Dispatched ${formatTime(command.dispatched_at)}` : "Pending dispatch"}</span>
                    </div>
                  </td>
                  <td style={{ padding: "12px 16px", color: "var(--color-text-secondary)" }}>{command.result || "-"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

export default CommandsPanel;
