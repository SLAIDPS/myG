import React, { useEffect, useState, useRef } from "react";
import { getLogs } from "../services/api";
import { blockIP } from "../services/api";
import { getLogExportUrl } from "../services/api";

const COLUMNS = ["Time", "Source IP", "Agent", "Host", "Source", "Event", "Threat Score", "Status", "Action"];

function parseTimestamp(value) {
  const epoch = new Date(value).getTime();
  return Number.isNaN(epoch) ? 0 : epoch;
}

function scoreValue(value) {
  if (typeof value === "number") return value;
  const parsed = Number(value);
  return Number.isNaN(parsed) ? 0 : parsed;
}

function sortLogs(entries, sortMode = "newest") {
  const sorted = [...entries];
  sorted.sort((a, b) => {
    if (sortMode === "severity") {
      const scoreDelta = scoreValue(b.score) - scoreValue(a.score);
      if (scoreDelta !== 0) return scoreDelta;
      return parseTimestamp(b.created_at) - parseTimestamp(a.created_at);
    }

    const timeDelta = sortMode === "oldest"
      ? parseTimestamp(a.created_at) - parseTimestamp(b.created_at)
      : parseTimestamp(b.created_at) - parseTimestamp(a.created_at);
    if (timeDelta !== 0) return timeDelta;

    return sortMode === "oldest"
      ? (a.id || 0) - (b.id || 0)
      : (b.id || 0) - (a.id || 0);
  });
  return sorted;
}

function getAlertKey(log) {
  return String(log.id ?? `${log.ip}-${log.time}`);
}

function SkeletonRow({ columns = COLUMNS }) {
  const widths = [72, 92, 96, 96, 120, 140, 90, 78, 78];
  return (
    <tr>
      {columns.map((_, i) => (
        <td key={i} style={{ padding: "12px 16px" }}>
          <div className="skeleton" style={{ height: 16, width: widths[i] || 80 }} />
        </td>
      ))}
    </tr>
  );
}

function LogsTable({ defaultAgentName = null, pollingEnabled = true, userRole = "admin", liveRefreshToken = 0, liveUpdatesEnabled = false }) {
  const canManageLogs = userRole === "admin";
  const canExportLogs = userRole === "security";
  const columns = canManageLogs ? COLUMNS : COLUMNS.filter((column) => column !== "Action");
  const [logs, setLogs] = useState([]);
  const [alert, setAlert] = useState(null);
  const [loading, setLoading] = useState(true);
  const [blockedIPs, setBlockedIPs] = useState(new Set());
  const [blockingIP, setBlockingIP] = useState(null);
  const [filter, setFilter] = useState("all");
  const [query, setQuery] = useState("");
  const [logTypeFilter, setLogTypeFilter] = useState("all");
  const [sortMode, setSortMode] = useState("newest");
  const alertSet = useRef(new Set());

  useEffect(() => {
    async function fetchLogs() {
      try {
        const data = await getLogs();
        setLogs(data);
        setLoading(false);

        const latestAttack = sortLogs(data, "newest").find(
          (log) => log.status === "Attack" && !alertSet.current.has(getAlertKey(log))
        );

        if (latestAttack) {
          alertSet.current.add(getAlertKey(latestAttack));
          setAlert(latestAttack);
          setTimeout(() => setAlert(null), 5000);
        }
      } catch (error) {
        console.error("Failed to fetch logs", error);
        setLoading(false);
      }
    }

    fetchLogs();
    if (!pollingEnabled || liveUpdatesEnabled) {
      return undefined;
    }
    const interval = setInterval(fetchLogs, 2000);
    return () => clearInterval(interval);
  }, [pollingEnabled, liveRefreshToken, liveUpdatesEnabled]);

  async function handleBlock(log) {
    if (!canManageLogs) {
      return;
    }
    setBlockingIP(log.ip);
    try {
      await blockIP({
        ip: log.ip,
        agent_name: defaultAgentName || null,
        reason: log.reason || "Blocked from live logs",
      });
      setBlockedIPs((prev) => new Set(prev).add(log.ip));
    } catch (error) {
      console.error("Failed to block IP", error);
    } finally {
      setBlockingIP(null);
    }
  }

  const searchTerm = query.trim().toLowerCase();
  const logTypes = ["all", ...new Set(logs.map((log) => log.log_type).filter(Boolean))];
  const exportUrl = canExportLogs ? getLogExportUrl(filter) : null;
  const attackCount = logs.filter((log) => log.status === "Attack").length;
  const normalCount = logs.length - attackCount;
  const countsByType = logs.reduce((acc, log) => {
    const key = log.log_type || "unknown";
    acc[key] = (acc[key] || 0) + 1;
    return acc;
  }, {});

  const displayed = sortLogs(logs, sortMode).filter((log) => {
    const matchesStatus = filter === "all"
      ? true
      : filter === "attack"
        ? log.status === "Attack"
        : log.status !== "Attack";
    const matchesType = logTypeFilter === "all" ? true : log.log_type === logTypeFilter;
    const haystack = `${log.ip} ${log.agent_name || ""} ${log.host || ""} ${log.source || ""} ${log.event} ${log.reason || ""} ${log.log_type || ""}`.toLowerCase();
    const matchesQuery = searchTerm ? haystack.includes(searchTerm) : true;
    return matchesStatus && matchesType && matchesQuery;
  });

  function getReasonBadge(reason) {
    if (!reason) return null;
    if (reason.includes("multi-stage") || reason.includes("Cross-source")) {
      return <span className="badge badge-danger">Multi-Stage</span>;
    }
    if (reason.includes("Correlated")) {
      return <span className="badge badge-warning">Correlated</span>;
    }
    return null;
  }

  return (
    <>
      {/* Render AlertPopup at top-level so it doesn't affect table layout */}
      {alert && (
        <div
          style={{
            position: "fixed",
            top: 24,
            right: 24,
            zIndex: 9999,
            width: 340,
            background: "linear-gradient(135deg, rgba(255,255,255,0.98), rgba(254,242,242,0.98))",
            border: "1px solid rgba(251,113,133,0.22)",
            borderRadius: 16,
            padding: "18px 20px",
            boxShadow: "0 16px 40px rgba(15,23,42,0.12), 0 0 0 1px rgba(251,113,133,0.06)",
            animation: "slideIn 0.4s cubic-bezier(0.34,1.56,0.64,1)",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 12 }}>
            <div style={{ fontSize: 20 }}>🚨</div>
            <div>
              <div style={{ fontWeight: 700, fontSize: 14, color: "var(--color-text-primary)" }}>Attack Detected!</div>
              <div style={{ fontSize: 11, color: "var(--color-text-muted)" }}>Immediate action required</div>
            </div>
            <span className="pulse-dot danger" style={{ marginLeft: "auto" }} />
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 6, background: "rgba(254,242,242,0.96)", borderRadius: 10, border: "1px solid rgba(251,113,133,0.15)", padding: "12px 14px" }}>
            <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12 }}>
              <span style={{ color: "var(--color-text-muted)" }}>Source IP</span>
              <span className="mono" style={{ color: "var(--color-danger)", fontWeight: 600 }}>{alert.ip}</span>
            </div>
            <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12 }}>
              <span style={{ color: "var(--color-text-muted)" }}>Event</span>
              <span style={{ color: "var(--color-text-primary)" }}>{alert.event}</span>
            </div>
            {alert.reason && (
              <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12, gap: 12 }}>
                <span style={{ color: "var(--color-text-muted)" }}>Reason</span>
                <span style={{ color: "var(--color-text-primary)", textAlign: "right" }}>{alert.reason}</span>
              </div>
            )}
          </div>
        </div>
      )}

      <div className="glass-card" style={{ overflow: "hidden" }}>
        {/* Table header */}
        <div style={{ padding: "20px 24px", borderBottom: "1px solid var(--color-border-subtle)", display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 12 }}>
          <div style={{ display: "grid", gap: 10 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
              <span style={{ fontSize: 18 }}>📋</span>
              <h2 style={{ fontWeight: 700, fontSize: 16, color: "var(--color-text-primary)" }}>Live Logs</h2>
              <span
                style={{
                  fontSize: 11,
                  fontWeight: 600,
                  padding: "2px 10px",
                  borderRadius: 12,
                  background: "var(--color-accent-dim)",
                  color: "var(--color-accent)",
                }}
              >
                {logs.length} entries
              </span>
              <span className="pulse-dot" style={{ marginLeft: 4 }} />
            </div>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              <span className="badge badge-danger">attack: {attackCount}</span>
              <span className="badge badge-success">normal: {normalCount}</span>
              {Object.entries(countsByType).map(([label, value]) => (
                <span key={label} className="badge badge-info">{label}: {value}</span>
              ))}
            </div>
          </div>

          <div style={{ display: "grid", gap: 8, justifyItems: "end" }}>
            <div style={{ display: "flex", gap: 6 }}>
              {[["all", "All"], ["attack", "Attacks"], ["normal", "Normal"]].map(([val, label]) => (
                <button
                  key={val}
                  id={`filter-${val}`}
                  onClick={() => setFilter(val)}
                  style={{
                    padding: "5px 14px",
                    borderRadius: 8,
                    fontSize: 12,
                    fontWeight: 600,
                    cursor: "pointer",
                    border: "1px solid",
                    transition: "all 0.2s",
                    background: filter === val ? (val === "attack" ? "rgba(251,113,133,0.15)" : "rgba(52,211,153,0.12)") : "transparent",
                    color: filter === val ? (val === "attack" ? "var(--color-danger)" : "var(--color-accent)") : "var(--color-text-muted)",
                    borderColor: filter === val ? (val === "attack" ? "rgba(251,113,133,0.3)" : "rgba(52,211,153,0.25)") : "var(--color-border-subtle)",
                  }}
                >
                  {label}
                </button>
              ))}
            </div>

            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", justifyContent: "flex-end" }}>
              <input
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="Search IP, agent, host, event, reason"
                className="form-input"
                style={{ minWidth: 220 }}
              />
              <select
                value={sortMode}
                onChange={(event) => setSortMode(event.target.value)}
                className="form-input"
                style={{ minWidth: 160 }}
                aria-label="Sort logs"
              >
                <option value="newest">Newest first</option>
                <option value="severity">Highest severity</option>
                <option value="oldest">Oldest first</option>
              </select>
              <select value={logTypeFilter} onChange={(event) => setLogTypeFilter(event.target.value)} className="form-input" style={{ minWidth: 140 }}>
                {logTypes.map((value) => (
                  <option key={value} value={value}>{value}</option>
                ))}
              </select>
              {canExportLogs && (
                <a href={exportUrl} target="_blank" rel="noreferrer" className="filter-chip" style={{ textDecoration: "none" }}>
                  export
                </a>
              )}
            </div>
          </div>
        </div>

        {/* Table */}
        <div className="table-scroll">
          <table style={{ width: "100%", borderCollapse: "collapse" }}>
            <thead>
              <tr style={{ borderBottom: "1px solid var(--color-border-subtle)" }}>
                {columns.map((col) => (
                  <th
                    key={col}
                    style={{
                      padding: "12px 16px",
                      textAlign: "left",
                      fontSize: 11,
                      fontWeight: 600,
                      color: "var(--color-text-muted)",
                      letterSpacing: "0.08em",
                      textTransform: "uppercase",
                      whiteSpace: "nowrap",
                    }}
                  >
                    {col}
                  </th>
                ))}
              </tr>
            </thead>

            <tbody>
              {loading
                ? Array.from({ length: 5 }).map((_, i) => <SkeletonRow key={i} columns={columns} />)
                : displayed.length === 0
                  ? (
                    <tr>
                      <td colSpan={columns.length} style={{ padding: "40px", textAlign: "center", color: "var(--color-text-muted)", fontSize: 14 }}>
                        No logs available
                      </td>
                    </tr>
                  )
                  : displayed.map((log, index) => (
                    <tr key={index} className="log-row">
                      <td style={{ padding: "12px 16px" }}>
                        <div style={{ display: "grid", gap: 3 }}>
                          <span className="mono" style={{ fontSize: 12, color: "var(--color-text-secondary)" }}>{log.time}</span>
                          {log.source_timestamp && (
                            <span className="mono" style={{ fontSize: 11, color: "var(--color-text-muted)" }}>
                              source: {log.source_timestamp}
                            </span>
                          )}
                        </div>
                      </td>
                      <td style={{ padding: "12px 16px" }}>
                        <span className="mono" style={{ fontSize: 13, color: "var(--color-text-primary)", fontWeight: 500 }}>{log.ip}</span>
                      </td>
                      <td style={{ padding: "12px 16px" }}>
                        <span className="mono" style={{ fontSize: 12, color: "var(--color-text-secondary)", wordBreak: "break-word" }}>
                          {log.agent_name || "-"}
                        </span>
                      </td>
                      <td style={{ padding: "12px 16px" }}>
                        <span style={{ fontSize: 13, color: "var(--color-text-secondary)" }}>{log.host || "-"}</span>
                      </td>
                      <td style={{ padding: "12px 16px" }}>
                        <span className="mono" style={{ fontSize: 12, color: "var(--color-text-secondary)", wordBreak: "break-word" }}>
                          {log.source || "-"}
                        </span>
                      </td>
                      <td style={{ padding: "12px 16px" }}>
                        <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                          <span style={{ fontSize: 13, color: "var(--color-text-secondary)" }}>{log.event}</span>
                          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                            {log.log_type && <span className="badge badge-info">{log.log_type}</span>}
                            {getReasonBadge(log.reason)}
                          </div>
                        </div>
                      </td>
                      <td style={{ padding: "12px 16px" }}>
                        <span
                          className={`mono ${log.score > 0.8 ? "score-high" : log.score > 0.5 ? "score-mid" : "score-low"}`}
                          style={{ fontSize: 13 }}
                        >
                          {typeof log.score === "number" ? log.score.toFixed(2) : log.score}
                        </span>
                      </td>
                      <td style={{ padding: "12px 16px" }}>
                        {log.status === "Attack" ? (
                          <span className="badge badge-danger">
                            <span style={{ width: 5, height: 5, borderRadius: "50%", background: "var(--color-danger)", display: "inline-block" }} />
                            Attack
                          </span>
                        ) : (
                          <span className="badge badge-success">
                            <span style={{ width: 5, height: 5, borderRadius: "50%", background: "var(--color-accent)", display: "inline-block" }} />
                            Normal
                          </span>
                        )}
                      </td>
                      {canManageLogs && (
                        <td style={{ padding: "12px 16px" }}>
                          {log.status === "Attack" && (
                            blockedIPs.has(log.ip) ? (
                              <span className="badge badge-warning">Blocked</span>
                            ) : (
                              <button
                                id={`block-${log.ip}-${index}`}
                                onClick={() => handleBlock(log)}
                                disabled={blockingIP === log.ip}
                                className="btn-danger"
                              >
                                {blockingIP === log.ip ? "⏳" : "⊘"} Block
                              </button>
                            )
                          )}
                        </td>
                      )}
                    </tr>
                  ))
              }
            </tbody>
          </table>
        </div>
      </div>
    </>
  );
}

export default LogsTable;
