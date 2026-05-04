import { getAlertExportUrl, reviewAlert, createCommand } from "../services/api";
import { useEffect, useState } from "react";
import { formatUTC } from "../utils/utc";

function describeReason(reason) {
  if (!reason) return { label: "Rule / ML", tone: "neutral" };
  if (reason.includes("multi-stage") || reason.includes("Cross-source")) {
    return { label: "Multi-Stage", tone: "danger" };
  }
  if (reason.includes("Correlated")) {
    return { label: "Correlated", tone: "warning" };
  }
  return { label: "Rule / ML", tone: "neutral" };
}

function describeReviewBadge(reviewStatus) {
  if (reviewStatus === "false_positive") return "badge-info";
  if (reviewStatus === "resolved") return "badge-success";
  if (reviewStatus === "acknowledged") return "badge-warning";
  return "badge-danger";
}

function formatTimestamp(timestamp) {
  if (!timestamp) return "Pending review";
  try {
    return formatUTC(timestamp);
  } catch {
    return timestamp;
  }
}

async function applyReview(alertId, review_status, feedback_label, onRefresh) {
  await reviewAlert(alertId, { review_status, feedback_label });
  onRefresh?.();
}

function AlertsPanel({ alerts = [], onRefresh, defaultAgentName, userRole = "admin" }) {
  const [reviewFilter, setReviewFilter] = useState("all");
  const [logTypeFilter, setLogTypeFilter] = useState("all");
  const [query, setQuery] = useState("");
  const [escalating, setEscalating] = useState(null);
  const [escalationMessage, setEscalationMessage] = useState("");
  const [reviewing, setReviewing] = useState(null);
  const [reviewError, setReviewError] = useState({});
  const [selectedAlertId, setSelectedAlertId] = useState(null);
  const logTypes = ["all", ...new Set(alerts.map((alert) => alert.log_type).filter(Boolean))];
  const searchTerm = query.trim().toLowerCase();
  const displayedAlerts = alerts.filter((alert) => {
    const matchesReview = reviewFilter === "all" ? true : (alert.review_status || "new") === reviewFilter;
    const matchesLogType = logTypeFilter === "all" ? true : alert.log_type === logTypeFilter;
    const haystack = `${alert.ip} ${alert.event} ${alert.host || ""} ${alert.reason || ""} ${alert.log_type || ""}`.toLowerCase();
    const matchesQuery = searchTerm ? haystack.includes(searchTerm) : true;
    return matchesReview && matchesLogType && matchesQuery;
  });
  const exportUrl = getAlertExportUrl(reviewFilter === "all" ? "" : reviewFilter);
  const newCount = alerts.filter((alert) => (alert.review_status || "new") === "new").length;
  const acknowledgedCount = alerts.filter((alert) => alert.review_status === "acknowledged").length;
  const resolvedCount = alerts.filter((alert) => alert.review_status === "resolved").length;
  const falsePositiveCount = alerts.filter((alert) => alert.review_status === "false_positive").length;
  const selectedAlert = displayedAlerts.find((alert) => alert.id === selectedAlertId);
  const canEscalate = userRole === "admin";

  useEffect(() => {
    if (selectedAlertId && !displayedAlerts.some((alert) => alert.id === selectedAlertId)) {
      setSelectedAlertId(null);
    }
  }, [displayedAlerts, selectedAlertId]);

  return (
    <div className="glass-card" style={{ overflow: "hidden" }}>
    <div style={{ padding: "20px 24px", borderBottom: "1px solid var(--color-border-subtle)", display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
        <div>
          <h2 style={{ fontWeight: 700, fontSize: 16, color: "var(--color-text-primary)" }}>Recent Alerts</h2>
          <p style={{ marginTop: 4, fontSize: 12, color: "var(--color-text-muted)" }}>
            Attack-classified events from ingested host logs
          </p>
          <div style={{ marginTop: 10, display: "flex", gap: 8, flexWrap: "wrap" }}>
            <span className="badge badge-danger">new: {newCount}</span>
            <span className="badge badge-warning">acknowledged: {acknowledgedCount}</span>
            <span className="badge badge-success">resolved: {resolvedCount}</span>
            <span className="badge badge-info">false positive: {falsePositiveCount}</span>
          </div>
        </div>
        <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
          {["all", "new", "acknowledged", "resolved", "false_positive"].map((value) => (
            <button
              key={value}
              type="button"
              onClick={() => setReviewFilter(value)}
              className={reviewFilter === value ? "btn-secondary" : "filter-chip"}
            >
              {value}
            </button>
          ))}
          <input
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            className="form-input"
            placeholder="Search alerts"
            style={{ minWidth: 220 }}
          />
          <select value={logTypeFilter} onChange={(event) => setLogTypeFilter(event.target.value)} className="form-input" style={{ minWidth: 140 }}>
            {logTypes.map((value) => (
              <option key={value} value={value}>{value}</option>
            ))}
          </select>
          <a href={exportUrl} target="_blank" rel="noreferrer" className="filter-chip" style={{ textDecoration: "none" }}>
            export
          </a>
        </div>
        {escalationMessage && (
          <div style={{ width: "100%", fontSize: 12, color: "var(--color-text-secondary)", marginTop: 4 }}>
            {escalationMessage}
          </div>
        )}
        {Object.keys(reviewError).length > 0 && (
          <div style={{ width: "100%", fontSize: 12, color: "var(--color-danger)", marginTop: 4 }}>
            Failed to apply review. Please try again.
          </div>
        )}
      </div>

      <div className="table-scroll">
        <table style={{ width: "100%", borderCollapse: "collapse" }}>
          <thead>
            <tr style={{ borderBottom: "1px solid var(--color-border-subtle)" }}>
              {["Time", "Host", "IP", "Event", "Reason", "Score", "Review"].map((label) => (
                <th
                  key={label}
                  style={{
                    padding: "12px 16px",
                    textAlign: "left",
                    fontSize: 11,
                    fontWeight: 600,
                    color: "var(--color-text-muted)",
                    textTransform: "uppercase",
                    letterSpacing: "0.08em",
                  }}
                >
                  {label}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {displayedAlerts.length === 0 ? (
              <tr>
                <td colSpan={7} style={{ padding: 32, textAlign: "center", color: "var(--color-text-muted)" }}>
                  No alerts yet
                </td>
              </tr>
            ) : (
              displayedAlerts.map((alert) => (
                <tr
                  key={alert.id}
                  className={`log-row ${selectedAlertId === alert.id ? "log-row--selected" : ""}`}
                  onClick={() => {
                    setSelectedAlertId((current) => (current === alert.id ? null : alert.id));
                  }}
                >
                  <td style={{ padding: "12px 16px" }}><span className="mono">{alert.time}</span></td>
                  <td style={{ padding: "12px 16px" }}>{alert.host || "unknown"}</td>
                  <td style={{ padding: "12px 16px" }}><span className="mono">{alert.ip}</span></td>
                  <td style={{ padding: "12px 16px" }}>
                    <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                      <span>{alert.event}</span>
                      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                        <span className={`badge ${describeReason(alert.reason).tone === "danger" ? "badge-danger" : describeReason(alert.reason).tone === "warning" ? "badge-warning" : "badge-info"}`}>
                          {describeReason(alert.reason).label}
                        </span>
                        {alert.log_type && <span className="badge badge-info">{alert.log_type}</span>}
                      </div>
                    </div>
                  </td>
                  <td style={{ padding: "12px 16px", color: "var(--color-text-secondary)", maxWidth: 360 }}>{alert.reason || "rule/ML triggered"}</td>
                  <td style={{ padding: "12px 16px" }}><span className="mono score-high">{alert.score?.toFixed?.(2) ?? alert.score}</span></td>
                  <td style={{ padding: "12px 16px", minWidth: 200 }}>
                    <div style={{ display: "grid", gap: 6 }}>
                      <span className={`badge ${describeReviewBadge(alert.review_status)}`}>{alert.review_status || "new"}</span>
                    <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                      <button
                        type="button"
                        className="filter-chip"
                        disabled={reviewing === alert.id}
                        onClick={async (event) => {
                          event.stopPropagation();
                          setReviewing(alert.id);
                          setReviewError((prev) => ({ ...prev, [alert.id]: null }));
                          try {
                            await applyReview(alert.id, "acknowledged", "confirmed_attack", onRefresh);
                          } catch (e) {
                            setReviewError((prev) => ({ ...prev, [alert.id]: e.message }));
                          } finally {
                            setReviewing(null);
                          }
                        }}
                      >
                        {reviewing === alert.id ? "..." : "Ack"}
                      </button>
                      <button
                        type="button"
                        className="btn-secondary"
                        disabled={reviewing === alert.id}
                        onClick={async (event) => {
                          event.stopPropagation();
                          setReviewing(alert.id);
                          setReviewError((prev) => ({ ...prev, [alert.id]: null }));
                          try {
                            await applyReview(alert.id, "resolved", "confirmed_attack", onRefresh);
                          } catch (e) {
                            setReviewError((prev) => ({ ...prev, [alert.id]: e.message }));
                          } finally {
                            setReviewing(null);
                          }
                        }}
                      >
                        {reviewing === alert.id ? "..." : "Resolve"}
                      </button>
                      <button
                        type="button"
                        className="filter-chip"
                        disabled={reviewing === alert.id}
                        onClick={async (event) => {
                          event.stopPropagation();
                          setReviewing(alert.id);
                          setReviewError((prev) => ({ ...prev, [alert.id]: null }));
                          try {
                            await applyReview(alert.id, "false_positive", "benign", onRefresh);
                          } catch (e) {
                            setReviewError((prev) => ({ ...prev, [alert.id]: e.message }));
                          } finally {
                            setReviewing(null);
                          }
                        }}
                      >
                        {reviewing === alert.id ? "..." : "False Positive"}
                      </button>
                      {canEscalate && (
                        <button
                          type="button"
                          className="btn-danger"
                          disabled={!defaultAgentName || escalating === alert.id || reviewing === alert.id}
                          onClick={async (event) => {
                            event.stopPropagation();
                            if (!defaultAgentName || !alert.ip) return;
                            setEscalating(alert.id);
                            setEscalationMessage("");
                            try {
                              await createCommand({
                                agent_name: defaultAgentName,
                                action: "block_ip",
                                target: alert.ip,
                                reason: `Escalated from alert ${alert.event}`,
                                created_by: "dashboard",
                                source: "alert-panel",
                              });
                              setEscalationMessage(`Queued block command for ${alert.ip}`);
                              onRefresh?.();
                            } catch (error) {
                              setEscalationMessage("Failed to queue escalation command");
                            } finally {
                              setEscalating(null);
                            }
                          }}
                        >
                          {escalating === alert.id ? "Escalating..." : "Escalate"}
                        </button>
                      )}
                    </div>
                  </div>
                </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
      {selectedAlert && (
        <div className="alert-detail-panel">
          <div className="alert-detail-heading">
            <div>
              <div className="alert-detail-label">Focused alert</div>
              <div className="alert-detail-title">{selectedAlert.event}</div>
              <div className="alert-detail-reason">{selectedAlert.reason || "Rule/ML trigger"}</div>
            </div>
            <button
              type="button"
              className="filter-chip"
              onClick={(event) => {
                event.stopPropagation();
                setSelectedAlertId(null);
              }}
            >
              Close detail
            </button>
          </div>
          <div className="alert-detail-grid">
            {[
              { label: "Host", value: selectedAlert.host || "unknown" },
              { label: "IP", value: selectedAlert.ip },
              { label: "Log type", value: selectedAlert.log_type || "N/A" },
              { label: "Source", value: selectedAlert.source || "ingest pipeline" },
              { label: "Protocol", value: selectedAlert.protocol || "n/a" },
              { label: "Destination port", value: selectedAlert.dest_port ?? "—" },
              { label: "Packet size", value: selectedAlert.pkt_size ?? "—" },
              { label: "Threat score", value: selectedAlert.score?.toFixed?.(2) ?? selectedAlert.score ?? "0.00" },
              { label: "Review status", value: selectedAlert.review_status || "new" },
              { label: "Feedback label", value: selectedAlert.feedback_label || "N/A" },
              { label: "Reviewer note", value: selectedAlert.reviewer_note || "None" },
              { label: "Reviewed at", value: formatTimestamp(selectedAlert.reviewed_at) },
            ].map((field) => (
              <div key={field.label} className="alert-detail-row">
                <span className="alert-detail-label">{field.label}</span>
                <span className="alert-detail-value">{field.value}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

export default AlertsPanel;
