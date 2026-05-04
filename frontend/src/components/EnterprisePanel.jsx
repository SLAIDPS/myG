import { useDeferredValue, useMemo, useState } from "react";

import { formatUTC } from "../utils/utc";

function badgeClassForSeverity(value) {
  if (value === "critical") return "badge-danger";
  if (value === "high") return "badge-warning";
  if (value === "medium") return "badge-info";
  return "badge-success";
}

function safeFormat(value) {
  if (!value) return "N/A";
  try {
    return formatUTC(value);
  } catch {
    return value;
  }
}

function statCard(title, value, subtitle) {
  return (
    <div className="glass-card" style={{ padding: 18 }}>
      <div style={{ fontSize: 11, fontWeight: 700, letterSpacing: "0.08em", textTransform: "uppercase", color: "var(--color-text-muted)" }}>
        {title}
      </div>
      <div style={{ marginTop: 10, fontSize: 28, fontWeight: 800, color: "var(--color-text-primary)" }}>
        {value}
      </div>
      <div style={{ marginTop: 6, fontSize: 12, color: "var(--color-text-secondary)" }}>
        {subtitle}
      </div>
    </div>
  );
}

function EnterprisePanel({ collectors = [], archives = [], alerts = [], events = [] }) {
  const [query, setQuery] = useState("");
  const deferredQuery = useDeferredValue(query.trim().toLowerCase());

  const filteredEvents = useMemo(() => {
    if (!deferredQuery) return events;
    return events.filter((event) => {
      const haystack = [
        event.host,
        event.host_id,
        event.ip,
        event.event,
        event.reason,
        event.attack_tactic,
        event.attack_technique,
        event.collector_id,
        event.log_type,
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return haystack.includes(deferredQuery);
    });
  }, [deferredQuery, events]);

  const activeCollectors = collectors.filter((collector) => collector.status === "active").length;
  const replayArchives = archives.filter((archive) => archive.replay).length;
  const criticalAlerts = alerts.filter((alert) => alert.severity === "critical").length;

  return (
    <div style={{ display: "grid", gap: 28 }}>
      <div className="dashboard-grid">
        {statCard("Collectors", collectors.length, `${activeCollectors} active collector(s)`)}
        {statCard("Raw Archives", archives.length, `${replayArchives} replay batch(es)`)}
        {statCard("Enterprise Alerts", alerts.length, `${criticalAlerts} critical alert(s)`)}
      </div>

      <div className="glass-card" style={{ padding: 20 }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, flexWrap: "wrap", marginBottom: 16 }}>
          <div>
            <h2 style={{ fontWeight: 700, fontSize: 16, color: "var(--color-text-primary)" }}>Collector Health</h2>
            <p style={{ marginTop: 4, fontSize: 12, color: "var(--color-text-muted)" }}>
              Batch forwarding, spool state, and current site assignment
            </p>
          </div>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <span className="badge badge-success">active: {activeCollectors}</span>
            <span className="badge badge-info">spool depth: {collectors.reduce((sum, collector) => sum + (collector.spool_depth || 0), 0)}</span>
          </div>
        </div>
        <div className="table-scroll">
          <table style={{ width: "100%", borderCollapse: "collapse" }}>
            <thead>
              <tr style={{ borderBottom: "1px solid var(--color-border-subtle)" }}>
                {["Collector", "Campus", "Site", "Status", "Spool", "Last Batch"].map((label) => (
                  <th key={label} style={{ padding: "12px 16px", textAlign: "left", fontSize: 11, fontWeight: 600, color: "var(--color-text-muted)", textTransform: "uppercase", letterSpacing: "0.08em" }}>
                    {label}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {collectors.length === 0 ? (
                <tr>
                  <td colSpan={6} style={{ padding: 24, textAlign: "center", color: "var(--color-text-muted)" }}>
                    No enterprise collectors yet
                  </td>
                </tr>
              ) : (
                collectors.map((collector) => (
                  <tr key={collector.collector_id} style={{ borderBottom: "1px solid var(--color-border-subtle)" }}>
                    <td style={{ padding: "12px 16px" }}>{collector.collector_id}</td>
                    <td style={{ padding: "12px 16px" }}>{collector.campus_id}</td>
                    <td style={{ padding: "12px 16px" }}>{collector.site_id || "-"}</td>
                    <td style={{ padding: "12px 16px" }}>
                      <span className={`badge ${collector.status === "active" ? "badge-success" : "badge-warning"}`}>{collector.status}</span>
                    </td>
                    <td style={{ padding: "12px 16px" }}>{collector.spool_depth || 0}</td>
                    <td style={{ padding: "12px 16px" }}>{safeFormat(collector.last_batch_at || collector.last_seen)}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="glass-card" style={{ padding: 20 }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, flexWrap: "wrap", marginBottom: 16 }}>
          <div>
            <h2 style={{ fontWeight: 700, fontSize: 16, color: "var(--color-text-primary)" }}>Enterprise Search</h2>
            <p style={{ marginTop: 4, fontSize: 12, color: "var(--color-text-muted)" }}>
              Recent normalized events with ATT&amp;CK context and confidence
            </p>
          </div>
          <input
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            className="form-input"
            placeholder="Search host, IP, tactic, technique, event"
            style={{ minWidth: 280 }}
          />
        </div>
        <div className="table-scroll">
          <table style={{ width: "100%", borderCollapse: "collapse" }}>
            <thead>
              <tr style={{ borderBottom: "1px solid var(--color-border-subtle)" }}>
                {["Time", "Host", "IP", "Event", "ATT&CK", "Severity", "Confidence"].map((label) => (
                  <th key={label} style={{ padding: "12px 16px", textAlign: "left", fontSize: 11, fontWeight: 600, color: "var(--color-text-muted)", textTransform: "uppercase", letterSpacing: "0.08em" }}>
                    {label}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {filteredEvents.length === 0 ? (
                <tr>
                  <td colSpan={7} style={{ padding: 24, textAlign: "center", color: "var(--color-text-muted)" }}>
                    No enterprise events match the current filter
                  </td>
                </tr>
              ) : (
                filteredEvents.slice(0, 20).map((event) => (
                  <tr key={event.id} style={{ borderBottom: "1px solid var(--color-border-subtle)" }}>
                    <td style={{ padding: "12px 16px" }}>{safeFormat(event.created_at)}</td>
                    <td style={{ padding: "12px 16px" }}>{event.host || event.host_id || "-"}</td>
                    <td style={{ padding: "12px 16px" }}><span className="mono">{event.ip}</span></td>
                    <td style={{ padding: "12px 16px" }}>
                      <div style={{ display: "grid", gap: 4 }}>
                        <span>{event.event}</span>
                        {event.log_type && <span className="badge badge-info" style={{ width: "fit-content" }}>{event.log_type}</span>}
                      </div>
                    </td>
                    <td style={{ padding: "12px 16px" }}>
                      <div style={{ display: "grid", gap: 4 }}>
                        <span>{event.attack_tactic || "Unmapped"}</span>
                        <span style={{ fontSize: 12, color: "var(--color-text-muted)" }}>{event.attack_technique || "No technique mapped"}</span>
                      </div>
                    </td>
                    <td style={{ padding: "12px 16px" }}>
                      <span className={`badge ${badgeClassForSeverity(event.severity)}`}>{event.severity || "low"}</span>
                    </td>
                    <td style={{ padding: "12px 16px" }}>{event.confidence != null ? Number(event.confidence).toFixed(2) : "0.00"}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="dashboard-grid">
        <div className="glass-card" style={{ padding: 20 }}>
          <h2 style={{ fontWeight: 700, fontSize: 16, color: "var(--color-text-primary)", marginBottom: 12 }}>Recent Enterprise Alerts</h2>
          <div style={{ display: "grid", gap: 10 }}>
            {alerts.length === 0 ? (
              <div style={{ color: "var(--color-text-muted)", fontSize: 13 }}>No enterprise alerts yet</div>
            ) : (
              alerts.slice(0, 6).map((alert) => (
                <div key={alert.id} style={{ padding: 14, borderRadius: 14, border: "1px solid var(--color-border-subtle)", background: "rgba(255,255,255,0.75)" }}>
                  <div style={{ display: "flex", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
                    <strong style={{ color: "var(--color-text-primary)" }}>{alert.event}</strong>
                    <span className={`badge ${badgeClassForSeverity(alert.severity)}`}>{alert.severity || "low"}</span>
                  </div>
                  <div style={{ marginTop: 6, fontSize: 12, color: "var(--color-text-secondary)" }}>
                    {alert.host || alert.host_id || "unknown host"} · {alert.ip}
                  </div>
                  <div style={{ marginTop: 6, fontSize: 12, color: "var(--color-text-muted)" }}>
                    {alert.reason || "Detection pipeline triggered"}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="glass-card" style={{ padding: 20 }}>
          <h2 style={{ fontWeight: 700, fontSize: 16, color: "var(--color-text-primary)", marginBottom: 12 }}>Raw Archive Retention</h2>
          <div style={{ display: "grid", gap: 10 }}>
            {archives.length === 0 ? (
              <div style={{ color: "var(--color-text-muted)", fontSize: 13 }}>No raw archive batches stored yet</div>
            ) : (
              archives.slice(0, 6).map((archive) => (
                <div key={archive.archive_id} style={{ padding: 14, borderRadius: 14, border: "1px solid var(--color-border-subtle)", background: "rgba(255,255,255,0.75)" }}>
                  <div style={{ display: "flex", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
                    <strong style={{ color: "var(--color-text-primary)" }}>{archive.archive_id}</strong>
                    <span className="badge badge-info">{archive.record_count} record(s)</span>
                  </div>
                  <div style={{ marginTop: 6, fontSize: 12, color: "var(--color-text-secondary)" }}>
                    {archive.collector_id} · {archive.campus_id || "unknown campus"} · {archive.site_id || "no site"}
                  </div>
                  <div style={{ marginTop: 6, fontSize: 12, color: "var(--color-text-muted)" }}>
                    first: {archive.first_event_time || "n/a"} · last: {archive.last_event_time || "n/a"}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

export default EnterprisePanel;
