import { useEffect, useMemo, useState } from "react";
import { formatUTC } from "../utils/utc";

function formatTimestamp(value) {
  if (!value) return "-";
  try {
    return formatUTC(value);
  } catch {
    return value;
  }
}

function describeOutcome(outcome) {
  if (outcome === "success") return "badge-success";
  if (outcome === "denied" || outcome === "failed") return "badge-danger";
  return "badge-warning";
}

function describeLabel(label) {
  if (label === "suspicious") return "badge-warning";
  return "badge-info";
}

function parseDetails(details) {
  if (!details) return null;
  try {
    return JSON.parse(details);
  } catch {
    return details;
  }
}

function buildOptions(values) {
  return ["all", ...Array.from(new Set(values.filter(Boolean))).sort((a, b) => String(a).localeCompare(String(b)))];
}

function formatHash(value) {
  if (!value) return "-";
  const text = String(value);
  if (text.length <= 20) {
    return text;
  }
  return `${text.slice(0, 10)}…${text.slice(-8)}`;
}

function formatDetailValue(value) {
  if (value === null || value === undefined || value === "") return "-";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return JSON.stringify(value, null, 2);
}

function summarizeDetails(details) {
  const parsed = parseDetails(details);
  if (!parsed) return "-";
  if (typeof parsed !== "object" || Array.isArray(parsed)) {
    return formatDetailValue(parsed);
  }

  const entries = Object.entries(parsed);
  if (!entries.length) return "{}";

  const summary = entries.slice(0, 3).map(([key, value]) => {
    const compactValue = formatDetailValue(value).replace(/\s+/g, " ").trim();
    return `${key}: ${compactValue}`;
  });

  if (entries.length > summary.length) {
    summary.push(`+${entries.length - summary.length} more`);
  }

  return summary.join(" · ");
}

function renderDetailValue(value) {
  if (value === null || value === undefined || value === "") return "-";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return JSON.stringify(value, null, 2);
}

function AuditPanel({ events = [] }) {
  const [query, setQuery] = useState("");
  const [actionFilter, setActionFilter] = useState("all");
  const [roleFilter, setRoleFilter] = useState("all");
  const [labelFilter, setLabelFilter] = useState("all");
  const [selectedEventId, setSelectedEventId] = useState(null);

  const actionOptions = useMemo(() => buildOptions(events.map((event) => event.action)), [events]);
  const roleOptions = useMemo(() => buildOptions(events.map((event) => event.actor_role)), [events]);
  const labelOptions = useMemo(() => buildOptions(events.map((event) => event.label)), [events]);
  const searchTerm = query.trim().toLowerCase();

  const displayedEvents = events.filter((event) => {
    const matchesAction = actionFilter === "all" ? true : event.action === actionFilter;
    const matchesRole = roleFilter === "all" ? true : event.actor_role === roleFilter;
    const matchesLabel = labelFilter === "all" ? true : event.label === labelFilter;
    const haystack = `${event.actor} ${event.actor_role} ${event.action} ${event.target || ""} ${event.outcome || ""} ${event.label || ""} ${event.details || ""}`.toLowerCase();
    const matchesQuery = searchTerm ? haystack.includes(searchTerm) : true;
    return matchesAction && matchesRole && matchesLabel && matchesQuery;
  });

  const selectedEvent = displayedEvents.find((event) => event.id === selectedEventId);
  const selectedDetails = parseDetails(selectedEvent?.details);
  const selectedDetailEntries =
    selectedDetails && typeof selectedDetails === "object" && !Array.isArray(selectedDetails)
      ? Object.entries(selectedDetails)
      : null;

  useEffect(() => {
    if (selectedEventId && !displayedEvents.some((event) => event.id === selectedEventId)) {
      setSelectedEventId(null);
    }
  }, [displayedEvents, selectedEventId]);

  useEffect(() => {
    if (!actionOptions.includes(actionFilter)) setActionFilter("all");
  }, [actionFilter, actionOptions]);
  useEffect(() => {
    if (!roleOptions.includes(roleFilter)) setRoleFilter("all");
  }, [roleFilter, roleOptions]);
  useEffect(() => {
    if (!labelOptions.includes(labelFilter)) setLabelFilter("all");
  }, [labelFilter, labelOptions]);

  return (
    <div className="glass-card" style={{ overflow: "hidden" }}>
      <div
        style={{
          padding: "20px 24px",
          borderBottom: "1px solid var(--color-border-subtle)",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 12,
          flexWrap: "wrap",
        }}
      >
        <div style={{ display: "grid", gap: 8 }}>
          <h2 style={{ fontWeight: 700, fontSize: 16, color: "var(--color-text-primary)" }}>Audit Trail</h2>
          <p style={{ margin: 0, fontSize: 12, color: "var(--color-text-muted)" }}>
            Append-only record of sensitive actions, access decisions, and command activity
          </p>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <span className="badge badge-info">events: {events.length}</span>
            <span className="badge badge-success">visible: {displayedEvents.length}</span>
          </div>
        </div>

        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <input
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            className="form-input"
            placeholder="Search actor, action, target"
            style={{ minWidth: 220 }}
          />
          <select
            value={actionFilter}
            onChange={(event) => setActionFilter(event.target.value)}
            className="form-input"
            style={{ minWidth: 180 }}
            aria-label="Action filter"
          >
            {actionOptions.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
          <select
            value={roleFilter}
            onChange={(event) => setRoleFilter(event.target.value)}
            className="form-input"
            style={{ minWidth: 150 }}
            aria-label="Role filter"
          >
            {roleOptions.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
          <select
            value={labelFilter}
            onChange={(event) => setLabelFilter(event.target.value)}
            className="form-input"
            style={{ minWidth: 140 }}
            aria-label="Label filter"
          >
            {labelOptions.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
        </div>
      </div>

      <div className="table-scroll">
        <table style={{ width: "100%", borderCollapse: "collapse" }}>
          <thead>
            <tr style={{ borderBottom: "1px solid var(--color-border-subtle)" }}>
              {["Time", "Actor", "Role", "Action", "Target", "Outcome", "Label", "Details", "Hash"].map((label) => (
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
            {displayedEvents.length === 0 ? (
              <tr>
                <td colSpan={9} style={{ padding: 32, textAlign: "center", color: "var(--color-text-muted)" }}>
                  No audit entries yet
                </td>
              </tr>
            ) : (
              displayedEvents.map((event) => (
                <tr
                  key={event.id}
                  className={`log-row ${selectedEventId === event.id ? "log-row--selected" : ""}`}
                  onClick={() => {
                    setSelectedEventId((current) => (current === event.id ? null : event.id));
                  }}
                >
                  <td style={{ padding: "12px 16px" }}>
                    <div style={{ display: "grid", gap: 3 }}>
                      <span className="mono" style={{ fontSize: 12, color: "var(--color-text-secondary)" }}>
                        {formatTimestamp(event.created_at)}
                      </span>
                    </div>
                  </td>
                  <td style={{ padding: "12px 16px" }}>{event.actor}</td>
                  <td style={{ padding: "12px 16px" }}>{event.actor_role}</td>
                  <td style={{ padding: "12px 16px" }}>
                    <span className="badge badge-info">{event.action}</span>
                  </td>
                  <td style={{ padding: "12px 16px", color: "var(--color-text-secondary)" }}>{event.target || "-"}</td>
                  <td style={{ padding: "12px 16px" }}>
                    <span className={`badge ${describeOutcome(event.outcome)}`}>{event.outcome}</span>
                  </td>
                  <td style={{ padding: "12px 16px" }}>
                    <span className={`badge ${describeLabel(event.label)}`}>{event.label || "normal"}</span>
                  </td>
                  <td style={{ padding: "12px 16px", color: "var(--color-text-secondary)", maxWidth: 320 }}>
                    <span className="mono" style={{ fontSize: 12 }}>
                      {summarizeDetails(event.details)}
                    </span>
                  </td>
                  <td style={{ padding: "12px 16px" }}>
                    <span className="mono" style={{ fontSize: 11, color: "var(--color-text-secondary)" }}>
                      {formatHash(event.event_hash)}
                    </span>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {selectedEvent && (
        <div style={{ padding: 24, borderTop: "1px solid var(--color-border-subtle)", display: "grid", gap: 12 }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
            <div>
              <div style={{ fontSize: 13, fontWeight: 700, color: "var(--color-text-primary)" }}>
                {selectedEvent.action}
              </div>
              <div style={{ fontSize: 12, color: "var(--color-text-muted)" }}>
                {selectedEvent.actor} · {selectedEvent.actor_role} · {formatTimestamp(selectedEvent.created_at)}
              </div>
            </div>
            <button type="button" className="filter-chip" onClick={() => setSelectedEventId(null)}>
              Close detail
            </button>
          </div>

          <div className="glass-card" style={{ padding: 16, background: "rgba(248,250,252,0.96)" }}>
            <div style={{ display: "grid", gap: 8, gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))" }}>
              <div>
                <div className="alert-detail-label">Target</div>
                <div style={{ marginTop: 4, color: "var(--color-text-primary)" }}>{selectedEvent.target || "-"}</div>
              </div>
              <div>
                <div className="alert-detail-label">Outcome</div>
                <div style={{ marginTop: 4, color: "var(--color-text-primary)" }}>{selectedEvent.outcome}</div>
              </div>
              <div>
                <div className="alert-detail-label">Label</div>
                <div style={{ marginTop: 4, color: "var(--color-text-primary)" }}>{selectedEvent.label || "normal"}</div>
              </div>
              <div>
                <div className="alert-detail-label">Previous Hash</div>
                <div className="mono" style={{ marginTop: 4, fontSize: 12, color: "var(--color-text-secondary)", overflowWrap: "anywhere" }}>
                  {selectedEvent.previous_hash || "-"}
                </div>
              </div>
              <div>
                <div className="alert-detail-label">Event Hash</div>
                <div className="mono" style={{ marginTop: 4, fontSize: 12, color: "var(--color-text-secondary)", overflowWrap: "anywhere" }}>
                  {selectedEvent.event_hash || "-"}
                </div>
              </div>
            </div>

            <div style={{ marginTop: 16 }}>
              <div className="alert-detail-label">Details</div>
              {selectedDetailEntries && selectedDetailEntries.length > 0 ? (
                <div
                  style={{
                    marginTop: 8,
                    display: "grid",
                    gap: 12,
                    gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
                  }}
                >
                  {selectedDetailEntries.map(([key, value]) => (
                    <div key={key} style={{ padding: 12, borderRadius: 12, background: "rgba(255,255,255,0.96)", border: "1px solid var(--color-border-subtle)" }}>
                      <div className="alert-detail-label" style={{ marginBottom: 6 }}>
                        {key.replace(/_/g, " ")}
                      </div>
                      <div className="mono" style={{ fontSize: 12, color: "var(--color-text-primary)", whiteSpace: "pre-wrap", wordBreak: "break-word" }}>
                        {renderDetailValue(value)}
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <pre
                  style={{
                    marginTop: 8,
                    marginBottom: 0,
                    padding: 16,
                    borderRadius: 12,
                    background: "rgba(255,255,255,0.96)",
                    color: "var(--color-text-primary)",
                    overflowX: "auto",
                    fontSize: 12,
                    lineHeight: 1.5,
                    whiteSpace: "pre-wrap",
                    wordBreak: "break-word",
                  }}
                >
                  {renderDetailValue(selectedDetails)}
                </pre>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default AuditPanel;
