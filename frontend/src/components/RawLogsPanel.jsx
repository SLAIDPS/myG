import { useState } from "react";
import { formatUTC } from "../utils/utc";
import { getRawLogExportUrl } from "../services/api";

function RawLogsPanel({ rawLogs = [] }) {
  const [typeFilter, setTypeFilter] = useState("all");
  const [sourceFilter, setSourceFilter] = useState("all");
  const [query, setQuery] = useState("");
  const logTypes = ["all", ...new Set(rawLogs.map((log) => log.log_type).filter(Boolean))];
  const sources = ["all", ...new Set(rawLogs.map((log) => log.source).filter(Boolean))];
  const searchTerm = query.trim().toLowerCase();
  const exportUrl = getRawLogExportUrl(typeFilter);
  const displayedLogs = rawLogs.filter((log) => {
    const matchesType = typeFilter === "all" ? true : log.log_type === typeFilter;
    const matchesSource = sourceFilter === "all" ? true : log.source === sourceFilter;
    const haystack = `${log.host} ${log.source || ""} ${log.content}`.toLowerCase();
    const matchesQuery = searchTerm ? haystack.includes(searchTerm) : true;
    return matchesType && matchesSource && matchesQuery;
  });
  const countsByType = rawLogs.reduce((acc, log) => {
    const key = log.log_type || "unknown";
    acc[key] = (acc[key] || 0) + 1;
    return acc;
  }, {});

  return (
    <div className="glass-card" style={{ overflow: "hidden" }}>
      <div style={{ padding: "20px 24px", borderBottom: "1px solid var(--color-border-subtle)", display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
        <div>
          <h2 style={{ fontWeight: 700, fontSize: 16, color: "var(--color-text-primary)" }}>Raw Ingested Logs</h2>
          <p style={{ marginTop: 4, fontSize: 12, color: "var(--color-text-muted)" }}>
            Agent-submitted log lines before normalization and scoring
          </p>
          <div style={{ marginTop: 10, display: "flex", gap: 8, flexWrap: "wrap" }}>
            {Object.entries(countsByType).map(([label, value]) => (
              <span key={label} className="badge badge-info">{label}: {value}</span>
            ))}
          </div>
        </div>
        <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
          {logTypes.map((value) => (
            <button
              key={value}
              type="button"
              onClick={() => setTypeFilter(value)}
              className={typeFilter === value ? "btn-secondary" : "filter-chip"}
            >
              {value}
            </button>
          ))}
          <input
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            className="form-input"
            placeholder="Search raw logs"
            style={{ minWidth: 220 }}
          />
          <select value={sourceFilter} onChange={(event) => setSourceFilter(event.target.value)} className="form-input" style={{ minWidth: 220 }}>
            {sources.map((value) => (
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
              {["Received", "Host", "Type", "Source", "Content"].map((label) => (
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
            {displayedLogs.length === 0 ? (
              <tr>
                <td colSpan={5} style={{ padding: 32, textAlign: "center", color: "var(--color-text-muted)" }}>
                  No raw logs yet
                </td>
              </tr>
            ) : displayedLogs.map((log) => (
              <tr key={log.id} className="log-row">
                <td style={{ padding: "12px 16px" }}>
                  <div style={{ display: "grid", gap: 3 }}>
                    <span>{formatUTC(log.received_at)}</span>
                    {log.source_timestamp && (
                      <span className="mono" style={{ fontSize: 11, color: "var(--color-text-muted)" }}>
                        source: {log.source_timestamp}
                      </span>
                    )}
                  </div>
                </td>
                <td style={{ padding: "12px 16px" }}>{log.host}</td>
                <td style={{ padding: "12px 16px" }}><span className="badge badge-info">{log.log_type}</span></td>
                <td style={{ padding: "12px 16px", color: "var(--color-text-secondary)" }}>{log.source || "-"}</td>
                <td style={{ padding: "12px 16px", color: "var(--color-text-secondary)", maxWidth: 520 }}>
                  <span className="mono" style={{ fontSize: 12 }}>{log.content}</span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export default RawLogsPanel;
