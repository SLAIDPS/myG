import { useEffect, useState } from "react";
import { getBlockedExportUrl, unblockIP, blockIP } from "../services/api";
import { formatUTC } from "../utils/utc";

function getBlockCategory(item) {
  if (item.block_type === "auto" || item.source === "engine") {
    return "automated";
  }
  if (item.block_type === "manual" || item.source === "dashboard") {
    return "manual";
  }
  if ((item.reason || "").toLowerCase().includes("auto")) {
    return "automated";
  }
  return "manual";
}

function parseDetails(details) {
  if (!details) return null;
  try {
    return JSON.parse(details);
  } catch {
    return details;
  }
}

function formatDetailValue(value) {
  if (value === null || value === undefined || value === "") return "-";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return JSON.stringify(value, null, 2);
}

function BlockedIPsPanel({ blocked = [], defaultAgentName = null, onRefresh }) {
  const [query, setQuery] = useState("");
  const [reasonFilter, setReasonFilter] = useState("all");
  const [newIp, setNewIp] = useState("");
  const [newAgent, setNewAgent] = useState(defaultAgentName || "");
  const [newDuration, setNewDuration] = useState(0);
  const [newReason, setNewReason] = useState("");
  const [isBlocking, setIsBlocking] = useState(false);
  const [blockError, setBlockError] = useState("");
  const [unblocking, setUnblocking] = useState(null);
  const [selectedBlockId, setSelectedBlockId] = useState(null);
  const exportUrl = getBlockedExportUrl();

  useEffect(() => {
    if (defaultAgentName && !newAgent) {
      setNewAgent(defaultAgentName);
    }
  }, [defaultAgentName, newAgent]);

  useEffect(() => {
    if (selectedBlockId && !blocked.some((item) => item.id === selectedBlockId)) {
      setSelectedBlockId(null);
    }
  }, [blocked, selectedBlockId]);

  async function handleUnblock(item) {
    setUnblocking(item.id);
    setBlockError("");
    try {
      await unblockIP(item.ip, item.agent_name || defaultAgentName || null, item.reason || item.release_reason || null);
      onRefresh?.();
    } catch (error) {
      console.error("Failed to unblock IP", error);
      setBlockError(`Failed to unblock ${item.ip}: ${error.message}`);
    } finally {
      setUnblocking(null);
    }
  }

  async function handleBlock(event) {
    event.preventDefault();
    const ip = newIp.trim();
    if (!ip) return;
    setIsBlocking(true);
    setBlockError("");
    try {
      await blockIP({
        ip,
        agent_name: newAgent.trim() || null,
        duration_minutes: newDuration || null,
        reason: newReason.trim() || null,
      });
      setNewIp("");
      setNewReason("");
      setNewDuration(0);
      onRefresh?.();
    } catch (error) {
      console.error("Failed to block IP", error);
      setBlockError(`Failed to block ${ip}: ${error.message}`);
    } finally {
      setIsBlocking(false);
    }
  }

  const searchTerm = query.trim().toLowerCase();
  const displayedBlocked = blocked.filter((item) => {
    const category = getBlockCategory(item);
    const matchesReason = reasonFilter === "all" ? true : category === reasonFilter;
    const haystack = `${item.ip} ${item.agent_name || ""} ${item.host || ""} ${item.source || ""} ${item.reason || ""} ${item.release_reason || ""} ${item.block_type || ""} ${item.details || ""}`.toLowerCase();
    const matchesQuery = searchTerm ? haystack.includes(searchTerm) : true;
    return matchesReason && matchesQuery;
  });
  const manualCount = blocked.filter((item) => getBlockCategory(item) === "manual").length;
  const automatedCount = blocked.length - manualCount;
  const selectedBlock = displayedBlocked.find((item) => item.id === selectedBlockId);
  const selectedDetails = parseDetails(selectedBlock?.details);
  const selectedDetailEntries =
    selectedDetails && typeof selectedDetails === "object" && !Array.isArray(selectedDetails)
      ? Object.entries(selectedDetails)
      : null;
  const selectedReason = selectedBlock
    ? (parseDetails(selectedBlock.details)?.reason || selectedBlock.reason || selectedBlock.release_reason || "manual")
    : "";

  return (
    <div className="glass-card" style={{ overflow: "hidden" }}>
      <div style={{ padding: "20px 24px", borderBottom: "1px solid var(--color-border-subtle)", display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
        <div style={{ display: "grid", gap: 8 }}>
          <h2 style={{ fontWeight: 700, fontSize: 16, color: "var(--color-text-primary)" }}>Blocked IPs</h2>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <span className="badge badge-danger">total: {blocked.length}</span>
            <span className="badge badge-info">manual: {manualCount}</span>
            <span className="badge badge-warning">automated: {automatedCount}</span>
          </div>
          <form onSubmit={handleBlock} style={{ display: "flex", gap: 8, marginTop: 8, flexWrap: "wrap" }}>
            <input value={newIp} onChange={(e) => setNewIp(e.target.value)} placeholder="203.0.113.44" className="form-input" style={{ minWidth: 160 }} />
            <input value={newAgent} onChange={(e) => setNewAgent(e.target.value)} placeholder="agent name (optional)" className="form-input" style={{ minWidth: 160 }} />
            <input value={newDuration} onChange={(e) => setNewDuration(Number(e.target.value))} type="number" min={0} placeholder="duration minutes (0=permanent)" className="form-input" style={{ width: 180 }} />
            <input value={newReason} onChange={(e) => setNewReason(e.target.value)} placeholder="reason (optional)" className="form-input" style={{ minWidth: 220 }} disabled={isBlocking} />
            <button className="btn-danger" type="submit" disabled={isBlocking || !newIp.trim()}>
              {isBlocking ? "Blocking..." : "Block"}
            </button>
          </form>
          {blockError && (
            <div style={{ fontSize: 12, color: "var(--color-danger)", marginTop: 4 }}>
              {blockError}
            </div>
          )}
        </div>
        <input
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          className="form-input"
          placeholder="Search blocked IPs"
          style={{ minWidth: 220 }}
        />
        <select
          value={reasonFilter}
          onChange={(event) => setReasonFilter(event.target.value)}
          className="form-input"
          style={{ minWidth: 140 }}
          aria-label="Block type filter"
        >
          {["all", "manual", "automated"].map((value) => (
            <option key={value} value={value}>{value}</option>
          ))}
        </select>
        <a href={exportUrl} target="_blank" rel="noreferrer" className="filter-chip" style={{ textDecoration: "none" }}>
          export
        </a>
      </div>
      <div className="table-scroll">
        <table style={{ width: "100%", borderCollapse: "collapse" }}>
          <thead>
            <tr style={{ borderBottom: "1px solid var(--color-border-subtle)" }}>
              {["IP", "Agent", "Host", "Source", "Type", "Reason", "Created By", "Blocked At", "Expires", "Action"].map((label) => (
                <th key={label} style={{ padding: "12px 16px", textAlign: "left", fontSize: 11, color: "var(--color-text-muted)", textTransform: "uppercase" }}>{label}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {displayedBlocked.length === 0 ? (
              <tr><td colSpan={10} style={{ padding: 32, textAlign: "center", color: "var(--color-text-muted)" }}>No active blocks</td></tr>
            ) : displayedBlocked.map((item) => (
              <tr
                key={item.id}
                className={`log-row ${selectedBlockId === item.id ? "log-row--selected" : ""}`}
                onClick={() => setSelectedBlockId((current) => (current === item.id ? null : item.id))}
                style={{ cursor: "pointer" }}
              >
                <td style={{ padding: "12px 16px" }}><span className="mono">{item.ip}</span></td>
                <td style={{ padding: "12px 16px" }}>{item.agent_name || "-"}</td>
                <td style={{ padding: "12px 16px", color: "var(--color-text-secondary)" }}>{item.host || "-"}</td>
                <td style={{ padding: "12px 16px", color: "var(--color-text-secondary)" }}>{item.source || "-"}</td>
                <td style={{ padding: "12px 16px", color: "var(--color-text-secondary)" }}>{item.block_type || (getBlockCategory(item) === "automated" ? "auto" : "manual")}</td>
                <td style={{ padding: "12px 16px", color: "var(--color-text-secondary)", maxWidth: 320 }}>
                  <div style={{ display: "grid", gap: 4 }}>
                    <span>{selectedBlockId === item.id ? selectedReason : (parseDetails(item.details)?.reason || item.reason || item.release_reason || "manual")}</span>
                    {parseDetails(item.details)?.source && (
                      <span style={{ fontSize: 11, color: "var(--color-text-muted)" }}>
                        cause: {formatDetailValue(parseDetails(item.details).source)}
                      </span>
                    )}
                  </div>
                </td>
                <td style={{ padding: "12px 16px", color: "var(--color-text-secondary)" }}>{item.created_by || "-"}</td>
                <td style={{ padding: "12px 16px" }}>{formatUTC(item.blocked_at)}</td>
                <td style={{ padding: "12px 16px" }}>{item.expires_at ? formatUTC(item.expires_at) : "Permanent"}</td>
                <td style={{ padding: "12px 16px" }}>
                  <button
                    className="btn-secondary"
                    disabled={unblocking === item.id}
                    onClick={(event) => {
                      event.stopPropagation();
                      handleUnblock(item);
                    }}
                  >
                    {unblocking === item.id ? "Unblocking..." : "Unblock"}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {selectedBlock && (
        <div className="alert-detail-panel" style={{ marginTop: 0, marginLeft: 24, marginRight: 24, marginBottom: 24 }}>
          <div className="alert-detail-heading">
            <div>
              <div className="alert-detail-label">Selected block</div>
              <div className="alert-detail-title">{selectedBlock.ip}</div>
              <div className="alert-detail-reason">{selectedReason}</div>
            </div>
            <button
              type="button"
              className="filter-chip"
              onClick={() => setSelectedBlockId(null)}
            >
              Close detail
            </button>
          </div>
          <div className="alert-detail-grid" style={{ marginTop: 16 }}>
            {[
              { label: "Agent", value: selectedBlock.agent_name || "—" },
              { label: "Host", value: selectedBlock.host || "—" },
              { label: "Source", value: selectedBlock.source || "dashboard" },
              { label: "Type", value: selectedBlock.block_type || "manual" },
              { label: "Created by", value: selectedBlock.created_by || "system" },
              { label: "Blocked at", value: formatUTC(selectedBlock.blocked_at) },
              { label: "Expires at", value: selectedBlock.expires_at ? formatUTC(selectedBlock.expires_at) : "Permanent" },
              { label: "Released at", value: selectedBlock.released_at ? formatUTC(selectedBlock.released_at) : "Not released" },
              { label: "Release reason", value: selectedBlock.release_reason || "None" },
              { label: "Active", value: selectedBlock.active ? "Yes" : "No" },
            ].map((field) => (
              <div key={field.label} className="alert-detail-row">
                <span className="alert-detail-label">{field.label}</span>
                <span className="alert-detail-value">{field.value}</span>
              </div>
            ))}
          </div>
          <div style={{ marginTop: 18 }}>
            <div className="alert-detail-label">Reason payload</div>
            <div className="glass-card" style={{ marginTop: 8, padding: 16, background: "rgba(255,255,255,0.92)" }}>
              <div style={{ display: "grid", gap: 12, gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))" }}>
                {selectedDetailEntries && selectedDetailEntries.length > 0 ? (
                  selectedDetailEntries.map(([key, value]) => (
                    <div key={key} style={{ padding: 12, borderRadius: 12, background: "rgba(248,250,252,0.96)", border: "1px solid var(--color-border-subtle)" }}>
                      <div className="alert-detail-label" style={{ marginBottom: 6 }}>
                        {key.replace(/_/g, " ")}
                      </div>
                      <div className="mono" style={{ fontSize: 12, color: "var(--color-text-primary)", whiteSpace: "pre-wrap", wordBreak: "break-word" }}>
                        {formatDetailValue(value)}
                      </div>
                    </div>
                  ))
                ) : (
                  <div className="mono" style={{ fontSize: 12, color: "var(--color-text-primary)", whiteSpace: "pre-wrap", wordBreak: "break-word" }}>
                    {formatDetailValue(selectedDetails)}
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default BlockedIPsPanel;
