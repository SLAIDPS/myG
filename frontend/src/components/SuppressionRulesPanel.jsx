import { useState } from "react";

import { createSuppressionRule, deleteSuppressionRule } from "../services/api";
import { formatUTC } from "../utils/utc";

function formatTime(value) {
  if (!value) return "Never";
  try {
    return formatUTC(value);
  } catch {
    return value;
  }
}

function SuppressionRulesPanel({ rules = [], onRefresh }) {
  const [form, setForm] = useState({
    name: "",
    ip: "",
    host: "",
    event: "",
    log_type: "",
    reason: "",
    duration_minutes: "",
  });
  const [submitting, setSubmitting] = useState(false);
  const [removingId, setRemovingId] = useState(null);
  const [error, setError] = useState("");

  async function handleSubmit(event) {
    event.preventDefault();
    setSubmitting(true);
    setError("");
    try {
      await createSuppressionRule({
        ...form,
        duration_minutes: form.duration_minutes ? Number(form.duration_minutes) : undefined,
      });
      setForm({
        name: "",
        ip: "",
        host: "",
        event: "",
        log_type: "",
        reason: "",
        duration_minutes: "",
      });
      onRefresh?.();
    } catch (submitError) {
      setError(submitError.message || "Failed to create suppression rule");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div style={{ display: "grid", gap: 24 }}>
      <div className="glass-card" style={{ overflow: "hidden" }}>
        <div style={{ padding: "20px 24px", borderBottom: "1px solid var(--color-border-subtle)" }}>
          <h2 style={{ fontWeight: 700, fontSize: 16, color: "var(--color-text-primary)" }}>Suppression Rules</h2>
          <p style={{ marginTop: 4, fontSize: 12, color: "var(--color-text-muted)" }}>
            Suppress known-benign detections without losing the underlying event record
          </p>
        </div>
        <form onSubmit={handleSubmit} style={{ padding: 24, display: "grid", gap: 16 }}>
          <div className="form-grid">
            <label className="form-field">
              <span>Name</span>
              <input value={form.name} onChange={(event) => setForm((current) => ({ ...current, name: event.target.value }))} className="form-input" placeholder="mute-known-admin-bruteforce" />
            </label>
            <label className="form-field">
              <span>IP</span>
              <input value={form.ip} onChange={(event) => setForm((current) => ({ ...current, ip: event.target.value }))} className="form-input" placeholder="203.0.113.44" />
            </label>
            <label className="form-field">
              <span>Host</span>
              <input value={form.host} onChange={(event) => setForm((current) => ({ ...current, host: event.target.value }))} className="form-input" placeholder="lab-host" />
            </label>
            <label className="form-field">
              <span>Event</span>
              <input value={form.event} onChange={(event) => setForm((current) => ({ ...current, event: event.target.value }))} className="form-input" placeholder="SSH Brute Force" />
            </label>
            <label className="form-field">
              <span>Log Type</span>
              <input value={form.log_type} onChange={(event) => setForm((current) => ({ ...current, log_type: event.target.value }))} className="form-input" placeholder="auth" />
            </label>
            <label className="form-field">
              <span>Duration Minutes</span>
              <input value={form.duration_minutes} onChange={(event) => setForm((current) => ({ ...current, duration_minutes: event.target.value }))} className="form-input" placeholder="60" />
            </label>
          </div>
          <label className="form-field">
            <span>Reason</span>
            <input value={form.reason} onChange={(event) => setForm((current) => ({ ...current, reason: event.target.value }))} className="form-input" placeholder="Known internal scanner or expected workflow" />
          </label>
          {error && <div style={{ color: "var(--color-danger)", fontSize: 12 }}>{error}</div>}
          <div>
            <button type="submit" className="btn-secondary" disabled={submitting || !form.name}>
              {submitting ? "Creating..." : "Create Suppression"}
            </button>
          </div>
        </form>
      </div>

      <div className="glass-card" style={{ overflow: "hidden" }}>
        <div style={{ padding: "20px 24px", borderBottom: "1px solid var(--color-border-subtle)" }}>
          <h2 style={{ fontWeight: 700, fontSize: 16, color: "var(--color-text-primary)" }}>Rule Inventory</h2>
        </div>
        <div className="table-scroll">
          <table style={{ width: "100%", borderCollapse: "collapse" }}>
            <thead>
              <tr style={{ borderBottom: "1px solid var(--color-border-subtle)" }}>
                {["Name", "IP", "Host", "Event", "Type", "Hits", "Last Match", "Expires", "Status", "Action"].map((label) => (
                  <th key={label} style={{ padding: "12px 16px", textAlign: "left", fontSize: 11, color: "var(--color-text-muted)", textTransform: "uppercase" }}>{label}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rules.length === 0 ? (
                <tr><td colSpan={10} style={{ padding: 32, textAlign: "center", color: "var(--color-text-muted)" }}>No suppression rules yet</td></tr>
              ) : rules.map((rule) => (
                <tr key={rule.id} className="log-row">
                  <td style={{ padding: "12px 16px" }}>{rule.name}</td>
                  <td style={{ padding: "12px 16px" }}>{rule.ip || "-"}</td>
                  <td style={{ padding: "12px 16px" }}>{rule.host || "-"}</td>
                  <td style={{ padding: "12px 16px" }}>{rule.event || "-"}</td>
                  <td style={{ padding: "12px 16px" }}>{rule.log_type || "-"}</td>
                  <td style={{ padding: "12px 16px" }}>{rule.match_count || 0}</td>
                  <td style={{ padding: "12px 16px" }}>{formatTime(rule.last_matched_at)}</td>
                  <td style={{ padding: "12px 16px" }}>{formatTime(rule.expires_at)}</td>
                  <td style={{ padding: "12px 16px" }}>
                    <span className={`badge ${rule.active ? "badge-success" : "badge-neutral"}`}>{rule.active ? "active" : "inactive"}</span>
                  </td>
                  <td style={{ padding: "12px 16px" }}>
                    {rule.active ? (
                      <button
                        type="button"
                        className="btn-danger"
                        disabled={removingId === rule.id}
                        onClick={async () => {
                          setRemovingId(rule.id);
                          try {
                            await deleteSuppressionRule(rule.id);
                            onRefresh?.();
                          } finally {
                            setRemovingId(null);
                          }
                        }}
                      >
                        {removingId === rule.id ? "Removing..." : "Disable"}
                      </button>
                    ) : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

export default SuppressionRulesPanel;
