import { useEffect, useState } from "react";

function AlertPopup({ alert }) {
  const [visible, setVisible] = useState(false);
  const [exiting, setExiting] = useState(false);

  useEffect(() => {
    if (alert) {
      setExiting(false);
      setVisible(true);
    } else if (visible) {
      setExiting(true);
      const t = setTimeout(() => {
        setVisible(false);
        setExiting(false);
      }, 300);
      return () => clearTimeout(t);
    }
  }, [alert]);

  if (!visible && !exiting) return null;

  return (
    <div
      className={exiting ? "alert-exit" : "alert-enter"}
      style={{
        position: "fixed",
        top: 24,
        right: 24,
        zIndex: 9999,
        width: 340,
        background: "linear-gradient(135deg, rgba(255,255,255,0.98), rgba(254,242,242,0.98))",
        border: "1px solid rgba(239,68,68,0.22)",
        borderRadius: 16,
        padding: "18px 20px",
        boxShadow: "0 16px 34px rgba(15,23,42,0.12), 0 0 0 1px rgba(239,68,68,0.06)",
      }}
    >
      {/* Header */}
      <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 12 }}>
        <div
          style={{
            width: 36,
            height: 36,
            borderRadius: 10,
            background: "rgba(239,68,68,0.12)",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            fontSize: 18,
          }}
        >
          🚨
        </div>
        <div>
          <div style={{ fontWeight: 700, fontSize: 14, color: "var(--color-text-primary)" }}>Attack Detected!</div>
          <div style={{ fontSize: 11, color: "var(--color-text-muted)" }}>Immediate action required</div>
        </div>
        <span
          className="pulse-dot danger"
          style={{ marginLeft: "auto" }}
        />
      </div>

      {/* Details */}
      <div
        style={{
          display: "flex",
          flexDirection: "column",
          gap: 6,
          padding: "12px 14px",
          background: "rgba(254,242,242,0.96)",
          borderRadius: 10,
          border: "1px solid rgba(239,68,68,0.15)",
        }}
      >
        <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12 }}>
          <span style={{ color: "var(--color-text-muted)" }}>Source IP</span>
          <span className="mono" style={{ color: "var(--color-danger)", fontWeight: 600 }}>{alert?.ip}</span>
        </div>
        <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12 }}>
          <span style={{ color: "var(--color-text-muted)" }}>Event</span>
          <span style={{ color: "var(--color-text-primary)", fontWeight: 500 }}>{alert?.event}</span>
        </div>
        {alert?.score !== undefined && (
          <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12 }}>
            <span style={{ color: "var(--color-text-muted)" }}>Threat Score</span>
            <span className="mono score-high">{alert.score}</span>
          </div>
        )}
      </div>
    </div>
  );
}

export default AlertPopup;
