const NAV_ITEMS = [
  { id: "dashboard", label: "Dashboard", icon: "⬡", roles: ["admin", "security"] },
  { id: "agents", label: "Agents", icon: "🤖", roles: ["security"] },
  { id: "logs", label: "Live Logs", icon: "≡", roles: ["security"] },
  { id: "alerts", label: "Alerts", icon: "⚠", roles: ["security"] },
  { id: "audit", label: "Audit Trail", icon: "⟐", roles: ["admin"] },
  { id: "blocked", label: "Blocked IPs", icon: "⊘", roles: ["admin"] },
  { id: "settings", label: "Control Plane", icon: "⚙", roles: ["admin"] },
];

function Sidebar({
  activePage,
  onNavigate,
  activeAgents = 0,
  offlineAgents = 0,
  revokedAgents = 0,
  errorAgents = 0,
  userRole = "admin",
}) {
  const hasHealthyAgents = activeAgents > 0;
  const hasOnlyOfflineAgents = activeAgents === 0 && offlineAgents > 0 && revokedAgents === 0 && errorAgents === 0;
  const hasDegradedAgents = activeAgents === 0 && (offlineAgents > 0 || revokedAgents > 0 || errorAgents > 0);
  const visibleItems = NAV_ITEMS.filter((item) => item.roles.includes(userRole));
  const roleLabel = "System Workspace";
  const roleDescription = "Live telemetry, agent visibility, queued actions, and audit history";

  return (
    <aside
      style={{
        width: 240,
        minHeight: "100vh",
        background: "linear-gradient(180deg, rgba(255,255,255,0.98), rgba(248,250,252,0.98)), var(--color-bg-panel)",
        borderRight: "1px solid var(--color-border-subtle)",
        display: "flex",
        flexDirection: "column",
        padding: "28px 16px",
        flexShrink: 0,
        boxShadow: "8px 0 24px rgba(15,23,42,0.03)",
      }}
    >
      {/* Logo */}
      <div style={{ marginBottom: 28, padding: "0 6px" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <div
            style={{
              width: 36,
              height: 36,
              borderRadius: 10,
              background: "linear-gradient(135deg, #34d399, #60a5fa)",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              fontSize: 18,
              boxShadow: "0 6px 18px rgba(52,211,153,0.24)",
            }}
          >
            🛡
          </div>
          <div>
            <div
              style={{
                fontSize: 18,
                fontWeight: 800,
                color: "var(--color-text-primary)",
                letterSpacing: "-0.5px",
                fontFamily: "'Space Grotesk', 'Inter', sans-serif",
              }}
            >
              SLAID
            </div>
            <div style={{ fontSize: 10, color: "var(--color-text-muted)", letterSpacing: "0.1em", textTransform: "uppercase" }}>
              IDS/IPS System
            </div>
          </div>
        </div>
        <div
          style={{
            marginTop: 14,
            padding: "10px 12px",
            borderRadius: 14,
            border: "1px solid var(--color-border-subtle)",
            background: "rgba(248,250,252,0.94)",
          }}
        >
          <div style={{ fontSize: 11, fontWeight: 700, color: "var(--color-text-primary)", marginBottom: 4 }}>
            {roleLabel}
          </div>
          <div style={{ fontSize: 11, color: "var(--color-text-muted)", lineHeight: 1.4 }}>
            {roleDescription}
          </div>
        </div>
      </div>

      {/* Navigation */}
      <nav style={{ flex: 1 }}>
          <div style={{ fontSize: 10, fontWeight: 600, color: "var(--color-text-muted)", letterSpacing: "0.12em", textTransform: "uppercase", marginBottom: 10, padding: "0 6px" }}>
          Navigation
        </div>
        <ul style={{ listStyle: "none", display: "flex", flexDirection: "column", gap: 4 }}>
          {visibleItems.map((item) => (
            <li key={item.id}>
              <button
                onClick={() => onNavigate && onNavigate(item.id)}
                className={`sidebar-link ${activePage === item.id ? "active" : ""}`}
                style={{ width: "100%", border: "none", background: "transparent", textAlign: "left" }}
                id={`nav-${item.id}`}
              >
                <span style={{ fontSize: 16, width: 20, textAlign: "center" }}>{item.icon}</span>
                <span>{item.label}</span>
                {activePage === item.id && (
                  <span style={{ marginLeft: "auto", width: 6, height: 6, borderRadius: "50%", background: "var(--color-accent)" }} />
                )}
              </button>
            </li>
          ))}
        </ul>
      </nav>

      {/* System status */}
      <div
        style={{
          marginTop: 24,
          padding: "14px 16px",
          background: hasHealthyAgents ? "rgba(22,163,74,0.08)" : hasDegradedAgents ? "rgba(251,191,36,0.12)" : "rgba(15,23,42,0.06)",
          borderRadius: 12,
          border: hasHealthyAgents ? "1px solid rgba(22,163,74,0.18)" : hasDegradedAgents ? "1px solid rgba(251,191,36,0.22)" : "1px solid rgba(15,23,42,0.1)",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 8 }}>
          <span className="pulse-dot" />
          <span style={{ fontSize: 12, fontWeight: 600, color: hasHealthyAgents ? "var(--color-accent)" : hasDegradedAgents ? "#fbbf24" : "var(--color-text-secondary)" }}>
            {hasHealthyAgents ? "Host Agents Online" : hasOnlyOfflineAgents ? "Agents Offline" : hasDegradedAgents ? "Agents Degraded" : "Waiting For Agent"}
          </span>
        </div>
        <div style={{ fontSize: 11, color: "var(--color-text-muted)" }}>{activeAgents} active host agent(s)</div>
        <div style={{ fontSize: 11, color: "var(--color-text-muted)", marginTop: 2 }}>{offlineAgents} offline host agent(s)</div>
        <div style={{ fontSize: 11, color: "var(--color-text-muted)", marginTop: 2 }}>{revokedAgents} revoked host agent(s)</div>
        <div style={{ fontSize: 11, color: "var(--color-text-muted)", marginTop: 2 }}>{errorAgents} error host agent(s)</div>
      </div>
    </aside>
  );
}

export default Sidebar;
