function StatCard({ title, value, icon, color = "green", subtitle, onClick = null, valueStyle = {}, iconStyle = {} }) {
  const colorMap = {
    green: {
      glow: "rgba(52,211,153,0.14)",
      text: "var(--color-accent)",
      bg: "rgba(52,211,153,0.12)",
    },
    red: {
      glow: "rgba(251,113,133,0.14)",
      text: "var(--color-danger)",
      bg: "rgba(251,113,133,0.12)",
    },
    blue: {
      glow: "rgba(96,165,250,0.14)",
      text: "var(--color-blue)",
      bg: "rgba(96,165,250,0.12)",
    },
    purple: {
      glow: "rgba(192,132,252,0.14)",
      text: "var(--color-purple)",
      bg: "rgba(192,132,252,0.12)",
    },
    black: {
      glow: "rgba(15,23,42,0.10)",
      text: "#000000",
      bg: "rgba(15,23,42,0.06)",
    },
  };
  const c = colorMap[color] || colorMap.green;
  const isClickable = typeof onClick === "function";
  const Component = isClickable ? "button" : "div";

  return (
    <Component
      onClick={onClick || undefined}
      aria-label={title}
      className="glass-card p-6 flex flex-col gap-3"
      style={{
        boxShadow: `0 10px 28px ${c.glow}`,
        cursor: isClickable ? "pointer" : "default",
        width: "100%",
        border: "1px solid var(--color-border-subtle)",
        background: "linear-gradient(180deg, rgba(255,255,255,0.98), rgba(248,250,252,0.96)), var(--color-bg-card)",
        textAlign: "left",
        appearance: "none",
        overflow: "hidden",
      }}
      {...(isClickable ? { type: "button" } : {})}
    >
      <div className="flex items-center justify-between">
        <span style={{ color: "var(--color-text-secondary)", fontSize: 13, fontWeight: 600, fontFamily: "'Space Grotesk', 'Inter', sans-serif" }}>
          {title}
        </span>
        {icon && (
          <div
            className="flex items-center justify-center rounded-lg"
            style={{ width: 36, height: 36, background: c.bg, fontSize: 18, border: "1px solid var(--color-border-subtle)", ...iconStyle }}
          >
            {icon}
          </div>
        )}
      </div>

      <p
        className="mono"
        style={{ fontSize: 32, fontWeight: 800, color: c.text, lineHeight: 1, ...valueStyle }}
      >
        {value}
      </p>

      {subtitle && (
        <p style={{ fontSize: 12, color: "var(--color-text-muted)" }}>{subtitle}</p>
      )}

    </Component>
  );
}

export default StatCard;
