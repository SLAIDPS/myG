import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  ResponsiveContainer,
} from "recharts";

const CustomTooltip = ({ active, payload, label }) => {
  if (!active || !payload?.length) return null;
  return (
    <div
      style={{
        background: "var(--color-bg-card)",
        border: "1px solid var(--color-border-subtle)",
        borderRadius: 10,
        padding: "10px 14px",
        fontSize: 12,
        boxShadow: "0 8px 24px rgba(15,23,42,0.12)",
      }}
    >
      <p style={{ color: "var(--color-text-secondary)", marginBottom: 4 }}>{label}</p>
      {payload.map((p, i) => (
        <p key={i} style={{ color: "var(--color-accent)", fontWeight: 700, fontFamily: "JetBrains Mono, monospace" }}>
          Rate: {p.value} events/sec
        </p>
      ))}
    </div>
  );
};

function RateChart({ data = [] }) {
  const axisStyle = { fill: "var(--color-text-muted)", fontSize: 11, fontFamily: "JetBrains Mono, monospace" };

  return (
    <div className="glass-card" style={{ overflow: "hidden" }}>
      <div
        style={{
          padding: "20px 24px",
          borderBottom: "1px solid var(--color-border-subtle)",
          display: "flex",
          alignItems: "center",
          gap: 10,
        }}
      >
        <span style={{ fontSize: 18 }}>⚡</span>
        <h2 style={{ fontWeight: 700, fontSize: 16, color: "var(--color-text-primary)" }}>
          Ingestion Rate
        </h2>
        <span style={{ fontSize: 12, color: "var(--color-text-muted)", marginLeft: "auto" }}>
          Events per second (live)
        </span>
      </div>

      <div style={{ padding: "24px" }}>
        {data.length === 0 ? (
          <div style={{ height: 180, display: "flex", alignItems: "center", justifyContent: "center", color: "var(--color-text-muted)", fontSize: 14 }}>
            Waiting for live traffic data...
          </div>
        ) : (
          <ResponsiveContainer width="100%" height={180}>
            <AreaChart data={data}>
              <defs>
                <linearGradient id="rateGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="var(--color-accent)" stopOpacity={0.3} />
                  <stop offset="95%" stopColor="var(--color-accent)" stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="rgba(15,23,42,0.08)" vertical={false} />
              <XAxis dataKey="time" tick={axisStyle} axisLine={false} tickLine={false} hide />
              <YAxis tick={axisStyle} axisLine={false} tickLine={false} domain={[0, 'auto']} />
              <Tooltip content={<CustomTooltip />} />
              <Area
                type="monotone"
                dataKey="rate"
                stroke="var(--color-accent)"
                strokeWidth={2}
                fill="url(#rateGrad)"
                isAnimationActive={false}
              />
            </AreaChart>
          </ResponsiveContainer>
        )}
      </div>
    </div>
  );
}

export default RateChart;
