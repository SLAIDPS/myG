import { useState } from "react";
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  ResponsiveContainer,
  BarChart,
  Bar,
  Legend,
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
        <p key={i} style={{ color: p.color, fontWeight: 700, fontFamily: "JetBrains Mono, monospace" }}>
          {p.name}: {p.value}
        </p>
      ))}
    </div>
  );
};

function AttackChart({ trafficData = [] }) {
  const [chartType, setChartType] = useState("area");

  const formattedData = trafficData.map((d) => ({
    time: d.time ? d.time.substring(11, 16) : "",
    attacks: d.attacks || 0,
    normal: Math.max(0, (d.total || 0) - (d.attacks || 0)),
  }));

  const axisStyle = { fill: "var(--color-text-muted)", fontSize: 11, fontFamily: "JetBrains Mono, monospace" };
  const totals = formattedData.reduce(
    (acc, point) => {
      acc.attacks += point.attacks || 0;
      acc.normal += point.normal || 0;
      return acc;
    },
    { attacks: 0, normal: 0 },
  );

  return (
    <div className="glass-card" style={{ overflow: "hidden" }}>
      {/* Header */}
      <div
        style={{
          padding: "20px 24px",
          borderBottom: "1px solid var(--color-border-subtle)",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          flexWrap: "wrap",
          gap: 12,
        }}
      >
        <div style={{ display: "grid", gap: 10 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <span style={{ fontSize: 18 }}>📈</span>
            <h2 style={{ fontWeight: 700, fontSize: 16, color: "var(--color-text-primary)" }}>
              Real-time Traffic
            </h2>
            <span className="pulse-dot" style={{ marginLeft: 4 }} />
          </div>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <span className="badge badge-danger">attacks: {totals.attacks}</span>
            <span className="badge badge-success">normal: {totals.normal}</span>
          </div>
        </div>

        <div style={{ display: "flex", gap: 6 }}>
          {[["area", "Area"], ["bar", "Bar"]].map(([val, label]) => (
            <button
              key={val}
              id={`chart-type-${val}`}
              onClick={() => setChartType(val)}
              style={{
                padding: "5px 14px",
                borderRadius: 8,
                fontSize: 12,
                fontWeight: 600,
                cursor: "pointer",
                border: "1px solid",
                transition: "all 0.2s",
                background: chartType === val ? "rgba(52,211,153,0.12)" : "transparent",
                color: chartType === val ? "var(--color-accent)" : "var(--color-text-muted)",
                borderColor: chartType === val ? "rgba(52,211,153,0.25)" : "var(--color-border-subtle)",
              }}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {/* Chart */}
      <div style={{ padding: "24px" }}>
        {formattedData.length === 0 ? (
          <div style={{ height: 280, display: "flex", alignItems: "center", justifyContent: "center", color: "var(--color-text-muted)", fontSize: 14 }}>
            No traffic data available
          </div>
        ) : (
          <ResponsiveContainer width="100%" height={280}>
            {chartType === "area" ? (
              <AreaChart data={formattedData}>
                <defs>
                  <linearGradient id="attackGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#fb7185" stopOpacity={0.32} />
                    <stop offset="95%" stopColor="#fb7185" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="normalGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#34d399" stopOpacity={0.26} />
                    <stop offset="95%" stopColor="#34d399" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(15,23,42,0.08)" />
                <XAxis dataKey="time" tick={axisStyle} axisLine={false} tickLine={false} />
                <YAxis tick={axisStyle} axisLine={false} tickLine={false} />
                <Tooltip content={<CustomTooltip />} />
                <Legend wrapperStyle={{ fontSize: 12, paddingTop: 12 }} />
                <Area type="monotone" dataKey="normal" stroke="#34d399" strokeWidth={2} fill="url(#normalGrad)" name="Normal" isAnimationActive={false} />
                <Area type="monotone" dataKey="attacks" stroke="#fb7185" strokeWidth={2} fill="url(#attackGrad)" name="Attacks" isAnimationActive={false} />
              </AreaChart>
            ) : (
              <BarChart data={formattedData}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(15,23,42,0.08)" />
                <XAxis dataKey="time" tick={axisStyle} axisLine={false} tickLine={false} />
                <YAxis tick={axisStyle} axisLine={false} tickLine={false} />
                <Tooltip content={<CustomTooltip />} />
                <Legend wrapperStyle={{ fontSize: 12, paddingTop: 12 }} />
                <Bar dataKey="normal" fill="#34d399" name="Normal" radius={[4, 4, 0, 0]} fillOpacity={0.8} isAnimationActive={false} />
                <Bar dataKey="attacks" fill="#fb7185" name="Attacks" radius={[4, 4, 0, 0]} fillOpacity={0.8} isAnimationActive={false} />
              </BarChart>
            )}
          </ResponsiveContainer>
        )}
      </div>
    </div>
  );
}

export default AttackChart;
