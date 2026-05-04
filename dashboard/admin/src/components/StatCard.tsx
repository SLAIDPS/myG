type Props = {
  label: string;
  value: string | number;
  tone?: "critical" | "warning" | "success" | "accent";
};

export default function StatCard({ label, value, tone = "accent" }: Props) {
  const color = {
    critical: "text-critical",
    warning: "text-warning",
    success: "text-success",
    accent: "text-accent"
  }[tone];
  return (
    <div className="panel p-6">
      <div className="text-[13px] font-medium uppercase tracking-[0.05em] text-secondary">{label}</div>
      <div className={`mt-3 text-4xl font-extrabold [font-variant-numeric:tabular-nums] ${color}`}>{value}</div>
    </div>
  );
}
