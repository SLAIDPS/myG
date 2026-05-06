type TrafficChartProps = {
  timelineData: Array<{ time: string; total: number; attacks: number }>;
  logTypeBreakdown: Record<string, { count: number; attacks: number }>;
};

export default function TrafficChart({ timelineData, logTypeBreakdown }: TrafficChartProps) {
  return (
    <div className="space-y-6">
      <div className="grid gap-3 sm:grid-cols-2">
        {Object.entries(logTypeBreakdown).map(([type, totals]) => (
          <div key={type} className="rounded-md border border-secondary p-4">
            <div className="text-xs uppercase tracking-[0.06em] text-secondary">{type.replace(/_/g, " ")}</div>
            <div className="mt-2 text-2xl font-bold">{totals.count}</div>
            <div className="text-sm text-warning">Attacks: {totals.attacks}</div>
          </div>
        ))}
      </div>

      <div className="rounded-md border border-secondary p-4">
        <div className="text-xs uppercase tracking-[0.06em] text-secondary">Last 24h Traffic</div>
        <div className="mt-4 space-y-2">
          {timelineData.length === 0 ? (
            <div className="text-sm text-secondary">No traffic data available.</div>
          ) : (
            timelineData.map((point) => (
              <div key={point.time} className="flex items-center gap-3">
                <div className="w-24 text-xs text-secondary">{new Date(point.time).toLocaleTimeString()}</div>
                <div className="h-3 flex-1 rounded-full bg-secondary/20">
                  <div className="h-full rounded-full bg-primary" style={{ width: `${Math.min(point.total, 100)}%` }} />
                </div>
                <div className="w-16 text-right text-sm font-semibold">{point.total}</div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
