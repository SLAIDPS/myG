import { useEffect, useState } from "react";
import DataTable from "../components/DataTable";
import { createExport, getAlerts, updateAlert } from "../api/client";

function ThreatBar({ score }: { score: number }) {
  const color = score >= 80 ? "bg-critical" : score >= 60 ? "bg-warning opacity-90" : score >= 30 ? "bg-warning" : "bg-success";
  return (
    <div className="min-w-40">
      <div className="mb-1 flex items-center justify-between text-xs">
        <span className="mono">{score}</span>
        <span>{score >= 80 ? "Critical" : score >= 60 ? "Warning" : score >= 30 ? "Suspicious" : "Normal"}</span>
      </div>
      <div className="h-2 rounded-full bg-base/70">
        <div className={`h-2 rounded-full ${color}`} style={{ width: `${score}%` }} />
      </div>
    </div>
  );
}

export default function Alerts() {
  const [alerts, setAlerts] = useState<any[]>([]);
  const [exportInfo, setExportInfo] = useState("");

  async function refresh() {
    const data = await getAlerts();
    setAlerts(data);
  }

  useEffect(() => {
    refresh().catch(() => undefined);
  }, []);

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div className="text-sm text-secondary">{exportInfo || `${alerts.length} alerts loaded`}</div>
        <button className="rounded-sm bg-accent px-4 py-2 text-sm font-medium text-base" onClick={() => createExport("alerts", "json").then((job) => setExportInfo(`Exported ${job.count} alerts`))}>
          Export Alerts
        </button>
      </div>
      <DataTable
        headers={["Alert", "Threat Score", "Severity", "Status", "Agent", "Created"]}
        rows={alerts.map((alert) => [
          alert.alert_id,
          <ThreatBar score={alert.threat_score || 0} />,
          <span className={`badge ${alert.severity === "critical" ? "badge-critical" : "badge-warning"}`}>{alert.severity}</span>,
          <button className="rounded-sm border border-secondary px-2 py-1 text-xs" onClick={() => updateAlert(alert.alert_id, alert.status === "new" ? "acknowledged" : "resolved").then(refresh)}>
            {alert.status}
          </button>,
          alert.agent_id,
          new Date(alert.created_at).toLocaleString(),
        ])}
      />
    </div>
  );
}
