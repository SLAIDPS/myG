import { useEffect, useState } from "react";
import { getAlerts, updateAlert } from "../api/client";

export default function Alerts() {
  const [alerts, setAlerts] = useState<any[]>([]);

  async function refresh() {
    setAlerts(await getAlerts());
  }

  useEffect(() => {
    refresh().catch(() => undefined);
  }, []);

  return (
    <div className="card overflow-hidden">
      <table className="w-full border-collapse">
        <thead>
          <tr className="bg-elevated text-left">
            <th className="p-3">Alert</th>
            <th className="p-3">Threat Score</th>
            <th className="p-3">Severity</th>
            <th className="p-3">Status</th>
            <th className="p-3">Action</th>
          </tr>
        </thead>
        <tbody>
          {alerts.map((alert) => (
            <tr key={alert.alert_id}>
              <td className="p-3">{alert.alert_id}</td>
              <td className="p-3">
                <div className="min-w-32">
                  <div className="mb-1 flex items-center justify-between text-xs">
                    <span className="mono">{alert.threat_score}</span>
                    <span>{alert.severity}</span>
                  </div>
                  <div className="h-2 rounded-full bg-base/70">
                    <div className="h-2 rounded-full bg-critical" style={{ width: `${Math.min(alert.threat_score || 0, 100)}%` }} />
                  </div>
                </div>
              </td>
              <td className="p-3 text-critical">{alert.severity}</td>
              <td className="p-3">{alert.status}</td>
              <td className="p-3"><button className="rounded-sm bg-accent px-3 py-2 text-sm font-medium text-base" onClick={() => updateAlert(alert.alert_id, alert.status === "new" ? "acknowledged" : "resolved", "Reviewed by security").then(refresh)}>{alert.status === "new" ? "Acknowledge" : "Resolve"}</button></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
