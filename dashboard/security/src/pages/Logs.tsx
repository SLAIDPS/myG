import { useEffect, useState } from "react";
import { analyzeLog, getLogs } from "../api/client";

export default function Logs() {
  const [logs, setLogs] = useState<any[]>([]);
  const [insight, setInsight] = useState<string>("");

  useEffect(() => {
    getLogs().then(setLogs).catch(() => undefined);
  }, []);

  return (
    <div className="space-y-4">
      {insight ? <div className="card p-4 text-sm">{insight}</div> : null}
      <div className="card overflow-hidden">
        <table className="w-full border-collapse">
          <thead>
            <tr className="bg-elevated text-left">
              <th className="p-3">Agent</th>
              <th className="p-3">Type</th>
              <th className="p-3">Result</th>
              <th className="p-3">Threat Score</th>
              <th className="p-3">Timestamp</th>
              <th className="p-3">Raw</th>
            </tr>
          </thead>
          <tbody>
            {logs.map((log) => (
              <tr key={`${log.raw_log_id}-${log.received_at}`}>
                <td className="p-3">{log.verified_agent_id}</td>
                <td className="p-3">{log.log_type}</td>
                <td className="p-3">{log.detection_result}</td>
                <td className="p-3 mono">{log.threat_score}</td>
                <td className="p-3 mono">{new Date(log.received_at).toLocaleString()}</td>
                <td className="p-3 mono">
                  <button className="rounded-sm border border-secondary px-2 py-1 text-xs" onClick={() => analyzeLog({ raw_log_id: log.raw_log_id, agent_id: log.verified_agent_id }).then((result) => setInsight(`${result.analysis.detection_result} · ${result.recommendation.action} · ${result.recommendation.ip || "no IP"}`))}>
                    {String(log.log_data?.raw_message || "-").slice(0, 36)}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
