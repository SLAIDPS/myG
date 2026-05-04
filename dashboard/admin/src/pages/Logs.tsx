import { useEffect, useState } from "react";
import DataTable from "../components/DataTable";
import { createExport, getLogs, getRawLogs } from "../api/client";

export default function Logs() {
  const [logs, setLogs] = useState<any[]>([]);
  const [rawLogs, setRawLogs] = useState<any[]>([]);
  const [exportInfo, setExportInfo] = useState("");

  useEffect(() => {
    Promise.all([getLogs(), getRawLogs()]).then(([processed, raw]) => {
      setLogs(processed);
      setRawLogs(raw);
    }).catch(() => undefined);
  }, []);

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div className="text-sm text-secondary">{exportInfo || `${logs.length} processed logs · ${rawLogs.length} raw logs`}</div>
        <button className="rounded-sm bg-accent px-4 py-2 text-sm font-medium text-base" onClick={() => createExport("logs", "json").then((job) => setExportInfo(`Exported ${job.count} logs`))}>
          Export Logs
        </button>
      </div>
      <DataTable
        headers={["Agent", "Type", "Result", "Threat Score", "Timestamp", "Raw"]}
        rows={logs.map((log) => [
          log.verified_agent_id,
          log.log_type,
          log.detection_result || "Pending",
          <span className="mono">{log.threat_score ?? 0}</span>,
          new Date(log.received_at).toLocaleString(),
          <span className="mono">{log.log_data?.raw_message || "-"}</span>,
        ])}
      />
      <DataTable
        headers={["Raw ID", "Agent", "Type", "Timestamp", "Message"]}
        rows={rawLogs.map((log) => [
          log.raw_log_id,
          log.agent_id,
          log.log_type,
          new Date(log.received_at).toLocaleString(),
          <span className="mono">{String(log.raw_message || "").slice(0, 80)}</span>,
        ])}
      />
    </div>
  );
}
