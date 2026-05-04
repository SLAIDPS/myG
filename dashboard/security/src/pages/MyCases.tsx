import { useEffect, useState } from "react";
import CaseNotes from "../components/CaseNotes";
import { getAlerts } from "../api/client";

export default function MyCases() {
  const [cases, setCases] = useState<any[]>([]);

  useEffect(() => {
    getAlerts({ status: "escalated" }).then(setCases).catch(() => undefined);
  }, []);

  return (
    <div className="grid gap-6 lg:grid-cols-[1fr_360px]">
      <div className="card p-6">
        <div className="text-lg font-bold">Assigned Cases</div>
        {cases.map((item) => (
          <div key={item.alert_id} className="mt-4 rounded-md border border-secondary p-4">
            <div className="text-sm font-medium">{item.alert_id}</div>
            <div className="mt-2 text-sm text-secondary">{item.description}</div>
          </div>
        ))}
      </div>
      <CaseNotes />
    </div>
  );
}
