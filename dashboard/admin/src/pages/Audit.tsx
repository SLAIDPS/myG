import { useEffect, useState } from "react";
import DataTable from "../components/DataTable";
import { getAudit } from "../api/client";

export default function Audit() {
  const [events, setEvents] = useState<any[]>([]);

  useEffect(() => {
    getAudit().then(setEvents).catch(() => undefined);
  }, []);

  return (
    <DataTable
      headers={["Actor", "Action", "Target", "Timestamp"]}
      rows={events.map((event) => [event.actor_username, event.action, event.target_id || event.target_type, new Date(event.timestamp).toLocaleString()])}
    />
  );
}
