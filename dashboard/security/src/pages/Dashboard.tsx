import { useEffect, useState } from "react";
import ThreatFeed from "../components/ThreatFeed";
import { getStats } from "../api/client";

export default function Dashboard({ events }: { events: any[] }) {
  const [stats, setStats] = useState({ suspicious_count: 0, attack_count: 0, alerts_count: 0 });

  useEffect(() => {
    getStats().then(setStats).catch(() => undefined);
  }, [events]);

  return (
    <div className="grid gap-6 lg:grid-cols-[1.3fr_1fr]">
      <div className="card p-6">
        <div className="text-lg font-bold">Security Overview</div>
        <div className="mt-4 grid gap-4 md:grid-cols-3">
          <div className="rounded-md border border-secondary p-4">
            <div className="text-xs uppercase tracking-[0.06em] text-secondary">Suspicious</div>
            <div className="mt-2 text-4xl font-extrabold text-warning">{stats.suspicious_count}</div>
          </div>
          <div className="rounded-md border border-secondary p-4">
            <div className="text-xs uppercase tracking-[0.06em] text-secondary">Attack</div>
            <div className="mt-2 text-4xl font-extrabold text-critical">{stats.attack_count}</div>
          </div>
          <div className="rounded-md border border-secondary p-4">
            <div className="text-xs uppercase tracking-[0.06em] text-secondary">Open Alerts</div>
            <div className="mt-2 text-4xl font-extrabold text-accent">{stats.alerts_count}</div>
          </div>
        </div>
      </div>
      <ThreatFeed events={events} />
    </div>
  );
}
