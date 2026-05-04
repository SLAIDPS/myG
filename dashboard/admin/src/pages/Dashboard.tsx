import { useEffect, useState } from "react";
import StatCard from "../components/StatCard";
import ThreatFeed from "../components/ThreatFeed";
import { getStats } from "../api/client";

export default function Dashboard({ events }: { events: any[] }) {
  const [stats, setStats] = useState({
    total_logs: 0,
    alerts_count: 0,
    attack_count: 0,
    blocked_ips_count: 0,
    active_agents: 0,
    detection_rate: 0,
  });

  useEffect(() => {
    getStats().then(setStats).catch(() => undefined);
  }, [events]);

  return (
    <div className="space-y-6">
      <div className="grid gap-4 md:grid-cols-4">
        <StatCard label="Total Logs" value={String(stats.total_logs)} tone="success" />
        <StatCard label="Open Alerts" value={String(stats.alerts_count)} tone="warning" />
        <StatCard label="Attack Count" value={String(stats.attack_count)} tone="critical" />
        <StatCard label="Agents Online" value={String(stats.active_agents)} tone="accent" />
      </div>
      <div className="grid gap-6 lg:grid-cols-[1.4fr_1fr]">
        <div className="panel p-6">
          <div className="text-lg font-bold text-text">AI Detection Snapshot</div>
          <div className="mt-4 grid gap-4 md:grid-cols-2">
            <div className="rounded-md border border-secondary bg-base/40 p-4">
              <div className="text-sm text-secondary">Detection Rate</div>
              <div className="mt-2 text-3xl font-bold text-accent">{(stats.detection_rate * 100).toFixed(1)}%</div>
            </div>
            <div className="rounded-md border border-secondary bg-base/40 p-4">
              <div className="text-sm text-secondary">Blocked IPs</div>
              <div className="mt-2 text-3xl font-bold text-critical">{stats.blocked_ips_count}</div>
            </div>
          </div>
        </div>
        <ThreatFeed events={events} />
      </div>
    </div>
  );
}
