import { useEffect, useState } from "react";
import ThreatFeed from "../components/ThreatFeed";
import TrafficChart from "../components/TrafficChart";
import AgentStatus from "../components/AgentStatus";
import { getDashboardStats } from "../api/client";

export default function Dashboard({ events }: { events: any[] }) {
  const [stats, setStats] = useState({
    attack_count: 0,
    suspicious_count: 0,
    normal_count: 0,
    open_alerts_count: 0,
    total_logs_count: 0,
    agent_count: 0,
    traffic_by_type: {},
    traffic_timeline: [],
    agents: [],
  });

  useEffect(() => {
    getDashboardStats().then(setStats).catch(() => undefined);
  }, [events]);

  return (
    <div className="space-y-6">
      <div className="card p-6">
        <div className="text-lg font-bold">Security Overview</div>
        <div className="mt-4 grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
          <div className="rounded-md border border-secondary p-4">
            <div className="text-xs uppercase tracking-[0.06em] text-secondary">Attack</div>
            <div className="mt-2 text-4xl font-extrabold text-critical">{stats.attack_count}</div>
          </div>
          <div className="rounded-md border border-secondary p-4">
            <div className="text-xs uppercase tracking-[0.06em] text-secondary">Suspicious</div>
            <div className="mt-2 text-4xl font-extrabold text-warning">{stats.suspicious_count}</div>
          </div>
          <div className="rounded-md border border-secondary p-4">
            <div className="text-xs uppercase tracking-[0.06em] text-secondary">Normal</div>
            <div className="mt-2 text-4xl font-extrabold text-success">{stats.normal_count}</div>
          </div>
          <div className="rounded-md border border-secondary p-4">
            <div className="text-xs uppercase tracking-[0.06em] text-secondary">Open Alerts</div>
            <div className="mt-2 text-4xl font-extrabold text-accent">{stats.open_alerts_count}</div>
          </div>
          <div className="rounded-md border border-secondary p-4">
            <div className="text-xs uppercase tracking-[0.06em] text-secondary">Agents</div>
            <div className="mt-2 text-4xl font-extrabold text-info">{stats.agent_count}</div>
          </div>
        </div>
      </div>

      <div className="grid gap-6 lg:grid-cols-[2fr_1fr]">
        <div className="card p-6">
          <div className="text-lg font-bold">Traffic Overview</div>
          <div className="mt-4">
            <TrafficChart
              timelineData={stats.traffic_timeline}
              logTypeBreakdown={stats.traffic_by_type}
            />
          </div>
        </div>
        <div className="space-y-6">
          <div className="card p-6">
            <div className="text-lg font-bold">Agent Health</div>
            <div className="mt-4">
              <AgentStatus agents={stats.agents} />
            </div>
          </div>
          <ThreatFeed events={events} />
        </div>
      </div>
    </div>
  );
}
