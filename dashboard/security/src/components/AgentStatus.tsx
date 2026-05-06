type AgentStatusProps = {
  agents: Array<{
    agent_id?: string;
    status?: string;
    last_seen?: string | null;
    logs_count?: number;
    attack_count?: number;
    suspicious_count?: number;
    normal_count?: number;
  }>;
};

export default function AgentStatus({ agents }: AgentStatusProps) {
  return (
    <div className="space-y-3">
      {agents.length === 0 ? (
        <div className="rounded-md border border-secondary bg-base/30 p-4 text-sm text-secondary">
          No agents have reported yet.
        </div>
      ) : (
        <div className="space-y-2">
          {agents.slice(0, 5).map((agent) => (
            <div key={agent.agent_id} className="rounded-md border border-secondary p-3 bg-base/30">
              <div className="flex items-center justify-between gap-4">
                <div>
                  <div className="font-semibold">{agent.agent_id ?? "unknown"}</div>
                  <div className="text-xs text-secondary">Last seen: {agent.last_seen ?? "n/a"}</div>
                </div>
                <div className="text-sm font-medium text-info">{agent.status ?? "unknown"}</div>
              </div>
              <div className="mt-3 grid gap-2 sm:grid-cols-3 text-sm">
                <div>
                  <div className="text-secondary">Logs</div>
                  <div className="font-semibold">{agent.logs_count ?? 0}</div>
                </div>
                <div>
                  <div className="text-secondary">Attacks</div>
                  <div className="font-semibold text-critical">{agent.attack_count ?? 0}</div>
                </div>
                <div>
                  <div className="text-secondary">Suspicious</div>
                  <div className="font-semibold text-warning">{agent.suspicious_count ?? 0}</div>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
