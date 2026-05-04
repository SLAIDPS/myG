import { useEffect, useState } from "react";
import { blockIP, getNetwork, registerAgent, revokeAgent, rotateAgentSecret, unblockIP } from "../api/client";

export default function Network() {
  const [network, setNetwork] = useState<any>({ central: {}, agents: [], blocked_ips: [] });
  const [ip, setIp] = useState("");
  const [newAgent, setNewAgent] = useState("");

  async function refresh() {
    setNetwork(await getNetwork());
  }

  useEffect(() => {
    refresh().catch(() => undefined);
  }, []);

  return (
    <div className="panel p-6">
      <div className="text-lg font-bold text-text">Network Topology</div>
      <div className="mt-6 grid gap-4 md:grid-cols-3">
        <div className="rounded-md border border-accent bg-base/40 p-4">Central Server · {network.central?.status}</div>
        {network.agents.map((agent: any) => (
          <div key={agent.agent_id} className="rounded-md border border-success bg-base/40 p-4">
            <div>{agent.agent_id} · {agent.status}</div>
            <div className="mt-3 flex gap-2">
              <button className="rounded-sm border border-secondary px-2 py-1 text-xs" onClick={() => rotateAgentSecret(agent.agent_id).then(refresh)}>Rotate Secret</button>
              <button className="rounded-sm border border-secondary px-2 py-1 text-xs" onClick={() => revokeAgent(agent.agent_id, "Revoked from admin dashboard").then(refresh)}>Revoke</button>
            </div>
          </div>
        ))}
      </div>
      <div className="mt-6 flex gap-3">
        <input className="flex-1 rounded-sm border border-secondary bg-base px-4 py-3 text-text" placeholder="new-agent-id" value={newAgent} onChange={(event) => setNewAgent(event.target.value)} />
        <button className="rounded-sm bg-accent px-4 py-3 text-sm font-medium text-base" onClick={() => registerAgent({ agent_id: newAgent, role: "host_sensor" }).then(() => { setNewAgent(""); return refresh(); })}>
          Register Agent
        </button>
      </div>
      <div className="mt-6">
        <div className="mb-3 text-sm font-semibold">Blocked IPs</div>
        <div className="mb-4 flex gap-3">
          <input className="flex-1 rounded-sm border border-secondary bg-base px-4 py-3 text-text" placeholder="203.0.113.10" value={ip} onChange={(event) => setIp(event.target.value)} />
          <button className="rounded-sm bg-accent px-4 py-3 text-sm font-medium text-base" onClick={() => blockIP({ ip, source: "admin_dashboard" }).then(refresh)}>Block</button>
        </div>
        <div className="space-y-3">
          {network.blocked_ips.map((entry: any) => (
            <div key={entry.ip} className="flex items-center justify-between rounded-md border border-secondary p-3">
              <div>
                <div className="font-semibold">{entry.ip}</div>
                <div className="text-sm text-secondary">{entry.source} · {entry.status}</div>
              </div>
              <button className="rounded-sm border border-secondary px-3 py-2 text-sm" onClick={() => unblockIP(entry.ip).then(refresh)}>Unblock</button>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
