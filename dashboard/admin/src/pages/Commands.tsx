import { useEffect, useState } from "react";
import { createCommand, getAgents, getBlockedIPs, getCommands } from "../api/client";

export default function Commands() {
  const [agents, setAgents] = useState<any[]>([]);
  const [commands, setCommands] = useState<any[]>([]);
  const [blocked, setBlocked] = useState<any[]>([]);
  const [agentId, setAgentId] = useState("");
  const [commandType, setCommandType] = useState("block_ip");
  const [paramValue, setParamValue] = useState("");

  async function refresh() {
    const [agentsData, commandData, blockedData] = await Promise.all([getAgents(), getCommands(), getBlockedIPs()]);
    setAgents(agentsData);
    setCommands(commandData);
    setBlocked(blockedData);
    if (!agentId && agentsData.length) {
      setAgentId(agentsData[0].agent_id);
    }
  }

  useEffect(() => {
    refresh().catch(() => undefined);
  }, []);

  return (
    <div className="panel p-6">
      <div className="text-lg font-bold text-text">Action Center</div>
      <div className="mt-4 grid gap-4 md:grid-cols-2">
        <select className="rounded-sm border border-secondary bg-base px-4 py-3 text-text" value={agentId} onChange={(event) => setAgentId(event.target.value)}>
          {agents.map((agent) => <option key={agent.agent_id} value={agent.agent_id}>{agent.agent_id}</option>)}
        </select>
        <select className="rounded-sm border border-secondary bg-base px-4 py-3 text-text" value={commandType} onChange={(event) => setCommandType(event.target.value)}>
          <option>block_ip</option>
          <option>unblock_ip</option>
          <option>rate_limit_ip</option>
          <option>isolate_host</option>
          <option>kill_process</option>
        </select>
      </div>
      <input className="mt-4 w-full rounded-sm border border-secondary bg-base px-4 py-3 text-text" placeholder="IP or process target" value={paramValue} onChange={(event) => setParamValue(event.target.value)} />
      <button
        className="mt-4 rounded-sm bg-accent px-5 py-3 font-medium text-base"
        onClick={() => createCommand({ agent_id: agentId, command_type: commandType, params: commandType.includes("ip") ? { ip: paramValue } : { target: paramValue } }).then(refresh)}
      >
        Send Command
      </button>
      <div className="mt-6 grid gap-6 lg:grid-cols-2">
        <div>
          <div className="mb-3 text-sm font-semibold">Recent Commands</div>
          <div className="space-y-3">
            {commands.map((command) => (
              <div key={command.command_id} className="rounded-md border border-secondary p-3 text-sm">
                <div className="font-semibold">{command.command_type} on {command.agent_id}</div>
                <div className="text-secondary">Status: {command.status}</div>
              </div>
            ))}
          </div>
        </div>
        <div>
          <div className="mb-3 text-sm font-semibold">Blocked IP Visibility</div>
          <div className="space-y-3">
            {blocked.map((entry) => (
              <div key={entry.ip} className="rounded-md border border-secondary p-3 text-sm">
                <div className="font-semibold">{entry.ip}</div>
                <div className="text-secondary">{entry.source} · {entry.status}</div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
