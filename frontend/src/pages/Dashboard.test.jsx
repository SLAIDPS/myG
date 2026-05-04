import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { vi } from "vitest";

import Dashboard from "./Dashboard";

vi.mock("../services/api", () => ({
  clearLogs: vi.fn(),
  getHealth: vi.fn(),
  getStats: vi.fn(),
  getAgents: vi.fn(),
  getAlerts: vi.fn(),
  getBlockedIPs: vi.fn(),
  getCommands: vi.fn(),
  getLiveStreamUrl: vi.fn(() => "ws://127.0.0.1:8000/ws"),
  getRawLogs: vi.fn(),
  getAuditEvents: vi.fn(),
}));

vi.mock("../components/Sidebar", () => ({
  default: ({ onNavigate, userRole = "security" }) => (
    <div>
      <button type="button" onClick={() => onNavigate("dashboard")}>
        Dashboard
      </button>
      {userRole === "security" && (
        <>
          <button type="button" onClick={() => onNavigate("agents")}>
            Agents
          </button>
          <button type="button" onClick={() => onNavigate("logs")}>
            Logs
          </button>
          <button type="button" onClick={() => onNavigate("alerts")}>
            Alerts
          </button>
        </>
      )}
      {userRole === "admin" && (
        <>
          <button type="button" onClick={() => onNavigate("blocked")}>
            Blocked IPs
          </button>
          <button type="button" onClick={() => onNavigate("audit")}>
            Audit Trail
          </button>
          <button type="button" onClick={() => onNavigate("settings")}>
            Control Plane
          </button>
        </>
      )}
    </div>
  ),
}));

vi.mock("../components/LogsTable", () => ({
  default: () => <div>LogsTable</div>,
}));

vi.mock("../components/AttackChart", () => ({
  default: () => <div>AttackChart</div>,
}));

vi.mock("../components/AlertsPanel", () => ({
  default: () => <div>AlertsPanel</div>,
}));

vi.mock("../components/BlockedIPsPanel", () => ({
  default: () => <div>BlockedIPsPanel</div>,
}));

vi.mock("../components/CommandsPanel", () => ({
  default: () => <div>CommandsPanel</div>,
}));

vi.mock("../components/AgentsPanel", () => ({
  default: () => <div>AgentsPanel</div>,
}));

vi.mock("../components/RawLogsPanel", () => ({
  default: () => <div>RawLogsPanel</div>,
}));

const {
  clearLogs,
  getHealth,
  getStats,
  getAgents,
  getAlerts,
  getBlockedIPs,
  getCommands,
  getRawLogs,
  getAuditEvents,
} = await import("../services/api");

const adminUser = {
  username: "admin",
  email: "admin@slaid.local",
  role: "admin",
  token: "session-token",
};

const securityUser = {
  username: "secops",
  email: "secops@slaid.local",
  role: "security",
  token: "session-token",
};

describe("Dashboard", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.spyOn(window, "confirm").mockReturnValue(true);
    getStats.mockResolvedValue({
      total_logs: 10,
      total_attacks: 2,
      open_alerts: 2,
      reviewed_alerts: 0,
      blocked_ips: 1,
      active_agents: 1,
      detection_rate: 0.2,
      logs_by_type: { auth: 1, web: 2, syslog: 0, audit: 0 },
      heartbeat_events: 5,
    });
    getAgents.mockResolvedValue([{ id: 1, name: "demo-agent", status: "active", host: "lab-host" }]);
    getAlerts.mockResolvedValue([]);
    getBlockedIPs.mockResolvedValue([]);
    getCommands.mockResolvedValue([]);
    getRawLogs.mockResolvedValue([]);
    getAuditEvents.mockResolvedValue([]);
    clearLogs.mockResolvedValue({ success: true });
  });

  afterEach(() => {
    window.confirm.mockRestore();
  });

  it("shows LIVE when backend health is ok", async () => {
    getHealth.mockResolvedValue({
      status: "ok",
      simulator_enabled: false,
      engine_running: true,
      database_ready: true,
    });

    render(<Dashboard user={adminUser} />);

    await waitFor(() => {
      expect(screen.getByText("LIVE")).toBeTruthy();
    });
    expect(screen.getByText("System Overview")).toBeTruthy();
    expect(screen.queryByText("Total Log Entries")).toBeNull();
    expect(screen.queryByText("Open Alerts")).toBeNull();
    expect(screen.queryByText("Logs")).toBeNull();
    expect(screen.queryByText("Alerts")).toBeNull();
    expect(screen.getByText("engine: running")).toBeTruthy();
    expect(screen.getByText("database: ready")).toBeTruthy();
    expect(screen.getByText("simulator: disabled")).toBeTruthy();
    expect(screen.queryByText("DEGRADED")).toBeNull();
  });

  it("shows DEGRADED when backend polling fails", async () => {
    getHealth.mockRejectedValue(new Error("backend down"));

    render(<Dashboard user={adminUser} />);

    await waitFor(() => {
      expect(screen.getByText("DEGRADED")).toBeTruthy();
    });
    expect(screen.getByText("Backend unreachable or still starting")).toBeTruthy();
  });

  it("clears logs after confirmation from the settings page", async () => {
    getHealth.mockResolvedValue({
      status: "ok",
      simulator_enabled: false,
      engine_running: true,
      database_ready: true,
    });

    render(<Dashboard user={adminUser} />);

    await waitFor(() => {
      expect(screen.getByText("LIVE")).toBeTruthy();
    });

    fireEvent.click(screen.getByText("Control Plane"));

    const clearButton = await screen.findByRole("button", { name: "Clear Logs" });
    fireEvent.click(clearButton);

    await waitFor(() => {
      expect(window.confirm).toHaveBeenCalledWith("Clear all processed and raw logs from the backend?");
      expect(clearLogs).toHaveBeenCalledTimes(1);
    });
  });

  it("navigates from the active agents card to the agents list", async () => {
    getHealth.mockResolvedValue({
      status: "ok",
      simulator_enabled: false,
      engine_running: true,
      database_ready: true,
    });

    render(<Dashboard user={adminUser} />);

    await waitFor(() => {
      expect(screen.getByText("LIVE")).toBeTruthy();
    });

    fireEvent.click(screen.getByRole("button", { name: "Active Host Agents" }));

    await waitFor(() => {
      expect(screen.getByText("AgentsPanel")).toBeTruthy();
    });
  });

  it("navigates from the active agents card to the agents roster for security users", async () => {
    getHealth.mockResolvedValue({
      status: "ok",
      simulator_enabled: false,
      engine_running: true,
      database_ready: true,
    });

    render(<Dashboard user={securityUser} />);

    await waitFor(() => {
      expect(screen.getByText("LIVE")).toBeTruthy();
    });

    fireEvent.click(screen.getByRole("button", { name: "Active Host Agents" }));

    await waitFor(() => {
      expect(screen.getByText("AgentsPanel")).toBeTruthy();
    });
  });

  it("does not list individual host agents on the dashboard", async () => {
    getHealth.mockResolvedValue({
      status: "ok",
      simulator_enabled: false,
      engine_running: true,
      database_ready: true,
    });
    getAgents.mockResolvedValue([
      {
        id: 1,
        name: "alpha-agent",
        host: "lab-1",
        role: "log_collector",
        status: "active",
        last_seen: new Date().toISOString(),
        state_reason: "Heartbeat 2s ago",
        events_proc: 42,
      },
      {
        id: 2,
        name: "beta-agent",
        host: "lab-2",
        role: "log_collector",
        status: "stale",
        last_seen: new Date(Date.now() - 5 * 60_000).toISOString(),
        state_reason: "Heartbeat aged out",
        events_proc: 12,
      },
      {
        id: 3,
        name: "gamma-agent",
        host: "lab-3",
        role: "log_collector",
        status: "error",
        last_seen: new Date().toISOString(),
        last_error: "Disk full",
        state_reason: "Disk full",
        events_proc: 8,
      },
    ]);

    render(<Dashboard user={securityUser} />);

    await waitFor(() => {
      expect(screen.getByText("LIVE")).toBeTruthy();
    });

    expect(screen.getByRole("button", { name: "Active Host Agents" })).toBeTruthy();
    expect(screen.queryByText("alpha-agent @ lab-1")).toBeNull();
    expect(screen.queryByText("beta-agent @ lab-2")).toBeNull();
    expect(screen.queryByText("gamma-agent @ lab-3")).toBeNull();
    expect(screen.queryByText("Heartbeat aged out")).toBeNull();
  });

  it("navigates from the blocked IPs card to the blocked list", async () => {
    getHealth.mockResolvedValue({
      status: "ok",
      simulator_enabled: false,
      engine_running: true,
      database_ready: true,
    });

    render(<Dashboard user={adminUser} />);

    await waitFor(() => {
      expect(screen.getByText("LIVE")).toBeTruthy();
    });

    fireEvent.click(screen.getByText("Current enforcement list").closest("button"));

    await waitFor(() => {
      expect(screen.getByText("BlockedIPsPanel")).toBeTruthy();
    });
  });

  it("shows a read-only logs page for security users", async () => {
    getHealth.mockResolvedValue({
      status: "ok",
      simulator_enabled: false,
      engine_running: true,
      database_ready: true,
    });

    render(<Dashboard user={securityUser} />);

    await waitFor(() => {
      expect(screen.getByText("LIVE")).toBeTruthy();
    });

    fireEvent.click(screen.getByText("Logs"));

    await waitFor(() => {
      expect(screen.getByText("LogsTable")).toBeTruthy();
    });

    expect(screen.queryByText("RawLogsPanel")).toBeNull();
    expect(screen.queryByRole("button", { name: "Clear Logs" })).toBeNull();
  });

  it("navigates from the total log entries card to the logs page", async () => {
    getHealth.mockResolvedValue({
      status: "ok",
      simulator_enabled: false,
      engine_running: true,
      database_ready: true,
    });

    render(<Dashboard user={securityUser} />);

    await waitFor(() => {
      expect(screen.getByText("LIVE")).toBeTruthy();
    });

    fireEvent.click(screen.getByRole("button", { name: "Total Log Entries" }));

    await waitFor(() => {
      expect(screen.getByText("LogsTable")).toBeTruthy();
    });
  });

  it.skip("refreshes dashboard data on demand", async () => {
    getHealth.mockResolvedValue({
      status: "ok",
      simulator_enabled: false,
      engine_running: true,
      database_ready: true,
    });

    render(<Dashboard user={adminUser} />);

    await waitFor(() => {
      expect(screen.getByText("LIVE")).toBeTruthy();
    });

    const initialCalls = getHealth.mock.calls.length;
    
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /refresh/i })).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("button", { name: /refresh/i }));

    await waitFor(() => {
      expect(getHealth.mock.calls.length).toBeGreaterThan(initialCalls);
    });
  });

  it("toggles auto refresh state", async () => {
    getHealth.mockResolvedValue({
      status: "ok",
      simulator_enabled: false,
      engine_running: true,
      database_ready: true,
    });

    render(<Dashboard user={adminUser} />);

    const pauseButton = await screen.findByRole("button", { name: "Pause Auto Refresh" });
    fireEvent.click(pauseButton);
    expect(screen.getByRole("button", { name: "Resume Auto Refresh" })).toBeTruthy();
  });
});
