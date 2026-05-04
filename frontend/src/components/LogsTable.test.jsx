import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { vi } from "vitest";

import LogsTable from "./LogsTable";
import { blockIP } from "../services/api";

vi.mock("../services/api", () => ({
  getLogs: vi.fn(),
  blockIP: vi.fn(),
  getLogExportUrl: vi.fn(() => "http://127.0.0.1:8000/logs/export"),
}));

const { getLogs } = await import("../services/api");

describe("LogsTable", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("filters logs by search query and log type", async () => {
    getLogs.mockResolvedValue([
      {
        id: 1,
        time: "10:00:00",
        created_at: "2026-03-30T10:00:00Z",
        ip: "203.0.113.44",
        agent_name: "web-agent",
        host: "web-host",
        source: "/var/log/web.log",
        event: "SQL Injection",
        score: 0.92,
        status: "Attack",
        reason: "Correlated repeated web exploit activity",
        log_type: "web",
      },
      {
        id: 2,
        time: "10:01:00",
        created_at: "2026-03-30T10:01:00Z",
        ip: "198.51.100.12",
        agent_name: "auth-agent",
        host: "auth-host",
        source: "/var/log/auth.log",
        event: "SSH Brute Force",
        score: 0.88,
        status: "Attack",
        reason: "Correlated repeated auth failures",
        log_type: "auth",
      },
    ]);
    const { container } = render(<LogsTable />);

    await waitFor(() => {
      expect(screen.getAllByText("203.0.113.44").length).toBeGreaterThan(0);
      expect(screen.getAllByText("198.51.100.12").length).toBeGreaterThan(0);
    });
    expect(screen.getByText("attack: 2")).toBeTruthy();
    expect(screen.getByText("normal: 0")).toBeTruthy();
    expect(screen.getByText("web: 1")).toBeTruthy();
    expect(screen.getByText("auth: 1")).toBeTruthy();

    fireEvent.change(screen.getByPlaceholderText("Search IP, agent, host, event, reason"), {
      target: { value: "auth-agent" },
    });
    fireEvent.change(screen.getByDisplayValue("all"), {
      target: { value: "auth" },
    });

    const tbody = container.querySelector("tbody");
    expect(tbody?.textContent).not.toContain("203.0.113.44");
    expect(tbody?.textContent).toContain("198.51.100.12");
  });

  it("shows source host columns and sorts newest first by default, then by severity", async () => {
    getLogs.mockResolvedValue([
      {
        id: 1,
        time: "10:00:00",
        created_at: "2026-03-30T10:00:00Z",
        ip: "203.0.113.44",
        agent_name: "web-agent",
        host: "web-host",
        source: "/var/log/web.log",
        event: "SQL Injection",
        score: 0.95,
        status: "Attack",
        reason: "Correlated repeated web exploit activity",
        log_type: "web",
      },
      {
        id: 2,
        time: "10:01:00",
        created_at: "2026-03-30T10:01:00Z",
        ip: "198.51.100.12",
        agent_name: "auth-agent",
        host: "auth-host",
        source: "/var/log/auth.log",
        event: "SSH Brute Force",
        score: 0.35,
        status: "Normal",
        reason: "Routine auth monitoring",
        log_type: "auth",
      },
    ]);

    const { container } = render(<LogsTable />);

    await waitFor(() => {
      expect(screen.getByText("web-host")).toBeTruthy();
      expect(screen.getByText("/var/log/web.log")).toBeTruthy();
      expect(screen.getByText("web-agent")).toBeTruthy();
      expect(screen.getByText("auth-agent")).toBeTruthy();
    });

    const firstRow = container.querySelector("tbody tr");
    expect(firstRow?.textContent).toContain("198.51.100.12");

    fireEvent.change(screen.getByLabelText("Sort logs"), {
      target: { value: "severity" },
    });

    await waitFor(() => {
      const sortedFirstRow = container.querySelector("tbody tr");
      expect(sortedFirstRow?.textContent).toContain("203.0.113.44");
    });
  });

  it("renders export controls for security users", async () => {
    getLogs.mockResolvedValue([
      {
        time: "10:00:00",
        ip: "203.0.113.44",
        agent_name: "demo-agent",
        event: "SQL Injection",
        score: 0.92,
        status: "Attack",
        reason: "Correlated repeated web exploit activity",
        log_type: "web",
      },
    ]);

    render(<LogsTable userRole="security" />);

    await waitFor(() => {
      expect(screen.getAllByText("203.0.113.44").length).toBeGreaterThan(0);
    });

    expect(screen.queryByRole("button", { name: /Block/i })).toBeNull();
    expect(screen.getByRole("link", { name: "export" })).toBeTruthy();
    expect(screen.getByText("Attack")).toBeTruthy();
  });

  it("queues a block payload from the live logs table", async () => {
    getLogs.mockResolvedValue([
      {
        time: "10:00:00",
        ip: "203.0.113.44",
        agent_name: "demo-agent",
        event: "SQL Injection",
        score: 0.92,
        status: "Attack",
        reason: "Correlated repeated web exploit activity",
        log_type: "web",
      },
    ]);

    render(<LogsTable defaultAgentName="demo-agent" />);

    await waitFor(() => {
      expect(screen.getByRole("button", { name: /Block/i })).toBeTruthy();
    });

    fireEvent.click(screen.getByRole("button", { name: /Block/i }));

    await waitFor(() => {
      expect(blockIP).toHaveBeenCalledWith({
        ip: "203.0.113.44",
        agent_name: "demo-agent",
        reason: "Correlated repeated web exploit activity",
      });
    });
  });
});
