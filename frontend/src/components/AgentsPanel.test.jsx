import { fireEvent, render, screen } from "@testing-library/react";
import { vi } from "vitest";

import AgentsPanel from "./AgentsPanel";

vi.mock("../services/api", () => ({
  getAgentExportUrl: vi.fn(() => "http://127.0.0.1:8000/agents/export"),
}));

describe("AgentsPanel", () => {
  it("marks old agents as active on the frontend", () => {
    const staleTime = new Date(Date.now() - 5 * 60_000).toISOString();

    const { container } = render(
      <AgentsPanel
        agents={[
          {
            id: 1,
            name: "demo-agent",
            host: "lab-host",
            role: "log_collector",
            status: "stale",
            last_seen: staleTime,
            events_proc: 42,
          },
        ]}
      />,
    );

    expect(container.querySelector("tbody")?.textContent).toContain("active");
    expect(container.querySelector("tbody")?.textContent).not.toContain("stale");
  });

  it("filters agents by search and status", () => {
    const staleTime = new Date(Date.now() - 5 * 60_000).toISOString();

    const { container } = render(
      <AgentsPanel
        agents={[
          {
            id: 1,
            name: "demo-agent",
            host: "lab-host",
            role: "log_collector",
            status: "active",
            last_seen: new Date().toISOString(),
            last_heartbeat: new Date().toISOString(),
            events_proc: 42,
          },
          {
            id: 2,
            name: "db-agent",
            host: "db-host",
            role: "log_collector",
            status: "stale",
            last_seen: staleTime,
            last_heartbeat: staleTime,
            events_proc: 12,
          },
        ]}
      />,
    );

    fireEvent.change(screen.getByPlaceholderText("Search agents"), {
      target: { value: "db-agent" },
    });
    fireEvent.change(screen.getByDisplayValue("all"), {
      target: { value: "active" },
    });

    expect(screen.queryByText("demo-agent")).toBeNull();
    expect(screen.getByText("db-agent")).toBeTruthy();
    expect(screen.getByText("active: 2")).toBeTruthy();
    expect(screen.getByText("error: 0")).toBeTruthy();
    expect(container.querySelector("tbody")?.textContent).toContain("active");
    expect(container.querySelector("tbody")?.textContent).not.toContain("stale");
  });

  it("renders a read-only roster without management actions", () => {
    render(
      <AgentsPanel
        canManageAgents={false}
        agents={[
          {
            id: 1,
            name: "demo-agent",
            host: "lab-host",
            role: "log_collector",
            status: "active",
            last_seen: new Date().toISOString(),
            last_heartbeat: new Date().toISOString(),
            events_proc: 42,
          },
        ]}
      />,
    );

    expect(screen.getByText("read-only")).toBeTruthy();
    expect(screen.getByText("roster only")).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Rotate Secret/i })).toBeNull();
    expect(screen.queryByRole("button", { name: /Revoke/i })).toBeNull();
    expect(screen.queryByRole("link", { name: "export" })).toBeNull();
  });
});
