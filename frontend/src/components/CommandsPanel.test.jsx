import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { vi } from "vitest";

import CommandsPanel from "./CommandsPanel";
import { createCommand } from "../services/api";

vi.mock("../services/api", () => ({
  createCommand: vi.fn(),
  getCommandExportUrl: vi.fn(() => "http://127.0.0.1:8000/commands/export"),
}));

describe("CommandsPanel", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("filters displayed commands by status", () => {
    render(
      <CommandsPanel
        agents={[{ id: 1, name: "demo-agent" }]}
        commands={[
          { id: 1, agent_name: "demo-agent", action: "block_ip", target: "203.0.113.44", status: "pending", result: null },
          { id: 2, agent_name: "demo-agent", action: "kill_process", target: "evil-process", status: "completed", result: "ok" },
        ]}
      />,
    );

    expect(screen.getByText("203.0.113.44")).toBeTruthy();
    expect(screen.getByText("evil-process")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "completed" }));

    expect(screen.queryByText("203.0.113.44")).toBeNull();
    expect(screen.getByText("evil-process")).toBeTruthy();
    expect(screen.getByText("ok")).toBeTruthy();
    expect(screen.getByText("pending: 1")).toBeTruthy();
    expect(screen.getByText("completed: 1")).toBeTruthy();
    expect(screen.getByText("failed: 0")).toBeTruthy();
  }, 10000);

  it("filters displayed commands by search query", () => {
    render(
      <CommandsPanel
        agents={[{ id: 1, name: "demo-agent" }]}
        commands={[
          { id: 1, agent_name: "demo-agent", action: "block_ip", target: "203.0.113.44", created_by: "operator-a", reason: "Contain source", status: "pending", result: null },
          { id: 2, agent_name: "db-agent", action: "kill_process", target: "evil-process", created_by: "operator-b", reason: "Kill workload", status: "completed", result: "ok" },
        ]}
      />,
    );

    fireEvent.change(screen.getByPlaceholderText("Search agent, action, target"), {
      target: { value: "db-agent" },
    });

    expect(screen.queryByText("203.0.113.44")).toBeNull();
    expect(screen.getByText("evil-process")).toBeTruthy();
  });

  it("filters displayed commands by action", () => {
    render(
      <CommandsPanel
        agents={[{ id: 1, name: "demo-agent" }]}
        commands={[
          { id: 1, agent_name: "demo-agent", action: "block_ip", target: "203.0.113.44", created_by: "operator-a", reason: "Contain source", status: "pending", result: null },
          { id: 2, agent_name: "db-agent", action: "kill_process", target: "evil-process", created_by: "operator-b", reason: "Kill workload", status: "completed", result: "ok" },
        ]}
      />,
    );

    fireEvent.change(screen.getByDisplayValue("all"), {
      target: { value: "kill_process" },
    });

    expect(screen.queryByText("203.0.113.44")).toBeNull();
    expect(screen.getByText("evil-process")).toBeTruthy();
  });

  it("submits a kill_process command and refreshes the panel", async () => {
    const onRefresh = vi.fn();
    createCommand.mockResolvedValue({ id: 3 });

    render(
      <CommandsPanel
        agents={[{ id: 1, name: "demo-agent" }]}
        commands={[]}
        onRefresh={onRefresh}
      />,
    );

    fireEvent.change(screen.getByPlaceholderText("dashboard"), {
      target: { value: "security-operator" },
    });
    fireEvent.change(screen.getByPlaceholderText("process-name"), {
      target: { value: "evil-process" },
    });
    fireEvent.change(screen.getByPlaceholderText("Why this command is being sent"), {
      target: { value: "Contain suspicious process" },
    });
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(screen.getByRole("button", { name: "Queue Command" }));

    await waitFor(() => {
      expect(createCommand).toHaveBeenCalledWith({
        agent_name: "demo-agent",
        action: "kill_process",
        target: "evil-process",
        payload: "pkill -f evil-process",
        created_by: "security-operator",
        reason: "Contain suspicious process",
        source: "dashboard",
      });
    });
    expect(onRefresh).toHaveBeenCalledTimes(1);
  });
});
