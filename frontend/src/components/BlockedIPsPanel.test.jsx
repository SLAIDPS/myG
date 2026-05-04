import { fireEvent, render, screen } from "@testing-library/react";
import { vi } from "vitest";

import BlockedIPsPanel from "./BlockedIPsPanel";
import { blockIP, unblockIP } from "../services/api";

vi.mock("../services/api", () => ({
  getBlockedExportUrl: vi.fn(() => "http://127.0.0.1:8000/blocked/export"),
  unblockIP: vi.fn(),
  blockIP: vi.fn(),
}));

describe("BlockedIPsPanel", () => {
  it("filters blocked IPs by search query", () => {
    render(
      <BlockedIPsPanel
        blocked={[
          { id: 1, ip: "203.0.113.44", reason: "Manual block", blocked_at: "2026-03-30T10:00:00Z", block_type: "manual", source: "dashboard", agent_name: "demo-agent", host: "lab-host" },
          { id: 2, ip: "198.51.100.12", reason: "Auto-blocked by engine", blocked_at: "2026-03-30T10:01:00Z", block_type: "auto", source: "engine", agent_name: "demo-agent", host: "lab-host" },
        ]}
      />,
    );

    fireEvent.change(screen.getByPlaceholderText("Search blocked IPs"), {
      target: { value: "198.51.100.12" },
    });

    expect(screen.queryByText("203.0.113.44")).toBeNull();
    expect(screen.getByText("198.51.100.12")).toBeTruthy();
    expect(screen.getByText("total: 2")).toBeTruthy();
    expect(screen.getByText("manual: 1")).toBeTruthy();
    expect(screen.getByText("automated: 1")).toBeTruthy();
  });

  it("filters blocked IPs by reason type", () => {
    render(
      <BlockedIPsPanel
        blocked={[
          { id: 1, ip: "203.0.113.44", reason: "Manual block", blocked_at: "2026-03-30T10:00:00Z", block_type: "manual", source: "dashboard", agent_name: "demo-agent", host: "lab-host" },
          { id: 2, ip: "198.51.100.12", reason: "Auto-blocked by engine", blocked_at: "2026-03-30T10:01:00Z", block_type: "auto", source: "engine", agent_name: "demo-agent", host: "lab-host" },
        ]}
      />,
    );

    fireEvent.change(screen.getByLabelText("Block type filter"), {
      target: { value: "automated" },
    });

    expect(screen.queryByText("203.0.113.44")).toBeNull();
    expect(screen.getByText("198.51.100.12")).toBeTruthy();
  });

  it("unblocks using the block row's agent name", () => {
    render(
      <BlockedIPsPanel
        blocked={[
          { id: 1, ip: "203.0.113.44", reason: "Manual block", blocked_at: "2026-03-30T10:00:00Z", block_type: "manual", source: "dashboard", agent_name: "demo-agent", host: "lab-host" },
        ]}
        defaultAgentName="fallback-agent"
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "Unblock" }));

    expect(unblockIP).toHaveBeenCalledWith("203.0.113.44", "demo-agent", "Manual block");
  });

  it("submits a temporary manual block from the form", () => {
    render(<BlockedIPsPanel defaultAgentName="demo-agent" blocked={[]} />);

    fireEvent.change(screen.getByPlaceholderText("203.0.113.44"), {
      target: { value: "198.51.100.12" },
    });
    fireEvent.change(screen.getByPlaceholderText("agent name (optional)"), {
      target: { value: "demo-agent" },
    });
    fireEvent.change(screen.getByPlaceholderText("duration minutes (0=permanent)"), {
      target: { value: "15" },
    });
    fireEvent.change(screen.getByPlaceholderText("reason (optional)"), {
      target: { value: "Temporary containment" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Block" }));

    expect(blockIP).toHaveBeenCalledWith({
      ip: "198.51.100.12",
      agent_name: "demo-agent",
      duration_minutes: 15,
      reason: "Temporary containment",
    });
  });
});
