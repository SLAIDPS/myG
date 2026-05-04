import { fireEvent, render, screen } from "@testing-library/react";

import AuditPanel from "./AuditPanel";

const events = [
  {
    id: 1,
    actor: "admin",
    actor_role: "admin",
    action: "block_ip",
    target: "203.0.113.44",
    outcome: "success",
    label: "normal",
    details: '{"agent_name":"demo-agent","reason":"Temporary containment","duration_minutes":30}',
    previous_hash: "1234567890abcdef1234567890abcdef",
    event_hash: "abcdef1234567890abcdef1234567890",
    created_at: "2026-03-30T10:00:00Z",
  },
  {
    id: 2,
    actor: "secops",
    actor_role: "security",
    action: "login",
    target: "secops@slaid.local",
    outcome: "success",
    label: "normal",
    details: '{"identifier":"secops"}',
    previous_hash: "abcdef1234567890abcdef1234567890",
    event_hash: "fedcba0987654321fedcba0987654321",
    created_at: "2026-03-30T10:01:00Z",
  },
];

describe("AuditPanel", () => {
  it("resets filters back to all", () => {
    render(<AuditPanel events={events} />);

    fireEvent.change(screen.getByLabelText("Action filter"), {
      target: { value: "block_ip" },
    });

    expect(screen.queryByText("secops")).toBeNull();
    expect(screen.getByText("203.0.113.44")).toBeTruthy();

    fireEvent.change(screen.getByLabelText("Action filter"), {
      target: { value: "all" },
    });

    expect(screen.getByText("secops")).toBeTruthy();
    expect(screen.getByText("203.0.113.44")).toBeTruthy();
  });

  it("renders structured audit details in the detail pane", () => {
    render(<AuditPanel events={events} />);

    fireEvent.click(screen.getByText("203.0.113.44"));

    expect(screen.getByText("agent name")).toBeTruthy();
    expect(screen.getByText("demo-agent")).toBeTruthy();
    expect(screen.getByText("duration minutes")).toBeTruthy();
    expect(screen.getByText("30")).toBeTruthy();
    expect(screen.getByText("abcdef1234…34567890")).toBeTruthy();
  });
});
