import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { vi } from "vitest";

import AlertsPanel from "./AlertsPanel";
import { reviewAlert, createCommand } from "../services/api";

vi.mock("../services/api", () => ({
  getAlertExportUrl: vi.fn(() => "http://127.0.0.1:8000/alerts/export"),
  reviewAlert: vi.fn(),
  createCommand: vi.fn(),
}));

describe("AlertsPanel", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("submits a false-positive review and refreshes alerts", async () => {
    const onRefresh = vi.fn();
    reviewAlert.mockResolvedValue({ success: true });

    render(
      <AlertsPanel
        alerts={[
          {
            id: 7,
            time: "10:01:00",
            host: "lab-host",
            ip: "203.0.113.44",
            event: "SQL Injection",
            reason: "Correlated repeated web exploit activity from 203.0.113.44",
            score: 0.94,
            log_type: "web",
            review_status: "new",
          },
        ]}
        onRefresh={onRefresh}
        defaultAgentName="demo-agent"
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "False Positive" }));

    await waitFor(() => {
      expect(reviewAlert).toHaveBeenCalledWith(7, {
        review_status: "false_positive",
        feedback_label: "benign",
      });
    });
    expect(onRefresh).toHaveBeenCalledTimes(1);
  });

  it("queues a command when escalating an alert", async () => {
    const onRefresh = vi.fn();
    createCommand.mockResolvedValue({ id: 99 });
    render(
      <AlertsPanel
        alerts={[
          {
            id: 3,
            time: "10:00:00",
            host: "lab-host",
            ip: "203.0.113.99",
            event: "SQL Injection",
            reason: "Correlated web exploit",
            score: 0.91,
            log_type: "web",
            review_status: "new",
          },
        ]}
        onRefresh={onRefresh}
        defaultAgentName="demo-agent"
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "Escalate" }));

    await waitFor(() => {
      expect(createCommand).toHaveBeenCalledWith({
        agent_name: "demo-agent",
        action: "block_ip",
        target: "203.0.113.99",
        reason: "Escalated from alert SQL Injection",
        created_by: "dashboard",
        source: "alert-panel",
      });
    });
    expect(screen.getByText("Queued block command for 203.0.113.99")).toBeTruthy();
  });

  it("filters alerts by review status", () => {
    render(
      <AlertsPanel
        alerts={[
          {
            id: 1,
            time: "10:01:00",
            host: "lab-host",
            ip: "203.0.113.44",
            event: "SQL Injection",
            reason: "Correlated repeated web exploit activity from 203.0.113.44",
            score: 0.94,
            log_type: "web",
            review_status: "new",
          },
          {
            id: 2,
            time: "10:02:00",
            host: "lab-host",
            ip: "203.0.113.50",
            event: "XSS Attempt",
            reason: "clean",
            score: 0.88,
            log_type: "web",
            review_status: "resolved",
          },
        ]}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "resolved" }));

    expect(screen.queryByText("203.0.113.44")).toBeNull();
    expect(screen.getByText("203.0.113.50")).toBeTruthy();
    expect(screen.getByText("new: 1")).toBeTruthy();
    expect(screen.getByText("acknowledged: 0")).toBeTruthy();
    expect(screen.getByText("resolved: 1")).toBeTruthy();
    expect(screen.getByText("false positive: 0")).toBeTruthy();
  });

  it("filters alerts by search query", () => {
    render(
      <AlertsPanel
        alerts={[
          {
            id: 1,
            time: "10:01:00",
            host: "web-host",
            ip: "203.0.113.44",
            event: "SQL Injection",
            reason: "Correlated repeated web exploit activity from 203.0.113.44",
            score: 0.94,
            log_type: "web",
            review_status: "new",
          },
          {
            id: 2,
            time: "10:02:00",
            host: "auth-host",
            ip: "203.0.113.50",
            event: "SSH Brute Force",
            reason: "Correlated repeated auth failures",
            score: 0.88,
            log_type: "auth",
            review_status: "acknowledged",
          },
        ]}
      />,
    );

    fireEvent.change(screen.getByPlaceholderText("Search alerts"), {
      target: { value: "ssh" },
    });

    expect(screen.queryByText("203.0.113.44")).toBeNull();
    expect(screen.getByText("203.0.113.50")).toBeTruthy();
  });

  it("filters alerts by log type", () => {
    render(
      <AlertsPanel
        alerts={[
          {
            id: 1,
            time: "10:01:00",
            host: "web-host",
            ip: "203.0.113.44",
            event: "SQL Injection",
            reason: "Correlated repeated web exploit activity from 203.0.113.44",
            score: 0.94,
            log_type: "web",
            review_status: "new",
          },
          {
            id: 2,
            time: "10:02:00",
            host: "auth-host",
            ip: "203.0.113.50",
            event: "SSH Brute Force",
            reason: "Correlated repeated auth failures",
            score: 0.88,
            log_type: "auth",
            review_status: "acknowledged",
          },
        ]}
      />,
    );

    fireEvent.change(screen.getByDisplayValue("all"), {
      target: { value: "auth" },
    });

    expect(screen.queryByText("203.0.113.44")).toBeNull();
    expect(screen.getByText("203.0.113.50")).toBeTruthy();
  });
});
