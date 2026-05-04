import { fireEvent, render, screen } from "@testing-library/react";

import RawLogsPanel from "./RawLogsPanel";

describe("RawLogsPanel", () => {
  it("filters displayed logs by log type", () => {
    render(
      <RawLogsPanel
        rawLogs={[
          {
            id: 1,
            received_at: "2026-03-30T10:00:00Z",
            host: "lab-host",
            log_type: "auth",
            source: "journal:ssh.service",
            content: "Failed password for invalid user admin",
          },
          {
            id: 2,
            received_at: "2026-03-30T10:01:00Z",
            host: "lab-host",
            log_type: "web",
            source: "/var/log/nginx/access.log",
            content: "GET /../../etc/passwd HTTP/1.1",
          },
        ]}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "web" }));

    expect(screen.queryByText("Failed password for invalid user admin")).toBeNull();
    expect(screen.getByText("GET /../../etc/passwd HTTP/1.1")).toBeTruthy();
    expect(screen.getByText("auth: 1")).toBeTruthy();
    expect(screen.getByText("web: 1")).toBeTruthy();
  });

  it("filters displayed logs by search query", () => {
    render(
      <RawLogsPanel
        rawLogs={[
          {
            id: 1,
            received_at: "2026-03-30T10:00:00Z",
            host: "lab-host",
            log_type: "auth",
            source: "journal:ssh.service",
            content: "Failed password for invalid user admin",
          },
          {
            id: 2,
            received_at: "2026-03-30T10:01:00Z",
            host: "web-host",
            log_type: "web",
            source: "/var/log/nginx/access.log",
            content: "GET /../../etc/passwd HTTP/1.1",
          },
        ]}
      />,
    );

    fireEvent.change(screen.getByPlaceholderText("Search raw logs"), {
      target: { value: "nginx" },
    });

    expect(screen.queryByText("Failed password for invalid user admin")).toBeNull();
    expect(screen.getByText("GET /../../etc/passwd HTTP/1.1")).toBeTruthy();
  });

  it("filters displayed logs by source", () => {
    const { container } = render(
      <RawLogsPanel
        rawLogs={[
          {
            id: 1,
            received_at: "2026-03-30T10:00:00Z",
            host: "lab-host",
            log_type: "auth",
            source: "journal:ssh.service",
            content: "Failed password for invalid user admin",
          },
          {
            id: 2,
            received_at: "2026-03-30T10:01:00Z",
            host: "web-host",
            log_type: "web",
            source: "/var/log/nginx/access.log",
            content: "GET /../../etc/passwd HTTP/1.1",
          },
        ]}
      />,
    );

    const sourceSelect = container.querySelector("select");
    fireEvent.change(sourceSelect, {
      target: { value: "/var/log/nginx/access.log" },
    });

    expect(screen.queryByText("Failed password for invalid user admin")).toBeNull();
    expect(screen.getByText("GET /../../etc/passwd HTTP/1.1")).toBeTruthy();
  });
});
