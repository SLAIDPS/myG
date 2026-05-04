import { render, screen } from "@testing-library/react";
import { describe, it, expect, vi } from "vitest";

import AttackChart from "./AttackChart";

vi.mock("recharts", () => ({
  ResponsiveContainer: ({ children }) => <div>{children}</div>,
  AreaChart: ({ children }) => <div>{children}</div>,
  Area: ({ name }) => <div>{name}</div>,
  XAxis: () => null,
  YAxis: () => null,
  Tooltip: () => null,
  CartesianGrid: () => null,
  BarChart: ({ children }) => <div>{children}</div>,
  Bar: ({ name }) => <div>{name}</div>,
  Legend: () => null,
}));

describe("AttackChart", () => {
  it("shows an empty state when no chart data exists", () => {
    render(<AttackChart trafficData={[]} />);
    expect(screen.getByText("No traffic data available")).toBeTruthy();
  });

  it("renders traffic data correctly", () => {
    const data = [
      { time: "2026-04-30T10:00:00Z", total: 10, attacks: 2 },
      { time: "2026-04-30T10:01:00Z", total: 5, attacks: 0 }
    ];
    render(<AttackChart trafficData={data} />);
    expect(screen.getByText("attacks: 2")).toBeTruthy();
    expect(screen.getByText("normal: 13")).toBeTruthy();
  });
});
