import { fireEvent, render, screen } from "@testing-library/react";
import { vi } from "vitest";

import StatCard from "./StatCard";

describe("StatCard", () => {
  it("renders title, value, and subtitle", () => {
    render(
      <StatCard
        title="Detected Attacks"
        value={12}
        icon="🚨"
        color="red"
        subtitle="Flagged by the engine"
      />,
    );

    expect(screen.getByText("Detected Attacks")).toBeTruthy();
    expect(screen.getByText("12")).toBeTruthy();
    expect(screen.getByText("Flagged by the engine")).toBeTruthy();
  });

  it("acts as a button when a click handler is provided", () => {
    const onClick = vi.fn();

    render(
      <StatCard
        title="Blocked IPs"
        value={4}
        icon="⊘"
        color="purple"
        subtitle="Auto and manual blocks"
        onClick={onClick}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "Blocked IPs" }));

    expect(onClick).toHaveBeenCalledTimes(1);
  });
});
