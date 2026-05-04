function Navbar() {
  return (
    <div className="flex items-center justify-between p-4" style={{ background: "rgba(255,255,255,0.96)", borderBottom: "1px solid var(--color-border-subtle)", color: "var(--color-text-primary)" }}>
      <h1 className="text-xl font-bold" style={{ color: "var(--color-accent)" }}>SLAID</h1>

      <div className="space-x-6" style={{ color: "var(--color-text-secondary)" }}>
        <span>Dashboard</span>
        <span>Logs</span>
        <span>Alerts</span>
        <span>Settings</span>
      </div>
    </div>
  );
}

export default Navbar;
