import { lazy, Suspense, useState, useEffect, useCallback, useRef } from "react";
import {
  getAuditEvents,
  clearLogs,
  getAgents,
  getAlerts,
  getBlockedIPs,
  getCommands,
  getHealth,
  getStats,
} from "../services/api";
import Sidebar from "../components/Sidebar";
import { formatUTC } from "../utils/utc";
import StatCard from "../components/StatCard";
import { SYSTEM_ROLES, getAgentDisplayStatus, summarizeAgentHealth } from "../utils/agents";
import { useWebSocket } from "../hooks/useWebSocket";

const LogsTable = lazy(() => import("../components/LogsTable"));
const AttackChart = lazy(() => import("../components/AttackChart"));
const AlertsPanel = lazy(() => import("../components/AlertsPanel"));
const AuditPanel = lazy(() => import("../components/AuditPanel"));
const BlockedIPsPanel = lazy(() => import("../components/BlockedIPsPanel"));
const CommandsPanel = lazy(() => import("../components/CommandsPanel"));
const AgentsPanel = lazy(() => import("../components/AgentsPanel"));
const RateChart = lazy(() => import("../components/RateChart"));

const ADMIN_PAGES = ["dashboard", "audit", "blocked", "settings"];
const SECURITY_PAGES = ["dashboard", "agents", "logs", "alerts"];
const DEFAULT_STATS = {
  total_logs: 0,
  total_attacks: 0,
  open_alerts: 0,
  reviewed_alerts: 0,
  blocked_ips: 0,
  active_agents: 0,
  detection_rate: 0,
  logs_by_type: { auth: 0, web: 0, syslog: 0, audit: 0 },
  heartbeat_events: 0,
  traffic: [],
  rate: 0,
};

const PAGE_META = {
  dashboard: { title: "System Overview", subtitle: "Live status across agents, logs, alerts, and queued commands" },
  logs: { title: "Live Logs", subtitle: "Recent processed events from the backend" },
  alerts: { title: "Alerts", subtitle: "Attack-classified events requiring review or response" },
  agents: { title: "Agents", subtitle: "System components and enrolled host agents with heartbeat state" },
  blocked: { title: "Blocked IPs", subtitle: "Current enforcement state across monitored agents" },
  audit: { title: "Audit Trail", subtitle: "Append-only history of sensitive and administrative actions" },
  settings: { title: "Control Plane", subtitle: "Agents, commands, and maintenance" },
};

function SectionFallback({ height = 220 }) {
  return (
    <div className="glass-card" style={{ minHeight: height, padding: 24 }}>
      <div className="skeleton" style={{ height: height - 48, borderRadius: 12 }} />
    </div>
  );
}

// Deduplicate alerts by alert_id, keeping the newest version
function mergeAlerts(existing, incoming) {
  const map = new Map(existing.map((a) => [a.alert_id || a.id, a]));
  for (const alert of incoming) {
    const key = alert.alert_id || alert.id;
    if (key) map.set(key, alert);
  }
  return Array.from(map.values()).sort(
    (a, b) => new Date(b.created_at || 0) - new Date(a.created_at || 0),
  );
}

// Prepend a new alert into state without full refetch
function prependAlert(setAlerts, partial) {
  setAlerts((prev) => {
    // If we already have it, don't duplicate
    if (prev.some((a) => (a.alert_id || a.id) === partial.alert_id)) return prev;
    return [partial, ...prev];
  });
}

function Dashboard({ user = null, onLogout = () => {} }) {
  const userRole = user?.role || "security";
  const isAdmin = userRole === "admin";
  const allowedPages = isAdmin ? ADMIN_PAGES : SECURITY_PAGES;

  const [page, setPage] = useState("dashboard");
  const [stats, setStats] = useState(DEFAULT_STATS);
  const [agents, setAgents] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [blocked, setBlocked] = useState([]);
  const [commands, setCommands] = useState([]);
  const [auditEvents, setAuditEvents] = useState([]);
  const [lastUpdated, setLastUpdated] = useState(null);
  const [health, setHealth] = useState({ status: "starting" });
  const [loadError, setLoadError] = useState("");
  const [autoRefreshEnabled, setAutoRefreshEnabled] = useState(true);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [isClearingLogs, setIsClearingLogs] = useState(false);
  // liveRefreshToken increments on WS log.stored so lazy-loaded tables re-poll
  const [liveRefreshToken, setLiveRefreshToken] = useState(0);
  const [rateHistory, setRateHistory] = useState([]); // Stores { time, rate } objects

  const navigateToPage = useCallback(
    (targetPage) => { if (allowedPages.includes(targetPage)) setPage(targetPage); },
    [allowedPages],
  );

  // ── Fetch all data ──────────────────────────────────────────────────────────
  const fetchAll = useCallback(async () => {
    setIsRefreshing(true);
    try {
      if (isAdmin) {
        const [healthData, agentData, blockedData, commandData, auditData] = await Promise.all([
          getHealth(),
          getAgents(),
          getBlockedIPs(),
          getCommands(),
          getAuditEvents(),
        ]);
        setHealth(healthData);
        setAgents(agentData);
        setBlocked(blockedData);
        setCommands(commandData);
        setAuditEvents(auditData);
      } else {
        const [healthData, statsData, agentData, alertData] = await Promise.all([
          getHealth(),
          getStats(),
          getAgents(),
          getAlerts(),
        ]);
        setHealth(healthData);
        setStats(statsData);
        setAgents(agentData);
        setAlerts(mergeAlerts([], alertData));
      }
      setLastUpdated(new Date());
      setLoadError("");
    } catch (error) {
      if (String(error?.message || "").includes("401")) { onLogout?.(); return; }
      setHealth({ status: "down" });
      setLoadError("Backend unreachable or still starting");
      console.error("Failed to fetch dashboard data", error);
    } finally {
      setIsRefreshing(false);
    }
  }, [isAdmin, onLogout]);

  // ── WebSocket live event handler ────────────────────────────────────────────
  const handleWsMessage = useCallback(
    (msg) => {
      switch (msg.type) {
        case "stats.updated":
          if (msg.payload) setStats((prev) => ({ ...prev, ...msg.payload }));
          break;

        case "alert.created":
          // Instantly prepend the new alert for security users – no full fetch needed
          if (!isAdmin && msg.payload) {
            prependAlert(setAlerts, {
              // Map backend fields → UI shape; remaining fields filled on next full fetch
              alert_id: msg.payload.alert_id,
              id: msg.payload.alert_id,
              event: msg.payload.title || msg.payload.detection_result || "Alert",
              severity: msg.payload.severity,
              agent_id: msg.payload.agent_id,
              review_status: "new",
              created_at: msg.payload.timestamp,
              time: msg.payload.timestamp
                ? new Date(msg.payload.timestamp).toLocaleTimeString()
                : "—",
            });
          }
          break;

        case "alert.updated":
          if (!isAdmin && msg.payload?.alert_id) {
            setAlerts((prev) =>
              prev.map((a) =>
                (a.alert_id || a.id) === msg.payload.alert_id
                  ? { ...a, ...msg.payload }
                  : a,
              ),
            );
          }
          break;

        case "log.stored":
          // Bump token so LogsTable re-fetches; no need to carry raw logs in state
          setLiveRefreshToken((t) => t + 1);
          break;

        case "traffic.tick":
          if (msg.payload?.traffic) {
            const newRate = msg.payload.rate ?? 0;
            setStats((prev) => ({ ...prev, traffic: msg.payload.traffic, rate: newRate }));
            setRateHistory((prev) => {
              const now = new Date().toLocaleTimeString();
              const updated = [...prev, { time: now, rate: newRate }];
              if (updated.length > 30) return updated.slice(updated.length - 30);
              return updated;
            });
          }
          break;

        case "command.created":
          if (isAdmin && msg.payload) {
            setCommands((prev) => [msg.payload, ...prev]);
          }
          break;

        default:
          break;
      }
    },
    [isAdmin],
  );

  // ── WebSocket connection ────────────────────────────────────────────────────
  const wsStatus = useWebSocket({ onMessage: handleWsMessage, enabled: true });
  const wsConnected = wsStatus === "connected";

  // Fallback polling when WS is not connected
  useEffect(() => {
    fetchAll(); // initial load always
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (wsConnected || !autoRefreshEnabled) return undefined;
    // Poll every 5 s as fallback
    const id = setInterval(fetchAll, 5_000);
    return () => clearInterval(id);
  }, [wsConnected, autoRefreshEnabled, fetchAll]);

  // Re-fetch on WS reconnect to catch up on any missed events
  const prevStatus = useRef(wsStatus);
  useEffect(() => {
    if (prevStatus.current !== "connected" && wsStatus === "connected") {
      fetchAll();
    }
    prevStatus.current = wsStatus;
  }, [wsStatus, fetchAll]);

  useEffect(() => {
    if (!allowedPages.includes(page)) setPage("dashboard");
  }, [allowedPages, page]);

  // ── Derived values ──────────────────────────────────────────────────────────
  const meta = PAGE_META[page] || PAGE_META.dashboard;
  const hostAgents = agents.filter((a) => !SYSTEM_ROLES.has(a.role));
  const hostAgentCount = hostAgents.length;
  const systemAgentCount = agents.length - hostAgentCount;
  const agentHealthCounts = summarizeAgentHealth(hostAgents);
  const activeAgentCount = agentHealthCounts.active;
  const defaultAgentName =
    hostAgents.find((a) => getAgentDisplayStatus(a) === "active")?.name ||
    hostAgents[0]?.name ||
    null;
  const blockedCount = isAdmin ? blocked.length : (stats.blocked_ips_count ?? stats.blocked_ips ?? 0);
  const pendingCommandCount = commands.filter(
    (c) => c.status !== "completed" && c.status !== "failed",
  ).length;
  const completedCommandCount = commands.filter((c) => c.status === "completed").length;
  const isHealthy = health.status === "ok";

  const wsLabel = {
    connected: "live ✓",
    connecting: "connecting…",
    reconnecting: "reconnecting…",
    polling: "polling fallback",
  }[wsStatus] || wsStatus;

  const handleClearLogs = useCallback(async () => {
    if (isClearingLogs) return;
    if (!window.confirm("Clear all processed and raw logs from the backend?")) return;
    setIsClearingLogs(true);
    try {
      await clearLogs();
      await fetchAll();
    } catch (error) {
      setLoadError("Failed to clear logs");
      console.error("Failed to clear logs", error);
    } finally {
      setIsClearingLogs(false);
    }
  }, [fetchAll, isClearingLogs]);

  // ── Page renderer ───────────────────────────────────────────────────────────
  function renderPage() {
    if (page === "dashboard") {
      if (isAdmin) {
        return (
          <>
            <div className="dashboard-grid" style={{ marginBottom: 28 }}>
              <StatCard title="Active Host Agents" value={activeAgentCount} icon="🤖" color="black"
                iconStyle={{ color: "#000000" }}
                subtitle={`${hostAgentCount} enrolled, ${systemAgentCount} system component(s)`}
                onClick={() => navigateToPage("settings")} />
              <StatCard title="Blocked IPs" value={blockedCount} icon="⊘" color="red"
                subtitle="Current enforcement list" onClick={() => navigateToPage("blocked")} />
              <StatCard title="Queued Commands" value={pendingCommandCount} icon="⌘" color="black"
                iconStyle={{ color: "#000000" }} subtitle="Pending or dispatched to agents"
                onClick={() => navigateToPage("settings")} />
              <StatCard title="Completed Commands" value={completedCommandCount} icon="✓" color="black"
                iconStyle={{ color: "#000000" }} subtitle="Execution feedback from agents"
                onClick={() => navigateToPage("settings")} />
              <StatCard title="Audit Events" value={auditEvents.length} icon="⟐" color="black"
                iconStyle={{ color: "#000000" }} subtitle="Sensitive actions recorded"
                onClick={() => navigateToPage("audit")} />
              <StatCard title="Primary Host Agent" value={defaultAgentName || "None"} icon="🖧" color="black"
                iconStyle={{ color: "#000000" }}
                subtitle={hostAgentCount ? `${hostAgentCount} registered` : "Waiting for registration"}
                valueStyle={{ color: "#000000", fontSize: 28 }} onClick={() => navigateToPage("settings")} />
            </div>
            <HealthBar health={health} wsLabel={wsLabel} wsStatus={wsStatus}
              systemAgentCount={systemAgentCount} agentHealthCounts={agentHealthCounts} />
          </>
        );
      }

      return (
        <>
          <div className="dashboard-grid" style={{ marginBottom: 28 }}>
            <StatCard title="Total Log Entries" value={stats.total_logs} icon="📊" color="black"
              iconStyle={{ color: "#000000" }} subtitle={`Analysing ${stats.rate || 0} events/sec`}
              onClick={() => navigateToPage("logs")} />
            <StatCard title="Open Alerts" value={stats.alerts_count ?? stats.open_alerts} icon="🚨" color="red"
              subtitle={`${stats.reviewed_alerts ?? 0} reviewed, ${((stats.detection_rate ?? 0) * 100).toFixed(1)}% detection rate`}
              onClick={() => navigateToPage("alerts")} />
            <StatCard title="Active Host Agents" value={activeAgentCount} icon="🤖" color="black"
              iconStyle={{ color: "#000000" }}
              subtitle={hostAgentCount ? `${hostAgentCount} enrolled` : "No host agents registered"}
              onClick={() => navigateToPage(isAdmin ? "settings" : "agents")} />
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr", gap: 28, marginBottom: 28 }}>
            <Suspense fallback={<SectionFallback height={328} />}>
              <AttackChart trafficData={stats.traffic || []} />
            </Suspense>
            <Suspense fallback={<SectionFallback height={328} />}>
              <RateChart data={rateHistory} />
            </Suspense>
          </div>

          <HealthBar health={health} wsLabel={wsLabel} wsStatus={wsStatus}
            systemAgentCount={systemAgentCount} agentHealthCounts={agentHealthCounts} />

          <div className="glass-card" style={{ padding: 20, marginBottom: 28 }}>
            <div style={{ marginBottom: 12, fontSize: 13, fontWeight: 700, color: "var(--color-text-primary)" }}>
              Log Source Coverage
            </div>
            <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
              {Object.entries(stats.logs_by_type || {}).map(([label, value]) => (
                <div key={label} className="badge badge-info" style={{ padding: "8px 12px" }}>
                  {label}: {value}
                </div>
              ))}
            </div>
          </div>

          <Suspense fallback={<SectionFallback height={280} />}>
            <AlertsPanel
              alerts={alerts.slice(0, 8)}
              onRefresh={fetchAll}
              defaultAgentName={defaultAgentName}
              userRole={userRole}
            />
          </Suspense>
        </>
      );
    }

    if (page === "logs") {
      return (
        <div style={{ display: "grid", gap: 28 }}>
          <Suspense fallback={<SectionFallback height={340} />}>
            <LogsTable defaultAgentName={defaultAgentName} pollingEnabled={autoRefreshEnabled}
              userRole={userRole} liveRefreshToken={liveRefreshToken}
              liveUpdatesEnabled={wsConnected} />
          </Suspense>
        </div>
      );
    }

    if (page === "agents") {
      return (
        <Suspense fallback={<SectionFallback height={260} />}>
          <AgentsPanel agents={agents} canManageAgents={false} />
        </Suspense>
      );
    }

    if (page === "alerts") {
      return (
        <Suspense fallback={<SectionFallback height={320} />}>
          <AlertsPanel alerts={alerts} onRefresh={fetchAll}
            defaultAgentName={defaultAgentName} userRole={userRole} />
        </Suspense>
      );
    }

    if (page === "audit") {
      if (!isAdmin) return null;
      return (
        <Suspense fallback={<SectionFallback height={320} />}>
          <AuditPanel events={auditEvents} />
        </Suspense>
      );
    }

    if (page === "blocked") {
      if (!isAdmin) return null;
      return (
        <Suspense fallback={<SectionFallback height={280} />}>
          <BlockedIPsPanel blocked={blocked} defaultAgentName={defaultAgentName} onRefresh={fetchAll} />
        </Suspense>
      );
    }

    return (
      <div style={{ display: "grid", gap: 28 }}>
        <Suspense fallback={<SectionFallback height={260} />}>
          <AgentsPanel agents={agents} />
        </Suspense>
        {isAdmin && (
          <Suspense fallback={<SectionFallback height={360} />}>
            <CommandsPanel commands={commands} agents={agents} onRefresh={fetchAll}
              userRole={userRole} userName={user?.username || "dashboard"} />
          </Suspense>
        )}
      </div>
    );
  }

  return (
    <div style={{ display: "flex", minHeight: "100vh", background: "transparent" }}>
      <Sidebar activePage={page} onNavigate={setPage} activeAgents={activeAgentCount}
        offlineAgents={agentHealthCounts.offline} revokedAgents={agentHealthCounts.revoked}
        errorAgents={agentHealthCounts.error} userRole={userRole} />

      <main style={{ flex: 1, padding: "32px 36px", overflowY: "auto" }}>
        {/* Page header */}
        <div style={{ marginBottom: 32, display: "flex", alignItems: "flex-start",
          justifyContent: "space-between", flexWrap: "wrap", gap: 12 }}>
          <div>
            <h1 style={{ fontSize: 26, fontWeight: 800, color: "var(--color-text-primary)",
              letterSpacing: "-0.5px", marginBottom: 6,
              fontFamily: "'Space Grotesk', 'Inter', sans-serif" }}>
              {meta.title}
            </h1>
            <p style={{ fontSize: 13, color: "var(--color-text-secondary)" }}>{meta.subtitle}</p>
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: 12, alignItems: "flex-end" }}>
            {user && (
              <div className="glass-card" style={{ padding: "10px 14px", borderRadius: 12,
                width: "min(240px, 100%)", border: "1px solid rgba(22,163,74,0.16)",
                background: "rgba(22,163,74,0.06)" }}>
                <div style={{ fontSize: 11, color: "var(--color-text-muted)" }}>Signed in as</div>
                <div style={{ fontSize: 14, fontWeight: 700, color: "var(--color-text-primary)" }}>{user.role}</div>
                <div className="mono" style={{ fontSize: 13 }}>{user.username}</div>
                <div className="mono" style={{ fontSize: 12, color: "var(--color-text-secondary)" }}>{user.email}</div>
              </div>
            )}
            <div style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center" }}>
              <button type="button"
                onClick={() => setAutoRefreshEnabled((v) => !v)}
                className={autoRefreshEnabled ? "filter-chip" : "btn-secondary"}
                style={{ fontSize: 12, fontWeight: 700, padding: "8px 14px", borderRadius: 8,
                  border: "1px solid transparent", cursor: "pointer" }}>
                {autoRefreshEnabled ? "Pause Polling" : "Resume Polling"}
              </button>
              <button type="button" onClick={fetchAll} disabled={isRefreshing}
                className="btn-secondary"
                style={{ fontSize: 12, fontWeight: 700, padding: "8px 14px", borderRadius: 8,
                  cursor: isRefreshing ? "wait" : "pointer", opacity: isRefreshing ? 0.7 : 1 }}>
                {isRefreshing ? "Refreshing…" : "Refresh"}
              </button>
              {isAdmin && page === "settings" && (
                <button type="button" onClick={handleClearLogs} disabled={isClearingLogs}
                  className="btn-danger"
                  style={{ fontSize: 12, fontWeight: 700, padding: "8px 14px", borderRadius: 8,
                    cursor: isClearingLogs ? "wait" : "pointer", opacity: isClearingLogs ? 0.7 : 1 }}>
                  {isClearingLogs ? "Clearing…" : "Clear Logs"}
                </button>
              )}
              {user && (
                <button type="button" onClick={onLogout} className="filter-chip"
                  style={{ borderColor: "rgba(251,191,36,0.35)", color: "#92400e" }}>
                  Sign out
                </button>
              )}
              {lastUpdated && (
                <div style={{ fontSize: 11, color: "var(--color-text-muted)", padding: "6px 14px",
                  borderRadius: 8, border: "1px solid var(--color-border-subtle)",
                  background: "rgba(255,255,255,0.92)" }}>
                  Updated {formatUTC(lastUpdated)}
                </div>
              )}
              <div style={{ display: "flex", alignItems: "center", gap: 7, fontSize: 12, fontWeight: 600,
                padding: "6px 14px", borderRadius: 8,
                background: isHealthy ? "rgba(52,211,153,0.1)" : "rgba(251,113,133,0.12)",
                border: isHealthy ? "1px solid rgba(52,211,153,0.18)" : "1px solid rgba(251,113,133,0.24)",
                color: isHealthy ? "var(--color-accent)" : "var(--color-danger)" }}>
                <span className="pulse-dot" />
                {wsConnected ? "LIVE" : isHealthy ? "POLLING" : "DEGRADED"}
              </div>
            </div>
          </div>
        </div>

        {loadError && (
          <div className="glass-card" style={{ marginBottom: 24, padding: "14px 18px",
            border: "1px solid rgba(251,113,133,0.24)", color: "var(--color-danger)" }}>
            {loadError}
          </div>
        )}

        {renderPage()}
      </main>
    </div>
  );
}

// ── Shared health-bar sub-component ────────────────────────────────────────────
function HealthBar({ health, wsLabel, wsStatus, systemAgentCount, agentHealthCounts }) {
  return (
    <div className="glass-card" style={{ padding: 20, marginBottom: 28 }}>
      <div style={{ marginBottom: 12, fontSize: 13, fontWeight: 700, color: "var(--color-text-primary)" }}>
        Backend Health
      </div>
      <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
        <div className={`badge ${health.engine_running ? "badge-success" : "badge-danger"}`}
          style={{ padding: "8px 12px" }}>
          engine: {health.engine_running ? "running" : "stopped"}
        </div>
        <div className={`badge ${health.database_ready ? "badge-success" : "badge-danger"}`}
          style={{ padding: "8px 12px" }}>
          database: {health.database_ready ? "ready" : "down"}
        </div>
        <div className="badge badge-info" style={{ padding: "8px 12px" }}>
          simulator: {health.simulator_enabled ? "enabled" : "disabled"}
        </div>
        <div className={`badge ${wsStatus === "connected" ? "badge-success" : wsStatus === "polling" ? "badge-warning" : "badge-info"}`}
          style={{ padding: "8px 12px" }}>
          live: {wsLabel}
        </div>
        <div className="badge badge-info" style={{ padding: "8px 12px" }}>
          system components: {systemAgentCount}
        </div>
        <div className="badge badge-success" style={{ padding: "8px 12px" }}>active: {agentHealthCounts.active}</div>
        <div className="badge badge-neutral" style={{ padding: "8px 12px" }}>offline: {agentHealthCounts.offline}</div>
        <div className="badge badge-neutral" style={{ padding: "8px 12px" }}>revoked: {agentHealthCounts.revoked}</div>
        <div className="badge badge-danger" style={{ padding: "8px 12px" }}>error: {agentHealthCounts.error}</div>
      </div>
    </div>
  );
}

export default Dashboard;
