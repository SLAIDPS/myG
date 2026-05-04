import { useEffect, useMemo, useState } from "react";
import Sidebar from "./components/Sidebar";
import AlertModal from "./components/AlertModal";
import NotificationToast from "./components/NotificationToast";
import { useAuth } from "./hooks/useAuth";
import { canViewPage } from "./permissions";
import { useWebSocket } from "./hooks/useWebSocket";
import Dashboard from "./pages/Dashboard";
import Alerts from "./pages/Alerts";
import Logs from "./pages/Logs";
import Commands from "./pages/Commands";
import Config from "./pages/Config";
import Users from "./pages/Users";
import Audit from "./pages/Audit";
import MLModel from "./pages/MLModel";
import Network from "./pages/Network";

function LoginScreen() {
  const { login, loading } = useAuth();
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("Admin@12345!");
  const [error, setError] = useState<string | null>(null);

  return (
    <div className="flex min-h-screen items-center justify-center p-6">
      <form
        className="panel w-full max-w-md p-8"
        onSubmit={async (event) => {
          event.preventDefault();
          try {
            setError(null);
            await login(username, password);
          } catch (err) {
            setError("Login failed");
          }
        }}
      >
        <div className="mb-6 text-center text-3xl font-bold text-accent">SLAID</div>
        <input className="mb-4 w-full rounded-sm border border-secondary bg-base px-4 py-3 text-text" value={username} onChange={(event) => setUsername(event.target.value)} />
        <input className="mb-4 w-full rounded-sm border border-secondary bg-base px-4 py-3 text-text" type="password" value={password} onChange={(event) => setPassword(event.target.value)} />
        {error ? <div className="mb-4 text-sm text-critical">{error}</div> : null}
        <button className="w-full rounded-sm bg-accent px-5 py-3 font-medium text-base" disabled={loading}>Sign In</button>
      </form>
    </div>
  );
}

export default function App() {
  const { token, user } = useAuth();
  const events = useWebSocket(token);
  const visiblePages = useMemo(
    () => ["Dashboard", "Alerts", "Logs", "Commands", "Config", "Users", "Audit", "MLModel", "Network"].filter((pageName) => canViewPage(user, pageName)),
    [user],
  );
  const [page, setPage] = useState("Dashboard");
  const [modalOpen, setModalOpen] = useState(true);
  const [soundArmed, setSoundArmed] = useState(false);

  useEffect(() => {
    if (!events.length || soundArmed) {
      return;
    }
    const audio = new Audio("data:audio/wav;base64,UklGRlQAAABXQVZFZm10IBAAAAABAAEAESsAACJWAAACABAAZGF0YTAAAAAA////AAAA////AAAA////AAAA");
    audio.play().catch(() => undefined);
    setSoundArmed(true);
  }, [events, soundArmed]);

  useEffect(() => {
    if (visiblePages.length && !visiblePages.includes(page)) {
      setPage(visiblePages[0]);
    }
  }, [page, visiblePages]);

  const pageNode = useMemo(() => {
    switch (page) {
      case "Alerts": return <Alerts />;
      case "Logs": return <Logs />;
      case "Commands": return <Commands />;
      case "Config": return <Config />;
      case "Users": return <Users />;
      case "Audit": return <Audit />;
      case "MLModel": return <MLModel />;
      case "Network": return <Network />;
      default: return <Dashboard events={events} />;
    }
  }, [events, page]);

  if (!token || !user) {
    return <LoginScreen />;
  }

  return (
    <div className="app-shell">
      <Sidebar page={page} onNavigate={setPage} items={visiblePages} />
      <main className="p-6">
        <div className="mb-6 flex items-center justify-between">
          <div>
            <div className="text-2xl font-bold text-text">{page}</div>
            <div className="text-sm text-secondary">Role: {user.role}</div>
          </div>
          <div className="mono text-sm text-accent">{user.username}</div>
        </div>
        {pageNode}
        {modalOpen ? <AlertModal title="Critical Alert" message="Immediate attention required." onClose={() => setModalOpen(false)} /> : null}
        <NotificationToast message="Realtime feed connected" />
      </main>
    </div>
  );
}
