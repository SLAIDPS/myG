import { useEffect, useMemo, useState } from "react";
import Sidebar from "./components/Sidebar";
import AlertModal from "./components/AlertModal";
import { useAuth } from "./hooks/useAuth";
import { canViewPage } from "./permissions";
import { useWebSocket } from "./hooks/useWebSocket";
import Dashboard from "./pages/Dashboard";
import Alerts from "./pages/Alerts";
import Logs from "./pages/Logs";
import MyCases from "./pages/MyCases";

function Login() {
  const { submit, loading } = useAuth();
  const [username, setUsername] = useState("secops");
  const [password, setPassword] = useState("Security@12345!");

  return (
    <div className="flex min-h-screen items-center justify-center p-6">
      <form
        className="card w-full max-w-md p-8"
        onSubmit={async (event) => {
          event.preventDefault();
          await submit(username, password);
        }}
      >
        <div className="mb-6 text-center text-3xl font-bold text-accent">SLAID</div>
        <input className="mb-4 w-full rounded-md border border-secondary bg-base px-4 py-3 text-text" value={username} onChange={(event) => setUsername(event.target.value)} />
        <input className="mb-4 w-full rounded-md border border-secondary bg-base px-4 py-3 text-text" type="password" value={password} onChange={(event) => setPassword(event.target.value)} />
        <button className="w-full rounded-sm bg-accent px-5 py-3 font-medium text-base" disabled={loading}>Sign In</button>
      </form>
    </div>
  );
}

export default function App() {
  const { token, user } = useAuth();
  const events = useWebSocket(token);
  const visiblePages = useMemo(
    () => ["Dashboard", "Alerts", "Logs", "MyCases"].filter((pageName) => canViewPage(user, pageName)),
    [user],
  );
  const [page, setPage] = useState("Dashboard");
  useEffect(() => {
    if (visiblePages.length && !visiblePages.includes(page)) {
      setPage(visiblePages[0]);
    }
  }, [page, visiblePages]);
  useEffect(() => {
    if (!events.length) return;
    const audio = new Audio("data:audio/wav;base64,UklGRlQAAABXQVZFZm10IBAAAAABAAEAESsAACJWAAACABAAZGF0YTAAAAAA////AAAA////AAAA");
    audio.play().catch(() => undefined);
  }, [events]);
  const pageNode = useMemo(() => {
    switch (page) {
      case "Alerts": return <Alerts />;
      case "Logs": return <Logs />;
      case "MyCases": return <MyCases />;
      default: return <Dashboard events={events} />;
    }
  }, [events, page]);

  if (!token || !user) {
    return <Login />;
  }

  return (
    <div className="shell">
      <Sidebar page={page} onNavigate={setPage} items={visiblePages} />
      <main className="p-6">
        <div className="mb-6 flex items-center justify-between">
          <div>
            <div className="text-2xl font-bold">{page}</div>
            <div className="text-sm text-secondary">Security User View</div>
          </div>
          <div className="mono text-sm text-accent">{user.username}</div>
        </div>
        {pageNode}
        <AlertModal message="New suspicious alert requires review." />
      </main>
    </div>
  );
}
