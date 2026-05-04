import { useEffect, useState } from "react";
import Dashboard from "./pages/Dashboard";
import LoginPage from "./pages/Login";
import { clearAuthToken, getCurrentUser, logout, setAuthToken } from "./services/api";

function App() {
  const [user, setUser] = useState(null);
  const [bootstrapping, setBootstrapping] = useState(true);

  useEffect(() => {
    let active = true;
    getCurrentUser()
      .then((result) => {
        if (active) {
          setAuthToken(result.token);
          setUser(result);
        }
      })
      .catch(() => {
        if (active) {
          clearAuthToken();
          setUser(null);
        }
      })
      .finally(() => {
        if (active) {
          setBootstrapping(false);
        }
      });

    return () => {
      active = false;
    };
  }, []);

  const handleLogin = (result) => {
    setAuthToken(result.token);
    setUser(result);
  };

  const handleLogout = async () => {
    if (user?.token) {
      try {
        await logout();
      } catch {
        // best effort logout
      }
    }
    clearAuthToken();
    setUser(null);
  };

  if (bootstrapping) {
    return <div className="login-shell" />;
  }

  if (!user) {
    return <LoginPage onLogin={handleLogin} />;
  }

  return <Dashboard user={user} onLogout={handleLogout} />;
}

export default App;
