import { useEffect, useState } from "react";
import { getAuthProviders, getOidcStartUrl, login } from "../services/api";

function LoginPage({ onLogin }) {
  const [identifier, setIdentifier] = useState("");
  const [password, setPassword] = useState("");
  const [feedback, setFeedback] = useState("");
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [authProviders, setAuthProviders] = useState({ local: true, oidc: false });
  const [isStartingSso, setIsStartingSso] = useState(false);

  useEffect(() => {
    let active = true;
    getAuthProviders()
      .then((result) => {
        if (active) {
          setAuthProviders(result);
        }
      })
      .catch(() => {
        if (active) {
          setAuthProviders({ local: true, oidc: false });
        }
      });

    return () => {
      active = false;
    };
  }, []);

  const handleSubmit = async (event) => {
    event.preventDefault();
    if (!identifier.trim()) {
      setFeedback("Enter your username or email.");
      return;
    }
    if (!password) {
      setFeedback("Enter your password.");
      return;
    }
    setIsSubmitting(true);
    setFeedback("");
    try {
      const result = await login({ identifier: identifier.trim(), password });
      onLogin(result);
    } catch (error) {
      if (error?.status === 423) {
        setFeedback(error.message || "This account is temporarily locked. Try again shortly.");
      } else if (error?.status === 401) {
        setFeedback("Invalid username or password.");
      } else {
        setFeedback(error.message || "Unable to verify your identity.");
      }
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleOidcStart = () => {
    setIsStartingSso(true);
    window.location.assign(getOidcStartUrl());
  };

  return (
    <div className="login-shell">
      <div className="login-card">
        <div>
          <div className="login-eyebrow">SLAID Secure Access</div>
          <h1>Sign in to continue</h1>
          <p className="login-subtitle">Use your account credentials to continue.</p>
        </div>

        <form className="login-form" onSubmit={handleSubmit}>
          <label className="form-field">
            <span>Username or Email</span>
            <input
              type="text"
              className="form-input"
              placeholder="e.g. admin or admin@slaid.local"
              value={identifier}
              onChange={(event) => setIdentifier(event.target.value)}
            />
          </label>

          <label className="form-field">
            <span>Password</span>
            <input
              type="password"
              className="form-input"
              placeholder="Enter your password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
            />
          </label>

          <button
            type="submit"
            className="btn-secondary"
            disabled={isSubmitting}
            style={{ justifySelf: "start" }}
          >
            {isSubmitting ? "Signing in…" : "Sign in"}
          </button>
          {authProviders.oidc && (
            <button
              type="button"
              className="filter-chip"
              onClick={handleOidcStart}
              disabled={isStartingSso}
              style={{ justifySelf: "start" }}
            >
              {isStartingSso ? "Starting SSO…" : "Sign in with SSO"}
            </button>
          )}
        </form>

        {feedback && <div className="form-error">{feedback}</div>}
      </div>
    </div>
  );
}

export default LoginPage;
