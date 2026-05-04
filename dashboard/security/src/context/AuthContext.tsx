import { createContext, useContext, useState, ReactNode } from "react";

type SecurityUser = {
  username: string;
  role: string;
  pages?: string[];
  actions?: string[];
};

type SecurityAuth = {
  token: string | null;
  user: SecurityUser | null;
  login: (token: string, user: SecurityUser) => void;
  logout: () => void;
};

const AuthContext = createContext<SecurityAuth | undefined>(undefined);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [token, setToken] = useState<string | null>(localStorage.getItem("slaid_security_token"));
  const [user, setUser] = useState<SecurityUser | null>(() => {
    const raw = localStorage.getItem("slaid_security_user");
    return raw ? JSON.parse(raw) as SecurityUser : null;
  });

  function login(nextToken: string, nextUser: SecurityUser) {
    localStorage.setItem("slaid_security_token", nextToken);
    localStorage.setItem("slaid_security_user", JSON.stringify(nextUser));
    setToken(nextToken);
    setUser(nextUser);
  }

  function logout() {
    localStorage.removeItem("slaid_security_token");
    localStorage.removeItem("slaid_security_user");
    setToken(null);
    setUser(null);
  }

  return <AuthContext.Provider value={{ token, user, login, logout }}>{children}</AuthContext.Provider>;
}

export function useSecurityAuthContext() {
  const value = useContext(AuthContext);
  if (!value) {
    throw new Error("Security auth context missing");
  }
  return value;
}
