import { createContext, useContext, useState, ReactNode } from "react";

type User = {
  username: string;
  role: string;
  full_name?: string;
  pages?: string[];
  actions?: string[];
};

type AuthContextValue = {
  user: User | null;
  token: string | null;
  setSession: (token: string, user: User) => void;
  logout: () => void;
};

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [token, setToken] = useState<string | null>(localStorage.getItem("slaid_admin_token"));
  const [user, setUser] = useState<User | null>(() => {
    const raw = localStorage.getItem("slaid_admin_user");
    return raw ? JSON.parse(raw) as User : null;
  });

  function setSession(nextToken: string, nextUser: User) {
    localStorage.setItem("slaid_admin_token", nextToken);
    localStorage.setItem("slaid_admin_user", JSON.stringify(nextUser));
    setToken(nextToken);
    setUser(nextUser);
  }

  function logout() {
    localStorage.removeItem("slaid_admin_token");
    localStorage.removeItem("slaid_admin_user");
    setToken(null);
    setUser(null);
  }

  return <AuthContext.Provider value={{ user, token, setSession, logout }}>{children}</AuthContext.Provider>;
}

export function useAuthContext() {
  const value = useContext(AuthContext);
  if (!value) {
    throw new Error("Auth context missing");
  }
  return value;
}
