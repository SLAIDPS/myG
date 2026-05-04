import { useState } from "react";
import client from "../api/client";
import { useAuthContext } from "../context/AuthContext";

export function useAuth() {
  const auth = useAuthContext();
  const [loading, setLoading] = useState(false);

  async function login(username: string, password: string) {
    setLoading(true);
    try {
      const { data } = await client.post("/auth/login", { identifier: username, password });
      auth.setSession(data.access_token, data.user);
    } finally {
      setLoading(false);
    }
  }

  return { ...auth, login, loading };
}
