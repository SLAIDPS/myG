import { useState } from "react";
import client from "../api/client";
import { useSecurityAuthContext } from "../context/AuthContext";

export function useAuth() {
  const auth = useSecurityAuthContext();
  const [loading, setLoading] = useState(false);

  async function submit(username: string, password: string) {
    setLoading(true);
    try {
      const { data } = await client.post("/auth/login", { identifier: username, password });
      auth.login(data.access_token, data.user);
    } finally {
      setLoading(false);
    }
  }

  return { ...auth, submit, loading };
}
