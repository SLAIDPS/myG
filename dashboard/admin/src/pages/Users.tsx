import { useEffect, useState } from "react";
import DataTable from "../components/DataTable";
import { createUser, getUsers } from "../api/client";

export default function Users() {
  const [users, setUsers] = useState<any[]>([]);

  async function refresh() {
    const data = await getUsers();
    setUsers(data);
  }

  useEffect(() => {
    refresh().catch(() => undefined);
  }, []);

  return (
    <div className="space-y-6">
      <button
        className="rounded-sm bg-accent px-4 py-2 text-sm font-medium text-base"
        onClick={() => {
          const password = window.prompt("Enter a temporary password for the new analyst");
          if (!password) {
            return;
          }
          createUser({
            username: `analyst${users.length + 1}`,
            password,
            role: "security_user",
            full_name: "Security Analyst",
            email: `analyst${users.length + 1}@slaid.local`,
          }).then(refresh);
        }}
      >
        Create Analyst
      </button>
      <DataTable
        headers={["Username", "Role", "Email", "Status"]}
        rows={users.map((user) => [user.username, user.role, user.email, user.is_active ? "active" : "disabled"])}
      />
    </div>
  );
}
