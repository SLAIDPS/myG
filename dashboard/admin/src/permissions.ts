export const pageMap: Record<string, string> = {
  Dashboard: "P1",
  Alerts: "P2",
  Logs: "P3",
  Commands: "P4",
  Config: "P5",
  Users: "P6",
  Audit: "P7",
  MLModel: "P8",
  Network: "P9",
};

export function canViewPage(user: { pages?: string[] } | null, page: string) {
  if (!user) return false;
  const permission = pageMap[page];
  return Boolean(permission && user.pages?.includes(permission));
}
