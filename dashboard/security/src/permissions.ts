export const pageMap: Record<string, string> = {
  Dashboard: "P1",
  Alerts: "P2",
  Logs: "P3",
  MyCases: "P10",
};

export function canViewPage(user: { pages?: string[] } | null, page: string) {
  if (!user) return false;
  const permission = pageMap[page];
  return Boolean(permission && user.pages?.includes(permission));
}
