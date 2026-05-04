export function formatUTC(value) {
  if (!value) return "-";
  try {
    const d = new Date(value);
    if (Number.isNaN(d.getTime())) return String(value);
    // ISO-like, human readable UTC
    return d.toISOString().replace("T", " ").replace("Z", " UTC");
  } catch (e) {
    return String(value);
  }
}

export default { formatUTC };
