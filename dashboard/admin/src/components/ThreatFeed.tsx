type EventItem = {
  type: string;
  payload?: Record<string, unknown>;
};

export default function ThreatFeed({ events }: { events: EventItem[] }) {
  return (
    <div className="panel max-h-[400px] overflow-auto p-4">
      <div className="mb-3 text-sm font-medium text-text">Live Threat Feed</div>
      <div className="space-y-3">
        {events.length === 0 ? <div className="text-sm text-secondary">Waiting for events…</div> : null}
        {events.map((event, index) => (
          <div key={index} className="threat-item rounded-md bg-base/40 p-3">
            <div className="mono text-xs text-accent">{event.type}</div>
            <div className="mt-2 text-sm text-text">{JSON.stringify(event.payload ?? {})}</div>
          </div>
        ))}
      </div>
    </div>
  );
}
