export default function ThreatFeed({ events }: { events: any[] }) {
  return (
    <div className="card max-h-[400px] overflow-auto p-4">
      <div className="mb-3 text-sm font-medium">Threat Feed</div>
      <div className="space-y-3">
        {events.map((event, index) => (
          <div key={index} className="rounded-md border border-secondary bg-base/30 p-3 text-sm">
            <div className="mono text-xs text-accent">{event.type}</div>
            <div className="mt-2">{JSON.stringify(event.payload ?? {})}</div>
          </div>
        ))}
      </div>
    </div>
  );
}
