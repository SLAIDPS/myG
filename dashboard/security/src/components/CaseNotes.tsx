export default function CaseNotes() {
  return (
    <div className="card p-4">
      <div className="text-sm font-medium">Case Notes</div>
      <textarea className="mt-3 min-h-32 w-full rounded-md border border-secondary bg-base px-3 py-3 text-text" defaultValue="Investigation notes..." />
    </div>
  );
}
