export default function AlertModal({ message }: { message: string }) {
  return (
    <div className="fixed right-6 top-6 z-50 rounded-md border-l-4 border-warning bg-surface p-4 shadow-[0_8px_32px_rgba(0,0,0,0.5)]">
      <div className="text-sm font-bold text-warning">Warning Alert</div>
      <div className="mt-2 text-sm">{message}</div>
    </div>
  );
}
