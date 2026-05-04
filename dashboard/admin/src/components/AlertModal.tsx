type Props = {
  title: string;
  message: string;
  onClose: () => void;
};

export default function AlertModal({ title, message, onClose }: Props) {
  return (
    <div className="fixed right-6 top-6 z-50 w-[340px] rounded-md border-l-4 border-critical bg-surface p-4 shadow-modal">
      <div className="text-sm font-bold text-critical">{title}</div>
      <div className="mt-2 text-sm text-text">{message}</div>
      <button className="mt-4 rounded-sm bg-accent px-4 py-2 text-sm font-medium text-base" onClick={onClose}>Dismiss</button>
    </div>
  );
}
