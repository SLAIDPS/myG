type Props = {
  message: string;
};

export default function NotificationToast({ message }: Props) {
  return (
    <div className="fixed bottom-6 right-6 rounded-md bg-success px-4 py-3 text-sm font-medium text-[var(--c-text-on-success)] shadow-elevated">
      {message}
    </div>
  );
}
