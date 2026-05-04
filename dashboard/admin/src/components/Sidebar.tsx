type Props = {
  page: string;
  onNavigate: (page: string) => void;
  items: string[];
};

export default function Sidebar({ page, onNavigate, items }: Props) {
  return (
    <aside className="border-r border-secondary bg-surface p-6">
      <div className="mb-6 border-b border-secondary pb-4 text-[22px] font-bold tracking-[0.08em] text-accent">SLAID</div>
      <nav className="space-y-2">
        {items.map((item) => {
          const active = page === item;
          return (
            <button
              key={item}
              onClick={() => onNavigate(item)}
              className={`w-full rounded-md border-l-[3px] px-3 py-3 text-left text-sm transition ${active ? "border-accent bg-elevated font-medium text-accent" : "border-transparent text-text hover:bg-elevated hover:text-accent"}`}
            >
              {item}
            </button>
          );
        })}
      </nav>
    </aside>
  );
}
