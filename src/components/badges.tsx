const STYLES: Record<string, string> = {
  succeeded: "bg-accent/10 text-accent",
  running: "bg-warn/10 text-warn",
  queued: "bg-raised text-muted",
  cancelled: "bg-raised text-muted",
  failed: "bg-danger/10 text-danger",
};

export function Badge({ value }: { value: string }) {
  return (
    <span className={`rounded-full px-2.5 py-0.5 text-[11px] font-medium ${STYLES[value] ?? "bg-raised text-muted"}`}>
      {value}
    </span>
  );
}
