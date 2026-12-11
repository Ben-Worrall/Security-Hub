const STATUS_STYLES: Record<string, string> = {
  live: "border-accent/40 text-accent",
  succeeded: "border-accent/40 text-accent",
  "in-progress": "border-warn/40 text-warn",
  running: "border-warn/40 text-warn",
  queued: "border-line text-muted",
  planned: "border-line text-muted",
  cancelled: "border-line text-muted",
  failed: "border-danger/40 text-danger",
};

export function Badge({ value }: { value: string }) {
  return (
    <span
      className={`rounded border px-2 py-0.5 font-mono text-xs ${STATUS_STYLES[value] ?? "border-line text-muted"}`}
    >
      {value}
    </span>
  );
}
