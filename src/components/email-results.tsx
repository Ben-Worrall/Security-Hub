import type { EmailResult } from "../types";
import { bytes, Card, Empty, Section, Table } from "./ui";

const VERDICT: Record<string, string> = {
  "Likely phishing": "text-danger border-danger/40",
  Suspicious: "text-warn border-warn/40",
  "Low risk": "text-accent border-accent/40",
};
const AUTH_TONE: Record<string, string> = { pass: "text-accent", fail: "text-danger", softfail: "text-warn" };

function Auth({ label, value }: { label: string; value: string | null }) {
  return (
    <div className="rounded-xl border border-line bg-panel px-4 py-3">
      <p className="text-[11px] font-medium uppercase tracking-wider text-muted">{label}</p>
      <p className={`mt-1 font-mono text-lg ${value ? (AUTH_TONE[value] ?? "") : "text-muted"}`}>{value ?? "none"}</p>
    </div>
  );
}

export function EmailResults({ result }: { result: EmailResult }) {
  const s = result.summary;
  const a = result.authentication;
  return (
    <div className="space-y-6">
      <div className="grid grid-cols-[180px_1fr] gap-3">
        <div className={`rounded-xl border bg-panel px-4 py-3 ${VERDICT[s.verdict] ?? ""}`}>
          <p className="text-[11px] font-medium uppercase tracking-wider text-muted">Score</p>
          <p className="mt-1 font-mono text-3xl">
            {s.score}
            <span className="text-base text-muted">/100</span>
          </p>
          <p className="mt-1 text-sm font-medium">{s.verdict}</p>
        </div>
        <dl className="selectable grid grid-cols-[90px_1fr] gap-x-3 gap-y-1 rounded-xl border border-line bg-panel px-4 py-3 text-[13px]">
          <dt className="text-muted">Subject</dt>
          <dd className="truncate">{s.subject || "—"}</dd>
          <dt className="text-muted">From</dt>
          <dd className="truncate">
            {s.from_name && <span>{s.from_name} </span>}
            <span className="font-mono text-muted">&lt;{s.from_address || "?"}&gt;</span>
          </dd>
          {s.reply_to && (
            <>
              <dt className="text-muted">Reply-To</dt>
              <dd className="truncate font-mono">{s.reply_to}</dd>
            </>
          )}
          <dt className="text-muted">To</dt>
          <dd className="truncate">{s.to || "—"}</dd>
          <dt className="text-muted">Date</dt>
          <dd className="truncate">{s.date || "—"}</dd>
        </dl>
      </div>

      <div className="grid grid-cols-3 gap-3">
        <Auth label="SPF" value={a.spf} />
        <Auth label="DKIM" value={a.dkim} />
        <Auth label="DMARC" value={a.dmarc} />
      </div>

      <Section title="Findings">
        {result.findings.length === 0 ? (
          <Empty>Nothing suspicious found. Stay careful anyway: no check is perfect.</Empty>
        ) : (
          <div className="space-y-2">
            {result.findings.map((f, i) => (
              <Card key={i} level={f.severity} title={f.title} meta={f.points ? `+${f.points}` : undefined}>
                <p>{f.detail}</p>
              </Card>
            ))}
          </div>
        )}
      </Section>

      <Section title="Links" aside={`${result.links.length} found · not opened`}>
        {result.links.length === 0 ? (
          <Empty>No links.</Empty>
        ) : (
          <div className="space-y-2">
            {result.links.map((l, i) => (
              <div key={i} className="rounded-xl border border-line bg-panel px-4 py-3">
                <p className="selectable truncate font-mono text-[13px]" title={l.url}>
                  {l.url}
                </p>
                {l.text && <p className="mt-0.5 truncate text-xs text-muted">Shown as: {l.text}</p>}
                {l.flags.length > 0 && (
                  <ul className="mt-1.5 space-y-0.5 text-xs text-warn">
                    {l.flags.map((f) => (
                      <li key={f}>• {f}</li>
                    ))}
                  </ul>
                )}
              </div>
            ))}
          </div>
        )}
      </Section>

      {result.attachments.length > 0 && (
        <Section title="Attachments" aside="not opened">
          <Table
            head={["File", "Type", "Size", "Warning"]}
            rows={result.attachments.map((t) => [
              t.filename,
              t.content_type,
              bytes(t.size),
              t.flags.length ? <span className="text-warn">{t.flags[0]}</span> : "—",
            ])}
          />
        </Section>
      )}

      {result.received.length > 0 && (
        <Section title="Delivery path" aside="newest first">
          <Table head={["From", "By", "Date"]} rows={result.received.map((h) => [h.from || "—", h.by || "—", h.date || "—"])} />
        </Section>
      )}
    </div>
  );
}
