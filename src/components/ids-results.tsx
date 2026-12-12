import type { IdsResult } from "../types";
import { Card, Empty, Partial, Section, Stats } from "./ui";

export function IdsResults({ result }: { result: IdsResult }) {
  const s = result.summary;
  return (
    <div className="space-y-6">
      <Stats
        items={[
          ["Alerts", result.alerts.length, result.alerts.length ? "text-warn" : "text-accent"],
          ["High", s.high, s.high ? "text-orange-300" : ""],
          ["Medium", s.medium],
          ["Packets", s.packets.toLocaleString()],
        ]}
      />
      <Partial show={!s.complete} warning={s.warning} />
      <Section title="Alerts">
        {result.alerts.length === 0 ? (
          <Empty>No rule matched. The capture looks clean for the checks below.</Empty>
        ) : (
          <div className="space-y-2">
            {result.alerts.map((a, i) => (
              <Card
                key={i}
                level={a.severity}
                title={a.title}
                meta={a.first_seen > 0 ? new Date(a.first_seen * 1000).toLocaleTimeString() : undefined}
              >
                <p>{a.detail}</p>
                {(a.source || a.target) && (
                  <p className="font-mono text-xs">
                    {a.source ?? "?"} → {a.target ?? "?"}
                    {a.count > 1 && <span className="text-muted/70"> · seen {a.count.toLocaleString()}×</span>}
                  </p>
                )}
              </Card>
            ))}
          </div>
        )}
      </Section>
      <Section title="Rules checked">
        <ul className="grid grid-cols-2 gap-x-6 gap-y-1 rounded-xl border border-line bg-panel p-4 text-[13px] text-muted">
          {result.rules.map((r) => (
            <li key={r}>• {r}</li>
          ))}
        </ul>
      </Section>
    </div>
  );
}
