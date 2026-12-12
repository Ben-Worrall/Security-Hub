import type { VulnResult } from "../types";
import { Card, Empty, Partial, Section, Stats, Table, Target } from "./ui";

const RISK_TONE: Record<string, string> = {
  Critical: "text-danger",
  High: "text-orange-300",
  Medium: "text-warn",
  Low: "text-sky-300",
};

export function VulnResults({ result }: { result: VulnResult }) {
  const s = result.summary;
  return (
    <div className="space-y-6">
      <Target value={s.target} confirmed={s.permission_confirmed} />
      <Stats
        items={[
          ["Risk", <span className="font-sans text-lg font-semibold">{s.risk}</span>, RISK_TONE[s.risk] ?? "text-accent"],
          ["Critical", s.critical, s.critical ? "text-danger" : ""],
          ["High", s.high, s.high ? "text-orange-300" : ""],
          ["Medium", s.medium],
          ["Low", s.low],
          ["Open ports", s.open_ports],
        ]}
      />
      <Partial show={!s.complete} />
      <Section title="Findings" aside={s.safe_checks ? "Banner, exposure and safe login checks" : "Banner and exposure checks only"}>
        {result.findings.length === 0 ? (
          <Empty>No issues found by the checks that ran.</Empty>
        ) : (
          <div className="space-y-2">
            {result.findings.map((f, i) => (
              <Card key={i} level={f.severity} title={f.title} meta={`${f.host}:${f.port}`}>
                <p>{f.description}</p>
                <p>
                  <span className="text-fg">Fix: </span>
                  {f.remediation}
                </p>
                {f.evidence && <p className="truncate font-mono text-xs">{f.evidence}</p>}
                {f.references.length > 0 && <p className="font-mono text-xs text-accent">{f.references.join(", ")}</p>}
              </Card>
            ))}
          </div>
        )}
      </Section>
      {result.open_ports.length > 0 && (
        <Section title="Open ports">
          <Table
            head={["Host", "Port", "Service", "Banner"]}
            rows={result.open_ports.map((p) => [p.host, <span className="text-accent">{p.port}</span>, p.service, p.banner ?? "—"])}
          />
        </Section>
      )}
    </div>
  );
}
