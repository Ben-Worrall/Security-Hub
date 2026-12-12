import { useEffect, useState, type FormEvent } from "react";

import { api } from "../api";
import { getManifest, type ToolInput } from "../manifests";
import type { Job, PortScanResult } from "../types";
import { Badge } from "./badges";
import { PortScanResults } from "./port-scan-results";

const POLL_MS = 400;
type Values = Record<string, string | number | boolean>;

function initialValues(inputs: ToolInput[]): Values {
  const values: Values = {};
  for (const i of inputs) values[i.name] = i.default ?? (i.type === "boolean" ? false : "");
  return values;
}

export function ToolRunner({ toolId }: { toolId: string }) {
  const tool = getManifest(toolId);
  const [values, setValues] = useState<Values>(() => initialValues(tool?.inputs ?? []));
  const [jobId, setJobId] = useState<string | null>(null);
  const [job, setJob] = useState<Job | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  // Poll the job until it finishes. Cleanup stops the timer and ignores late
  // replies, so switching views mid-scan leaks nothing.
  useEffect(() => {
    if (!jobId) return;
    let stopped = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const poll = async () => {
      const res = await api.getJob(jobId);
      if (stopped) return;
      if (!res.ok) return setError(res.error);
      setJob(res.data);
      if (res.data.status === "queued" || res.data.status === "running") timer = setTimeout(poll, POLL_MS);
    };
    void poll();
    return () => {
      stopped = true;
      clearTimeout(timer);
    };
  }, [jobId]);

  if (!tool) return <p className="text-danger">Unknown tool</p>;

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (!tool) return;
    setError(null);
    setJob(null);
    setSubmitting(true);
    const params: Values = {};
    for (const input of tool.inputs) {
      const v = values[input.name];
      if (v === "" || v === undefined) continue;
      params[input.name] = input.type === "integer" ? Number(v) : v;
    }
    const res = await api.submitJob(tool.id, params);
    setSubmitting(false);
    if (!res.ok) return setError(res.error);
    setJobId(res.data.id);
  }

  const active = job?.status === "queued" || job?.status === "running";
  const text = tool.inputs.filter((i) => i.type === "target" || i.type === "ports");
  const numbers = tool.inputs.filter((i) => i.type === "integer");
  const toggles = tool.inputs.filter((i) => i.type === "boolean");
  const set = (name: string) => (v: string | number | boolean) => setValues((prev) => ({ ...prev, [name]: v }));

  return (
    <div className="space-y-8">
      <header>
        <p className="text-xs font-medium uppercase tracking-wider text-accent">{tool.category}</p>
        <h1 className="mt-1 text-2xl font-semibold tracking-tight">{tool.name}</h1>
        <p className="mt-1 text-sm text-muted">{tool.description}</p>
      </header>

      <form onSubmit={onSubmit} className="space-y-5 rounded-xl border border-line bg-panel p-6">
        <div className="grid gap-4 sm:grid-cols-[2fr_1fr]">
          {text.map((input) => (
            <Field key={input.name} input={input} value={values[input.name]} onChange={set(input.name)} />
          ))}
        </div>
        <div className="grid items-end gap-4 sm:grid-cols-3">
          {numbers.map((input) => (
            <Field key={input.name} input={input} value={values[input.name]} onChange={set(input.name)} />
          ))}
          {toggles.map((input) => (
            <Toggle key={input.name} input={input} value={Boolean(values[input.name])} onChange={set(input.name)} />
          ))}
        </div>
        <div className="flex items-center gap-3 border-t border-line pt-5">
          <button
            type="submit"
            disabled={submitting || active}
            className="rounded-lg bg-accent px-5 py-2 text-sm font-semibold text-bg transition hover:brightness-110 disabled:opacity-50"
          >
            {active ? "Scanning…" : "Start scan"}
          </button>
          {active && jobId && (
            <button
              type="button"
              onClick={() => void api.cancelJob(jobId)}
              className="rounded-lg border border-line px-4 py-2 text-sm text-muted transition hover:text-fg"
            >
              Cancel
            </button>
          )}
          {error && <p className="text-sm text-danger">{error}</p>}
        </div>
      </form>

      {job && (
        <section className="space-y-4">
          <div className="flex items-center gap-3">
            <h2 className="text-lg font-semibold">Results</h2>
            <Badge value={job.status} />
          </div>
          {job.error && <p className="text-sm text-danger">{job.error}</p>}
          {job.result && tool.id === "port-scanner" && <PortScanResults result={job.result as unknown as PortScanResult} />}
        </section>
      )}
    </div>
  );
}

function Field({
  input,
  value,
  onChange,
}: {
  input: ToolInput;
  value: string | number | boolean | undefined;
  onChange: (v: string) => void;
}) {
  const id = `field-${input.name}`;
  return (
    <div className="space-y-1.5">
      <label htmlFor={id} className="block text-xs font-medium text-muted">
        {input.label}
      </label>
      <input
        id={id}
        type={input.type === "integer" ? "number" : "text"}
        required={input.required}
        min={input.min}
        max={input.max}
        maxLength={input.type === "integer" ? undefined : 512}
        placeholder={input.placeholder}
        value={value === undefined ? "" : String(value)}
        onChange={(e) => onChange(e.target.value)}
        className="w-full rounded-lg border border-line bg-bg px-3 py-2 font-mono text-sm outline-none transition placeholder:text-muted/50 focus:border-accent/70"
        autoComplete="off"
        spellCheck={false}
      />
      {input.help && <p className="text-[11px] text-muted/80">{input.help}</p>}
    </div>
  );
}

function Toggle({ input, value, onChange }: { input: ToolInput; value: boolean; onChange: (v: boolean) => void }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={value}
      onClick={() => onChange(!value)}
      className="flex h-[38px] items-center gap-3 text-sm text-muted"
    >
      <span className={`relative h-5 w-9 rounded-full transition ${value ? "bg-accent" : "bg-line"}`}>
        <span className={`absolute top-0.5 h-4 w-4 rounded-full bg-fg transition-all ${value ? "left-[18px]" : "left-0.5"}`} />
      </span>
      {input.label}
    </button>
  );
}
