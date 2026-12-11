import { useEffect, useState, type FormEvent } from "react";

import { getManifest, type ToolInput } from "@shared/manifests";
import type { Job, PortScanResult } from "@shared/types";

import { Badge } from "./badges";
import { PortScanResults } from "./port-scan-results";

const POLL_MS = 500;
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

  // Poll the job until it finishes. The cleanup stops the timer and ignores
  // late replies, so switching views mid-scan leaks nothing.
  useEffect(() => {
    if (!jobId) return;
    let stopped = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const poll = async () => {
      const res = await window.hub.getJob(jobId);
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
    const res = await window.hub.submitJob(tool.id, params);
    setSubmitting(false);
    if (!res.ok) return setError(res.error);
    setJobId(res.data.id);
  }

  const active = job?.status === "queued" || job?.status === "running";

  return (
    <div className="space-y-8">
      <header className="space-y-1">
        <p className="text-xs uppercase tracking-wide text-muted">{tool.category}</p>
        <h1 className="text-3xl font-semibold">{tool.name}</h1>
        <p className="text-muted">{tool.description}</p>
      </header>

      <form onSubmit={onSubmit} className="space-y-4 rounded-lg border border-line bg-panel p-5">
        {tool.inputs.map((input) => (
          <Field
            key={input.name}
            input={input}
            value={values[input.name]}
            onChange={(v) => setValues((prev) => ({ ...prev, [input.name]: v }))}
          />
        ))}
        <div className="flex gap-3">
          <button
            type="submit"
            disabled={submitting || active}
            className="rounded bg-accent px-4 py-2 font-medium text-bg disabled:opacity-50"
          >
            {active ? "Running…" : "Run"}
          </button>
          {active && jobId && (
            <button
              type="button"
              onClick={() => void window.hub.cancelJob(jobId)}
              className="rounded border border-line px-4 py-2"
            >
              Cancel
            </button>
          )}
        </div>
      </form>

      {error && <p className="text-danger">{error}</p>}

      {job && (
        <section className="space-y-3">
          <div className="flex items-center gap-3">
            <h2 className="text-xl font-semibold">Result</h2>
            <Badge value={job.status} />
          </div>
          {job.error && <p className="text-danger">{job.error}</p>}
          {job.result && tool.id === "port-scanner" && (
            <PortScanResults result={job.result as unknown as PortScanResult} />
          )}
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
  onChange: (v: string | number | boolean) => void;
}) {
  const id = `field-${input.name}`;
  if (input.type === "boolean") {
    return (
      <label htmlFor={id} className="flex items-center gap-2 text-sm">
        <input id={id} type="checkbox" checked={Boolean(value)} onChange={(e) => onChange(e.target.checked)} />
        {input.label}
      </label>
    );
  }
  return (
    <div className="space-y-1">
      <label htmlFor={id} className="block text-sm">
        {input.label}
        {input.required && <span className="text-danger"> *</span>}
      </label>
      <input
        id={id}
        type={input.type === "integer" ? "number" : "text"}
        required={input.required}
        min={input.min}
        max={input.max}
        maxLength={input.type === "integer" ? undefined : 512}
        value={value === undefined ? "" : String(value)}
        onChange={(e) => onChange(e.target.value)}
        className="w-full rounded border border-line bg-bg px-3 py-2 font-mono text-sm outline-none focus:border-accent"
        autoComplete="off"
        spellCheck={false}
      />
      {input.help && <p className="text-xs text-muted">{input.help}</p>}
    </div>
  );
}
