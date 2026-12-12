import { useEffect, useRef, useState, type FormEvent } from "react";

import { api } from "../api";
import { getManifest, type ToolInput, type ToolManifest } from "../manifests";
import type { EmailResult, IdsResult, Job, PcapResult, PortScanResult, VulnResult } from "../types";
import { Badge } from "./badges";
import { EmailResults } from "./email-results";
import { IdsResults } from "./ids-results";
import { PcapResults } from "./pcap-results";
import { PortScanResults } from "./port-scan-results";
import { VulnResults } from "./vuln-results";

const POLL_MS = 400;
type Values = Record<string, string | number | boolean>;

function initialValues(inputs: ToolInput[]): Values {
  const values: Values = {};
  for (const i of inputs) values[i.name] = i.default ?? (i.type === "boolean" ? false : "");
  return values;
}

function Results({ tool, result }: { tool: string; result: Record<string, unknown> }) {
  const r = result as unknown;
  switch (tool) {
    case "port-scanner":
      return <PortScanResults result={r as PortScanResult} />;
    case "vuln-scanner":
      return <VulnResults result={r as VulnResult} />;
    case "pcap-analyzer":
      return <PcapResults result={r as PcapResult} />;
    case "intrusion-detector":
      return <IdsResults result={r as IdsResult} />;
    case "phishing-analyzer":
      return <EmailResults result={r as EmailResult} />;
    default:
      return null;
  }
}

export function ToolRunner({ toolId }: { toolId: string }) {
  const tool = getManifest(toolId);
  const [values, setValues] = useState<Values>(() => initialValues(tool?.inputs ?? []));
  const [file, setFile] = useState<File | null>(null);
  const [pasted, setPasted] = useState("");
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

    if (tool.file) {
      let bytes: Uint8Array;
      if (file) {
        if (file.size > tool.file.maxMb * 1024 * 1024) return setError(`File is too large (limit ${tool.file.maxMb} MB)`);
        setSubmitting(true);
        bytes = new Uint8Array(await file.arrayBuffer());
      } else if (pasted.trim()) {
        setSubmitting(true);
        bytes = new TextEncoder().encode(pasted);
      } else {
        return setError(tool.file.pasteLabel ? "Choose a file or paste an email" : "Choose a file");
      }
      const res = await api.submitFile(tool.id, bytes);
      setSubmitting(false);
      if (!res.ok) return setError(res.error);
      return setJobId(res.data.id);
    }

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
  const consents = tool.inputs.filter((i) => i.type === "consent");
  const set = (name: string) => (v: string | number | boolean) => setValues((prev) => ({ ...prev, [name]: v }));
  const busyLabel = tool.file ? "Analyzing…" : "Scanning…";

  return (
    <div className="space-y-8">
      <header>
        <p className="text-xs font-medium uppercase tracking-wider text-accent">{tool.category}</p>
        <h1 className="mt-1 text-2xl font-semibold tracking-tight">{tool.name}</h1>
        <p className="mt-1 text-sm text-muted">{tool.description}</p>
      </header>

      <form onSubmit={onSubmit} className="space-y-5 rounded-xl border border-line bg-panel p-6">
        {tool.file ? (
          <FilePicker tool={tool} file={file} onFile={setFile} pasted={pasted} onPaste={setPasted} />
        ) : (
          <>
            <div className="grid gap-4 sm:grid-cols-[2fr_1fr]">
              {text.map((input) => (
                <Field key={input.name} input={input} value={values[input.name]} onChange={set(input.name)} />
              ))}
            </div>
            {consents.map((input) => (
              <Consent key={input.name} input={input} value={Boolean(values[input.name])} onChange={set(input.name)} />
            ))}
            <div className="grid items-start gap-4 sm:grid-cols-3">
              {numbers.map((input) => (
                <Field key={input.name} input={input} value={values[input.name]} onChange={set(input.name)} />
              ))}
              {toggles.map((input) => (
                <Toggle key={input.name} input={input} value={Boolean(values[input.name])} onChange={set(input.name)} />
              ))}
            </div>
          </>
        )}
        <div className="flex items-center gap-3 border-t border-line pt-5">
          <button
            type="submit"
            disabled={submitting || active}
            className="rounded-lg bg-accent px-5 py-2 text-sm font-semibold text-bg transition hover:brightness-110 disabled:opacity-50"
          >
            {active || submitting ? busyLabel : tool.action}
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

      {job && <ResultPanel key={job.id} job={job} />}
    </div>
  );
}

/** A job's results with its save/export buttons. Used by the tools and History. */
export function ResultPanel({ job }: { job: Job }) {
  const [saved, setSaved] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);

  async function save(format: "html" | "md" | "json") {
    setSaveError(null);
    const res = await api.saveReport(job.id, format);
    if (res.ok) setSaved(res.data);
    else setSaveError(res.error);
  }

  return (
    <section className="space-y-4">
      <div className="flex items-center gap-3">
        <h2 className="text-lg font-semibold">Results</h2>
        <Badge value={job.status} />
        {job.result && (
          <div className="ml-auto flex items-center gap-2">
            {job.tool === "vuln-scanner" && (
              <>
                <SaveButton label="Save HTML report" onClick={() => void save("html")} />
                <SaveButton label="Markdown" onClick={() => void save("md")} />
              </>
            )}
            <SaveButton label="Export JSON" onClick={() => void save("json")} />
          </div>
        )}
      </div>
      {saved && (
        <p className="selectable text-sm text-muted">
          Saved to <span className="font-mono text-fg">{saved}</span>
        </p>
      )}
      {saveError && <p className="text-sm text-danger">{saveError}</p>}
      {job.error && <p className="text-sm text-danger">{job.error}</p>}
      {job.result && <Results tool={job.tool} result={job.result} />}
    </section>
  );
}

function SaveButton({ label, onClick }: { label: string; onClick: () => void }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="rounded-lg border border-line px-3 py-1.5 text-xs text-muted transition hover:border-accent/50 hover:text-fg"
    >
      {label}
    </button>
  );
}

function FilePicker({
  tool,
  file,
  onFile,
  pasted,
  onPaste,
}: {
  tool: ToolManifest;
  file: File | null;
  onFile: (f: File | null) => void;
  pasted: string;
  onPaste: (v: string) => void;
}) {
  const input = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);
  const spec = tool.file!;
  return (
    <div className="space-y-4">
      <div
        role="button"
        tabIndex={0}
        onClick={() => input.current?.click()}
        onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && input.current?.click()}
        onDragOver={(e) => {
          e.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragging(false);
          onFile(e.dataTransfer.files[0] ?? null);
        }}
        className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed px-6 py-8 text-center transition ${
          dragging ? "border-accent bg-accent/5" : "border-line hover:border-accent/50"
        }`}
      >
        {file ? (
          <>
            <p className="font-mono text-sm text-fg">{file.name}</p>
            <p className="mt-1 text-xs text-muted">
              {(file.size / 1024).toFixed(0)} KB ·{" "}
              <button
                type="button"
                className="text-accent hover:underline"
                onClick={(e) => {
                  e.stopPropagation();
                  onFile(null);
                  if (input.current) input.current.value = "";
                }}
              >
                remove
              </button>
            </p>
          </>
        ) : (
          <>
            <p className="text-sm text-fg">Drop a file here or click to choose</p>
            <p className="mt-1 text-xs text-muted">{spec.hint}</p>
          </>
        )}
        <input
          ref={input}
          type="file"
          accept={spec.accept}
          className="hidden"
          onChange={(e) => onFile(e.target.files?.[0] ?? null)}
        />
      </div>
      {spec.pasteLabel && !file && (
        <div className="space-y-1.5">
          <label htmlFor="paste" className="block text-xs font-medium text-muted">
            {spec.pasteLabel}
          </label>
          <textarea
            id="paste"
            value={pasted}
            onChange={(e) => onPaste(e.target.value)}
            maxLength={2_000_000}
            rows={6}
            spellCheck={false}
            placeholder={"Received: from …\nFrom: …\nSubject: …"}
            className="w-full resize-y rounded-lg border border-line bg-bg px-3 py-2 font-mono text-xs outline-none transition placeholder:text-muted/50 focus:border-accent/70"
          />
          <p className="text-[11px] text-muted/80">Nothing in the email is opened or loaded. Links and attachments are only inspected.</p>
        </div>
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

function Consent({ input, value, onChange }: { input: ToolInput; value: boolean; onChange: (v: boolean) => void }) {
  return (
    <label
      className={`flex cursor-pointer items-start gap-3 rounded-lg border px-4 py-3 transition ${
        value ? "border-warn/60 bg-warn/5" : "border-line"
      }`}
    >
      <input
        type="checkbox"
        checked={value}
        onChange={(e) => onChange(e.target.checked)}
        className="mt-0.5 h-4 w-4 shrink-0 accent-[var(--color-accent)]"
      />
      <span className="space-y-0.5">
        <span className="block text-sm text-fg">{input.label}</span>
        {input.help && <span className="block text-[11px] text-muted/80">{input.help}</span>}
      </span>
    </label>
  );
}

function Toggle({ input, value, onChange }: { input: ToolInput; value: boolean; onChange: (v: boolean) => void }) {
  return (
    <div className="space-y-1.5">
      <span className="block text-xs font-medium text-transparent select-none" aria-hidden>
        .
      </span>
      <button
        type="button"
        role="switch"
        aria-checked={value}
        onClick={() => onChange(!value)}
        className="flex h-[38px] items-center gap-3 text-sm text-muted"
      >
        <span className={`relative h-5 w-9 shrink-0 rounded-full transition ${value ? "bg-accent" : "bg-line"}`}>
          <span className={`absolute top-0.5 h-4 w-4 rounded-full bg-fg transition-all ${value ? "left-[18px]" : "left-0.5"}`} />
        </span>
        {input.label}
      </button>
      {input.help && <p className="text-[11px] text-muted/80">{input.help}</p>}
    </div>
  );
}
