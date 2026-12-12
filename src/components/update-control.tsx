import { relaunch } from "@tauri-apps/plugin-process";
import { check, type Update } from "@tauri-apps/plugin-updater";
import { useEffect, useState } from "react";

type State =
  | { kind: "idle" }
  | { kind: "checking" }
  | { kind: "current" }
  | { kind: "available"; update: Update }
  | { kind: "installing"; percent: number | null }
  | { kind: "error" };

// Checks GitHub Releases once at startup. Nothing downloads until the user
// presses "Update"; the updater verifies the release's signature before
// installing, and refuses unsigned or tampered files.
export function UpdateControl({ version }: { version: string | null }) {
  const [state, setState] = useState<State>({ kind: "idle" });

  const runCheck = async () => {
    setState({ kind: "checking" });
    try {
      const update = await check();
      setState(update ? { kind: "available", update } : { kind: "current" });
    } catch {
      setState({ kind: "error" });
    }
  };

  useEffect(() => {
    let cancelled = false;
    check()
      .then((update) => {
        if (!cancelled) setState(update ? { kind: "available", update } : { kind: "current" });
      })
      .catch(() => {
        if (!cancelled) setState({ kind: "idle" }); // offline at startup: stay quiet
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const install = async (update: Update) => {
    let total = 0;
    let done = 0;
    setState({ kind: "installing", percent: null });
    try {
      await update.downloadAndInstall((event) => {
        if (event.event === "Started") total = event.data.contentLength ?? 0;
        if (event.event === "Progress") {
          done += event.data.chunkLength;
          setState({ kind: "installing", percent: total ? Math.round((done / total) * 100) : null });
        }
      });
      await relaunch();
    } catch {
      setState({ kind: "error" });
    }
  };

  const line = (() => {
    switch (state.kind) {
      case "checking":
        return "Checking…";
      case "current":
        return "Up to date";
      case "installing":
        return state.percent === null ? "Installing…" : `Downloading ${state.percent}%`;
      case "error":
        return "Update check failed";
      default:
        return null;
    }
  })();

  return (
    <div className="space-y-2 text-xs">
      {state.kind === "available" ? (
        <button
          type="button"
          onClick={() => void install(state.update)}
          className="w-full rounded-lg bg-accent px-3 py-2 text-left font-medium text-bg transition hover:brightness-110"
        >
          Update to v{state.update.version}
        </button>
      ) : (
        <button
          type="button"
          onClick={() => void runCheck()}
          disabled={state.kind === "checking" || state.kind === "installing"}
          className="text-muted transition hover:text-fg disabled:opacity-60"
        >
          {line ?? "Check for updates"}
        </button>
      )}
      {version && <p className="font-mono text-muted/70">v{version}</p>}
    </div>
  );
}
