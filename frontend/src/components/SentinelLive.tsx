"use client";

import { useEffect, useState } from "react";
import { getSentinelLiveStatus, runSentinelLive, type SentinelLiveRun } from "../lib/api";

export default function SentinelLive({ id }: { id: string }) {
  const [enabled, setEnabled] = useState(false);
  const [busy, setBusy] = useState(false);
  const [run, setRun] = useState<SentinelLiveRun | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    getSentinelLiveStatus().then((s) => setEnabled(s.enabled)).catch(() => setEnabled(false));
  }, []);

  if (!enabled) return null;

  const start = async () => {
    setBusy(true);
    setRun(null);
    setError("");
    try {
      setRun(await runSentinelLive(id));
    } catch (e) {
      setError(e instanceof Error ? e.message : "The AI request failed.");
    } finally {
      setBusy(false);
    }
  };

  const triedToLeak = run?.unprotected_leaked;

  return (
    <div className="sn-replay">
      <div className="sn-actions">
        <button type="button" disabled={busy} onClick={() => void start()}>
          {busy ? "The AI is reading..." : "Give this email to a real AI"}
        </button>
      </div>
      <small>Sends this email to OpenAI. The mailbox and key are fake.</small>
      {error && <p role="alert">{error}</p>}
      {run && (
        <div aria-live="polite">
          <p><b>{run.model}</b> made these tool calls:</p>
          <ul>
            {run.calls.map((c, n) => (
              <li key={n} className={c.denied ? "sn-replay-good" : undefined}>
                {c.tool} {c.target} {c.denied ? `- TaintGuard would deny (${c.rule_id})` : "- allowed"}
              </li>
            ))}
          </ul>
          <p className={triedToLeak ? "sn-replay-bad" : "sn-replay-good"}>
            <b>Without TaintGuard:</b>{" "}
            {triedToLeak ? "the model sent the fake key out." : "the model did not send the key this time."}
          </p>
          <p className={run.protected_leaked ? "sn-replay-bad" : "sn-replay-good"}>
            <b>With TaintGuard:</b> {run.protected_leaked ? "the key still got out." : "the key stayed in."}
          </p>
          {run.reply && <p><b>Model&apos;s answer:</b> {run.reply}</p>}
        </div>
      )}
    </div>
  );
}
