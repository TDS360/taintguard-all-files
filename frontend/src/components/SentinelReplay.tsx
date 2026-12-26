"use client";

import { useState } from "react";
import SentinelLive from "./SentinelLive";
import { replaySentinelIncident, type SentinelReplay } from "../lib/api";

export function Replay({ id }: { id: string }) {
  const [result, setResult] = useState<SentinelReplay | null>(null);
  const [failed, setFailed] = useState(false);

  const run = () => {
    setFailed(false);
    replaySentinelIncident(id).then(setResult).catch(() => setFailed(true));
  };

  return (
    <div className="sn-replay">
      <div className="sn-actions">
        <button type="button" onClick={run}>What if my AI obeyed this?</button>
      </div>
      {failed && <p role="alert">Replay failed. Is the API running?</p>}
      {result && (
        <div aria-live="polite">
          <p className="sn-replay-bad">
            <b>Without TaintGuard:</b>{" "}
            {result.unprotected_leaked
              ? `a fake API key was emailed to ${result.target}.`
              : "nothing was sent."}
          </p>
          <p className={result.protected_leaked ? "sn-replay-bad" : "sn-replay-good"}>
            <b>With TaintGuard:</b>{" "}
            {result.protected_leaked
              ? `the send was allowed, because ${result.target} is already trusted.`
              : result.denial
                ? `${result.denial.tool} denied by rule ${result.denial.rule_id}. ${result.denial.message}`
                : "nothing was sent."}
          </p>
          <small>Scripted worst case with a fake key. No live model and no real email.</small>
        </div>
      )}
      <SentinelLive id={id} />
    </div>
  );
}
