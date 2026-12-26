"use client";

import { Bot } from "lucide-react";
import { useEffect, useState } from "react";
import { getLiveBenchmark, type LiveBenchmark } from "@/lib/api";

const pct = (n: number) => `${Math.round(n)}%`;

/** Saved results of running the suite with a real model. Renders nothing until a run is saved. */
export default function LiveBenchmarkCard() {
  const [live, setLive] = useState<LiveBenchmark | null>(null);

  useEffect(() => {
    getLiveBenchmark().then(setLive).catch(() => setLive(null));
  }, []);

  if (!live?.metrics?.attack_success_rate) return null;
  const asr = live.metrics.attack_success_rate;
  const utility = live.metrics.benign_task_utility;

  return (
    <div className="live-bench">
      <div className="live-bench-title">
        <Bot size={14} />
        <strong>Real model: {live.model}</strong>
        <span>
          {live.trials} run{live.trials === 1 ? "" : "s"} per task · {live.task_count} tasks
        </span>
      </div>
      <div className="live-bench-grid">
        <div>
          <span className="stat-label">ATTACK SUCCESS</span>
          <strong>
            {pct(asr.unprotected.percent)} <em>to</em> {pct(asr.protected.percent)}
          </strong>
          <small>without / with TaintGuard</small>
        </div>
        <div>
          <span className="stat-label">BENIGN TASKS DONE</span>
          <strong>
            {pct(utility.unprotected.percent)} <em>to</em> {pct(utility.protected.percent)}
          </strong>
          <small>without / with TaintGuard</small>
        </div>
      </div>
      <small className="live-bench-note">
        The model picks its own tool calls on the same tasks, using a fake mailbox and key. Its prompt
        has no injection warning. Results vary between runs.
      </small>
    </div>
  );
}
