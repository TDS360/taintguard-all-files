"use client";

import { Trash2, UserPlus } from "lucide-react";
import { useCallback, useEffect, useState } from "react";

const API_BASE = (process.env.NEXT_PUBLIC_API_URL ?? "").replace(/\/$/, "");
const field = {
  flex: 1,
  minWidth: 0,
  background: "var(--background)",
  color: "var(--text)",
  border: "1px solid var(--border)",
  borderRadius: 6,
  padding: "6px 9px",
};

/** Add and delete the people who are emailed when an attack is found. */
export default function RecipientsManager() {
  const [contacts, setContacts] = useState<string[]>([]);
  const [email, setEmail] = useState("");
  const [key, setKey] = useState("");
  const [needsKey, setNeedsKey] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  /** Every endpoint returns the updated list. */
  const call = useCallback(
    async (init?: RequestInit, query = "") => {
      setBusy(true);
      try {
        const response = await fetch(`${API_BASE}/api/sentinel/contacts${query}`, {
          ...init,
          headers: { "Content-Type": "application/json", "X-Admin-Key": key },
          cache: "no-store",
        });
        if (response.status === 401) setNeedsKey(true);
        const body = await response.json();
        if (!response.ok) {
          throw new Error(typeof body.detail === "string" ? body.detail : "Request failed");
        }
        setContacts(body as string[]);
        setError("");
        return true;
      } catch (e) {
        setError(e instanceof Error ? e.message : "Request failed");
        return false;
      } finally {
        setBusy(false);
      }
    },
    [key],
  );

  useEffect(() => {
    if (!needsKey) void call();
  }, [call, needsKey]);

  const add = async () => {
    if (!email.trim()) return;
    if (await call({ method: "POST", body: JSON.stringify({ email }) })) setEmail("");
  };

  return (
    <details className="sn-panel" style={{ display: "block", marginTop: 12 }}>
      <summary style={{ cursor: "pointer" }}>Report recipients ({contacts.length})</summary>
      <div style={{ display: "flex", flexDirection: "column", gap: 8, marginTop: 10 }}>
        <p className="sn-hint">These people are emailed a report when a malicious email is found.</p>
        {needsKey && (
          <div className="sn-actions">
            <input
              type="password"
              style={field}
              value={key}
              onChange={(e) => setKey(e.target.value)}
              placeholder="Admin key"
              aria-label="Admin key"
            />
            <button type="button" disabled={busy} onClick={() => void call()}>Unlock</button>
          </div>
        )}
        <ul className="sn-list">
          {contacts.map((c) => (
            <li key={c} className="sn-item sn-actions" style={{ alignItems: "center", padding: 6 }}>
              <span className="sn-subject">{c}</span>
              <button
                type="button"
                disabled={busy}
                onClick={() => void call({ method: "DELETE" }, `?email=${encodeURIComponent(c)}`)}
                aria-label={`Delete ${c}`}
              >
                <Trash2 size={12} /> Delete
              </button>
            </li>
          ))}
        </ul>
        <div className="sn-actions">
          <input
            type="email"
            style={field}
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && void add()}
            placeholder="name@company.com"
            aria-label="Recipient email"
          />
          <button type="button" disabled={busy} onClick={() => void add()}>
            <UserPlus size={12} /> Add
          </button>
        </div>
        {error && <div className="sn-banner sn-offline" role="alert">{error}</div>}
      </div>
    </details>
  );
}