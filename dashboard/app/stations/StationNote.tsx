"use client";
import { useState } from "react";

// Форма збереження примітки оператора з отриманням HMAC CSRF-токена перед надсиланням
export default function StationNote({ stationId }: { stationId: string }) {
  const [note, setNote] = useState("");
  const [status, setStatus] = useState("");

  async function save() {
    setStatus("Збереження…");
    const csrfRes = await fetch("/api/csrf", { cache: "no-store" });
    if (!csrfRes.ok) {
      setStatus("Не вдалося отримати CSRF-токен.");
      return;
    }
    const { csrfToken } = await csrfRes.json();
    const r = await fetch(`/api/stations/${encodeURIComponent(stationId)}/note`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-csrf-token": csrfToken,
      },
      body: JSON.stringify({ note }),
    });
    setStatus(r.ok ? "Збережено. Оновіть сторінку." : "Помилка збереження.");
  }

  return (
    <div style={{ marginTop: 10, display: "grid", gap: 6, maxWidth: 480 }}>
      <input value={note} onChange={e => setNote(e.target.value)}
        placeholder="Нова примітка (підтримується форматування)"
        style={{ padding: 8 }} />
      <div>
        <button onClick={save} style={{ padding: "6px 12px", cursor: "pointer" }}>Зберегти примітку</button>
        {status && <span style={{ marginLeft: 10, color: "#5a6b63" }}>{status}</span>}
      </div>
    </div>
  );
}
