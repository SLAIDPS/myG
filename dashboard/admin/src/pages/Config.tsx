import { useEffect, useState } from "react";
import { getConfig, updateThresholds } from "../api/client";

export default function Config() {
  const [form, setForm] = useState({ floor: "0.028565", low_proba: "0.60", high_proba: "0.99", curve_power: "0.30" });

  useEffect(() => {
    getConfig().then((data) => {
      const thresholds = data.ml_thresholds || {};
      setForm({
        floor: String(thresholds.floor ?? 0.028565),
        low_proba: String(thresholds.low_proba ?? 0.60),
        high_proba: String(thresholds.high_proba ?? 0.99),
        curve_power: String(thresholds.curve_power ?? 0.30),
      });
    }).catch(() => undefined);
  }, []);

  return (
    <div className="panel p-6">
      <div className="text-lg font-bold text-text">Agent Config and ML Thresholds</div>
      <div className="mt-4 grid gap-4 md:grid-cols-2">
        <input className="rounded-sm border border-secondary bg-base px-4 py-3 text-text" value={form.floor} onChange={(event) => setForm({ ...form, floor: event.target.value })} />
        <input className="rounded-sm border border-secondary bg-base px-4 py-3 text-text" value={form.low_proba} onChange={(event) => setForm({ ...form, low_proba: event.target.value })} />
        <input className="rounded-sm border border-secondary bg-base px-4 py-3 text-text" value={form.high_proba} onChange={(event) => setForm({ ...form, high_proba: event.target.value })} />
        <input className="rounded-sm border border-secondary bg-base px-4 py-3 text-text" value={form.curve_power} onChange={(event) => setForm({ ...form, curve_power: event.target.value })} />
      </div>
      <button className="mt-4 rounded-sm bg-accent px-5 py-3 font-medium text-base" onClick={() => updateThresholds({ floor: Number(form.floor), low_proba: Number(form.low_proba), high_proba: Number(form.high_proba), curve_power: Number(form.curve_power) })}>
        Save Thresholds
      </button>
    </div>
  );
}
