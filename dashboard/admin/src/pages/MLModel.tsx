import { useEffect, useState } from "react";
import { getMLModel } from "../api/client";

export default function MLModel() {
  const [model, setModel] = useState<any | null>(null);

  useEffect(() => {
    getMLModel().then(setModel).catch(() => undefined);
  }, []);

  return (
    <div className="panel p-6">
      <div className="text-lg font-bold text-text">Hybrid Model</div>
      <div className="mt-4 space-y-2 text-sm text-text">
        <div>Architecture: {model?.architecture || "Loading..."}</div>
        <div>Attack threshold: {model?.stats?.attack_thresh ?? "-"}</div>
        <div>Floor: {model?.stats?.floor ?? "-"}</div>
        <div>GBM loaded: {String(model?.model_loaded?.gbm ?? false)}</div>
      </div>
    </div>
  );
}
