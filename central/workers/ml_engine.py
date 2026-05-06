from __future__ import annotations

import json
import logging
import math
import pickle
import warnings
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

import numpy as np

from central.config import AE_MODEL_PATH, ENCODERS_PATH, GBM_MODEL_PATH, SCALER_PATH, STATS_PATH
from central.workers.threat_score import calculate_threat_score, threat_label

log = logging.getLogger("slaid.central.ml_engine")

# Classification thresholds
FLOOR_MULTIPLIER = 0.45
LOW_PROBA = 0.60
HIGH_PROBA = 0.99
CURVE_POWER = 0.30

# Minimum GBM confidence to escalate Suspicious → Attack
HIGH_CONFIDENCE_ATTACK_THRESHOLD = 0.90


class MLEngine:
    def __init__(self) -> None:
        self.buffers: dict[str, deque] = defaultdict(lambda: deque(maxlen=30))
        self.ae_model = None
        self.gbm_model = None
        self.scaler = None
        self.encoders = None
        self.stats = self._load_stats()
        self.total_logs_processed = 0
        self.ml_window_evaluations = 0
        self.detections_triggered = 0
        self.buffer_full_count = 0
        self._load_optional_models()

    # ------------------------------------------------------------------
    # Health / diagnostics

    def get_health_report(self) -> dict[str, Any]:
        return {
            "ae_model_loaded": self.ae_model is not None,
            "gbm_model_loaded": self.gbm_model is not None,
            "scaler_loaded": self.scaler is not None,
            "encoders_loaded": self.encoders is not None,
            "stats": self.stats,
            "total_logs_processed": self.total_logs_processed,
            "ml_window_evaluations": self.ml_window_evaluations,
            "detections_triggered": self.detections_triggered,
            "buffer_full_count": self.buffer_full_count,
            "buffer_stats": {agent_id: len(buffer) for agent_id, buffer in self.buffers.items()},
        }

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def push_and_detect(self, log_doc: dict[str, Any]) -> dict[str, Any] | None:
        """
        Buffer a log vector and run detection when the window is full (20 samples).

        Returns None when the buffer is not yet full.
        Returns a detection dict with keys:
            detection_result  – "Normal" | "Suspicious" | "Attack"
            detection_confidence – float 0-1
            mse, gbm_prob, threat_score, threat_label
        """
        try:
            vector = self._preprocess_log(log_doc)
            self.total_logs_processed += 1
        except Exception:
            log.exception("ML preprocess failed for agent=%s", log_doc.get("verified_agent_id"))
            return None

        agent_id = log_doc.get("verified_agent_id", "unknown")
        buffer = self.buffers[agent_id]
        buffer.append(vector)
        log.debug(
            "ML buffer update: agent=%s buffer_size=%d vector_shape=%s",
            agent_id,
            len(buffer),
            vector.shape,
        )
        if len(buffer) >= 20:
            self.buffer_full_count += 1

        if len(buffer) < 20:
            return None

        try:
            window = np.array(list(buffer)[-20:], dtype=np.float32)
            sequence = window.reshape(1, 20, 17)
            scaled_sequence = self._scale_sequence(sequence)
            self.ml_window_evaluations += 1

            reconstructed = self._reconstruct(scaled_sequence)
            mse = float(np.mean(np.square(scaled_sequence - reconstructed)))
            timestep_mse = np.mean(np.square(scaled_sequence - reconstructed), axis=2).reshape(-1)
            features = self._extract_meta_features(scaled_sequence.reshape(20, 17), mse, timestep_mse)
            result = self._classify(mse, features)

            gbm_prob = result["gbm_prob"]
            ts = calculate_threat_score(mse, gbm_prob, [], self.stats)
            tl = threat_label(ts)
            if result["label"] != "Normal":
                self.detections_triggered += 1

            log.info(
                "ML result: agent=%s label=%s mse=%.5f gbm=%.4f score=%d confidence=%.2f buffer=%d",
                agent_id,
                result["label"],
                mse,
                gbm_prob,
                ts,
                result["confidence"],
                len(buffer),
            )

            return {
                "mse": mse,
                "gbm_prob": gbm_prob,
                "threat_score": ts,
                "threat_label": tl,
                "detection_result": result["label"],
                "detection_confidence": result["confidence"],
                "display_result": result["label"],
            }
        except Exception:
            log.exception("ML inference failed for agent=%s", agent_id)
            return None

    # ------------------------------------------------------------------
    # Model loading
    # ------------------------------------------------------------------

    def _load_stats(self) -> dict[str, float]:
        if STATS_PATH.exists():
            try:
                raw = json.loads(STATS_PATH.read_text(encoding="utf-8"))
                # Normalise key names – older exports used 'mse_floor', newer use 'floor'
                if "mse_floor" in raw and "floor" not in raw:
                    raw["floor"] = raw["mse_floor"]
                log.info("ML stats loaded from %s", STATS_PATH)
                return raw
            except Exception:
                log.exception("Failed to parse stats.json – using defaults")
        log.warning("stats.json not found at %s – using hardcoded defaults", STATS_PATH)
        return {
            "mse_mean": 0.014679,
            "mse_std": 0.048736,
            "attack_thresh": 0.063477,
            "floor": 0.028565,
        }

    def _load_optional_models(self) -> None:
        """
        Load GBM, scaler, encoders, and (optionally) the Keras AE model.
        Each load failure is logged but does not abort startup.
        """
        missing: list[str] = []

        if GBM_MODEL_PATH.exists():
            self.gbm_model = self._load_serialized(GBM_MODEL_PATH, "GBM")
        else:
            missing.append(f"gbm.pkl ({GBM_MODEL_PATH})")

        if SCALER_PATH.exists():
            self.scaler = self._load_serialized(SCALER_PATH, "Scaler")
        else:
            missing.append(f"scaler.pkl ({SCALER_PATH})")

        if ENCODERS_PATH.exists():
            self.encoders = self._load_serialized(ENCODERS_PATH, "Encoders")
        else:
            missing.append(f"encoders.pkl ({ENCODERS_PATH})")

        if AE_MODEL_PATH.exists():
            try:
                from tensorflow import keras  # type: ignore[import]
                self.ae_model = keras.models.load_model(AE_MODEL_PATH)
                log.info("Keras AE model loaded from %s", AE_MODEL_PATH)
            except ImportError:
                log.warning(
                    "tensorflow not installed – AE model disabled. "
                    "Install tensorflow to enable anomaly reconstruction."
                )
            except Exception:
                log.exception("Failed to load Keras AE model from %s", AE_MODEL_PATH)
        else:
            missing.append(f"ae.keras ({AE_MODEL_PATH})")

        if missing:
            log.warning("ML models not found (fallback mode active): %s", ", ".join(missing))
        else:
            log.info(
                "ML engine ready – GBM=%s Scaler=%s AE=%s",
                self.gbm_model is not None,
                self.scaler is not None,
                self.ae_model is not None,
            )

    @staticmethod
    def _load_serialized(path: Path, name: str) -> Any | None:
        try:
            with path.open("rb") as fh:
                model = pickle.load(fh)
            log.info("%s loaded from %s", name, path)
            return model
        except ModuleNotFoundError as exc:
            log.warning(
                "%s requires optional dependency '%s' and will remain disabled",
                name,
                exc.name,
            )
            return None
        except Exception:
            try:
                import joblib  # type: ignore[import]
                model = joblib.load(path)
                log.info("%s loaded via joblib from %s", name, path)
                return model
            except ModuleNotFoundError as exc:
                log.warning(
                    "%s requires optional dependency '%s' and will remain disabled",
                    name,
                    exc.name,
                )
                return None
            except Exception:
                log.exception("Failed to load %s from %s", name, path)
                return None

    # ------------------------------------------------------------------
    # Preprocessing
    # ------------------------------------------------------------------

    def _preprocess_log(self, log_doc: dict[str, Any]) -> np.ndarray:
        raw = log_doc.get("log_data", {})
        values = [
            self._num(raw.get("processID")),
            self._num(raw.get("threadID")),
            self._hash(raw.get("command")),
            self._hash(raw.get("userID")),
            self._hash(raw.get("hostName")),
            self._hash(raw.get("eventID")),
            self._hash(raw.get("eventName")),
            self._num(raw.get("exitCode")),
            self._hash(raw.get("auid")),
            self._hash(raw.get("ses")),
            self._bool(raw.get("success")),
            self._hash(raw.get("raw_message")),
        ]
        if len(values) < 17:
            values.extend([0.0] * (17 - len(values)))
        return np.array(values[:17], dtype=np.float32)

    def _scale_sequence(self, sequence: np.ndarray) -> np.ndarray:
        if self.scaler is None:
            return sequence
        flat = sequence.reshape(-1, 17)

        # Prefer preserving training feature names if the scaler was fit with them.
        # Fallback still works on raw ndarray and suppresses the noisy sklearn warning.
        scaler_input: Any = flat
        feature_names = getattr(self.scaler, "feature_names_in_", None)
        if feature_names is not None:
            try:
                import pandas as pd  # type: ignore[import]
                scaler_input = pd.DataFrame(flat, columns=list(feature_names))
            except Exception:
                scaler_input = flat

        with warnings.catch_warnings():
            warnings.filterwarnings(
                "ignore",
                message="X does not have valid feature names, but MinMaxScaler was fitted with feature names",
                category=UserWarning,
            )
            scaled = self.scaler.transform(scaler_input)
        return scaled.reshape(sequence.shape)

    def _reconstruct(self, sequence: np.ndarray) -> np.ndarray:
        if self.ae_model is None:
            return sequence  # identity – MSE will be 0, handled by floor check
        return self.ae_model.predict(sequence, verbose=0)

    def _extract_meta_features(
        self, raw_sequence: np.ndarray, mse: float, timestep_mse: np.ndarray
    ) -> np.ndarray:
        temporal_diff = np.diff(raw_sequence, axis=0)
        features = [
            mse,
            mse ** 2,
            float(np.mean(raw_sequence)),
            float(np.std(raw_sequence)),
            float(np.max(raw_sequence)),
            float(np.ptp(raw_sequence)),
            float(np.mean(np.abs(temporal_diff))) if temporal_diff.size else 0.0,
            float(np.std(temporal_diff)) if temporal_diff.size else 0.0,
            float(np.max(np.abs(temporal_diff))) if temporal_diff.size else 0.0,
        ]
        features.extend(float(v) for v in timestep_mse[:20])
        return np.array(features[:29], dtype=np.float32).reshape(1, 29)

    # ------------------------------------------------------------------
    # Classification
    # ------------------------------------------------------------------

    def _classify(self, mse: float, features: np.ndarray) -> dict[str, Any]:
        floor = float(self.stats.get("floor") or self.stats.get("mse_floor") or FLOOR_MULTIPLIER * self.stats.get("attack_thresh", 0.063477))
        attack_thresh = float(self.stats.get("attack_thresh", 0.063477))

        if mse < floor:
            return {
                "label": "Normal",
                "confidence": max(0.5, 1.0 - (mse / max(floor, 1e-6))),
                "gbm_prob": 0.0,
            }
        if mse >= attack_thresh:
            return {"label": "Attack", "confidence": 1.0, "gbm_prob": 1.0}

        # Intermediate zone – consult GBM
        zone_pos = min(max((mse - floor) / max(attack_thresh - floor, 1e-9), 0.0), 1.0)
        curved_pos = math.pow(zone_pos, CURVE_POWER)
        dynamic_thresh = HIGH_PROBA * (1 - curved_pos) + LOW_PROBA * curved_pos
        gbm_prob = self._predict_attack_proba(features)

        if gbm_prob >= dynamic_thresh or gbm_prob >= HIGH_CONFIDENCE_ATTACK_THRESHOLD:
            return {"label": "Attack", "confidence": gbm_prob, "gbm_prob": gbm_prob}
        return {"label": "Suspicious", "confidence": 1.0 - gbm_prob, "gbm_prob": gbm_prob}

    def _predict_attack_proba(self, features: np.ndarray) -> float:
        if self.gbm_model is None:
            # Fallback: scale MSE to [0,1] relative to attack threshold
            mse = float(features[0][0])
            thresh = float(self.stats.get("attack_thresh", 0.063477))
            return min(max(mse / max(thresh, 1e-6), 0.0), 1.0)
        try:
            probabilities = self.gbm_model.predict_proba(features)
            return float(probabilities[0][1])
        except Exception:
            log.exception("GBM predict_proba failed")
            return 0.0

    # ------------------------------------------------------------------
    # Scalar helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _num(value: Any) -> float:
        try:
            return float(value)
        except (TypeError, ValueError):
            return 0.0

    @staticmethod
    def _bool(value: Any) -> float:
        return 1.0 if str(value).lower() in {"1", "true", "yes", "success"} else 0.0

    @staticmethod
    def _hash(value: Any) -> float:
        if value is None:
            return 0.0
        return float(abs(hash(str(value))) % 10_000) / 10_000.0
