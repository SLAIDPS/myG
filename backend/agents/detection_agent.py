from __future__ import annotations

# ─────────────────────────────────────────────
#  SLAID — ML Detection Agent (Isolation Forest)
# ─────────────────────────────────────────────
"""
Uses scikit-learn's IsolationForest for unsupervised anomaly detection.

Feature vector per event:
  [dest_port, pkt_size, pkt_rate, is_tcp, is_udp, is_icmp,
   port_is_privileged, port_is_known_bad]

The model is trained on a synthetic "normal" baseline the very first
time it is called, and then incrementally updated with new observations.
For a production deployment, replace with a pre-trained model loaded from disk.
"""

import logging
import numpy as np

try:
    from sklearn.ensemble import IsolationForest
except Exception:  # pragma: no cover - exercised by import-time environments
    IsolationForest = None  # type: ignore[assignment]

from config import ISOLATION_CONTAMINATION, THREAT_THRESHOLD
from utils.time import utc_now

log = logging.getLogger("slaid.agent.ml")


class DetectionAgent:
    """
    Wraps an IsolationForest model and provides a simple `score(event)` API.

    The model is lazily bootstrapped with synthetic normal-traffic data on the
    first call, so it works out of the box with zero configuration.
    """

    _BOOTSTRAP_SIZE = 300   # synthetic samples to pre-train on
    _RETRAIN_EVERY  = 100   # retrain after accumulating this many real samples

    def __init__(self):
        self._model:      IsolationForest | None = None
        self._buffer:     list[list[float]] = []   # real observations buffer
        self._total_seen: int = 0
        self._bootstrapped = False
        self._degraded_mode = IsolationForest is None
        self.name     = "ml_detection_agent"
        self.role     = "anomaly_detector"
        self.started  = utc_now()
        if self._degraded_mode:
            log.warning("scikit-learn not installed; backend ML agent running in degraded heuristic mode")

    # ── Public API ────────────────────────────

    def score(self, event: dict) -> float:
        """
        Returns a threat score in [0, 1].
        0 = very normal,  1 = highly anomalous.
        """
        features = self._extract_features(event)

        if self._model is None:
            if self._degraded_mode:
                return self._heuristic_score(features)
            self._bootstrap()

        # Buffer real samples and periodically retrain
        self._buffer.append(features)
        self._total_seen += 1
        if len(self._buffer) >= self._RETRAIN_EVERY:
            self._retrain()

        raw = self._model.score_samples([features])[0]  # typically -0.7 … 0.1
        return self._normalise(raw)

    @staticmethod
    def _heuristic_score(features: list[float]) -> float:
        """Fallback scoring when scikit-learn is unavailable."""
        port, _size, rate, _is_tcp, _is_udp, _is_icmp, privileged, known_bad = features
        if known_bad:
            return 0.95
        if rate >= 80:
            return 0.8
        if privileged and port not in {53.0, 80.0, 443.0, 8080.0, 8443.0}:
            return 0.45
        return 0.0

    # ── Feature extraction ────────────────────

    @staticmethod
    def _extract_features(event: dict) -> list[float]:
        port     = float(event.get("dest_port", 0) or 0)
        size     = float(event.get("pkt_size",  0) or 0)
        rate     = float(event.get("pkt_rate",  0) or 0)
        proto    = (event.get("protocol", "") or "").upper()

        is_tcp  = 1.0 if proto == "TCP"  else 0.0
        is_udp  = 1.0 if proto == "UDP"  else 0.0
        is_icmp = 1.0 if proto == "ICMP" else 0.0

        port_privileged = 1.0 if 0 < port < 1024 else 0.0
        from config import MALICIOUS_PORTS
        port_known_bad  = 1.0 if int(port) in MALICIOUS_PORTS else 0.0

        return [port, size, rate, is_tcp, is_udp, is_icmp,
                port_privileged, port_known_bad]

    # ── Score normalisation ───────────────────

    @staticmethod
    def _normalise(raw_score: float) -> float:
        """
        IsolationForest returns negative scores for anomalies.
        Map the typical range [-0.7, 0.1] → [0, 1] (clipped).
        """
        # Flip: more negative → higher threat
        mapped = (raw_score * -1 + 0.1) / 0.8
        return float(np.clip(mapped, 0.0, 1.0))

    # ── Model lifecycle ───────────────────────

    def _bootstrap(self):
        """Train on synthetic 'normal' data so the model is immediately usable."""
        if IsolationForest is None:  # pragma: no cover - guarded by score()
            self._degraded_mode = True
            return
        rng = np.random.default_rng(42)
        n   = self._BOOTSTRAP_SIZE

        # Normal traffic: low port numbers (web, dns), small-medium packets, low rate
        normal = np.column_stack([
            rng.choice([80, 443, 53, 8080, 8443, 3000], size=n),          # port
            rng.integers(40, 1500, size=n).astype(float),                  # pkt_size
            rng.uniform(0, 30, size=n),                                    # pkt_rate
            rng.choice([1, 0], size=n, p=[0.7, 0.3]).astype(float),       # is_tcp
            rng.choice([1, 0], size=n, p=[0.2, 0.8]).astype(float),       # is_udp
            rng.choice([1, 0], size=n, p=[0.1, 0.9]).astype(float),       # is_icmp
            np.ones(n),                                                     # port_privileged
            np.zeros(n),                                                    # port_known_bad
        ])

        self._model = IsolationForest(
            n_estimators=100,
            contamination=ISOLATION_CONTAMINATION,
            random_state=42,
            n_jobs=-1,
        )
        self._model.fit(normal)
        self._bootstrapped = True
        log.info("🧠 ML agent bootstrapped on %d synthetic samples", n)

    def _retrain(self):
        """Incorporate buffered real observations into the model."""
        all_data = np.array(self._buffer)
        self._model.fit(all_data)
        self._buffer = []
        log.info("🔄 ML agent retrained on %d samples (total seen: %d)",
                 len(all_data), self._total_seen)
