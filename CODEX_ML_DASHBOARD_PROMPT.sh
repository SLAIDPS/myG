#!/usr/bin/env bash
# COMPREHENSIVE DETECTION & DASHBOARD FIX PROMPT
# This prompt fixes:
# 1. AI ML detection rate stuck at 0%
# 2. Missing dashboard metrics (total logs, agents, normal, charts)
# 3. Normal vs Attack log classification issues

cat << 'CODEX_PROMPT'
You are a senior full-stack security engineer. Your task: diagnose and fix why the SLAID system's ML-based attack detection has 0% accuracy and add comprehensive dashboard metrics + charts to the security dashboard.

CRITICAL FINDINGS TO INVESTIGATE & FIX:

**Phase 1: Diagnose ML Detection Failure (0% Rate)**

1. **Instrument ML Engine for Observability:**
   - In central/workers/ml_engine.py, add detailed logging at these checkpoints:
     a) push_and_detect() entry: log agent_id, buffer_size, vector_shape
     b) Model availability: log which models loaded (ae_model, gbm_model, scaler, encoders)
     c) Classification result: log mse value, gbm_prob, detection_result, confidence
     d) Error paths: log all exceptions with full context
   - Add metrics counters: total_logs_processed, detections_triggered, buffer_full_count
   - Commit: "fix: ml: add comprehensive logging and metrics instrumentation"

2. **Check Buffer Accumulation Logic:**
   - Current code: buffers per agent_id, max 30 samples, triggers at 20
   - Verify: Can actual logs reach 20 samples? Check central/runtime.py _run_ml_worker()
   - If issue: logs might be dropping before ML engine or not routed to ML queue
   - Commit: "fix: ml: verify buffer accumulation flow end-to-end"

3. **Inspect Model Loading & Classification:**
   - In _load_optional_models(): if ANY model fails to load, full detection is degraded
   - Run diagnostic: simulate load_and_classify with known good/bad vectors
   - Add a /debug/ml-health endpoint in central/main.py that returns:
     {
       "ae_model_loaded": bool,
       "gbm_model_loaded": bool,
       "scaler_loaded": bool,
       "encoders_loaded": bool,
       "stats": {...},
       "recent_detections_count": int,
       "buffer_stats": { "agent_id": buffer_size, ... }
     }
   - Commit: "fix: ml: add ML health check endpoint and diagnostics"

4. **Verify Classification Thresholds vs Actual Data:**
   - Thresholds: FLOOR_MULTIPLIER=0.45, HIGH_PROBA=0.99, HIGH_CONFIDENCE_ATTACK_THRESHOLD=0.90
   - Check if stats.json attack_thresh=0.063477 is realistic for your demo logs
   - Add a test: run 100 random vectors through _classify(), show distribution
   - If all results "Normal": thresholds are too tight; need retraining or adjustment
   - Commit: "fix: ml: add threshold tuning diagnostics and testing harness"

5. **Test ML Pipeline End-to-End:**
   - Create test/ml_pipeline_test.py that:
     a) Loads demo-logs/auth.log, syslog, web.log
     b) Parses logs to raw vectors
     c) Feeds into MLEngine.push_and_detect()
     d) Prints: which events triggered detection, what confidence, what mse/gbm values
   - Run and commit results
   - Commit: "test: ml: add end-to-end pipeline test with demo logs"

**Phase 2: Fix Dashboard Metrics & Charts**

6. **Add Missing Dashboard Stats API Endpoint:**
   - In central/main.py, create /api/stats/security-dashboard that returns:
     {
       "total_logs_count": int,           // all logs received
       "attack_count": int,                // threat_label="Attack" or threat_score>=80
       "suspicious_count": int,            // threat_label="Suspicious" or 30<=score<80
       "normal_count": int,                // threat_label="Normal" or score<30
       "open_alerts_count": int,           // alerts with status="open"
       "agent_count": int,                 // unique verified_agent_id
       "agents": [                         // list of agents with stats
         {
           "agent_id": str,
           "last_seen": timestamp,
           "logs_count": int,
           "attack_count": int,
           "suspicious_count": int,
           "normal_count": int
         }
       ],
       "traffic_by_type": {                // breakdown by log_type
         "auth": { count: int, attacks: int },
         "web": { count: int, attacks: int },
         "syslog": { count: int, attacks: int },
         "windows_event": { count: int, attacks: int },
         "journal": { count: int, attacks: int }
       },
       "traffic_timeline": [               // hourly data last 24h
         {
           "hour": "2026-05-06T14:00Z",
           "total": int,
           "attacks": int,
           "suspicious": int,
           "normal": int
         }
       ]
     }
   - Query MongoDB for these stats, cache for 30s
   - Commit: "api: security: add comprehensive dashboard stats endpoint"

7. **Update Dashboard Component with New Metrics:**
   - In dashboard/security/src/pages/Dashboard.tsx:
     a) Add 2 new metric cards: "Normal Logs" and "Agents"
     b) Change grid to 5 columns: Attack | Suspicious | Normal | Open Alerts | Agents
     c) Fetch from /api/stats/security-dashboard
     d) Update state with all metrics
   - Commit: "ui: security: add missing dashboard metric cards (normal, agents)"

8. **Add Traffic Chart Component:**
   - Create dashboard/security/src/components/TrafficChart.tsx using Chart.js or recharts
   - Display:
     a) Bar chart: last 24h hourly traffic with stacked colors (attack/suspicious/normal)
     b) Line chart: threat score trend over time
   - Accept props: timeline_data, log_type_breakdown
   - Commit: "ui: security: add traffic and threat timeline charts"

9. **Add Agent Health Widget:**
   - Create dashboard/security/src/components/AgentStatus.tsx
   - Display table or cards:
     - Agent ID
     - Last Seen timestamp
     - Log count
     - Attack ratio (attacks / total)
     - Status indicator (online/stale)
   - Commit: "ui: security: add agent health and activity widget"

10. **Integrate New Components into Dashboard:**
    - Import TrafficChart, AgentStatus into Dashboard.tsx
    - Restructure layout: top row stats, middle traffic chart, bottom agents table
    - Pass data from stats endpoint
    - Commit: "ui: security: integrate charts and metrics into main dashboard"

**Phase 3: Root Cause Analysis Report**

11. **Create Diagnostic Report:**
    - Generate analysis/ml_detection_diagnosis.md containing:
      a) ML Models Status (which loaded, which failed)
      b) Buffer Flow Analysis (are logs reaching the buffer?)
      c) Recent Detection Examples (last 10 detections with scores)
      d) Threshold Analysis (are thresholds miscalibrated?)
      e) Performance Metrics (detection latency, throughput)
      f) Recommendations (what to tune/fix)
    - Commit: "docs: ml: add detection system diagnosis report"

**Phase 4: Commit & Verify**

12. **Run Full Test Suite:**
    - pytest -q central/tests/ (must pass)
    - cd dashboard/security && npm run build (must succeed)
    - Test /api/stats/security-dashboard response is valid JSON
    - Manual smoke test: load dashboard, verify all cards show correct numbers
    - Commit: "test: validation: verify ml and dashboard fixes"

13. **Branch & Finalize:**
    - Create branch: git checkout -b fix/ml-detection-dashboard-20260506
    - All commits on this branch
    - Final commit: merge summary
    - Output to console:
      ```
      ML DETECTION & DASHBOARD FIX SUMMARY
      =====================================
      Branch: fix/ml-detection-dashboard-20260506
      
      Commits:
      - [hash] fix: ml: add comprehensive logging and metrics instrumentation
      - [hash] fix: ml: verify buffer accumulation flow end-to-end
      - [hash] fix: ml: add ML health check endpoint and diagnostics
      - [hash] fix: ml: add threshold tuning diagnostics and testing harness
      - [hash] test: ml: add end-to-end pipeline test with demo logs
      - [hash] api: security: add comprehensive dashboard stats endpoint
      - [hash] ui: security: add missing dashboard metric cards
      - [hash] ui: security: add traffic and threat timeline charts
      - [hash] ui: security: add agent health and activity widget
      - [hash] ui: security: integrate charts and metrics into main dashboard
      - [hash] docs: ml: add detection system diagnosis report
      - [hash] test: validation: verify ml and dashboard fixes
      
      ML Detection Status:
      - Models loaded: [report]
      - Buffer flow: [verified/broken]
      - Recent detection rate: [X%]
      - Recommendations: [list]
      
      Dashboard Additions:
      - Metric cards: Normal, Agents
      - Traffic chart: 24h timeline
      - Agent health widget: 5+ agents
      
      Next Steps:
      1. Review ML diagnosis report
      2. Adjust thresholds or retrain models if needed
      3. Monitor detection rate on production logs
      4. Fine-tune chart refresh intervals
      ```

CONSTRAINTS:
- Do NOT modify model training; only tune thresholds or add diagnostics
- Do NOT force-push or rewrite history
- Commit frequently (one logical change per commit)
- If ML models cannot load, clearly document why and suggest fixes
- Ensure all API responses include timestamps for caching
- Make dashboard responsive (mobile-friendly)
- Add error boundaries in React components
- Test with 0 agents, 0 logs (edge cases)

SUCCESS CRITERIA:
- /api/stats/security-dashboard endpoint exists and returns valid data
- Dashboard shows 5+ metric cards with accurate counts
- Traffic chart displays 24h timeline with attack breakdown
- Agent widget lists all connected agents with last-seen times
- ML health endpoint reveals why detection rate is low (or confirms it's working)
- All tests pass
- No console errors in browser or backend logs
- Commits follow "type: scope: message" format

HELPFUL COMMANDS:
# Test ML engine directly:
python3 << 'EOF'
from central.workers.ml_engine import MLEngine
engine = MLEngine()
print(f"AE Model: {engine.ae_model}")
print(f"GBM Model: {engine.gbm_model}")
print(f"Scaler: {engine.scaler}")
print(f"Stats: {engine.stats}")
EOF

# Fetch dashboard stats:
curl -s http://localhost:8000/api/stats/security-dashboard | python -m json.tool

# Monitor recent alerts:
mongo slaid --eval "db.alerts.find().sort({created_at:-1}).limit(10)"

# Check MongoDB logs stats:
mongo slaid --eval "db.logs.aggregate([{$group:{_id:'$log_type',count:{$sum:1}}}])"
CODEX_PROMPT
