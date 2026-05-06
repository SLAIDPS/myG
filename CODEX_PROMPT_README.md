# CODEX PROMPT: ML Detection Fix + Dashboard Enhancements

## What This Prompt Does

A comprehensive prompt to fix **two critical issues**:

### 1. **ML Detection Stuck at 0%** 
Diagnoses why the system detects zero attacks despite having rule-based detection working fine.

**Checks performed:**
- Are ML models actually loading? (GBM, Keras AE, scaler, encoders)
- Is the buffer accumulation working? (logs reaching 20-sample threshold per agent?)
- Are thresholds too tight? (all vectors classified as "Normal"?)
- Does the queue routing work? (logs flowing to ml_engine?)
- What's the actual detection output? (detailed logging)

**Outputs:**
- `/debug/ml-health` endpoint showing model status + buffer stats
- Comprehensive logging at every ML pipeline step
- End-to-end pipeline test with demo logs
- Diagnosis report with root cause + recommendations

### 2. **Dashboard Missing Key Metrics & Charts**
Currently shows only: Suspicious | Attack | Open Alerts (3 cards)

**Adds to dashboard:**
```
┌─────────────────────────────────────────────────┐
│  Attack  │  Suspicious  │  Normal  │  Alerts  │ Agents  │  (5 metric cards)
├─────────────────────────────────────────────────┤
│           24-Hour Traffic Timeline Chart         │  (Bar: attacks/suspicious/normal)
├─────────────────────────────────────────────────┤
│ Agent Status Table: Agent ID | Last Seen | Logs │  (Activity + health)
└─────────────────────────────────────────────────┘
```

**New widgets:**
- **Normal Logs Card** — count of "Normal" classification
- **Agents Card** — number of active/connected agents
- **Traffic Chart** — 24-hour breakdown by hour + threat level
- **Agent Health Table** — per-agent activity, log count, attack ratio

**New API:**
- `/api/stats/security-dashboard` — returns all metrics + timeline data

---

## How to Use

### Option 1: Run Directly
```bash
cd /home/amare/assist-main
bash CODEX_ML_DASHBOARD_PROMPT.sh | codex-cli
```

### Option 2: Copy & Use with Your Codex Tool
```bash
# Extract just the prompt text:
tail -n +10 CODEX_ML_DASHBOARD_PROMPT.sh | head -n -1

# Paste into Codex CLI manually
```

### Option 3: View the Prompt
```bash
cat /home/amare/assist-main/CODEX_ML_DASHBOARD_PROMPT.sh
```

---

## What Codex Will Produce

**13 focused commits:**
1. ✅ ML logging instrumentation
2. ✅ Buffer flow verification  
3. ✅ Health check endpoint
4. ✅ Threshold diagnostics
5. ✅ End-to-end ML test
6. ✅ Dashboard stats API
7. ✅ Metric cards (Normal + Agents)
8. ✅ Traffic chart component
9. ✅ Agent health widget
10. ✅ Dashboard integration
11. ✅ ML diagnosis report
12. ✅ Full validation tests
13. ✅ Final summary

**Output artifacts:**
- Branch: `fix/ml-detection-dashboard-20260506`
- New endpoint: `/debug/ml-health` (diagnostics)
- New endpoint: `/api/stats/security-dashboard` (metrics)
- Updated React components with charts
- Detailed diagnosis report explaining 0% rate

---

## Why 0% Detection Rate?

The prompt investigates all possible causes:

| Cause | How to Check | Fix |
|-------|--------------|-----|
| Models don't load | `/debug/ml-health` shows `false` | Check paths, verify .pkl/.keras files exist |
| Buffer doesn't fill | Monitor buffer_size in logs | Ensure logs route to ml_queue |
| Thresholds too strict | Run test vectors through classifier | Retrain model or adjust thresholds |
| Wrong stats.json | Check `stats.json` values | Use calibrated thresholds |
| Queue deadlock | Check ml_worker logs | Verify queue routing in runtime.py |

The prompt adds detailed logging at **every step** so you can see exactly where the pipeline breaks.

---

## Expected Outcomes

✅ **Before:** Dashboard shows 3 cards, ML detection 0%, no charts  
✅ **After:** Dashboard shows 5 cards + charts, ML detection working or diagnosed with clear fix path

---

## Key Features of This Prompt

✅ **Phased approach** — diagnose first, fix second  
✅ **End-to-end testing** — validate pipeline with real demo logs  
✅ **Health checks** — new `/debug/ml-health` endpoint reveals all issues  
✅ **Dashboard-ready** — charts use standard libraries (Chart.js/Recharts)  
✅ **Well-documented** — diagnosis report explains what was wrong + how to fix  
✅ **Safe commits** — each logical change in separate commit  

---

## Next Steps After Codex Runs

1. **Review ML diagnosis report** — understand why detection was at 0%
2. **Check `/debug/ml-health`** — verify models loaded
3. **Test `/api/stats/security-dashboard`** — confirm data accuracy
4. **Load security dashboard** — see new charts and metrics
5. **Monitor logs** — watch detection rate improve if threshold adjusted
6. **Retrain model** (if needed) — if thresholds still off, consider retraining

---

## File Location

```
/home/amare/assist-main/CODEX_ML_DASHBOARD_PROMPT.sh
```

**Ready to use!** 🚀
