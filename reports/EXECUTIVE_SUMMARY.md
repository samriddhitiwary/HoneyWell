# CyVerSec Executive Summary

CyVerSec learns trusted behavioral baselines for users, service accounts, and edge
devices; detects deviations with six complementary signals; explains alerts; and
adapts through a poison-resistant quarantine path.

## Verified outcome

- Independent holdout: 8,934 events, 156 malicious events, 75 malicious campaigns.
- Balanced mode: 53.64% precision, 37.82% recall, F1 44.36%, PR-AUC 0.4438,
  ROC-AUC 0.8960, FPR 0.581%.
- Top 1%: 90 alerts, 52 true positives, 57.78% precision, 33.33% event recall,
  37.33% true campaign recall.
- Correlation: 110 event alerts become 66 analyst alerts, reducing duplicates 40%.
- End-to-end API: 117.3 ms median and 144.2 ms p95 across 100 requests.
- Quality: 37 tests passed with no failures.

## Why it matters

CyVerSec separates generator intent from learned baselines, preserves temporal
causality, tunes only on a disjoint validation population, and leaves the final
holdout untouched. Every alert response can include rules, baseline comparisons,
sequence context, calibrated category confidence, local SHAP influences, and a
recommended action.

## Honest decision

The prototype is ready with documented limitations. Device spoofing, lateral
movement, and unknown-anomaly routing require more work; cold-start first-event FPR
is high; and throughput requires optimization for production-scale streams.
