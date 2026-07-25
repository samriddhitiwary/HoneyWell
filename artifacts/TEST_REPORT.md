# Test Report

Command:

```text
python -B -m pytest tests -p no:cacheprovider -q \
  --junitxml=reports/tables/test_results.xml
```

Result: **37 passed, 0 failed, 0 errors, 0 skipped in 7.03 seconds**.

Evidence:

- `artifacts/test_run.txt`
- `reports/tables/test_results.xml`
- `reports/tables/test_summary.csv`

Two warnings remain: a deprecated datetime helper in a test fixture and low support
in a tiny classifier unit fixture. Neither affects the production artifacts.
