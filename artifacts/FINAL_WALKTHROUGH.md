# Final Walkthrough

1. Run `scripts/generate_data.py --fast` for CHR.
2. Run `python -m cyversec.preprocessing.pipeline` to learn causal baselines.
3. Generate VLD and HLD with `generate_validation_data.py` and
   `generate_holdout_data.py`.
4. Run `validate_datasets.py`; all exact independence and temporal checks must pass.
5. Run `train_models.py`; artifacts and GRU history are written to `models_store/`.
6. Run `evaluate_models.py`; VLD freezes weights/thresholds and HLD produces final
   metrics and raw predictions.
7. Run cold-start, drift, and latency scripts.
8. Run the full pytest command in `artifacts/TEST_REPORT.md`.
9. Start the API and dashboard with the README commands.
10. Run report export, packaging, and `verify_submission.py`.

The demo story is: inspect the 1% ranked queue, open an alert to see engine evidence
and SHAP influences, follow entity/resource relationships, submit feedback, and
review drift/quarantine state.
