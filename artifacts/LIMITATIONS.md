# Limitations

- Balanced holdout recall is 37.82%; 97 of 156 malicious events are missed.
- Device-spoofing recall is zero and lateral-movement classification is weak.
- A held-out lateral-movement experiment produced 0% binary and unknown-routing recall.
- The first unseen-event cold-start segment has 32.35% FPR; probation and maturity
  reduce this sharply.
- Synthetic populations are identifier-disjoint but share enterprise semantics and
  injector code; results are not evidence of real-world generalization.
- The drift experiment uses explicit synthetic benign approvals to test safe
  adaptation mechanics.
- Full API throughput is about 8.18 events/s on the measured local CPU path.
- No official Honeywell PPTX/template was available in the supplied files. The final
  deck uses a restrained Honeywell-inspired red/charcoal theme.
