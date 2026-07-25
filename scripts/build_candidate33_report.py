"""Build the frozen candidate-33 technical verification report."""

from __future__ import annotations

import json
from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_ALIGN_VERTICAL, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor


ROOT = Path(__file__).resolve().parents[1]
FROZEN = ROOT / "artifacts/frozen_candidate_33"
OUTPUT = FROZEN / "CyVerSec_Candidate_33_Technical_Report.docx"

BLUE = "2E74B5"
DARK_BLUE = "1F4D78"
INK = "0B2545"
MUTED = "5B6573"
LIGHT = "F2F4F7"
PALE_BLUE = "E8EEF5"
GREEN = "1F6B4F"
AMBER = "7A5A00"
RED = "9B1C1C"
WHITE = "FFFFFF"


def set_cell_shading(cell, fill: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shading = tc_pr.find(qn("w:shd"))
    if shading is None:
        shading = OxmlElement("w:shd")
        tc_pr.append(shading)
    shading.set(qn("w:fill"), fill)


def set_cell_margins(cell, top=80, start=120, bottom=80, end=120) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    margins = tc_pr.first_child_found_in("w:tcMar")
    if margins is None:
        margins = OxmlElement("w:tcMar")
        tc_pr.append(margins)
    for side, value in (("top", top), ("start", start), ("bottom", bottom), ("end", end)):
        node = margins.find(qn(f"w:{side}"))
        if node is None:
            node = OxmlElement(f"w:{side}")
            margins.append(node)
        node.set(qn("w:w"), str(value))
        node.set(qn("w:type"), "dxa")


def set_repeat_header(row) -> None:
    tr_pr = row._tr.get_or_add_trPr()
    header = OxmlElement("w:tblHeader")
    header.set(qn("w:val"), "true")
    tr_pr.append(header)


def set_table_geometry(table, widths: list[int]) -> None:
    total = sum(widths)
    table.autofit = False
    table.alignment = WD_TABLE_ALIGNMENT.LEFT
    tbl_pr = table._tbl.tblPr
    tbl_w = tbl_pr.find(qn("w:tblW"))
    if tbl_w is None:
        tbl_w = OxmlElement("w:tblW")
        tbl_pr.append(tbl_w)
    tbl_w.set(qn("w:w"), str(total))
    tbl_w.set(qn("w:type"), "dxa")
    tbl_ind = tbl_pr.find(qn("w:tblInd"))
    if tbl_ind is None:
        tbl_ind = OxmlElement("w:tblInd")
        tbl_pr.append(tbl_ind)
    tbl_ind.set(qn("w:w"), "120")
    tbl_ind.set(qn("w:type"), "dxa")
    grid = table._tbl.tblGrid
    for child in list(grid):
        grid.remove(child)
    for width in widths:
        col = OxmlElement("w:gridCol")
        col.set(qn("w:w"), str(width))
        grid.append(col)
    for row in table.rows:
        for index, cell in enumerate(row.cells):
            tc_pr = cell._tc.get_or_add_tcPr()
            tc_w = tc_pr.find(qn("w:tcW"))
            if tc_w is None:
                tc_w = OxmlElement("w:tcW")
                tc_pr.append(tc_w)
            tc_w.set(qn("w:w"), str(widths[index]))
            tc_w.set(qn("w:type"), "dxa")
            cell.width = Inches(widths[index] / 1440)
            cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
            set_cell_margins(cell)


def set_run(run, size=11, bold=False, italic=False, color="000000") -> None:
    run.font.name = "Calibri"
    run._element.get_or_add_rPr().rFonts.set(qn("w:ascii"), "Calibri")
    run._element.get_or_add_rPr().rFonts.set(qn("w:hAnsi"), "Calibri")
    run.font.size = Pt(size)
    run.bold = bold
    run.italic = italic
    run.font.color.rgb = RGBColor.from_string(color)


def add_page_number(paragraph) -> None:
    paragraph.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    run = paragraph.add_run("Page ")
    set_run(run, size=9, color=MUTED)
    field = OxmlElement("w:fldSimple")
    field.set(qn("w:instr"), "PAGE")
    paragraph._p.append(field)


def add_heading(doc, text: str, level: int = 1):
    paragraph = doc.add_paragraph(style=f"Heading {level}")
    paragraph.add_run(text)
    paragraph.paragraph_format.keep_with_next = True
    return paragraph


def add_body(doc, text: str, bold_lead: str | None = None):
    paragraph = doc.add_paragraph()
    if bold_lead and text.startswith(bold_lead):
        lead = paragraph.add_run(bold_lead)
        set_run(lead, bold=True, color=INK)
        run = paragraph.add_run(text[len(bold_lead):])
        set_run(run)
    else:
        run = paragraph.add_run(text)
        set_run(run)
    return paragraph


def add_callout(doc, label: str, text: str, fill=PALE_BLUE, color=INK):
    table = doc.add_table(rows=1, cols=1)
    set_table_geometry(table, [9360])
    cell = table.cell(0, 0)
    set_cell_shading(cell, fill)
    paragraph = cell.paragraphs[0]
    label_run = paragraph.add_run(f"{label}: ")
    set_run(label_run, bold=True, color=color)
    text_run = paragraph.add_run(text)
    set_run(text_run, color=color)
    paragraph.paragraph_format.space_after = Pt(0)
    doc.add_paragraph().paragraph_format.space_after = Pt(0)


def add_table(doc, headers, rows, widths, alignments=None):
    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Table Grid"
    set_table_geometry(table, widths)
    set_repeat_header(table.rows[0])
    for index, header in enumerate(headers):
        cell = table.rows[0].cells[index]
        set_cell_shading(cell, LIGHT)
        paragraph = cell.paragraphs[0]
        paragraph.alignment = (
            alignments[index] if alignments else WD_ALIGN_PARAGRAPH.LEFT
        )
        run = paragraph.add_run(str(header))
        set_run(run, size=9.5, bold=True, color=INK)
    for row_values in rows:
        cells = table.add_row().cells
        for index, value in enumerate(row_values):
            paragraph = cells[index].paragraphs[0]
            paragraph.alignment = (
                alignments[index] if alignments else WD_ALIGN_PARAGRAPH.LEFT
            )
            run = paragraph.add_run(str(value))
            set_run(run, size=9.5)
    set_table_geometry(table, widths)
    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_after = Pt(0)
    return table


def percent(value: float, digits=2) -> str:
    return f"{100 * value:.{digits}f}%"


def short_hash(value: str) -> str:
    return f"{value[:16]}...{value[-8:]}"


def configure_styles(doc: Document) -> None:
    section = doc.sections[0]
    section.page_width = Inches(8.5)
    section.page_height = Inches(11)
    section.top_margin = Inches(1)
    section.bottom_margin = Inches(1)
    section.left_margin = Inches(1)
    section.right_margin = Inches(1)
    section.header_distance = Inches(0.492)
    section.footer_distance = Inches(0.492)

    normal = doc.styles["Normal"]
    normal.font.name = "Calibri"
    normal._element.rPr.rFonts.set(qn("w:ascii"), "Calibri")
    normal._element.rPr.rFonts.set(qn("w:hAnsi"), "Calibri")
    normal.font.size = Pt(11)
    normal.paragraph_format.space_before = Pt(0)
    normal.paragraph_format.space_after = Pt(6)
    normal.paragraph_format.line_spacing = 1.10

    heading_tokens = {
        "Heading 1": (16, BLUE, 16, 8),
        "Heading 2": (13, BLUE, 12, 6),
        "Heading 3": (12, DARK_BLUE, 8, 4),
    }
    for style_name, (size, color, before, after) in heading_tokens.items():
        style = doc.styles[style_name]
        style.font.name = "Calibri"
        style._element.rPr.rFonts.set(qn("w:ascii"), "Calibri")
        style._element.rPr.rFonts.set(qn("w:hAnsi"), "Calibri")
        style.font.size = Pt(size)
        style.font.bold = True
        style.font.color.rgb = RGBColor.from_string(color)
        style.paragraph_format.space_before = Pt(before)
        style.paragraph_format.space_after = Pt(after)
        style.paragraph_format.keep_with_next = True
        style.paragraph_format.page_break_before = False

    header = section.header.paragraphs[0]
    header.alignment = WD_ALIGN_PARAGRAPH.LEFT
    run = header.add_run("CyVerSec | Frozen Candidate 33 Technical Verification")
    set_run(run, size=9, color=MUTED)
    add_page_number(section.footer.paragraphs[0])


def build_report() -> None:
    manifest = json.loads((FROZEN / "manifest.json").read_text(encoding="utf-8"))
    config = json.loads((FROZEN / "final_configuration.json").read_text(encoding="utf-8"))
    metrics = json.loads((FROZEN / "final_metrics.json").read_text(encoding="utf-8"))
    fusion = config["fusion"]
    vld = metrics["VLD"]
    cld = metrics["CLD"]

    doc = Document()
    configure_styles(doc)
    section = doc.sections[0]
    section.different_first_page_header_footer = False

    # Editorial cover pattern, resolved as an explicit first-page override.
    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_before = Pt(70)
    spacer.paragraph_format.space_after = Pt(0)
    kicker = doc.add_paragraph()
    kicker.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = kicker.add_run("TECHNICAL VERIFICATION REPORT")
    set_run(run, size=11, bold=True, color=BLUE)
    kicker.paragraph_format.space_after = Pt(14)
    title = doc.add_paragraph()
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = title.add_run("CyVerSec Candidate 33")
    set_run(run, size=29, bold=True, color=INK)
    title.paragraph_format.space_after = Pt(5)
    subtitle = doc.add_paragraph()
    subtitle.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = subtitle.add_run("Frozen AI/ML Cybersecurity Detection Architecture")
    set_run(run, size=15, color=DARK_BLUE)
    subtitle.paragraph_format.space_after = Pt(18)
    date_line = doc.add_paragraph()
    date_line.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = date_line.add_run("Freeze date: 25 July 2026 | Status: Reproduced and accepted")
    set_run(run, size=10.5, bold=True, color=MUTED)
    date_line.paragraph_format.space_after = Pt(34)
    add_callout(
        doc,
        "Verification outcome",
        "The copied checkpoints reproduced every accepted VLD and CLD metric "
        "at absolute tolerance 1e-12. The complete regression suite passed "
        "37/37 tests. HLD was not accessed.",
        fill=PALE_BLUE,
        color=INK,
    )
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(30)
    run = p.add_run(
        "Prepared for technical audit, architecture review, and hackathon evidence verification"
    )
    set_run(run, size=10, italic=True, color=MUTED)
    doc.add_page_break()

    add_heading(doc, "1. Executive verification summary")
    add_body(
        doc,
        "Candidate 33 is the frozen CyVerSec hybrid anomaly-detection configuration. "
        "It combines deterministic security rules, causal statistical features, an "
        "Isolation Forest, a causal GRU sequence model, a graph scorer, resource "
        "criticality, and a calibrated supervised attack classifier. Selection and "
        "thresholding used CHR/VLD only; CLD was retained as an identity-disjoint "
        "cold-start robustness check."
    )
    add_body(
        doc,
        "Acceptance result. The balanced VLD operating point achieves 75.00% precision, "
        "90.74% recall, F1 82.12%, PR-AUC 0.8741, ROC-AUC 0.9880, and 0.502% FPR. "
        "Every malicious VLD category has at least 70% recall. CLD independently "
        "reproduces 92.16% precision, 90.97% recall, F1 91.56%, and 0.204% FPR.",
        bold_lead="Acceptance result.",
    )
    add_callout(
        doc,
        "Scope boundary",
        "This report verifies the frozen VLD/CLD candidate only. It does not claim "
        "a final HLD result; the independent HLD population remained untouched.",
        fill="FFF8E8",
        color=AMBER,
    )

    add_heading(doc, "2. Freeze scope and evidence chain")
    add_body(
        doc,
        "The freeze package binds data, preprocessing, models, calibration, feature "
        "order, fusion behavior, operating threshold, raw predictions, test output, "
        "runtime versions, and random seeds through SHA-256 hashes. A fresh process "
        "loads only the copied freeze artifacts and recomputes VLD and CLD predictions."
    )
    add_table(
        doc,
        ["Frozen component", "Artifact", "Verification role"],
        [
            ("Isolation Forest", "isolation_forest.joblib", "Unsupervised normal-baseline scorer"),
            ("GRU sequence model", "gru_sequence.pth", "Causal 30-event sequence score"),
            ("Attack classifier", "anomaly_classifier.joblib", "Calibrated class probabilities"),
            ("Fusion configuration", "fusion_config.json", "Weights, cutoffs, threshold"),
            ("Profile baselines", "observed_*_profiles.json", "Entity/peer/global reference state"),
            ("Feature contract", "feature_schema.json", "Column order and dtypes"),
            ("Raw decisions", "vld/cld_raw_predictions.parquet", "Per-event audit evidence"),
            ("Regression result", "regression_tests.xml", "37-test execution evidence"),
        ],
        [2300, 3000, 4060],
    )

    add_heading(doc, "3. Data and leakage controls")
    add_body(
        doc,
        "CyVerSec uses population namespaces to keep identities and campaigns separate. "
        "CHR supplies model fitting and internal calibration, VLD supplies selection and "
        "operating-point evidence, and CLD supplies a separately generated cold-start "
        "robustness population. Labels are joined by event_id only after causal features "
        "are produced."
    )
    add_table(
        doc,
        ["Control", "Frozen implementation"],
        [
            ("Chronological causality", "Rolling, geographic, sequence, and graph values use only prior state."),
            ("Profile trust", "Observed entity profiles derive from trusted CHR normal events; peer/global fallbacks are explicit."),
            ("Identity separation", "CHR, VLD, and CLD use distinct population namespaces and identifiers."),
            ("Campaign separation", "Campaign IDs are population/split namespaced and remain within assigned time windows."),
            ("Label separation", "Labels are excluded from feature construction and model input columns."),
            ("Raw shortcut control", "Classifier excludes raw latitude, longitude, bytes, and duration values."),
            ("HLD isolation", "No HLD scoring or tuning command appears in the candidate-33 freeze sequence."),
        ],
        [2400, 6960],
    )

    add_heading(doc, "4. Feature representation")
    add_body(
        doc,
        "The frozen processed schema contains causal temporal, authentication, entity-, "
        "peer-, and global-relative deviations; rolling traffic volumes; graph context; "
        "device disagreement; protocol/location novelty; resource breadth; burstiness; "
        "entropy; and rare-transition evidence. The classifier feature contract contains "
        f"{len(json.loads((FROZEN / 'classifier_features.json').read_text()))} numeric "
        "features plus four base-engine inputs."
    )
    add_table(
        doc,
        ["Feature family", "Representative frozen signals"],
        [
            ("Authentication", "IP/entity failure bursts, success-after-failure, source fan-out"),
            ("Device integrity", "Fingerprint, OS/firmware, MAC, protocol, multi-attribute disagreement"),
            ("Geographic", "Causal distance/velocity, peer-relative location distance and novelty"),
            ("Entity behavior", "Relative duration/bytes, resource novelty, profile confidence"),
            ("Rolling exfiltration", "1-day, 3-day, and 7-day volume; off-hours ratio; volume ratio"),
            ("Sequence", "Action one-hot, entropy, rare transitions, breadth, sensitivity, deviations"),
            ("Graph", "Prior-only degree, edge novelty, degree growth, short-window breadth"),
        ],
        [2200, 7160],
    )

    add_heading(doc, "5. Frozen model architecture")
    add_heading(doc, "5.1 Isolation Forest", level=2)
    add_body(
        doc,
        "The Isolation Forest contains 200 estimators, contamination 0.02, and random "
        "state 42. It was fitted only on CHR-train events labeled normal. Its score is "
        "bounded to [0,1] before fusion."
    )
    add_heading(doc, "5.2 Causal GRU sequence detector", level=2)
    gru = config["sequence_model"]
    add_body(
        doc,
        f"The selected GRU is {gru['candidate']}: input dimension {gru['input_dim']}, "
        f"sequence length {gru['sequence_length']}, hidden size {gru['hidden_dim']}, "
        f"{gru['num_layers']} layer, dropout {gru['dropout']}, weighted BCE, natural "
        f"sampling, learning rate {gru['learning_rate']}, and {gru['epochs_completed']} "
        "completed epochs. The network is unidirectional to preserve online causality."
    )
    add_heading(doc, "5.3 Calibrated attack classifier", level=2)
    clf = config["attack_classifier"]
    add_body(
        doc,
        f"The selected supervised model is {clf['candidate']}, a {clf['n_estimators']}-tree "
        f"Random Forest using {clf['class_weight']} class weighting and max_features="
        f"{clf['max_features']}. Probabilities are sigmoid calibrated on CHR validation; "
        "no VLD or CLD labels are used to fit the classifier."
    )

    add_heading(doc, "6. Risk fusion and decision policy")
    add_body(
        doc,
        "The continuous risk score is the weighted sum below after cold-start attenuation "
        "of statistical, Isolation Forest, and graph novelty paths. A calibrated attack-"
        "probability max overlay is then applied. The balanced threshold is 0.613598223446537."
    )
    weight_rows = [
        (name.replace("_", " ").title(), f"{value:.12f}")
        for name, value in fusion["weights"].items()
    ]
    add_table(
        doc,
        ["Fusion input", "Frozen weight"],
        weight_rows,
        [6200, 3160],
        [WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.RIGHT],
    )
    add_body(
        doc,
        "Classifier category overrides are gated by calibrated confidence: device "
        "spoofing 0.99; impossible travel 0.50; lateral movement 0.50; and low-and-slow "
        "exfiltration 0.50. These cutoffs recover weak-class events without lowering the "
        "global threshold for all traffic. The frozen cold-start factor is 0.5 and the "
        "classifier override scale is 0.6."
    )

    add_heading(doc, "7. Accepted validation metrics")
    add_table(
        doc,
        ["Metric", "VLD", "CLD"],
        [
            ("Precision", percent(vld["precision"]), percent(cld["precision"])),
            ("Recall", percent(vld["recall"]), percent(cld["recall"])),
            ("F1", percent(vld["f1"]), percent(cld["f1"])),
            ("PR-AUC", f"{vld['pr_auc']:.4f}", f"{cld['pr_auc']:.4f}"),
            ("ROC-AUC", f"{vld['roc_auc']:.4f}", f"{cld['roc_auc']:.4f}"),
            ("False-positive rate", percent(vld["fpr"], 3), percent(cld["fpr"], 3)),
            ("Campaign recall", percent(vld["campaign_recall"]), percent(cld["campaign_recall"])),
            ("Top-1% precision", percent(vld["top1_precision"]), percent(cld["top1_precision"])),
            ("Top-1% recall", percent(vld["top1_recall"]), percent(cld["top1_recall"])),
            ("Confusion counts", f"TP {vld['tp']} / FP {vld['fp']} / FN {vld['fn']} / TN {vld['tn']}",
             f"TP {cld['tp']} / FP {cld['fp']} / FN {cld['fn']} / TN {cld['tn']}"),
        ],
        [3600, 2880, 2880],
        [WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.CENTER, WD_ALIGN_PARAGRAPH.CENTER],
    )
    add_body(
        doc,
        "Ranking note. The Top-1% recall target remains unmet (59.88% on VLD), even "
        "though Top-1% precision is 97%. This is a transparent residual limitation, "
        "not a reason to alter the frozen selection."
    )

    add_heading(doc, "8. Per-class detection effect")
    categories = [
        "brute_force", "credential_misuse", "credential_stuffing",
        "device_spoofing", "impossible_travel", "lateral_movement",
        "low_and_slow_exfiltration",
    ]
    add_table(
        doc,
        ["Malicious category", "VLD recall", "CLD recall", "Assessment"],
        [
            (
                category.replace("_", " ").title(),
                percent(vld["per_class_recall"][category]),
                percent(cld["per_class_recall"][category]),
                "Meets VLD floor" if vld["per_class_recall"][category] >= 0.70 else "Below VLD floor",
            )
            for category in categories
        ],
        [3600, 1700, 1700, 2360],
        [
            WD_ALIGN_PARAGRAPH.LEFT,
            WD_ALIGN_PARAGRAPH.CENTER,
            WD_ALIGN_PARAGRAPH.CENTER,
            WD_ALIGN_PARAGRAPH.CENTER,
        ],
    )
    add_callout(
        doc,
        "Residual class risk",
        "CLD lateral-movement recall is 65%, below the 70% VLD floor. This result "
        "was recorded after the configuration was selected and was not used for "
        "post-CLD tuning.",
        fill="FFF8E8",
        color=AMBER,
    )

    add_heading(doc, "9. Cold-start interpretation")
    add_body(
        doc,
        "Overall CLD performance is strong: 92.16% precision, 90.97% recall, and "
        "0.204% FPR. Profile-stage analysis remains important because aggregate "
        "metrics can conceal first-observation behavior."
    )
    # Frozen breakdown from the accepted scoring run.
    add_table(
        doc,
        ["Profile stage", "Normal events", "Attack events", "FPR", "Attack recall", "Precision"],
        [
            ("New", "35", "74", "22.86%", "82.43%", "88.41%"),
            ("Probationary", "293", "59", "1.02%", "98.31%", "95.08%"),
            ("Established", "5,555", "22", "0.018%", "100.00%", "95.65%"),
        ],
        [1900, 1450, 1450, 1300, 1700, 1560],
        [
            WD_ALIGN_PARAGRAPH.LEFT,
            WD_ALIGN_PARAGRAPH.CENTER,
            WD_ALIGN_PARAGRAPH.CENTER,
            WD_ALIGN_PARAGRAPH.CENTER,
            WD_ALIGN_PARAGRAPH.CENTER,
            WD_ALIGN_PARAGRAPH.CENTER,
        ],
    )
    add_callout(
        doc,
        "Known limitation",
        "The first/new-profile FPR is 22.86% on only 35 normal CLD events, above the "
        "aspirational 5% target. The user explicitly froze candidate 33, so this "
        "limitation is documented rather than tuned away.",
        fill="FDECEC",
        color=RED,
    )

    add_heading(doc, "10. Reproducibility verification")
    add_body(
        doc,
        "The verifier loads the copied freeze artifacts in a fresh process, recomputes "
        "all engine and classifier scores, applies the frozen fusion and category "
        "cutoffs, writes raw predictions, and compares the resulting metrics against "
        "the accepted values at absolute tolerance 1e-12."
    )
    add_table(
        doc,
        ["Check", "Result", "Evidence"],
        [
            ("Checkpoint reload", "PASS", "All VLD/CLD accepted scalar metrics exactly reproduced"),
            ("Raw VLD predictions", "PASS", "vld_raw_predictions.parquet"),
            ("Raw CLD predictions", "PASS", "cld_raw_predictions.parquet"),
            ("Feature schema", "PASS", "feature_schema.json with columns and dtypes"),
            ("Regression suite", "PASS", "37 passed; 0 failed; 0 errors; 2 warnings"),
            ("HLD isolation", "PASS", "No HLD command in the freeze sequence"),
        ],
        [2500, 1300, 5560],
    )
    add_body(
        doc,
        "The two warnings are non-blocking: one deprecation warning in a test fixture "
        "and one scikit-learn warning caused by deliberately tiny class support in an "
        "interface-level classifier test."
    )

    add_heading(doc, "11. Runtime and random seeds")
    runtime = manifest["runtime"]
    seeds = manifest["random_seeds"]
    add_table(
        doc,
        ["Item", "Frozen value"],
        [
            ("Python", runtime["python"]),
            ("Platform", runtime["platform"]),
            ("NumPy / pandas", f"{runtime['numpy']} / {runtime['pandas']}"),
            ("scikit-learn / PyTorch", f"{runtime['scikit_learn']} / {runtime['torch']}"),
            ("Data / VLD / CLD seeds", f"{seeds['data_generation']} / {seeds['VLD']} / {seeds['CLD']}"),
            ("GRU / classifier seeds", f"{seeds['selected_gru_initialization_and_training']} / {seeds['selected_classifier']}"),
            ("Fusion-search seed", str(seeds["fusion_search"])),
        ],
        [3300, 6060],
    )

    add_heading(doc, "12. Primary integrity hashes")
    files = manifest["files"]
    hash_paths = [
        "data/processed/events_features.parquet",
        "data/processed/validation_features.parquet",
        "data/processed/cold_start_features.parquet",
        "artifacts/frozen_candidate_33/isolation_forest.joblib",
        "artifacts/frozen_candidate_33/gru_sequence.pth",
        "artifacts/frozen_candidate_33/anomaly_classifier.joblib",
        "artifacts/frozen_candidate_33/final_configuration.json",
        "artifacts/frozen_candidate_33/feature_schema.json",
        "artifacts/frozen_candidate_33/regression_tests.xml",
    ]
    add_table(
        doc,
        ["Artifact", "SHA-256 (abbreviated)", "Bytes"],
        [
            (
                path.split("/")[-1],
                short_hash(files[path]["sha256"]),
                f"{files[path]['bytes']:,}",
            )
            for path in hash_paths
        ],
        [3300, 4300, 1760],
        [
            WD_ALIGN_PARAGRAPH.LEFT,
            WD_ALIGN_PARAGRAPH.LEFT,
            WD_ALIGN_PARAGRAPH.RIGHT,
        ],
    )
    add_body(
        doc,
        "The complete, unabbreviated SHA-256 inventory is in manifest.json. The "
        "experiment log repeats the primary hashes and exact commands for independent "
        "verification."
    )

    add_heading(doc, "13. Verification commands")
    for command in (
        "$env:PYTHONPATH='src'; python scripts/verify_frozen_candidate_33.py",
        "$env:PYTHONPATH='src'; pytest -q tests "
        "--junitxml=artifacts/frozen_candidate_33/regression_tests.xml",
    ):
        paragraph = doc.add_paragraph()
        paragraph.paragraph_format.left_indent = Inches(0.25)
        paragraph.paragraph_format.right_indent = Inches(0.25)
        paragraph.paragraph_format.space_after = Pt(5)
        set_cell = paragraph._p.get_or_add_pPr()
        shading = OxmlElement("w:shd")
        shading.set(qn("w:fill"), LIGHT)
        set_cell.append(shading)
        run = paragraph.add_run(command)
        run.font.name = "Consolas"
        run._element.get_or_add_rPr().rFonts.set(qn("w:ascii"), "Consolas")
        run._element.get_or_add_rPr().rFonts.set(qn("w:hAnsi"), "Consolas")
        run.font.size = Pt(9)
        run.font.color.rgb = RGBColor.from_string(INK)

    add_heading(doc, "14. Audit conclusion")
    add_body(
        doc,
        "Candidate 33 is reproducible and technically frozen. The accepted VLD and CLD "
        "metrics are supported by per-event predictions, copied model/calibration "
        "artifacts, a fixed feature contract, deterministic seeds, regression evidence, "
        "and a SHA-256 manifest. The strongest remaining concerns are Top-1% recall, "
        "first/new-profile FPR, and CLD lateral-movement recall. These limitations are "
        "explicitly retained because replacing the accepted result without a verified "
        "defect would violate the freeze decision."
    )
    add_callout(
        doc,
        "Final status",
        "Candidate 33: FROZEN, REPRODUCED, AND READY FOR INDEPENDENT HLD EVALUATION "
        "when separately authorized.",
        fill="EAF5EF",
        color=GREEN,
    )

    doc.core_properties.title = "CyVerSec Candidate 33 Technical Verification Report"
    doc.core_properties.subject = "Frozen AI/ML cybersecurity model verification"
    doc.core_properties.author = "CyVerSec Engineering"
    doc.core_properties.keywords = "CyVerSec, candidate 33, cybersecurity, ML, reproducibility"
    doc.save(OUTPUT)
    print(OUTPUT)


if __name__ == "__main__":
    build_report()
