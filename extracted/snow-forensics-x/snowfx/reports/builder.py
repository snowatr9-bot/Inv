"""Forensic report generation (JSON + PDF). Everything is read from stored, hash-bound results;
nothing is recomputed or summarised into a score. Observations and interpretations are printed in
separate labelled fields."""
from __future__ import annotations

import hashlib
import json
import os
import platform
from datetime import datetime, timezone

from ..evidence.store import IntegrityError, Store

SCOPE_NOTICE = ("Application-level integrity controls only (SHA-256/512 verification, write-once storage, "
                "hash-chained audit log). This report is not a legally certified chain-of-custody record and "
                "makes no claim of legal admissibility. 'No Anomaly Detected' never establishes that an image is "
                "original. No AI/ML is used anywhere in this software.")
SECTIONS = {
    "metadata": "Metadata findings", "file_structure": "File structure", "steganography": "Steganography findings",
    "prnu": "Camera and sensor analysis", "compare": "Image comparison",
}
MANIPULATION = {"ela", "copy_move", "splicing", "resampling", "double_jpeg", "noise_residual", "pixel_stats", "cfa"}


def _software() -> dict:
    import cv2, numpy, scipy, PIL
    return {"snowfx": "1.0.0", "python": platform.python_version(), "numpy": numpy.__version__,
            "scipy": scipy.__version__, "opencv": cv2.__version__, "pillow": PIL.__version__,
            "platform": platform.platform()}


def collect(store: Store, user: dict, investigation_id: int, analyst_notes: str = "") -> dict:
    """Gather report content. Requires read access to the investigation, and re-verifies every
    evidence file's SHA-256/SHA-512/size before anything is exported (IntegrityError if one fails)."""
    store.require_access(user, investigation_id, "read", "report")
    inv = next((i for i in store.list_investigations(user) if i["id"] == investigation_id), None)
    if inv is None:
        raise KeyError("investigation not found")
    ev_out = []
    for ev in store.list_evidence(user, investigation_id):
        chk = store.verify_evidence(user, ev["id"])      # logs custody + audit; hashes recomputed from disk
        if not chk["ok"]:
            raise IntegrityError(f"evidence {ev['evidence_no']} failed hash verification; export refused")
        analyses = []
        seen = set()
        for a in store.list_analyses(user, ev["id"]):          # newest first: keep latest per engine
            if a["engine"] in seen:
                continue
            seen.add(a["engine"])
            d = store.analysis_dir / a["result_rel_path"]
            result = json.loads((d / "result.json").read_text())
            analyses.append({"analysis_id": a["id"], "engine": a["engine"], "analysis_dir": str(d), "result": result})
        ev_out.append({"evidence": ev, "custody": store.custody_events(ev["id"]), "analyses": analyses,
                       "integrity_verified_at_export": {"ok": True, "sha256": chk["computed_sha256"],
                                                        "sha512": chk["computed_sha512"]}})
    return {
        "report_generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "scope_notice": SCOPE_NOTICE, "investigation": inv, "software": _software(),
        "audit_chain": store.verify_audit_chain(), "analyst_notes": analyst_notes, "evidence": ev_out,
    }


def _strip_paths(data: dict) -> dict:
    """Never expose internal server paths in exported reports."""
    out = json.loads(json.dumps(data, default=str))
    for e in out["evidence"]:
        e["evidence"].pop("stored_rel_path", None)
        for a in e["analyses"]:
            a.pop("analysis_dir", None)
    return out


def write_json(store: Store, user: dict, investigation_id: int, notes: str = "") -> str:
    data = _strip_paths(collect(store, user, investigation_id, notes))
    blob = json.dumps(data, indent=2, sort_keys=True)
    data_hash = hashlib.sha256(blob.encode()).hexdigest()
    path = store.export_dir / f"report-{investigation_id}-{data_hash[:10]}.json"
    path.write_text(blob)
    store.record_export(user, investigation_id, "report-json", str(path))
    return str(path)


def write_pdf(store: Store, user: dict, investigation_id: int, notes: str = "") -> str:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (Image, KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer,
                                    Table, TableStyle)
    from xml.sax.saxutils import escape as esc

    data = collect(store, user, investigation_id, notes)
    ss = getSampleStyleSheet()
    H1, H2, H3, B = ss["Heading1"], ss["Heading2"], ss["Heading3"], ParagraphStyle("b", parent=ss["BodyText"], fontSize=8.5, leading=11)
    mono = ParagraphStyle("m", parent=B, fontName="Courier", fontSize=7, leading=9)
    P = lambda t, s=B: Paragraph(esc(str(t)), s)

    def tbl(rows, widths=None):
        t = Table([[P(c, B) if not hasattr(c, "wrap") else c for c in r] for r in rows], colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.3, colors.grey), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#dde4ee")),
                               ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        return t

    out = store.export_dir / f"report-{investigation_id}-{datetime.now(timezone.utc):%Y%m%dT%H%M%S}.pdf"
    doc = SimpleDocTemplate(str(out), pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=15 * mm,
                            bottomMargin=15 * mm, title=f"Forensic report {data['investigation']['case_number']}")
    inv = data["investigation"]
    s = [Paragraph("SNOW IMAGE FORENSICS X - Technical Report", H1),
         P(f"Case {inv['case_number']}: {inv['title']}"), P(f"Generated (UTC): {data['report_generated_utc']}"),
         Spacer(1, 4 * mm), Paragraph("Scope and limitations of this report", H2), P(data["scope_notice"]),
         Spacer(1, 2 * mm), P(f"Audit log chain verification: {'OK' if data['audit_chain']['ok'] else 'FAILED'} "
                              f"({data['audit_chain']['entries']} entries)"),
         Paragraph("Software versions", H2),
         tbl([["Component", "Version"]] + [[k, v] for k, v in data["software"].items()], [50 * mm, 120 * mm])]
    if notes:
        s += [Paragraph("Analyst notes", H2), P(notes)]
    for item in data["evidence"]:
        ev = item["evidence"]
        s += [PageBreak(), Paragraph(f"Evidence {ev['evidence_no']} - {ev['original_name']}", H1),
              tbl([["Field", "Value"], ["SHA-256", ev["sha256"]], ["SHA-512", ev["sha512"]], ["Size (bytes)", ev["size_bytes"]],
                   ["Acquired (UTC)", ev["acquired_utc"]], ["Notes", ev["notes"] or "-"]], [35 * mm, 145 * mm]),
              Paragraph("Chain of custody events (application-level)", H2),
              tbl([["UTC", "Event", "Actor", "Detail"]] + [[c["ts_utc"], c["event_type"], c["actor"], c["detail"][:140]]
                                                           for c in item["custody"]], [32 * mm, 32 * mm, 25 * mm, 91 * mm])]
        groups: dict[str, list] = {"Manipulation analysis": []}
        for a in item["analyses"]:
            g = "Manipulation analysis" if a["engine"] in MANIPULATION else SECTIONS.get(a["engine"], "Other analyses")
            groups.setdefault(g, []).append(a)
        for gname, items in groups.items():
            if not items:
                continue
            s.append(Paragraph(gname, H2))
            for a in items:
                r = a["result"]
                s.append(Paragraph(f"{r['engine']} v{r['version']}  [{r['exec_status']}]", H3))
                s.append(P(f"Parameters: {json.dumps(r['parameters'], sort_keys=True, default=str)[:400]}", mono))
                s.append(P(f"Evidence hash bound: {r['evidence_sha256'][:16]}...  Output hash: {r['output_sha256'][:16]}...  "
                           f"Time {r['processing_seconds']} s  Started {r['started_utc']}", mono))
                if r.get("error"):
                    s.append(P(f"Error: {r['error']}"))
                for f in r["findings"]:
                    rows = [["Finding", f["finding_id"]], ["Status", f["status"]],
                            ["Observation (measured)", f["observation"]],
                            ["Interpretation (hedged)", f["interpretation"] or "-"],
                            ["Methodology", f["methodology"]],
                            ["Measurements", json.dumps(f["measurements"], sort_keys=True, default=str)[:600]],
                            ["Regions (x,y,w,h)", "; ".join(f"{g['x']},{g['y']},{g['w']},{g['h']}" for g in f["regions"][:12]) or "-"],
                            ["Limitations", " | ".join(f["limitations"])]]
                    if f.get("caveat"):
                        rows.append(["Caveat", f["caveat"]])
                    s.append(tbl([["Item", "Content"]] + rows, [38 * mm, 142 * mm]))
                    s.append(Spacer(1, 2 * mm))
                for art in r["artifacts"]:
                    p = os.path.join(a["analysis_dir"], art["path"])
                    if os.path.exists(p):
                        from PIL import Image as PI
                        w, h = PI.open(p).size
                        sc = min(170 * mm / w, 90 * mm / h)
                        s.append(KeepTogether([Image(p, w * sc, h * sc), P(f"{art['name']}: {art['legend']} Scale: {art['scale']}")]))
    s += [PageBreak(), Paragraph("Reproducibility", H1),
          P("Each engine is deterministic: the same evidence bytes (hash above), engine version and parameters "
            "produce identical measurements. Re-run the engine from the stored parameters and compare the output hash.")]
    doc.build(s)
    store.record_export(user, investigation_id, "report-pdf", str(out))
    return str(out)
