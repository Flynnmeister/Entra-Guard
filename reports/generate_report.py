#!/usr/bin/env python3
"""
IAM Assessment Toolkit — PPTX Auto-Report Generator
Tuned to your real findings.csv schema:
  Timestamp, TenantId, CISControl, CISLevel, Module,
  Title, Status, Severity, Detail, Evidence, Remediation

Status values  : Pass | Fail | Warning | Error
Severity values: High | Medium | Low | Informational
Evidence field : JSON — auto-parsed to readable text

Usage:
    python generate_report.py
    python generate_report.py --csv findings.csv
    python generate_report.py --csv findings.csv \\
        --org "Contoso Ltd" \\
        --subscriptions "Sub-Prod, Sub-Dev"
"""

import argparse
import io
import json
import math
import os
import sys
from datetime import date

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN
from pptx.util import Inches, Pt

# ---------------------------------------------------------------------------
# COLOUR PALETTE
# ---------------------------------------------------------------------------
C_NAVY       = RGBColor(0x1E, 0x27, 0x61)
C_ICE        = RGBColor(0xCA, 0xDC, 0xFC)
C_WHITE      = RGBColor(0xFF, 0xFF, 0xFF)
C_OFFWHITE   = RGBColor(0xF7, 0xF9, 0xFF)
C_LIGHT_GRAY = RGBColor(0xE8, 0xEC, 0xF5)
C_MID_GRAY   = RGBColor(0x64, 0x74, 0x8B)
C_DARK_GRAY  = RGBColor(0x1E, 0x29, 0x3B)

C_FAIL    = RGBColor(0xDC, 0x26, 0x26)   # red
C_WARNING = RGBColor(0xEA, 0x58, 0x0C)   # orange
C_PASS    = RGBColor(0x16, 0xA3, 0x4A)   # green
C_ERROR   = RGBColor(0x71, 0x71, 0x71)   # grey (API error — not a finding)

C_HIGH    = RGBColor(0xDC, 0x26, 0x26)
C_MEDIUM  = RGBColor(0xCA, 0x8A, 0x04)
C_LOW     = RGBColor(0x16, 0xA3, 0x4A)
C_INFO    = RGBColor(0x38, 0x8B, 0xBF)

SEV_COLOR_MAP = {
    "high":          C_HIGH,
    "medium":        C_MEDIUM,
    "low":           C_LOW,
    "informational": C_INFO,
}
SEV_HEX_MAP = {
    "high":          "DC2626",
    "medium":        "CA8A04",
    "low":           "16A34A",
    "informational": "388BBF",
}
STATUS_COLOR_MAP = {
    "FAIL":    C_FAIL,
    "WARNING": C_WARNING,
    "PASS":    C_PASS,
    "ERROR":   C_ERROR,
}
SEV_ORDER    = {"high": 0, "medium": 1, "low": 2, "informational": 3}
STATUS_ORDER = {"FAIL": 0, "WARNING": 1, "ERROR": 2, "PASS": 3}

SLIDE_W = Inches(13.33)
SLIDE_H = Inches(7.5)


# ---------------------------------------------------------------------------
# EVIDENCE JSON → READABLE TEXT
# ---------------------------------------------------------------------------
def _fmt_value(v, max_items=6):
    """Format a JSON value into a short readable string."""
    if isinstance(v, list):
        if len(v) == 0:
            return "None"
        # Lists of dicts — extract UPN or displayName
        flat = []
        for item in v[:max_items]:
            if isinstance(item, dict):
                flat.append(
                    item.get("userPrincipalName")
                    or item.get("UPN")
                    or item.get("displayName")
                    or item.get("AppId")
                    or item.get("name")
                    or str(item)[:60]
                )
            else:
                flat.append(str(item))
        result = ", ".join(flat)
        if len(v) > max_items:
            result += f"  (+{len(v) - max_items} more)"
        return f"{len(v)} item(s) — {result}"
    if isinstance(v, dict):
        return json.dumps(v)[:120]
    if isinstance(v, bool):
        return "Yes" if v else "No"
    return str(v)


def parse_evidence(ev_raw) -> str:
    """
    Convert Evidence to a clean multi-line human-readable string.
    Handles two formats:
      1. JSON objects       - original modules (GlobalAdminRoles, AppCredentials, etc.)
      2. Pipe-delimited     - MfaRegistrationGap per-user rows
         e.g. "UserId: xxx | UPN: alice@corp.com | Role: SharePoint Admin | IsMfaRegistered: False"
    """
    if pd.isna(ev_raw) or str(ev_raw).strip() in ("", "nan"):
        return "No evidence recorded."

    raw = str(ev_raw).strip()

    # --- Pipe-delimited plain text (MfaRegistrationGap style) ---
    if "|" in raw and not raw.startswith("{"):
        parts = [p.strip() for p in raw.split("|") if p.strip()]
        result_lines = []
        for part in parts:
            if ":" in part:
                key, _, val = part.partition(":")
                result_lines.append(f"{key.strip()}: {val.strip()}")
            else:
                result_lines.append(part)
        return "\n".join(result_lines) if result_lines else raw[:400]

    # --- JSON object ---
    try:
        ev = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return raw[:400]

    if not isinstance(ev, dict):
        return str(ev)[:400]

    result_lines = []
    priority = ["TotalAdmins", "TotalUsers", "Count", "GlobalAdminCount",
                "TotalGlobalAdmins", "IsEnabled", "IsApprovalRequired",
                "AllowedToCreateApps"]
    seen = set()
    for key in priority:
        if key in ev:
            result_lines.append(f"{key}: {_fmt_value(ev[key])}")
            seen.add(key)

    for key, val in ev.items():
        if key in seen:
            continue
        if key in ("PerUserBreakdown", "GlobalAdminAccounts") and isinstance(val, list) and len(val) > 5:
            result_lines.append(f"{key}: {len(val)} item(s) - see Detail field")
            seen.add(key)
            continue
        result_lines.append(f"{key}: {_fmt_value(val)}")
        seen.add(key)
        if len(result_lines) >= 8:
            break

    return "\n".join(result_lines) if result_lines else "No evidence recorded."



# ---------------------------------------------------------------------------
# CSV LOADING
# ---------------------------------------------------------------------------
# Maps raw CSV headers (lowercase, no spaces) → internal names
COLUMN_MAP = {
    "timestamp":   "timestamp",
    "tenantid":    "tenant_id",   # covers both TenantId and TenantID
    "ciscontrol":  "cis_control",
    "cislevel":    "cis_level",
    "module":      "module",
    "title":       "title",
    "status":      "status",
    "severity":    "severity",
    "detail":      "detail",
    "evidence":    "evidence",
    "remediation": "remediation",
}

REQUIRED_INTERNAL = {
    "cis_control", "module", "title", "status",
    "severity", "detail", "evidence", "remediation",
}


def load_findings(csv_path: str) -> pd.DataFrame:
    if not os.path.exists(csv_path):
        sys.exit(f"[ERROR] CSV not found: {csv_path}")

    df = pd.read_csv(csv_path)
    # Normalise: strip, lowercase, remove spaces
    df.columns = [c.strip().lower().replace(" ", "") for c in df.columns]
    df = df.rename(columns=COLUMN_MAP)

    missing = REQUIRED_INTERNAL - set(df.columns)
    if missing:
        sys.exit(
            f"[ERROR] Missing columns: {missing}\n"
            f"Found: {list(df.columns)}"
        )

    for col in ["tenant_id", "cis_level", "timestamp"]:
        if col not in df.columns:
            df[col] = ""

    # Normalise values
    df["status"]   = df["status"].str.strip().str.upper()   # FAIL / WARNING / PASS / ERROR
    df["severity"] = df["severity"].str.strip().str.lower() # high / medium / low / informational
    df["module"]   = df["module"].str.strip()
    df["detail"]   = df["detail"].fillna("No details recorded.").astype(str)
    df["remediation"] = df["remediation"].fillna("See CIS benchmark guidance.").astype(str)

    # For ERROR rows: strip raw HTTP response that follows the human-readable message.
    def _clean_error_detail(row):
        if row["status"] != "ERROR":
            return row["detail"]
        text = str(row["detail"])
        # Hard markers that signal the start of HTTP junk
        hard_markers = ["\r\n", "\nHTTP/", "\nVary:", "\nContent-Type:", "\nDate:"]
        for m in hard_markers:
            idx = text.find(m)
            if 0 < idx < 600:
                text = text[:idx].strip()
                break
        # If still long, keep up to and including the 2nd ". " boundary
        parts = text.split(". ")
        if len(parts) > 2:
            text = ". ".join(parts[:2]) + "."
        return text.strip() if text.strip() else "Graph API call failed - check permissions."
    df["detail"] = df.apply(_clean_error_detail, axis=1)

    # Parse Evidence JSON into readable text
    df["evidence_readable"] = df["evidence"].apply(parse_evidence)

    # Sort: module → status priority → severity
    df["_so"] = df["status"].map(STATUS_ORDER).fillna(9)
    df["_vo"] = df["severity"].map(SEV_ORDER).fillna(9)
    df = df.sort_values(["module", "_so", "_vo"]).drop(columns=["_so", "_vo"])
    df = df.reset_index(drop=True)
    return df


def summarize(df: pd.DataFrame) -> dict:
    failed  = df[df["status"] == "FAIL"]
    warned  = df[df["status"] == "WARNING"]
    passed  = df[df["status"] == "PASS"]
    errored = df[df["status"] == "ERROR"]
    active  = df[df["status"].isin(["FAIL", "WARNING"])]
    return {
        "total":       len(df),
        "passed":      len(passed),
        "failed":      len(failed),
        "warned":      len(warned),
        "errored":     len(errored),
        "active":      len(active),
        "modules":     sorted(df["module"].unique().tolist()),
        "by_severity": active["severity"].value_counts().to_dict(),
        "by_module":   active.groupby("module").size().to_dict(),
    }


# ---------------------------------------------------------------------------
# CHART HELPERS
# ---------------------------------------------------------------------------
def _severity_bar_chart(by_severity: dict) -> bytes:
    order  = ["high", "medium", "low", "informational"]
    labels = [s.capitalize() for s in order if s in by_severity]
    values = [by_severity[s] for s in order if s in by_severity]
    colors = [f"#{SEV_HEX_MAP[s]}" for s in order if s in by_severity]
    if not values:
        return b""
    fig, ax = plt.subplots(figsize=(5, 2.6), facecolor="none")
    ax.barh(labels[::-1], values[::-1], color=colors[::-1],
            height=0.52, edgecolor="none")
    for i, (lbl, val) in enumerate(zip(labels[::-1], values[::-1])):
        ax.text(val + 0.05, i, str(val), va="center", ha="left",
                fontsize=11, fontweight="bold", color="#1E293B")
    ax.set_xlim(0, max(values) * 1.35 + 1)
    ax.axis("off")
    fig.tight_layout(pad=0.2)
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=150, bbox_inches="tight", transparent=True)
    plt.close(fig)
    buf.seek(0)
    return buf.read()


def _status_donut(passed: int, warned: int, failed: int) -> bytes:
    total = passed + warned + failed
    if total == 0:
        return b""
    sizes, colors = [], []
    if passed: sizes.append(passed); colors.append("#16A34A")
    if warned: sizes.append(warned); colors.append("#EA580C")
    if failed: sizes.append(failed); colors.append("#DC2626")
    fig, ax = plt.subplots(figsize=(2.8, 2.8), facecolor="none")
    ax.pie(sizes, colors=colors, startangle=90,
           wedgeprops=dict(width=0.5, edgecolor="white", linewidth=2))
    pct = round(passed / total * 100)
    ax.text(0, 0, f"{pct}%\nPass", ha="center", va="center",
            fontsize=13, fontweight="bold", color="#1E293B", linespacing=1.4)
    fig.tight_layout(pad=0)
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=150, bbox_inches="tight", transparent=True)
    plt.close(fig)
    buf.seek(0)
    return buf.read()


def _module_bar_chart(by_module: dict) -> bytes:
    if not by_module:
        return b""
    items  = sorted(by_module.items(), key=lambda x: -x[1])
    labels = [k for k, _ in items]
    values = [v for _, v in items]
    fig, ax = plt.subplots(
        figsize=(5.0, max(2.2, len(labels) * 0.45)), facecolor="none")
    ax.barh(labels[::-1], values[::-1], color="#1E2761",
            height=0.52, edgecolor="none")
    for i, val in enumerate(values[::-1]):
        ax.text(val + 0.05, i, str(val), va="center", ha="left",
                fontsize=10, fontweight="bold", color="#1E293B")
    ax.set_xlim(0, max(values) * 1.35 + 1)
    ax.axis("off")
    fig.tight_layout(pad=0.2)
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=150, bbox_inches="tight", transparent=True)
    plt.close(fig)
    buf.seek(0)
    return buf.read()


# ---------------------------------------------------------------------------
# SLIDE PRIMITIVES
# ---------------------------------------------------------------------------
def _rect(slide, x, y, w, h, fill_rgb, line_rgb=None, line_pt=0.75):
    s = slide.shapes.add_shape(1, x, y, w, h)
    s.fill.solid()
    s.fill.fore_color.rgb = fill_rgb
    if line_rgb:
        s.line.color.rgb = line_rgb
        s.line.width = Pt(line_pt)
    else:
        s.line.fill.background()
    return s


def _text_box(slide, text, x, y, w, h, size=12, bold=False,
              color=None, align=PP_ALIGN.LEFT, wrap=True, italic=False):
    txb = slide.shapes.add_textbox(x, y, w, h)
    tf  = txb.text_frame
    tf.word_wrap = wrap
    p   = tf.paragraphs[0]
    p.alignment = align
    run = p.add_run()
    run.text        = str(text) if text is not None else ""
    run.font.size   = Pt(size)
    run.font.bold   = bold
    run.font.italic = italic
    run.font.name   = "Calibri"
    if color:
        run.font.color.rgb = color
    return txb


def _add_header_bar(slide, title: str, subtitle: str = ""):
    bar = _rect(slide, Inches(0), Inches(0), SLIDE_W, Inches(1.15), C_NAVY)
    tf  = bar.text_frame
    tf.word_wrap = False
    p   = tf.paragraphs[0]
    p.alignment = PP_ALIGN.LEFT
    run = p.add_run()
    run.text = title
    run.font.color.rgb = C_WHITE
    run.font.size      = Pt(22)
    run.font.bold      = True
    run.font.name      = "Calibri"
    if subtitle:
        p2  = tf.add_paragraph()
        p2.alignment = PP_ALIGN.LEFT
        r2  = p2.add_run()
        r2.text           = subtitle
        r2.font.color.rgb = C_ICE
        r2.font.size      = Pt(11)
        r2.font.name      = "Calibri"
    tf.margin_left   = Inches(0.4)
    tf.margin_top    = Inches(0.22)
    tf.margin_bottom = Inches(0.05)


def _add_footer(slide, label: str = ""):
    bar = _rect(slide, Inches(0), Inches(7.18), SLIDE_W, Inches(0.32), C_LIGHT_GRAY)
    tf  = bar.text_frame
    tf.margin_left   = Inches(0.35)
    tf.margin_top    = Inches(0.04)
    tf.margin_bottom = Inches(0.0)
    p   = tf.paragraphs[0]
    p.alignment = PP_ALIGN.LEFT
    run = p.add_run()
    parts = ["IAM Assessment Report", "CIS Microsoft 365 Foundations",
             date.today().strftime("%B %d, %Y")]
    if label:
        parts.append(label)
    run.text           = "  •  ".join(parts)
    run.font.color.rgb = C_MID_GRAY
    run.font.size      = Pt(9)
    run.font.name      = "Calibri"


def _badge(slide, text, x, y, w, h, fill_rgb):
    box = _rect(slide, x, y, w, h, fill_rgb)
    tf  = box.text_frame
    tf.margin_left = tf.margin_right = Inches(0.06)
    tf.margin_top  = tf.margin_bottom = Inches(0.0)
    p   = tf.paragraphs[0]
    p.alignment = PP_ALIGN.CENTER
    run = p.add_run()
    run.text           = text
    run.font.color.rgb = C_WHITE
    run.font.size      = Pt(8)
    run.font.bold      = True
    run.font.name      = "Calibri"


def _content_block(slide, label, content, x, y, w,
                   label_h=Inches(0.28), content_h=Inches(1.0)):
    _rect(slide, x, y, w, label_h, C_LIGHT_GRAY)
    _text_box(slide, label,
              x + Inches(0.1), y + Inches(0.04),
              w - Inches(0.1), label_h,
              size=9, bold=True, color=C_NAVY)
    _rect(slide, x, y + label_h, w, content_h,
          C_WHITE, line_rgb=C_LIGHT_GRAY, line_pt=0.5)
    _text_box(slide, content,
              x + Inches(0.1), y + label_h + Inches(0.05),
              w - Inches(0.2), content_h - Inches(0.08),
              size=10, color=C_DARK_GRAY, wrap=True)


# ---------------------------------------------------------------------------
# SLIDE BUILDERS
# ---------------------------------------------------------------------------
def add_title_slide(prs, org_name: str, tenant_id: str):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    slide.background.fill.solid()
    slide.background.fill.fore_color.rgb = C_NAVY

    _text_box(slide, org_name.upper(),
              Inches(0.7), Inches(1.8), Inches(11.9), Inches(0.9),
              size=14, bold=True, color=C_ICE)
    _text_box(slide, "IAM Assessment Report",
              Inches(0.7), Inches(2.35), Inches(11.9), Inches(1.4),
              size=40, bold=True, color=C_WHITE)
    _text_box(slide, "CIS Microsoft 365 Foundations Benchmark",
              Inches(0.7), Inches(3.65), Inches(11.9), Inches(0.55),
              size=16, color=C_ICE)
    _rect(slide, Inches(0.7), Inches(4.32), Inches(11.9), Inches(0.025), C_ICE)
    meta = f"Assessment Date: {date.today().strftime('%B %d, %Y')}"
    if tenant_id and tenant_id not in ("Not provided", ""):
        meta += f"    |    Tenant ID: {tenant_id}"
    _text_box(slide, meta,
              Inches(0.7), Inches(4.55), Inches(11.9), Inches(0.5),
              size=12, color=C_ICE)
    _text_box(slide, "CONFIDENTIAL — INTERNAL USE ONLY",
              Inches(0.7), Inches(6.85), Inches(11.9), Inches(0.4),
              size=9, color=RGBColor(0x94, 0xA3, 0xB8))


def add_exec_summary(prs, df: pd.DataFrame, summary: dict, org_name: str):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    slide.background.fill.solid()
    slide.background.fill.fore_color.rgb = C_OFFWHITE

    _add_header_bar(slide, "Executive Summary",
                    f"{org_name}  —  IAM Assessment Overview")
    _add_footer(slide, "Executive Summary")

    # Stat cards — include Error count so assessors can see API gaps
    stats = [
        ("Total Controls",  str(summary["total"]),           C_NAVY),
        ("Passed",          str(summary["passed"]),          C_PASS),
        ("Failed",          str(summary["failed"]),          C_FAIL),
        ("Warnings",        str(summary["warned"]),          C_WARNING),
        ("API Errors",      str(summary["errored"]),         C_ERROR),
    ]
    cw, ch, gap = Inches(2.2), Inches(1.25), Inches(0.28)
    sx, sy = Inches(0.35), Inches(1.35)
    for i, (label, val, col) in enumerate(stats):
        cx = sx + i * (cw + gap)
        _rect(slide, cx, sy, cw, ch, C_WHITE, line_rgb=C_LIGHT_GRAY)
        _rect(slide, cx, sy, cw, Inches(0.065), col)
        _text_box(slide, val, cx, sy + Inches(0.18), cw, Inches(0.62),
                  size=30, bold=True, color=col, align=PP_ALIGN.CENTER)
        _text_box(slide, label, cx, sy + Inches(0.78), cw, Inches(0.38),
                  size=10, color=C_MID_GRAY, align=PP_ALIGN.CENTER)

    cy = Inches(2.85)

    donut = _status_donut(summary["passed"], summary["warned"], summary["failed"])
    if donut:
        slide.shapes.add_picture(
            io.BytesIO(donut), Inches(0.4), cy, Inches(3.0), Inches(3.0))
        _text_box(slide, "Pass / Warn / Fail",
                  Inches(0.4), cy + Inches(3.0), Inches(3.0), Inches(0.3),
                  size=10, color=C_MID_GRAY, align=PP_ALIGN.CENTER)

    sev_png = _severity_bar_chart(summary["by_severity"])
    if sev_png:
        slide.shapes.add_picture(
            io.BytesIO(sev_png), Inches(3.7), cy + Inches(0.1),
            Inches(4.8), Inches(2.8))
        _text_box(slide, "Active Findings by Severity",
                  Inches(3.7), cy + Inches(2.9), Inches(4.8), Inches(0.3),
                  size=10, color=C_MID_GRAY, align=PP_ALIGN.CENTER)

    mod_png = _module_bar_chart(summary["by_module"])
    if mod_png:
        slide.shapes.add_picture(
            io.BytesIO(mod_png), Inches(8.8), cy, Inches(4.2), Inches(3.2))
        _text_box(slide, "Active Findings by Module",
                  Inches(8.8), cy + Inches(3.2), Inches(4.2), Inches(0.3),
                  size=10, color=C_MID_GRAY, align=PP_ALIGN.CENTER)


def add_module_divider(prs, module_name: str, module_df: pd.DataFrame):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    slide.background.fill.solid()
    slide.background.fill.fore_color.rgb = C_NAVY

    _text_box(slide, "MODULE",
              Inches(0.7), Inches(2.3), Inches(11.9), Inches(0.45),
              size=12, bold=True, color=C_ICE)
    _text_box(slide, module_name,
              Inches(0.7), Inches(2.75), Inches(11.9), Inches(1.1),
              size=36, bold=True, color=C_WHITE)
    _rect(slide, Inches(0.7), Inches(3.9), Inches(11.9), Inches(0.03), C_ICE)

    fails  = len(module_df[module_df["status"] == "FAIL"])
    warns  = len(module_df[module_df["status"] == "WARNING"])
    errors = len(module_df[module_df["status"] == "ERROR"])
    total  = len(module_df)
    parts  = [f"{total} controls", f"{fails} failed", f"{warns} warnings"]
    if errors:
        parts.append(f"{errors} API errors")
    _text_box(slide, "  •  ".join(parts),
              Inches(0.7), Inches(4.1), Inches(11.9), Inches(0.5),
              size=13, color=C_ICE)
    _add_footer(slide, f"Module: {module_name}")


def add_finding_slide(prs, row: pd.Series,
                      slide_num: int, total_slides: int):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    slide.background.fill.solid()
    slide.background.fill.fore_color.rgb = C_OFFWHITE

    status  = row["status"]
    sev     = row["severity"].lower()
    sev_col = SEV_COLOR_MAP.get(sev, C_MID_GRAY)
    sta_col = STATUS_COLOR_MAP.get(status, C_MID_GRAY)

    # Header: Title + module/control breadcrumb
    _add_header_bar(
        slide, row["title"],
        f"{row['module']}  •  {row['cis_control']}  •  "
        f"Finding {slide_num} of {total_slides}"
    )
    _add_footer(slide, f"{row['module']}  •  {slide_num}/{total_slides}")

    # Status + Severity badges
    bx, by = Inches(0.35), Inches(1.25)
    _badge(slide, status,       bx,               by, Inches(0.90), Inches(0.28), sta_col)
    _badge(slide, sev.upper(),  bx + Inches(1.0), by, Inches(1.05), Inches(0.28), sev_col)
    _text_box(slide, f"CIS Control: {row['cis_control']}",
              bx + Inches(2.2), by, Inches(5.0), Inches(0.35),
              size=10, bold=True, color=C_NAVY)

    # Handle ERROR rows — different layout (no evidence/remediation)
    if status == "ERROR":
        _content_block(slide, "API ERROR — DETAIL",
                       row["detail"],
                       Inches(0.35), Inches(1.72), Inches(12.6),
                       content_h=Inches(1.5))
        _text_box(
            slide,
            "This check could not be completed due to a missing API permission.\n"
            "Grant the required Microsoft Graph permission and re-run the assessment module.",
            Inches(0.35), Inches(3.4), Inches(12.6), Inches(0.8),
            size=10, color=C_MID_GRAY, italic=True)
        return

    # --- Left column: Detail + Evidence (parsed) ---
    lx, ly, lw = Inches(0.35), Inches(1.72), Inches(6.15)
    _content_block(slide, "DETAIL", row["detail"],
                   lx, ly, lw,
                   label_h=Inches(0.28), content_h=Inches(1.25))
    _content_block(slide, "EVIDENCE (PARSED)", row["evidence_readable"],
                   lx, ly + Inches(1.58), lw,
                   label_h=Inches(0.28), content_h=Inches(1.45))

    # --- Right column: Remediation with severity-colour accent bar ---
    rx, ry = Inches(6.75), Inches(1.72)
    rw, rh = Inches(6.2),  Inches(3.28)
    _rect(slide, rx, ry, Inches(0.08), rh, sev_col)
    _rect(slide, rx + Inches(0.12), ry, rw - Inches(0.12), rh,
          C_WHITE, line_rgb=C_LIGHT_GRAY, line_pt=0.5)
    _text_box(slide, "REMEDIATION",
              rx + Inches(0.25), ry + Inches(0.12),
              rw - Inches(0.35), Inches(0.28),
              size=9, bold=True, color=C_NAVY)
    _text_box(slide, row["remediation"],
              rx + Inches(0.25), ry + Inches(0.44),
              rw - Inches(0.35), rh - Inches(0.55),
              size=11, color=C_DARK_GRAY, wrap=True)


def add_cis_appendix(prs, df: pd.DataFrame):
    """Appendix A — full control table with CISLevel."""
    rows_per_page = 17
    pages = max(1, math.ceil(len(df) / rows_per_page))

    for page in range(pages):
        slide = prs.slides.add_slide(prs.slide_layouts[6])
        slide.background.fill.solid()
        slide.background.fill.fore_color.rgb = C_OFFWHITE

        pg = f"Page {page+1} of {pages}" if pages > 1 else ""
        _add_header_bar(slide,
                        "Appendix A — CIS M365 Foundations Benchmark Mapping",
                        pg)
        _add_footer(slide, "Appendix A")

        chunk = df.iloc[page * rows_per_page: (page + 1) * rows_per_page]

        headers    = ["CIS Control", "Level", "Module", "Title", "Status", "Severity"]
        keys       = ["cis_control", "cis_level", "module", "title", "status", "severity"]
        col_widths = [Inches(1.15), Inches(0.6), Inches(1.85), Inches(5.1),
                      Inches(0.85), Inches(0.9)]

        tx, ty = Inches(0.35), Inches(1.28)
        rh, hh = Inches(0.26), Inches(0.32)

        cx = tx
        for hdr, cw in zip(headers, col_widths):
            _rect(slide, cx, ty, cw, hh, C_NAVY)
            _text_box(slide, hdr,
                      cx + Inches(0.05), ty + Inches(0.06), cw, hh,
                      size=9, bold=True, color=C_WHITE)
            cx += cw

        for ri, (_, row) in enumerate(chunk.iterrows()):
            ry_ = ty + hh + ri * rh
            bg  = C_WHITE if ri % 2 == 0 else C_LIGHT_GRAY
            cx  = tx
            for key, cw in zip(keys, col_widths):
                _rect(slide, cx, ry_, cw, rh, bg)
                val     = str(row.get(key, ""))
                txt_col = C_DARK_GRAY
                if key == "status":
                    txt_col = STATUS_COLOR_MAP.get(val.upper(), C_DARK_GRAY)
                elif key == "severity":
                    txt_col = SEV_COLOR_MAP.get(val.lower(), C_DARK_GRAY)
                _text_box(slide, val,
                          cx + Inches(0.05), ry_ + Inches(0.04),
                          cw - Inches(0.05), rh,
                          size=8, color=txt_col,
                          bold=(key == "status"))
                cx += cw


def add_azure_appendix(prs, tenant_info: dict, df: pd.DataFrame,
                       summary: dict):
    """Appendix B — Tenant info + scope summary."""
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    slide.background.fill.solid()
    slide.background.fill.fore_color.rgb = C_OFFWHITE

    _add_header_bar(slide,
                    "Appendix B — Azure Subscription & Tenant Information",
                    "Environment Scope")
    _add_footer(slide, "Appendix B")

    # Left — tenant info cards
    cx, cy = Inches(0.35), Inches(1.35)
    cw, ch, gap = Inches(4.3), Inches(0.78), Inches(0.14)
    for label, val in tenant_info.items():
        _rect(slide, cx, cy, cw, ch, C_WHITE, line_rgb=C_LIGHT_GRAY)
        _rect(slide, cx, cy, Inches(0.065), ch, C_NAVY)
        _text_box(slide, label,
                  cx + Inches(0.15), cy + Inches(0.08),
                  cw - Inches(0.2), Inches(0.28),
                  size=9, bold=True, color=C_MID_GRAY)
        _text_box(slide, str(val),
                  cx + Inches(0.15), cy + Inches(0.38),
                  cw - Inches(0.2), Inches(0.32),
                  size=12, bold=True, color=C_NAVY)
        cy += ch + gap

    # Right — scope summary table
    rx, ry = Inches(5.1), Inches(1.35)
    rw = Inches(7.85)
    _rect(slide, rx, ry, rw, Inches(0.36), C_LIGHT_GRAY)
    _text_box(slide, "Assessment Scope Summary",
              rx + Inches(0.15), ry + Inches(0.06), rw, Inches(0.28),
              size=11, bold=True, color=C_NAVY)

    sev_counts = df[df["status"].isin(["FAIL","WARNING"])]["severity"].value_counts()
    scope_rows = [
        ("Total modules assessed",   str(len(summary["modules"]))),
        ("Total controls evaluated", str(summary["total"])),
        ("Passed",                   str(summary["passed"])),
        ("Failed",                   str(summary["failed"])),
        ("Warnings",                 str(summary["warned"])),
        ("API Errors (not assessed)", str(summary["errored"])),
        ("High severity findings",   str(sev_counts.get("high", 0))),
        ("Medium severity findings", str(sev_counts.get("medium", 0))),
        ("Low severity findings",    str(sev_counts.get("low", 0))),
        ("Informational findings",   str(sev_counts.get("informational", 0))),
    ]
    rr_h = Inches(0.34)
    rr_y = ry + Inches(0.36)
    for i, (lbl, val) in enumerate(scope_rows):
        bg = C_WHITE if i % 2 == 0 else C_LIGHT_GRAY
        _rect(slide, rx, rr_y, rw, rr_h, bg)
        _text_box(slide, lbl,
                  rx + Inches(0.15), rr_y + Inches(0.06),
                  rw * 0.72, rr_h, size=10, color=C_DARK_GRAY)
        _text_box(slide, val,
                  rx + rw * 0.72, rr_y + Inches(0.06),
                  rw * 0.25, rr_h, size=10, bold=True,
                  color=C_NAVY, align=PP_ALIGN.RIGHT)
        rr_y += rr_h

    mod_y = rr_y + Inches(0.2)
    _text_box(slide, "Modules assessed:  " + ",   ".join(summary["modules"]),
              rx, mod_y, rw, Inches(0.6),
              size=9, color=C_MID_GRAY, wrap=True)


# ---------------------------------------------------------------------------
# MAIN
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(
        description="IAM Assessment PPTX Report Generator"
    )
    parser.add_argument("--csv",    default="findings.csv")
    parser.add_argument("--output", default="IAM_Assessment_Report.pptx")
    parser.add_argument("--org",    default="Your Organisation")
    parser.add_argument("--subscriptions", default="Not provided")
    args = parser.parse_args()

    print(f"[INFO] Loading {args.csv} …")
    df      = load_findings(args.csv)
    summary = summarize(df)

    # Pull tenant ID from first non-empty row
    tenant_id = "Not provided"
    if "tenant_id" in df.columns:
        vals = df["tenant_id"].dropna().astype(str).str.strip()
        vals = vals[vals.str.len() > 0]
        if not vals.empty:
            tenant_id = vals.iloc[0]

    tenant_info = {
        "Organisation":           args.org,
        "Tenant ID":              tenant_id,
        "Subscriptions in Scope": args.subscriptions,
        "Assessment Date":        date.today().strftime("%B %d, %Y"),
        "Framework":              "CIS Microsoft 365 Foundations",
        "Assessor":               "IAM Assessment Toolkit v1.0",
    }

    print(
        f"[INFO] {summary['total']} controls  |  "
        f"{summary['passed']} passed  |  "
        f"{summary['failed']} failed  |  "
        f"{summary['warned']} warnings  |  "
        f"{summary['errored']} API errors"
    )
    print(f"[INFO] Modules ({len(summary['modules'])}): "
          f"{', '.join(summary['modules'])}")

    prs = Presentation()
    prs.slide_width  = SLIDE_W
    prs.slide_height = SLIDE_H

    print("[INFO] Title slide …")
    add_title_slide(prs, args.org, tenant_id)

    print("[INFO] Executive summary …")
    add_exec_summary(prs, df, summary, args.org)

    # Slide out FAIL + WARNING + ERROR rows, grouped by module
    active_df      = df[df["status"].isin(["FAIL", "WARNING", "ERROR"])].copy()
    total_findings = len(active_df)
    slide_counter  = 0

    for module in summary["modules"]:
        mod_df = active_df[active_df["module"] == module]
        if mod_df.empty:
            continue
        print(f"[INFO] Module: {module}  ({len(mod_df)} findings)")
        add_module_divider(prs, module, mod_df)
        for _, row in mod_df.iterrows():
            slide_counter += 1
            print(f"[INFO]   {slide_counter}/{total_findings}  "
                  f"[{row['status']}] {row['cis_control']} — "
                  f"{str(row['title'])[:55]}")
            add_finding_slide(prs, row, slide_counter, total_findings)

    print("[INFO] Appendix A — CIS mapping …")
    add_cis_appendix(prs, df)

    print("[INFO] Appendix B — Tenant info …")
    add_azure_appendix(prs, tenant_info, df, summary)

    prs.save(args.output)
    print(
        f"\n[DONE] Saved → {args.output}\n"
        f"       {len(prs.slides)} slides  "
        f"(1 title + 1 summary + {len(summary['modules'])} module dividers "
        f"+ {total_findings} findings + appendices)"
    )


if __name__ == "__main__":
    main()
