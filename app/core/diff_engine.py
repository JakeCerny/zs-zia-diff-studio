import csv
import html
import io
import json
import os
import time
from datetime import datetime
from typing import Any, Dict, List, Optional

from reportlab.lib import colors
from reportlab.lib.pagesizes import landscape, letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.core.normalizer import ZIANormalizer


class ZIADiffEngine:
    """
    Deterministic ZIA Diff Engine & Multi-Format Report Exporter (HTML, CSV, PDF).
    Classifies objects into:
      - MISSING_IN_TARGET (Recommended Action: ADD to Tenant B)
      - MODIFIED          (Recommended Action: UPDATE in Tenant B)
      - EXTRA_IN_TARGET   (Recommended Action: REMOVE from Tenant B, unless predefined)
      - UNCHANGED         (In Sync)
    """

    def __init__(self, registry: Dict[str, Any], export_dir: Optional[str] = None):
        self.registry = registry
        self.resources_meta: Dict[str, Dict[str, Any]] = registry.get("resources", {})
        self.normalizer = ZIANormalizer(registry)
        self.export_dir = export_dir or os.getenv("STUDIO_EXPORT_DIR", "exports")
        os.makedirs(self.export_dir, exist_ok=True)

    def compare_tenants(
        self,
        tenant_a_raw: Dict[str, List[Dict[str, Any]]],
        tenant_b_raw: Dict[str, List[Dict[str, Any]]],
        tenant_a_name: str = "Tenant A (Golden)",
        tenant_b_name: str = "Tenant B (Target)",
    ) -> Dict[str, Any]:
        """
        Performs a full normalized comparison across all non-read-only ZIA resource types.
        """
        a_id_to_name, a_name_to_id = self.normalizer.build_lookup_tables(tenant_a_raw)
        b_id_to_name, b_name_to_id = self.normalizer.build_lookup_tables(tenant_b_raw)

        diff_items: List[Dict[str, Any]] = []
        summary_counts = {
            "total_compared": 0,
            "MISSING_IN_TARGET": 0,
            "MODIFIED": 0,
            "EXTRA_IN_TARGET": 0,
            "UNCHANGED": 0,
        }
        category_breakdown: Dict[str, Dict[str, int]] = {}

        # Sort resource keys by topological tier so UI displays Tier 1 -> Tier 2 -> Tier 3 naturally
        sorted_res_keys = sorted(
            self.resources_meta.keys(),
            key=lambda k: (self.resources_meta[k].get("tier", 99), k),
        )

        for res_key in sorted_res_keys:
            meta = self.resources_meta[res_key]
            if meta.get("read_only", False):
                # Tier 0 Identity objects are read-only context used for ID mapping & pre-flight checks
                continue

            category_name = meta.get("category", "Other")
            category_breakdown.setdefault(
                category_name,
                {"MISSING_IN_TARGET": 0, "MODIFIED": 0, "EXTRA_IN_TARGET": 0, "UNCHANGED": 0},
            )

            a_items = tenant_a_raw.get(res_key, [])
            b_items = tenant_b_raw.get(res_key, [])

            a_by_name: Dict[str, Dict[str, Any]] = {}
            for item in a_items:
                c_name = self.normalizer.get_canonical_name(item, meta)
                a_by_name[c_name] = item

            b_by_name: Dict[str, Dict[str, Any]] = {}
            for item in b_items:
                c_name = self.normalizer.get_canonical_name(item, meta)
                b_by_name[c_name] = item

            # Preserve order for Policy Rules, or alphabetical for standard objects
            if meta.get("ordered", False):
                all_names = list(
                    dict.fromkeys(
                        [
                            self.normalizer.get_canonical_name(i, meta)
                            for i in sorted(a_items, key=lambda x: x.get("order", 9999))
                        ]
                        + [
                            self.normalizer.get_canonical_name(i, meta)
                            for i in sorted(b_items, key=lambda x: x.get("order", 9999))
                        ]
                    )
                )
            else:
                all_names = sorted(set(a_by_name.keys()).union(set(b_by_name.keys())))

            for obj_name in all_names:
                raw_a = a_by_name.get(obj_name)
                raw_b = b_by_name.get(obj_name)

                norm_a = (
                    self.normalizer.normalize_object(res_key, raw_a, a_id_to_name)
                    if raw_a is not None
                    else None
                )
                norm_b = (
                    self.normalizer.normalize_object(res_key, raw_b, b_id_to_name)
                    if raw_b is not None
                    else None
                )

                sample_obj = raw_a or raw_b or {}
                is_predefined = self.normalizer.is_predefined_object(sample_obj, meta)

                status, recommended_action, field_diffs = self._classify_pair(
                    norm_a, norm_b, is_predefined
                )

                # Check for missing SCIM/Identity dependencies in Tenant B
                identity_warnings = self._check_identity_dependencies(
                    raw_a, meta, a_id_to_name, b_name_to_id
                )

                summary_counts["total_compared"] += 1
                summary_counts[status] += 1
                category_breakdown[category_name][status] += 1

                diff_id = f"{res_key}::{obj_name}"
                diff_items.append(
                    {
                        "diff_id": diff_id,
                        "resource_key": res_key,
                        "resource_label": meta.get("label", res_key),
                        "category": category_name,
                        "tier": meta.get("tier", 1),
                        "ordered": meta.get("ordered", False),
                        "object_name": obj_name,
                        "status": status,
                        "recommended_action": recommended_action,
                        "is_predefined": is_predefined,
                        "source_id": raw_a.get("id") if raw_a else None,
                        "target_id": raw_b.get("id") if raw_b else None,
                        "source_order": raw_a.get("order") if raw_a else None,
                        "target_order": raw_b.get("order") if raw_b else None,
                        "source_rank": raw_a.get("rank") if raw_a else None,
                        "field_diffs": field_diffs,
                        "identity_warnings": identity_warnings,
                        "normalized_source": norm_a,
                        "normalized_target": norm_b,
                        "raw_source": raw_a,
                        "raw_target": raw_b,
                    }
                )

        return {
            "generated_at": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
            "timestamp": int(time.time()),
            "tenant_a_name": tenant_a_name,
            "tenant_b_name": tenant_b_name,
            "summary": summary_counts,
            "category_breakdown": category_breakdown,
            "items": diff_items,
            "lookup_tables": {
                "a_id_to_name": a_id_to_name,
                "a_name_to_id": a_name_to_id,
                "b_id_to_name": b_id_to_name,
                "b_name_to_id": b_name_to_id,
            },
        }

    def _classify_pair(
        self,
        norm_a: Optional[Dict[str, Any]],
        norm_b: Optional[Dict[str, Any]],
        is_predefined: bool,
    ):
        if norm_a is not None and norm_b is None:
            action = "UPDATE (PUT Predefined)" if is_predefined else "ADD (POST)"
            field_diffs = [
                {
                    "field": k,
                    "source_value": v,
                    "target_value": None,
                    "change_type": "ADDED",
                }
                for k, v in sorted(norm_a.items())
            ]
            return "MISSING_IN_TARGET", action, field_diffs

        if norm_a is None and norm_b is not None:
            action = "SKIP (Predefined Safeguard)" if is_predefined else "REMOVE (DELETE)"
            field_diffs = [
                {
                    "field": k,
                    "source_value": None,
                    "target_value": v,
                    "change_type": "REMOVED",
                }
                for k, v in sorted(norm_b.items())
            ]
            return "EXTRA_IN_TARGET", action, field_diffs

        # Both exist -> compare field by field
        field_diffs = []
        all_keys = sorted(set((norm_a or {}).keys()).union(set((norm_b or {}).keys())))
        for k in all_keys:
            val_a = (norm_a or {}).get(k)
            val_b = (norm_b or {}).get(k)
            if val_a != val_b:
                field_diffs.append(
                    {
                        "field": k,
                        "source_value": val_a,
                        "target_value": val_b,
                        "change_type": "MODIFIED",
                    }
                )

        if field_diffs:
            return "MODIFIED", "UPDATE (PUT)", field_diffs

        return "UNCHANGED", "NONE", []

    def _check_identity_dependencies(
        self,
        raw_a: Optional[Dict[str, Any]],
        meta: Dict[str, Any],
        a_id_to_name: Dict[str, Dict[Any, str]],
        b_name_to_id: Dict[str, Dict[str, Any]],
    ) -> List[str]:
        """
        Checks if a source rule/object references SCIM Users, Groups, or Departments
        that do not exist in Tenant B.
        """
        if not raw_a:
            return []
        warnings: List[str] = []
        ref_fields = meta.get("reference_fields", {})
        for field_name, ref_spec in ref_fields.items():
            if not ref_spec.get("is_identity"):
                continue
            target_res = ref_spec.get("target_resource", "")
            val = raw_a.get(field_name)
            if not isinstance(val, list):
                continue
            for entry in val:
                if isinstance(entry, dict):
                    obj_name = (
                        a_id_to_name.get(target_res, {}).get(entry.get("id"))
                        or entry.get("name")
                        or str(entry.get("id"))
                    )
                    if obj_name not in b_name_to_id.get(target_res, {}):
                        warnings.append(
                            f"Missing {target_res[:-1].title()} '{obj_name}' in Target Tenant B"
                        )
        return warnings

    # ==========================================================================
    # EXPORT FORMATTERS: CSV, STANDALONE HTML, AND EXECUTIVE PDF
    # ==========================================================================

    def export_csv(self, comparison_result: Dict[str, Any]) -> str:
        """
        Generates a complete CSV report of all comparison items and returns the file path.
        """
        filename = f"zia_diff_report_{comparison_result['timestamp']}.csv"
        filepath = os.path.join(self.export_dir, filename)

        with open(filepath, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(
                [
                    "Tier",
                    "Category",
                    "Resource Type",
                    "Object / Rule Name",
                    "Diff Status",
                    "Recommended Action",
                    "Predefined Object",
                    "Source Order",
                    "Target Order",
                    "Changed Fields Count",
                    "Field-Level Differences (Source vs Target)",
                    "Identity Pre-Flight Warnings",
                ]
            )
            for item in comparison_result.get("items", []):
                diffs_summary = "; ".join(
                    [
                        f"{d['field']}: [A={json.dumps(d['source_value'])} | B={json.dumps(d['target_value'])}]"
                        for d in item.get("field_diffs", [])
                    ]
                )
                writer.writerow(
                    [
                        f"Tier {item['tier']}",
                        item["category"],
                        item["resource_label"],
                        item["object_name"],
                        item["status"],
                        item["recommended_action"],
                        "Yes" if item["is_predefined"] else "No",
                        item["source_order"] or "-",
                        item["target_order"] or "-",
                        len(item.get("field_diffs", [])),
                        diffs_summary or "No differences (Identical)",
                        " | ".join(item.get("identity_warnings", [])) or "None",
                    ]
                )
        return filepath

    def export_html(self, comparison_result: Dict[str, Any]) -> str:
        """
        Generates a self-contained, offline-viewable HTML report with embedded CSS.
        """
        filename = f"zia_diff_report_{comparison_result['timestamp']}.html"
        filepath = os.path.join(self.export_dir, filename)
        summary = comparison_result["summary"]

        rows_html = []
        for item in comparison_result.get("items", []):
            status = item["status"]
            badge_class = {
                "MISSING_IN_TARGET": "badge-missing",
                "MODIFIED": "badge-modified",
                "EXTRA_IN_TARGET": "badge-extra",
                "UNCHANGED": "badge-unchanged",
            }.get(status, "badge-unchanged")

            field_rows = []
            for d in item.get("field_diffs", []):
                src_str = html.escape(json.dumps(d["source_value"], indent=2))
                tgt_str = html.escape(json.dumps(d["target_value"], indent=2))
                field_rows.append(
                    f"<tr><td><strong>{html.escape(d['field'])}</strong></td>"
                    f"<td><pre>{src_str}</pre></td>"
                    f"<td><pre>{tgt_str}</pre></td></tr>"
                )
            details_table = (
                "<table class='inner-table'><thead><tr><th>Attribute</th><th>Source (Tenant A)</th><th>Target (Tenant B)</th></tr></thead>"
                f"<tbody>{''.join(field_rows)}</tbody></table>"
                if field_rows
                else "<em>Normalized configurations are 100% identical.</em>"
            )

            rows_html.append(
                f"""
                <tr>
                    <td>Tier {item['tier']}</td>
                    <td>{html.escape(item['category'])}</td>
                    <td>{html.escape(item['resource_label'])}</td>
                    <td><strong>{html.escape(item['object_name'])}</strong></td>
                    <td><span class="badge {badge_class}">{status}</span></td>
                    <td>{html.escape(item['recommended_action'])}</td>
                    <td>{details_table}</td>
                </tr>
                """
            )

        html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>ZS-Config ZIA Diff & Remediation Report</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 24px; background: #f8fafc; color: #0f172a; }}
  .header {{ background: #003366; color: #fff; padding: 20px 28px; border-radius: 8px; margin-bottom: 20px; }}
  .summary-grid {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin-bottom: 24px; }}
  .card {{ background: #fff; padding: 16px; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); text-align: center; }}
  .card h3 {{ margin: 0 0 6px 0; font-size: 13px; color: #475569; text-transform: uppercase; }}
  .card .num {{ font-size: 26px; font-weight: 700; }}
  table.main-table {{ width: 100%; border-collapse: collapse; background: #fff; border-radius: 8px; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,0.08); }}
  table.main-table th, table.main-table td {{ border: 1px solid #e2e8f0; padding: 10px 12px; text-align: left; vertical-align: top; font-size: 13px; }}
  table.main-table th {{ background: #f1f5f9; font-weight: 600; }}
  table.inner-table {{ width: 100%; border-collapse: collapse; margin-top: 4px; }}
  table.inner-table th, table.inner-table td {{ border: 1px solid #cbd5e1; padding: 6px; font-size: 12px; }}
  pre {{ margin: 0; white-space: pre-wrap; word-break: break-word; font-family: monospace; font-size: 11px; }}
  .badge {{ padding: 4px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; display: inline-block; }}
  .badge-missing {{ background: #dcfce7; color: #166534; }}
  .badge-modified {{ background: #fef9c3; color: #854d0e; }}
  .badge-extra {{ background: #fee2e2; color: #991b1b; }}
  .badge-unchanged {{ background: #e2e8f0; color: #475569; }}
</style>
</head>
<body>
  <div class="header">
    <h1 style="margin:0 0 6px 0;">ZS-Config ZIA Diff &amp; Remediation Studio Report</h1>
    <div>Source: <strong>{html.escape(comparison_result['tenant_a_name'])}</strong> &rarr; Target: <strong>{html.escape(comparison_result['tenant_b_name'])}</strong> | Generated: {comparison_result['generated_at']}</div>
  </div>
  <div class="summary-grid">
    <div class="card"><h3>Total Evaluated</h3><div class="num">{summary['total_compared']}</div></div>
    <div class="card"><h3>Missing in Target (Add)</h3><div class="num" style="color:#166534;">{summary['MISSING_IN_TARGET']}</div></div>
    <div class="card"><h3>Modified (Update)</h3><div class="num" style="color:#854d0e;">{summary['MODIFIED']}</div></div>
    <div class="card"><h3>Extra in Target (Remove)</h3><div class="num" style="color:#991b1b;">{summary['EXTRA_IN_TARGET']}</div></div>
    <div class="card"><h3>Unchanged (In Sync)</h3><div class="num" style="color:#475569;">{summary['UNCHANGED']}</div></div>
  </div>
  <table class="main-table">
    <thead>
      <tr>
        <th>Tier</th>
        <th>Category</th>
        <th>Resource Type</th>
        <th>Object Name</th>
        <th>Status</th>
        <th>Action</th>
        <th>Normalized Field Comparison (Source vs. Target)</th>
      </tr>
    </thead>
    <tbody>
      {''.join(rows_html)}
    </tbody>
  </table>
</body>
</html>"""

        with open(filepath, "w", encoding="utf-8") as f:
            f.write(html_doc)
        return filepath

    def export_pdf(self, comparison_result: Dict[str, Any]) -> str:
        """
        Generates a formatted landscape PDF executive & technical report using ReportLab.
        """
        filename = f"zia_diff_report_{comparison_result['timestamp']}.pdf"
        filepath = os.path.join(self.export_dir, filename)

        doc = SimpleDocTemplate(
            filepath,
            pagesize=landscape(letter),
            leftMargin=24,
            rightMargin=24,
            topMargin=24,
            bottomMargin=24,
        )
        styles = getSampleStyleSheet()
        cell_style = ParagraphStyle(
            "CellStyle",
            parent=styles["Normal"],
            fontSize=8,
            leading=10,
        )
        title_style = styles["Heading1"]
        subtitle_style = styles["Normal"]

        elements = [
            Paragraph("ZS-Config ZIA Diff & Remediation Studio Report", title_style),
            Paragraph(
                f"<b>Source (Golden):</b> {html.escape(comparison_result['tenant_a_name'])} | "
                f"<b>Target:</b> {html.escape(comparison_result['tenant_b_name'])} | "
                f"<b>Generated:</b> {comparison_result['generated_at']}",
                subtitle_style,
            ),
            Spacer(1, 12),
        ]

        summary = comparison_result["summary"]
        summary_data = [
            [
                "Total Evaluated",
                "Missing in Target (Add)",
                "Modified (Update)",
                "Extra in Target (Remove)",
                "Unchanged (In Sync)",
            ],
            [
                str(summary["total_compared"]),
                str(summary["MISSING_IN_TARGET"]),
                str(summary["MODIFIED"]),
                str(summary["EXTRA_IN_TARGET"]),
                str(summary["UNCHANGED"]),
            ],
        ]
        summary_table = Table(summary_data, colWidths=[140, 140, 140, 140, 140])
        summary_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#003366")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                    ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 10),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                    ("TOPPADDING", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ]
            )
        )
        elements.append(summary_table)
        elements.append(Spacer(1, 16))

        table_rows = [
            [
                "Tier",
                "Category",
                "Object / Rule Name",
                "Status",
                "Recommended Action",
                "Field-Level Differences",
            ]
        ]

        for item in comparison_result.get("items", []):
            diff_lines = []
            for d in item.get("field_diffs", [])[:6]:
                diff_lines.append(
                    f"<b>{html.escape(str(d['field']))}</b>: "
                    f"A={html.escape(json.dumps(d['source_value']))[:80]} | "
                    f"B={html.escape(json.dumps(d['target_value']))[:80]}"
                )
            diff_text = "<br/>".join(diff_lines) if diff_lines else "Identical"

            table_rows.append(
                [
                    Paragraph(f"Tier {item['tier']}", cell_style),
                    Paragraph(html.escape(item["resource_label"]), cell_style),
                    Paragraph(f"<b>{html.escape(item['object_name'])}</b>", cell_style),
                    Paragraph(item["status"], cell_style),
                    Paragraph(html.escape(item["recommended_action"]), cell_style),
                    Paragraph(diff_text, cell_style),
                ]
            )

        detail_table = Table(table_rows, colWidths=[45, 120, 150, 95, 100, 230], repeatRows=1)
        detail_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, 0), 9),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                ]
            )
        )
        elements.append(detail_table)
        doc.build(elements)
        return filepath
