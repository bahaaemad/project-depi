import json
from datetime import datetime
from pathlib import Path

from fpdf import FPDF


def _pdf_safe(text):
    return str(text).encode("latin-1", "replace").decode("latin-1")


SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
SEVERITY_COLOR = {
    "Critical": (153, 27, 27),
    "High": (194, 65, 12),
    "Medium": (161, 98, 7),
    "Low": (71, 85, 105),
}


class TxtReporter:
    def generate(self, target_url, fingerprint, findings, output_path):
        out_file = Path(output_path)
        if out_file.suffix.lower() != ".txt":
            out_file = out_file.with_suffix(".txt")
        out_file.parent.mkdir(parents=True, exist_ok=True)
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ordered_findings = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.get("severity", "Low"), 9))

        lines = [
            "=" * 72,
            "VulnInsight - Web Security Scan Report",
            "=" * 72,
            f"Target URL     : {target_url}",
            f"Timestamp      : {now}",
            f"Total Findings : {len(findings)}",
            f"Server         : {fingerprint['server']}",
            f"X-Powered-By   : {fingerprint['x_powered_by']}",
            f"Frameworks     : {', '.join(fingerprint['frameworks'])}",
            "-" * 72,
        ]

        if not ordered_findings:
            lines.append("No clear vulnerabilities detected.")
        else:
            for idx, item in enumerate(ordered_findings, 1):
                codes_str = ", ".join(str(c) for c in item["status_codes"])
                lines.extend(
                    [
                        f"[{idx}] [{item.get('severity', 'Low').upper()}] {item['type']} - {item['endpoint']} ({item['location']})",
                        f"    Indicators : {item['reason']} (HTTP {codes_str})",
                        f"    Payload    : {item['payload']}",
                        f"    Sample URL : {item['url']}",
                        "",
                    ]
                )

        lines.extend(
            [
                "-" * 72,
                "Remediation Guidance:",
                "- XSS : Apply context-aware output encoding and enforce a strong CSP.",
                "- SQLi: Use parameterized queries / prepared statements.",
                "=" * 72,
            ]
        )
        out_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return str(out_file)


class PdfReporter:
    def _write_kv(self, pdf, label, value, label_w=36, line_h=6, font_size=9):
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", font_size)
        pdf.cell(label_w, line_h, _pdf_safe(f"{label}:"), border=0)
        avail_w = pdf.w - pdf.r_margin - pdf.get_x()
        if avail_w < 20:
            pdf.ln(line_h)
            pdf.set_x(pdf.l_margin)
            avail_w = pdf.w - pdf.r_margin - pdf.get_x()
        pdf.set_font("Helvetica", "", font_size)
        pdf.multi_cell(avail_w, line_h, _pdf_safe(value))

    def generate(self, target_url, fingerprint, findings, output_path):
        out_file = Path(output_path)
        if out_file.suffix.lower() != ".pdf":
            out_file = out_file.with_suffix(".pdf")
        out_file.parent.mkdir(parents=True, exist_ok=True)
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        ordered_findings = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.get("severity", "Low"), 9))

        pdf = FPDF()
        pdf.set_margins(15, 15, 15)
        pdf.set_auto_page_break(auto=True, margin=15)
        pdf.add_page()
        usable_w = pdf.w - pdf.l_margin - pdf.r_margin

        pdf.set_fill_color(30, 41, 59)
        pdf.set_text_color(255, 255, 255)
        pdf.set_font("Helvetica", "B", 15)
        pdf.cell(usable_w, 11, "VulnInsight - Web Security Scan Report", new_x="LMARGIN", new_y="NEXT", fill=True)
        pdf.ln(4)

        pdf.set_text_color(15, 23, 42)
        severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        for f in findings:
            severity_counts[f.get("severity", "Low")] = severity_counts.get(f.get("severity", "Low"), 0) + 1
        severity_summary = ", ".join(f"{k}: {v}" for k, v in severity_counts.items() if v)

        meta_rows = [
            ("Target URL", target_url),
            ("Timestamp", now),
            ("Total Findings", str(len(findings))),
            ("By Severity", severity_summary or "-"),
            ("Server", fingerprint["server"]),
            ("X-Powered-By", fingerprint["x_powered_by"]),
            ("Frameworks", ", ".join(fingerprint["frameworks"])),
        ]
        for label, val in meta_rows:
            self._write_kv(pdf, label, val, label_w=36, line_h=7, font_size=10)

        pdf.ln(4)
        pdf.set_font("Helvetica", "B", 12)
        pdf.set_fill_color(241, 245, 249)
        pdf.cell(usable_w, 8, f"Findings ({len(findings)})", new_x="LMARGIN", new_y="NEXT", fill=True)
        pdf.ln(3)

        if not ordered_findings:
            pdf.set_font("Helvetica", "", 10)
            pdf.multi_cell(usable_w, 7, "No clear vulnerabilities detected.")
        else:
            for idx, item in enumerate(ordered_findings, 1):
                severity = item.get("severity", "Low")
                color = SEVERITY_COLOR.get(severity, (71, 85, 105))

                pdf.set_x(pdf.l_margin)
                pdf.set_font("Helvetica", "B", 9)
                pdf.set_fill_color(*color)
                pdf.set_text_color(255, 255, 255)
                badge_w = pdf.get_string_width(severity.upper()) + 6
                pdf.cell(badge_w, 6, _pdf_safe(severity.upper()), fill=True)
                pdf.set_text_color(30, 64, 175)
                pdf.set_font("Helvetica", "B", 10)
                pdf.cell(
                    usable_w - badge_w,
                    6,
                    _pdf_safe(f"  {idx}. {item['type']} - {item['endpoint']} ({item['location']})"),
                    new_x="LMARGIN",
                    new_y="NEXT",
                )
                pdf.ln(1)

                pdf.set_text_color(15, 23, 42)
                codes_str = ", ".join(str(c) for c in item["status_codes"])

                self._write_kv(pdf, "  Indicators", f"{item['reason']} (HTTP {codes_str})", label_w=28, line_h=6, font_size=9)
                self._write_kv(pdf, "  Payload", item["payload"], label_w=28, line_h=6, font_size=9)
                self._write_kv(pdf, "  Sample URL", item["url"], label_w=28, line_h=6, font_size=9)
                if "#" in item["payload"]:
                    self._write_kv(
                        pdf,
                        "  Note",
                        "Payload contains '#'. Pasting it raw into a browser's address bar drops "
                        "everything after '#' as a page fragment, so it will not reproduce this "
                        "result - use the Sample URL above as-is, or '-- ' instead when testing by hand.",
                        label_w=28,
                        line_h=6,
                        font_size=9,
                    )
                pdf.ln(3)

        pdf.ln(2)
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 11)
        pdf.set_fill_color(241, 245, 249)
        pdf.cell(usable_w, 8, "Remediation Guidance", new_x="LMARGIN", new_y="NEXT", fill=True)
        pdf.ln(2)
        pdf.set_font("Helvetica", "", 9)
        pdf.multi_cell(usable_w, 6, "- XSS: Apply context-aware output encoding and enforce a strong Content Security Policy (CSP).")
        pdf.multi_cell(usable_w, 6, "- SQLi: Use parameterized queries / prepared statements and avoid raw string concatenation.")

        pdf.output(str(out_file))
        return str(out_file)


class JsonReporter:
    def generate(self, target_url, fingerprint, findings, output_path):
        out_file = Path(output_path)
        if out_file.suffix.lower() != ".json":
            out_file = out_file.with_suffix(".json")
        out_file.parent.mkdir(parents=True, exist_ok=True)

        payload = {
            "target_url": target_url,
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "fingerprint": fingerprint,
            "total_findings": len(findings),
            "findings": findings,
        }
        out_file.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        return str(out_file)
