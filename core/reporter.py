from datetime import datetime
from pathlib import Path
from fpdf import FPDF


def _pdf_safe(text):
    return str(text).encode("latin-1", "replace").decode("latin-1")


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
        solved_any = any(f.get("solved") for f in findings)

        pdf = FPDF()
        pdf.set_margins(15, 15, 15)
        pdf.set_auto_page_break(auto=True, margin=15)
        pdf.add_page()
        usable_w = pdf.w - pdf.l_margin - pdf.r_margin

        # Header Banner
        pdf.set_fill_color(30, 41, 59)
        pdf.set_text_color(255, 255, 255)
        pdf.set_font("Helvetica", "B", 15)
        pdf.cell(usable_w, 11, "VulnInsight - Web Security Scan Report", new_x="LMARGIN", new_y="NEXT", fill=True)
        pdf.ln(4)

        # Metadata Section
        pdf.set_text_color(15, 23, 42)
        meta_rows = [
            ("Target URL", target_url),
            ("Timestamp", now),
            ("Lab Status", "SOLVED" if solved_any else "Not Solved"),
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

        if not findings:
            pdf.set_font("Helvetica", "", 10)
            pdf.multi_cell(usable_w, 7, "No clear vulnerabilities detected.")
        else:
            for idx, item in enumerate(findings, 1):
                solved_tag = " [LAB SOLVED]" if item["solved"] else ""
                pdf.set_x(pdf.l_margin)
                pdf.set_font("Helvetica", "B", 10)
                if item["solved"]:
                    pdf.set_text_color(185, 28, 28)
                else:
                    pdf.set_text_color(30, 64, 175)
                pdf.multi_cell(
                    usable_w,
                    7,
                    _pdf_safe(f"{idx}. {item['type']} - {item['endpoint']} ({item['location']}){solved_tag}"),
                )

                pdf.set_text_color(15, 23, 42)
                codes_str = ", ".join(str(c) for c in item["status_codes"])
                payloads_str = ", ".join(item["payloads"])

                self._write_kv(pdf, "  Indicators", f"{item['reason']} (HTTP {codes_str})", label_w=28, line_h=6, font_size=9)
                self._write_kv(pdf, "  Payloads", payloads_str, label_w=28, line_h=6, font_size=9)
                self._write_kv(pdf, "  Sample URL", item["url"], label_w=28, line_h=6, font_size=9)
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
