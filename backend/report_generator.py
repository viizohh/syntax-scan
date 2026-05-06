#!/usr/bin/env python3
"""
Report generators for Markdown and PDF
"""

from typing import Dict
import tempfile
import subprocess
from pathlib import Path


class MarkdownReportGenerator:
    """Generate Markdown security report"""

    def __init__(self, results: Dict):
        self.results = results
        self.domain = results['domain']
        self.scan_id = results['scan_id']
        self.findings = results['findings']
        self.summary = results['summary']

    def generate(self) -> str:
        """Generate complete markdown report"""
        sections = [
            self._generate_header(),
            self._generate_ascii_art(),
            self._generate_summary_section(),
            self._generate_findings_section(),
            self._generate_metadata_section(),
            self._generate_footer()
        ]

        return '\n\n'.join(sections)

    def _generate_header(self) -> str:
        return f"""# Security Scan Report

**Domain**: `{self.domain}`
**Scan ID**: `{self.scan_id}`
**Scan Date**: {self.results['scan_date']}
**Report Generated**: {self.results['scan_date']}

---
"""

    def _generate_ascii_art(self) -> str:
        risk_level = self.summary['risk_level']

        # ASCII art based on risk level
        art = {
            'CRITICAL': """
```
 ██████╗██████╗ ██╗████████╗██╗ ██████╗ █████╗ ██╗
██╔════╝██╔══██╗██║╚══██╔══╝██║██╔════╝██╔══██╗██║
██║     ██████╔╝██║   ██║   ██║██║     ███████║██║
██║     ██╔══██╗██║   ██║   ██║██║     ██╔══██║██║
╚██████╗██║  ██║██║   ██║   ██║╚██████╗██║  ██║███████╗
 ╚═════╝╚═╝  ╚═╝╚═╝   ╚═╝   ╚═╝ ╚═════╝╚═╝  ╚═╝╚══════╝
```
""",
            'HIGH': """
```
██╗  ██╗██╗ ██████╗ ██╗  ██╗
██║  ██║██║██╔════╝ ██║  ██║
███████║██║██║  ███╗███████║
██╔══██║██║██║   ██║██╔══██║
██║  ██║██║╚██████╔╝██║  ██║
╚═╝  ╚═╝╚═╝ ╚═════╝ ╚═╝  ╚═╝
```
""",
            'MEDIUM': """
```
███╗   ███╗███████╗██████╗ ██╗██╗   ██╗███╗   ███╗
████╗ ████║██╔════╝██╔══██╗██║██║   ██║████╗ ████║
██╔████╔██║█████╗  ██║  ██║██║██║   ██║██╔████╔██║
██║╚██╔╝██║██╔══╝  ██║  ██║██║██║   ██║██║╚██╔╝██║
██║ ╚═╝ ██║███████╗██████╔╝██║╚██████╔╝██║ ╚═╝ ██║
╚═╝     ╚═╝╚══════╝╚═════╝ ╚═╝ ╚═════╝ ╚═╝     ╚═╝
```
""",
            'LOW': """
```
██╗      ██████╗ ██╗    ██╗
██║     ██╔═══██╗██║    ██║
██║     ██║   ██║██║ █╗ ██║
██║     ██║   ██║██║███╗██║
███████╗╚██████╔╝╚███╔███╔╝
╚══════╝ ╚═════╝  ╚══╝╚══╝
```
""",
            'GOOD': """
```
 ██████╗  ██████╗  ██████╗ ██████╗
██╔════╝ ██╔═══██╗██╔═══██╗██╔══██╗
██║  ███╗██║   ██║██║   ██║██║  ██║
██║   ██║██║   ██║██║   ██║██║  ██║
╚██████╔╝╚██████╔╝╚██████╔╝██████╔╝
 ╚═════╝  ╚═════╝  ╚═════╝ ╚═════╝
```
"""
        }

        return art.get(risk_level, art['MEDIUM'])

    def _generate_summary_section(self) -> str:
        summary = self.summary

        return f"""## Executive Summary

**Overall Risk Level**: `{summary['risk_level']}`
**Total Findings**: {summary['total_findings']}
**Subdomains Discovered**: {summary['subdomains_found']}

### Findings by Severity

| Severity | Count |
|----------|-------|
| CRITICAL | {summary['severity_counts']['CRITICAL']} |
| HIGH | {summary['severity_counts']['HIGH']} |
| MEDIUM | {summary['severity_counts']['MEDIUM']} |
| LOW | {summary['severity_counts']['LOW']} |
| INFO | {summary['severity_counts']['INFO']} |

---
"""

    def _generate_findings_section(self) -> str:
        if not self.findings:
            return """## Findings

✅ **No security issues detected!**

Your domain appears to be well-configured. Continue monitoring for new vulnerabilities.

---
"""

        # Group findings by severity
        by_severity = {
            'CRITICAL': [],
            'HIGH': [],
            'MEDIUM': [],
            'LOW': [],
            'INFO': []
        }

        for finding in self.findings:
            severity = finding.get('severity', 'INFO')
            by_severity[severity].append(finding)

        sections = ["## Detailed Findings\n"]

        for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']:
            findings = by_severity[severity]
            if not findings:
                continue

            sections.append(f"### <span class='severity-{severity.lower()}'>{severity} Severity</span> ({len(findings)} findings)\n")

            for finding in findings:
                sections.append(self._format_finding(finding))

        sections.append("---")

        return '\n'.join(sections)

    def _format_finding(self, finding: Dict) -> str:
        """Format individual finding as markdown"""
        parts = [f"#### {finding['id']}: {finding['type']}\n"]

        parts.append(f"**Description**: {finding['description']}\n")

        # Add additional context fields
        for key, value in finding.items():
            if key not in ['id', 'type', 'severity', 'description', 'remediation']:
                parts.append(f"**{key.replace('_', ' ').title()}**: `{value}`\n")

        # Add remediation if available
        if 'remediation' in finding:
            parts.append(f"**Remediation**: {finding['remediation']}\n")

        return '\n'.join(parts)

    def _generate_metadata_section(self) -> str:
        metadata = self.results['metadata']

        sections = ["## Technical Details\n"]

        # Subdomains
        if metadata['subdomains']:
            sections.append("### Discovered Subdomains\n")
            sections.append("| Subdomain | IP Address |")
            sections.append("|-----------|------------|")
            for sub in metadata['subdomains']:
                sections.append(f"| `{sub['subdomain']}` | `{sub['ip']}` |")
            sections.append("")

        # DNS Records
        if metadata['dns_records']:
            sections.append("### DNS Records\n")
            for rtype, records in metadata['dns_records'].items():
                sections.append(f"**{rtype} Records**:")
                for record in records:
                    sections.append(f"- `{record}`")
                sections.append("")

        # Technologies
        if metadata['technologies']:
            sections.append("### Detected Technologies\n")
            for tech in metadata['technologies']:
                sections.append(f"- **{tech['type'].title()}**: `{tech['name']}`")
            sections.append("")

        sections.append("---")

        return '\n'.join(sections)

    def _generate_footer(self) -> str:
        return f"""## Report Information

**Generated By**: Security Scanner v1.0
**Scan Method**: Passive reconnaissance (no active exploitation)
**Report Format**: Markdown

### Disclaimer

This report is for informational purposes only. Always verify findings and consult security professionals before making infrastructure changes.

### Next Steps

1. **Critical findings**: Address immediately
2. **High severity**: Fix within 7 days
3. **Medium severity**: Fix within 30 days
4. **Low severity**: Fix within 90 days

---

*Report generated on {self.results['scan_date']}*
"""


class PDFReportGenerator:
    """Generate PDF report from Markdown"""

    def __init__(self, results: Dict):
        self.results = results
        self.domain = results['domain']
        self.scan_id = results['scan_id']

    def generate(self) -> str:
        """Generate PDF report and return filepath"""

        # First generate markdown
        md_generator = MarkdownReportGenerator(self.results)
        markdown_content = md_generator.generate()

        # Create temporary markdown file
        md_file = tempfile.NamedTemporaryFile(
            mode='w',
            suffix='.md',
            delete=False,
            prefix=f"report-{self.domain.replace('.', '-')}-"
        )
        md_file.write(markdown_content)
        md_file.close()

        # Create PDF from markdown using pandoc
        pdf_file = tempfile.NamedTemporaryFile(
            suffix='.pdf',
            delete=False,
            prefix=f"report-{self.domain.replace('.', '-')}-"
        )
        pdf_file.close()

        try:
            # Use pandoc to convert markdown to PDF
            subprocess.run([
                'pandoc',
                md_file.name,
                '-o', pdf_file.name,
                '--pdf-engine=xelatex',
                '-V', 'geometry:margin=1in',
                '-V', 'fontsize=11pt',
                '-V', 'colorlinks=true'
            ], check=True, timeout=30)

            # Clean up markdown file
            Path(md_file.name).unlink(missing_ok=True)

            return pdf_file.name

        except subprocess.CalledProcessError:
            # Fallback: if pandoc fails, try weasyprint
            try:
                import markdown
                from weasyprint import HTML

                # Convert markdown to HTML
                html_content = markdown.markdown(
                    markdown_content,
                    extensions=['tables', 'fenced_code']
                )

                # Add basic styling with color-coded severity headers
                styled_html = f"""
                <!DOCTYPE html>
                <html>
                <head>
                    <meta charset="UTF-8">
                    <style>
                        body {{ font-family: monospace; padding: 40px; max-width: 800px; margin: 0 auto; }}
                        h1 {{ color: #000; border-bottom: 2px solid #000; }}
                        h2 {{ color: #333; margin-top: 30px; }}
                        h3 {{ margin-top: 20px; }}
                        code {{ background: #f0f0f0; padding: 2px 5px; }}
                        pre {{ background: #000; color: #0f0; padding: 15px; overflow-x: auto; }}
                        table {{ border-collapse: collapse; width: 100%; margin: 15px 0; }}
                        th, td {{ border: 1px solid #000; padding: 8px; text-align: left; }}

                        /* Color-coded severity headers */
                        .severity-critical {{ color: #cc0000; font-weight: bold; }}
                        .severity-high {{ color: #ff6600; font-weight: bold; }}
                        .severity-medium {{ color: #ff9900; font-weight: bold; }}
                        .severity-low {{ color: #009900; font-weight: bold; }}
                        .severity-info {{ color: #0066cc; font-weight: bold; }}
                    </style>
                </head>
                <body>
                {html_content}
                </body>
                </html>
                """

                HTML(string=styled_html).write_pdf(pdf_file.name)

                # Clean up markdown file
                Path(md_file.name).unlink(missing_ok=True)

                return pdf_file.name

            except Exception as e:
                # If both fail, return markdown file path instead
                print(f"PDF generation failed: {e}")
                return md_file.name


if __name__ == "__main__":
    # Test report generation
    test_results = {
        "domain": "example.com",
        "scan_id": "20260503-120000",
        "scan_date": "2026-05-03T12:00:00",
        "findings": [
            {
                "id": "HDR-001",
                "type": "missing_security_header",
                "severity": "HIGH",
                "header": "strict-transport-security",
                "description": "Missing HSTS header",
                "remediation": "Add HSTS header"
            }
        ],
        "summary": {
            "total_findings": 1,
            "severity_counts": {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "INFO": 0},
            "risk_level": "HIGH",
            "subdomains_found": 2
        },
        "metadata": {
            "subdomains": [{"subdomain": "www.example.com", "ip": "93.184.216.34"}],
            "dns_records": {},
            "technologies": []
        }
    }

    generator = MarkdownReportGenerator(test_results)
    markdown = generator.generate()
    print(markdown)
