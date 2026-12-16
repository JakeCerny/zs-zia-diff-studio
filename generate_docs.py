"""
Automated Microsoft Word (.docx) Documentation Generator for:
1. ZIA_Diff_Tool_Admin_Setup_Guide.docx (with [SCREENSHOT PLACEHOLDER] callout boxes)
2. ZIA_Diff_Tool_User_QuickStart_Guide.docx
"""

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Inches, Pt, RGBColor


def _add_title_banner(doc: Document, title_text: str, subtitle_text: str) -> None:
    title = doc.add_heading(title_text, level=0)
    title.alignment = WD_ALIGN_PARAGRAPH.LEFT
    for run in title.runs:
        run.font.color.rgb = RGBColor(0, 43, 92)

    sub = doc.add_paragraph(subtitle_text)
    for run in sub.runs:
        run.font.italic = True
        run.font.size = Pt(11)
        run.font.color.rgb = RGBColor(71, 85, 105)
    doc.add_paragraph("_" * 72)


def _add_screenshot_placeholder(doc: Document, caption: str, instructions: str) -> None:
    table = doc.add_table(rows=1, cols=1)
    table.style = "Table Grid"
    cell = table.cell(0, 0)
    p1 = cell.add_paragraph()
    p1.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r1 = p1.add_run(f"\n📸 [SCREENSHOT PLACEHOLDER: {caption}]\n")
    r1.bold = True
    r1.font.color.rgb = RGBColor(180, 83, 9)
    r1.font.size = Pt(11)

    p2 = cell.add_paragraph()
    p2.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r2 = p2.add_run(f"How to capture: {instructions}\n")
    r2.italic = True
    r2.font.size = Pt(9.5)
    r2.font.color.rgb = RGBColor(71, 85, 105)
    doc.add_paragraph()


def generate_admin_setup_guide(filename: str = "ZIA_Diff_Tool_Admin_Setup_Guide.docx") -> str:
    doc = Document()
    _add_title_banner(
        doc,
        "ZS-Config ZIA Diff & Remediation Studio — Admin Setup Guide",
        "Complete Administrator Guide for Zscaler OneAPI (ZIdentity), Legacy ZIA API Keys, and Docker Deployment",
    )

    doc.add_heading("1. Overview & Architecture", level=1)
    doc.add_paragraph(
        "The ZS-Config ZIA Diff & Remediation Studio is a 100% deterministic, self-contained Docker web application "
        "that extracts, normalizes, compares, and synchronizes Zscaler Internet Access (ZIA) configurations between "
        "a Golden Reference Tenant (Tenant A) and a Target Tenant (Tenant B). No external AI or LLM access is required."
    )

    doc.add_heading("2. Option A: Configuring Zscaler OneAPI (ZIdentity OAuth2 - Recommended)", level=1)
    doc.add_paragraph(
        "Follow these steps in both Tenant A and Tenant B if your organization is enabled for ZIdentity and OneAPI:"
    )
    steps_oneapi = [
        "Log into your ZIdentity Admin Portal (https://<your-vanity>.zslogin.net).",
        "Navigate to Administration > API Clients (or Integration > API Clients).",
        "Click '+ Add API Client' and name it 'ZS-Config-ZIA-Diff-Studio'.",
        "Assign ZIA API Role Scopes: Read-Only for Tenant A (Golden Source), and Full Admin/Read-Write for Tenant B (Target).",
        "Copy the generated Client ID, Client Secret, and note your Vanity Domain.",
    ]
    for s in steps_oneapi:
        doc.add_paragraph(s, style="List Number")

    _add_screenshot_placeholder(
        doc,
        "ZIdentity OneAPI Client Credentials Setup",
        "In the ZIdentity Admin Portal, go to Administration > API Clients, open your API Client showing the Client ID and ZIA API scopes, and paste a screenshot here.",
    )

    doc.add_heading("3. Option B: Configuring Legacy ZIA API Credentials (Fallback)", level=1)
    doc.add_paragraph(
        "If your tenant uses traditional ZIA API keys instead of OneAPI, follow these steps inside the ZIA Admin Portal:"
    )
    steps_legacy = [
        "Log into the ZIA Admin Portal (e.g., https://admin.zscaler.net or https://admin.zscloud.net).",
        "Navigate to Administration > Cloud Service API Security.",
        "Under the API Key tab, copy your 12-character Organization API Key (or click Add API Key if none exists).",
        "Navigate to Administration > Administrator Management and create a dedicated API Administrator account.",
        "Activate your ZIA configuration changes (Click 'Activation > Activate').",
    ]
    for s in steps_legacy:
        doc.add_paragraph(s, style="List Number")

    _add_screenshot_placeholder(
        doc,
        "ZIA Cloud Service API Security Key Screen",
        "In the ZIA Admin Portal, navigate to Administration > Cloud Service API Security, blur out the middle characters of your API key, and paste the screenshot here.",
    )

    doc.add_heading("4. Deploying the Container with Docker Compose", level=1)
    doc.add_paragraph(
        "1. Install Docker Desktop (Windows/Mac) or Docker Engine + Compose (Linux).\n"
        "2. Double-click 'start.bat' (Windows) or run './start.sh' (Mac/Linux).\n"
        "3. Open your browser to http://localhost:8000.\n"
        "4. Click 'Tenant Connections' in the top-right bar to enter and test your Tenant A and Tenant B credentials."
    )

    _add_screenshot_placeholder(
        doc,
        "Studio Web UI Tenant Connection Manager Modal",
        "Open http://localhost:8000, click 'Tenant Connections' in the top right, and capture the modal showing Tenant A and Tenant B side-by-side.",
    )

    doc.save(filename)
    return filename


def generate_user_quickstart_guide(filename: str = "ZIA_Diff_Tool_User_QuickStart_Guide.docx") -> str:
    doc = Document()
    _add_title_banner(
        doc,
        "ZS-Config ZIA Diff & Remediation Studio — User QuickStart Guide",
        "Step-by-Step Operational Guide for Comparing ZIA Tenants, Exporting Audit Reports, and Running Topological Sync",
    )

    doc.add_heading("1. Running a Normalized Tenant Comparison", level=1)
    doc.add_paragraph(
        "1. Open http://localhost:8000 in your web browser.\n"
        "2. Click 'Compare Live Tenants' (or 'Reset Demo Sandbox' to practice in the offline sandbox).\n"
        "3. The Normalizer automatically strips internal database IDs and resolves foreign keys (Locations, Groups, "
        "URL Categories, DLP Dictionaries, Network Services) to canonical names so identical rules never show false diffs."
    )

    _add_screenshot_placeholder(
        doc,
        "Main Comparison Matrix & KPI Summary Cards",
        "Capture the main dashboard at http://localhost:8000 showing the 5 KPI cards (Total, Missing, Modified, Extra, Unchanged) and the comparison table.",
    )

    doc.add_heading("2. Inspecting Side-by-Side Field Differences", level=1)
    doc.add_paragraph(
        "Click the '▼ View Diff' button on any row to expand a color-coded side-by-side table showing exact "
        "Source (Tenant A) vs. Target (Tenant B) attribute values."
    )

    _add_screenshot_placeholder(
        doc,
        "Expanded Side-by-Side Attribute Diff View",
        "Click '▼ View Diff' on a MODIFIED row (such as '01-Allow-DevOps-Sanctioned-GenAI') and capture the expanded green/red comparison panel.",
    )

    doc.add_heading("3. Exporting Executive & Technical Reports (HTML, CSV, PDF)", level=1)
    doc.add_paragraph(
        "Use the green export buttons in the top-right navigation bar ('⬇ HTML', '⬇ CSV', '⬇ PDF') to download "
        "standalone audit reports for change-control review."
    )

    doc.add_heading("4. Executing Dry-Run Pre-Flight & Topological Remediation", level=1)
    doc.add_paragraph(
        "1. Check the boxes next to the objects/rules you wish to synchronize (or use '+ All Missing' / '+ All Modified').\n"
        "2. Click '🚀 Dry-Run Pre-Flight & Remediate Selected'.\n"
        "3. Review any SCIM Identity warnings or unselected Tier 1/2 object dependencies.\n"
        "4. Choose whether to 'Omit Missing SCIM Reference' or 'Skip Rule'.\n"
        "5. Click '⚡ Confirm & Execute Topological Remediation' to push changes in strict Tier 1 -> Tier 2 -> Tier 3 -> Tier 4 order."
    )

    _add_screenshot_placeholder(
        doc,
        "Dry-Run Pre-Flight & Topological Execution Modal",
        "Click 'Dry-Run Pre-Flight & Remediate Selected' and capture the modal showing the numbered DAG execution steps and SCIM warning banner.",
    )

    doc.save(filename)
    return filename


if __name__ == "__main__":
    f1 = generate_admin_setup_guide()
    f2 = generate_user_quickstart_guide()
    print(f"✅ Successfully generated Word guides:\n  - {f1}\n  - {f2}")
