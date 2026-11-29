
import re
import hashlib
from pathlib import Path
from pypdf import PdfReader

# Patterns that indicate active content or risky behaviour
SUSPICIOUS_PATTERNS = {
    "javascript_action": rb"/JavaScript|/JS\b",
    "open_action": rb"/OpenAction",
    "additional_actions": rb"/AA\b",
    "acroform": rb"/AcroForm",
    "xfa": rb"/XFA",
    "submit_form": rb"/submitform",
    "app_alert_response": rb"/app\.(alert|response|prompt)",
    "launch_url": rb"/launchURL|getURL",
    "embedded_file": rb"/EmbeddedFile|/Filespec",
    "external_url": rb"/https?://",
}

SEVERITY = {
    "javascript_action": "CRITICAL",
    "open_action": "HIGH",
    "additional_actions": "HIGH",
    "acroform": "MEDIUM",
    "xfa": "MEDIUM",
    "submit_form": "CRITICAL",
    "app_alert_response": "HIGH",
    "launch_url": "HIGH",
    "embedded_file": "MEDIUM",
    "external_url": "LOW",
}


def hash_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def scan_pdf(path: Path) -> dict:
    path = Path(path)
    raw = path.read_bytes()
    findings = []
    page_count = 0

    # 1. Raw byte scan
    for name, pattern in SUSPICIOUS_PATTERNS.items():
        matches = re.findall(
            pattern,
            raw,
            flags=re.IGNORECASE
        )

        if matches:
            findings.append({
                "rule": name,
                "severity": SEVERITY[name],
                "count": len(matches),
                "source": "raw_bytes",
                "description": (
                    f"Found {len(matches)} occurrence(s) of {name}"
                )
            })

    # 2. Structural scan via pypdf
    try:
        reader = PdfReader(str(path))
        root = reader.trailer.get("/Root", {})

        # Check catalog-level actions
        if "/OpenAction" in root:
            findings.append({
                "rule": "open_action_catalog",
                "severity": "HIGH",
                "count": 1,
                "source": "catalog",
                "description": "Catalog has /OpenAction"
            })

        if "/AA" in root:
            findings.append({
                "rule": "additional_actions_catalog",
                "severity": "HIGH",
                "count": 1,
                "source": "catalog",
                "description": "Catalog has /AA"
            })

        if "/Names" in root:
            names = root["/Names"].get_object()

            if "/JavaScript" in names:
                findings.append({
                    "rule": "javascript_names_catalog",
                    "severity": "CRITICAL",
                    "count": 1,
                    "source": "names_tree",
                    "description": (
                        "Document-level JavaScript in Names tree"
                    )
                })

        # Check for AcroForm
        if "/AcroForm" in root:
            findings.append({
                "rule": "acroform_present",
                "severity": "MEDIUM",
                "count": 1,
                "source": "catalog",
                "description": "AcroForm present - may contain form actions"
            })

        page_count = len(reader.pages)

    except Exception as e:
        findings.append({
            "rule": "parse_error",
            "severity": "INFO",
            "count": 1,
            "source": "parser",
            "description": f"Parser error: {e}"
        })

    # 3. Verdict
    has_critical = any(
        f["severity"] == "CRITICAL" for f in findings
    )

    has_high = any(
        f["severity"] == "HIGH" for f in findings
    )

    verdict = (
        "BLOCK" if has_critical
        else "WARN" if has_high
        else "ALLOW"
    )

    # 4. Risk score
    risk_weights = {
        "CRITICAL": 10,
        "HIGH": 5,
        "MEDIUM": 2,
        "LOW": 1,
        "INFO": 0
    }

    risk_score = sum(
        risk_weights[f["severity"]] * f["count"]
        for f in findings
    )

    return {
        "file": path.name,
        "sha256": hash_file(path),
        "findings": findings,
        "verdict": verdict,
        "pages": page_count,
        "risk_score": risk_score
    }
