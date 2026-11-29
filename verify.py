
from pathlib import Path
from scanner import scan_pdf


def verify_sanitized_pdf(original_result: dict,
                         sanitized_path: str | Path) -> dict:

    sanitized_path = Path(sanitized_path)

    if not sanitized_path.is_file():
        raise FileNotFoundError(
            f"Sanitized PDF not found: {sanitized_path}"
        )

    # Scan the sanitized PDF again
    new_result = scan_pdf(sanitized_path)

    original_score = original_result["risk_score"]
    sanitized_score = new_result["risk_score"]

    # Compare findings by rule
    original_findings = {
        finding["rule"]: finding["count"]
        for finding in original_result["findings"]
    }

    sanitized_findings = {
        finding["rule"]: finding["count"]
        for finding in new_result["findings"]
    }

    all_rules = set(original_findings) | set(sanitized_findings)

    comparison = []

    for rule in sorted(all_rules):

        before = original_findings.get(rule, 0)
        after = sanitized_findings.get(rule, 0)

        comparison.append({
            "rule": rule,
            "original_count": before,
            "sanitized_count": after,
            "difference": before - after
        })

    # Calculate risk reduction
    risk_reduction = original_score - sanitized_score

    if original_score > 0:
        reduction_percentage = round(
            (risk_reduction / original_score) * 100, 2
        )
    else:
        reduction_percentage = 0.0

    # Determine verification result
    if sanitized_score < original_score:
        status = "IMPROVED"
    elif sanitized_score == original_score:
        status = "UNCHANGED"
    else:
        status = "WORSENED"

    return {
        "original_file": original_result["file"],
        "sanitized_file": sanitized_path.name,
        "original_risk_score": original_score,
        "sanitized_risk_score": sanitized_score,
        "risk_reduction": risk_reduction,
        "reduction_percentage": reduction_percentage,
        "original_verdict": original_result["verdict"],
        "sanitized_verdict": new_result["verdict"],
        "verification_status": status,
        "remaining_findings": new_result["findings"],
        "comparison": comparison,
        "note": (
            "Verification measures changes detected by the current "
            "scanner rules. It does not guarantee that the PDF is safe."
        )
    }
