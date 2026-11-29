
import argparse
import json
import sys
from pathlib import Path

from scanner import scan_pdf
from sanitizer import sanitize_pdf
from verify import verify_sanitized_pdf


def main():

    parser = argparse.ArgumentParser(
        prog="PDF Attachment Guard",
        description=(
            "PDF Attachment Guard - "
            "Detect, sanitize and verify suspicious PDF content."
        )
    )

    parser.add_argument(
        "file",
        help="Path to the PDF file to scan."
    )

    parser.add_argument(
        "--sanitize",
        action="store_true",
        help="Create a sanitized PDF copy."
    )

    parser.add_argument(
        "--json",
        action="store_true",
        help="Display results in JSON format."
    )

    args = parser.parse_args()

    pdf_path = Path(args.file)

    # 1. Validate input file
    if not pdf_path.is_file():
        parser.error(f"PDF file not found: {pdf_path}")

    if pdf_path.suffix.lower() != ".pdf":
        parser.error("The supplied file must have a .pdf extension.")

    try:

        # 2. Scan original PDF
        print("Scanning PDF...", file=sys.stderr) if not args.json else None

        result = scan_pdf(pdf_path)

        # 3. Sanitize PDF if requested
        if args.sanitize:

            output_path = pdf_path.with_name(
                f"clean_{pdf_path.name}"
            )

            if output_path.resolve() == pdf_path.resolve():
                raise ValueError(
                    "Output file cannot overwrite the original PDF."
                )

            print(
                "Sanitizing PDF...",
                file=sys.stderr
            ) if not args.json else None

            clean_result = sanitize_pdf(
                pdf_path,
                output_path
            )

            result["sanitization"] = clean_result

            # 4. Verify sanitized PDF
            print(
                "Verifying sanitized PDF...",
                file=sys.stderr
            ) if not args.json else None

            verification = verify_sanitized_pdf(
                result,
                output_path
            )

            result["verification"] = verification

        # 5. JSON output
        if args.json:

            print(json.dumps(result, indent=4))

        # 6. Normal terminal output
        else:

            print("\n" + "=" * 55)
            print("             PDF ATTACHMENT GUARD")
            print("=" * 55)

            print(f"\nFile: {result['file']}")
            print(f"SHA256: {result['sha256']}")
            print(f"Verdict: {result['verdict']}")
            print(f"Risk Score: {result['risk_score']}")
            print(f"Pages: {result['pages']}")

            # Display scan findings
            print("\n========== SECURITY FINDINGS ==========")

            if result["findings"]:

                for finding in result["findings"]:

                    print(
                        f"[{finding['severity']}] "
                        f"{finding['rule']} "
                        f"x{finding['count']} - "
                        f"{finding['description']}"
                    )

            else:
                print("No suspicious features detected by current rules.")

            # Display sanitization report
            if "sanitization" in result:

                sanitization = result["sanitization"]

                print("\n========== SANITIZATION REPORT ==========")

                print(f"Output: {sanitization['output']}")
                print(f"Total removed: {sanitization['total_removed']}")

                if sanitization["removed"]:

                    for item in sanitization["removed"]:
                        print(f" - {item}")

                else:
                    print("No selected features were removed.")

            # Display verification report
            if "verification" in result:

                verification = result["verification"]

                print("\n========== VERIFICATION REPORT ==========")

                print(
                    f"Original risk score: "
                    f"{verification['original_risk_score']}"
                )

                print(
                    f"Sanitized risk score: "
                    f"{verification['sanitized_risk_score']}"
                )

                print(
                    f"Risk reduction: "
                    f"{verification['reduction_percentage']}%"
                )

                print(
                    f"Verification status: "
                    f"{verification['verification_status']}"
                )

                print("\nRemaining findings:")

                if verification["remaining_findings"]:

                    for finding in verification["remaining_findings"]:

                        print(
                            f" [{finding['severity']}] "
                            f"{finding['rule']} "
                            f"x{finding['count']}"
                        )

                else:
                    print("No suspicious features detected by current rules.")

            print("\n" + "=" * 55)
            print("              SCAN COMPLETED")
            print("=" * 55)

            print(
                "\nNote: A clean scan does not guarantee "
                "that a PDF is completely safe."
            )

    except Exception as error:

        print(
            f"\n[ERROR] {error}",
            file=sys.stderr
        )

        sys.exit(1)


if __name__ == "__main__":
    main()
