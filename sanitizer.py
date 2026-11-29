
from pathlib import Path
from pypdf import PdfReader, PdfWriter

# Catalog keys to remove
DANGEROUS_CATALOG_KEYS = [
    "/OpenAction",
    "/AA",
    "/AcroForm",
    "/Names"
]


def sanitize_pdf(input_path: str | Path,
                 output_path: str | Path) -> dict:

    input_path = Path(input_path)
    output_path = Path(output_path)

    if not input_path.is_file():
        raise FileNotFoundError(f"PDF not found: {input_path}")

    if input_path.resolve() == output_path.resolve():
        raise ValueError("Input and output files must be different.")

    reader = PdfReader(str(input_path), strict=False)
    writer = PdfWriter()

    removed = []

    # 1. Copy pages and remove page-level actions
    for page_number, page in enumerate(reader.pages, start=1):

        page_obj = page.get_object()

        # Remove page-level additional actions
        if "/AA" in page_obj:
            del page_obj["/AA"]
            removed.append(f"Page {page_number}: /AA")

        # Remove annotations (including links and form widgets)
        if "/Annots" in page_obj:
            del page_obj["/Annots"]
            removed.append(f"Page {page_number}: /Annots")

        # Add each page exactly once
        writer.add_page(page)

    # 2. Remove catalog-level dangerous entries
    root = writer._root_object

    for key in DANGEROUS_CATALOG_KEYS:

        if key in root:
            del root[key]
            removed.append(f"Catalog: {key}")

    # 3. Write sanitized PDF
    with open(output_path, "wb") as f:
        writer.write(f)

    # 4. Return sanitization report
    return {
        "input": input_path.name,
        "output": output_path.name,
        "removed": removed,
        "total_removed": len(removed),
        "note": (
            "Sanitized copy created. "
            "Validate the output and render it in a "
            "JavaScript-disabled PDF viewer."
        )
    }
