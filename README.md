# PDF Attachment Guard

**A Python-based PDF Security Scanner, Sanitizer and Verification Tool**

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![Security](https://img.shields.io/badge/Category-Cybersecurity-red)
![Status](https://img.shields.io/badge/Status-Development-orange)

## 1. Project Overview

PDF Attachment Guard is a Python-based cybersecurity tool designed to identify potentially suspicious and dangerous features within PDF documents.

PDF documents can contain active content, JavaScript, embedded files, automatic actions and other interactive elements that may introduce security risks when opened.

This project uses raw-byte pattern matching and structural PDF analysis to inspect documents, identify suspicious features, calculate risk scores, and generate security findings.

It also provides PDF sanitization capabilities to remove selected active-content entries and a verification module that rescans sanitized documents to evaluate the changes.

## 2. Project Objectives

The main objectives of this project are:

- Detect potentially suspicious JavaScript within PDF documents.
- Identify dangerous PDF actions and interactive elements.
- Inspect PDF structures for potentially risky features.
- Calculate security risk scores based on detected findings.
- Remove selected active-content entries from PDF documents.
- Verify sanitized documents through a second scan.
- Generate structured JSON security reports.

## 3. Features

| Feature | Description |
|---|---|
| JavaScript Detection | Detects JavaScript-related PDF entries. |
| OpenAction Detection | Identifies automatic document actions. |
| Additional Actions | Detects additional PDF action entries. |
| AcroForm Detection | Identifies interactive PDF forms. |
| XFA Detection | Identifies XML Forms Architecture entries. |
| Embedded File Detection | Identifies embedded-file references. |
| External URL Detection | Detects URL patterns in PDF data. |
| SHA-256 Hashing | Generates file fingerprints. |
| Risk Scoring | Assigns scores based on finding severity. |
| PDF Sanitization | Removes selected active-content entries. |
| Verification | Rescans sanitized PDFs and compares findings. |
| JSON Reporting | Produces machine-readable security reports. |

## 4. Project Structure

```text
PDF-Attachment-Guard/
│
├── scanner.py
├── sanitizer.py
├── verify.py
├── main.py
│
├── requirements.txt
├── README.md
├── .gitignore
│
└── tests/
```

### Python Files Explained

**scanner.py**

Responsible for PDF security analysis. It performs raw-byte scanning and structural inspection using the pypdf library.

**sanitizer.py**

Responsible for creating a sanitized PDF copy by removing selected catalog-level and page-level entries.

**verify.py**

Rescans the sanitized PDF, compares its findings with the original scan, and calculates the change in risk score.

**main.py**

The main command-line interface. It connects the scanner, sanitizer and verification modules into one workflow.

## 5. Technologies Used

- Python 3.10 or later
- pypdf
- hashlib
- argparse
- pathlib
- json
- re

## 6. Installation and Setup

Follow these instructions to install and run PDF Attachment Guard.

### Prerequisites

Before installing the project, ensure you have:

- Python 3.10 or later installed.
- Git installed.
- PowerShell (Windows) or a terminal (Linux).

Check your Python installation:

```bash
python --version
```

Check Git:

```bash
git --version
```

### Step 1: Clone the Repository

Open your terminal and run:

```bash
git clone https://github.com/mrcalm39/pdf-attachment-guard.git
```

Replace `mrcalm39` with your GitHub username.

### Step 2: Navigate into the Project Directory

```bash
cd PDF-Attachment-Guard
```

### Step 3: Create a Virtual Environment

```bash
python -m venv .venv
```

### Step 4: Activate the Virtual Environment

**Windows PowerShell:**

```powershell
.venv\Scripts\Activate.ps1
```

**Linux / Kali Linux / Ubuntu:**

```bash
source .venv/bin/activate
```

If PowerShell blocks activation, you can run Python directly through the virtual environment instead:

```powershell
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### Step 5: Install Dependencies

Install the required Python library:

```bash
python -m pip install -r requirements.txt
```

Alternatively:

```bash
python -m pip install pypdf
```

### Step 6: Verify Installation

Check that pypdf is installed:

```bash
python -m pip show pypdf
```

Your environment is now ready.

## 7. How to Run the Tool

PDF Attachment Guard uses a command-line interface.

Place the PDF document you want to analyze inside the project directory, or provide its full file path.

For example:

```text
pdf-attachment-guard/
├── scanner.py
├── sanitizer.py
├── verify.py
├── main.py
├── sample.pdf
└── requirements.txt
```

### A. Scan a PDF Document

Run:

```bash
python main.py sample.pdf
```

This performs a security scan and displays:

- File name
- SHA-256 hash
- Security verdict
- Risk score
- Number of pages
- Detected suspicious features

### B. Generate JSON Output

Run:

```bash
python main.py sample.pdf --json
```

This produces a structured JSON report containing the scan results.

### C. Scan and Sanitize a PDF

Run:

```bash
python main.py sample.pdf --sanitize
```

This performs the following operations:

1. Scans the original PDF.
2. Identifies suspicious features.
3. Creates a sanitized copy.
4. Removes selected active-content entries.
5. Rescans the sanitized PDF.
6. Compares the original and sanitized results.

The sanitized document is saved in the same directory with the prefix:

```text
clean_sample.pdf
```

The original PDF is retained.

### D. Full Scan, Sanitization and Verification with JSON

Run:

```bash
python main.py sample.pdf --sanitize --json
```

This performs the complete workflow and displays the results in JSON format.

## 8. Security Verdicts and Risk Scoring

The scanner assigns severity levels to detected features.

| Severity | Risk Weight |
|---|---:|
| CRITICAL | 10 |
| HIGH | 5 |
| MEDIUM | 2 |
| LOW | 1 |
| INFO | 0 |

The scanner calculates its risk score using the number and severity of detected findings.

### Security Verdicts

| Verdict | Meaning |
|---|---|
| BLOCK | At least one critical finding was detected. |
| WARN | No critical finding, but at least one high-severity finding was detected. |
| ALLOW | No critical or high-severity findings were detected. |

**Important:** ALLOW does not mean that a PDF is guaranteed to be safe. It means that the current detection rules did not identify critical or high-severity findings.

## 9. Sanitization and Verification

The sanitization module removes selected PDF entries, including:

- /OpenAction
- /AA
- /AcroForm
- /Names

It also removes selected page-level entries:

- /AA
- /Annots

The verification module then rescans the sanitized document and compares the detected findings.

### Verification Status

| Status | Meaning |
|---|---|
| IMPROVED | The detected risk score decreased. |
| UNCHANGED | The detected risk score remained the same. |
| WORSENED | The detected risk score increased. |

The verification report includes:

- Original risk score
- Sanitized risk score
- Risk reduction
- Risk reduction percentage
- Original verdict
- Sanitized verdict
- Remaining findings
- Comparison of detected rules

Verification measures changes detected by the implemented scanner rules. It is not a malware-free certification.

## 10. Limitations

PDF Attachment Guard is an educational and defensive security research project.

Some limitations include:

- Detection depends on the implemented scanning patterns and structural checks.
- Legitimate PDF features may trigger security findings.
- Not every possible malicious PDF structure is currently detected.
- Sanitization may remove legitimate document functionality, including hyperlinks, annotations and interactive forms.
- A successful sanitization operation does not guarantee complete removal of malicious content.
- Risk scores are heuristic indicators and should not be treated as definitive malware classifications.

For stronger security, untrusted PDFs should also be processed in an isolated environment and rendered using a properly secured PDF viewer.

## 11. Future Improvements

Potential future development includes:

- Expanded inspection of nested PDF objects.
- More comprehensive JavaScript and action detection.
- Embedded-file analysis.
- Improved annotation and form inspection.
- Automated test cases using pytest.
- HTML and PDF security report generation.
- More advanced PDF structural validation.
- Improved risk scoring and finding deduplication.

## 12. Disclaimer

This project is developed for educational purposes, defensive cybersecurity research and authorized security testing.

Do not use it as the sole security mechanism for handling untrusted PDF documents.

Always work with copies of original documents. Test potentially malicious PDFs in an isolated environment.

The developer is not responsible for damage resulting from misuse of this software.

## 13. Author

**Developed as a Python and Cybersecurity Research Project.**

GitHub: https://github.com/mrcalm39

