# SQL Injection Scanner 🔍

A lightweight **static analysis tool** that detects potential SQL Injection vulnerabilities in source code — no runtime execution required.

Built as part of a penetration testing portfolio project.

---

## Supported Languages

| Language   | Extension |
|------------|-----------|
| PHP        | `.php`    |
| Python     | `.py`     |
| JavaScript | `.js`     |
| Java       | `.java`   |

---

## How It Works

The scanner uses a **3-phase taint analysis** approach:

1. **Input detection** — identifies lines where user-controlled data enters the application (`$_GET`, `request.args`, `req.query`, etc.)
2. **Query construction** — tracks variables where SQL strings are built dynamically via concatenation or f-strings
3. **Execution detection** — flags calls to database execution functions (`mysqli_query`, `cursor.execute`, `db.query`, etc.) that use tainted or dynamically built queries

---

## Installation

```bash
git clone https://github.com/YOUR_USERNAME/sql-injection-scanner.git
cd sql-injection-scanner
pip install -r requirements.txt
```

---

## Usage

```bash
# Scan a directory (console output)
python main.py /var/www/html

# Save report as JSON
python main.py ./target --output report.json

# Save report as plain text
python main.py ./target --output report.txt --format txt

# Quiet mode (no console output, file only)
python main.py ./target --output report.json --quiet
```

### All options

```
positional arguments:
  directory             Target directory to scan (recursive)

options:
  -o, --output FILE     Save report to a file
  -f, --format {json,txt}
                        Output format (default: auto from extension)
  -q, --quiet           Suppress console output
  -v, --version         Show version and exit
```

---

## Example Output

```
============================================================
  SQL Injection Scanner — Report
  Scanned : ./target
  Time    : 2024-11-01 14:23:05
============================================================

  Total findings : 2
  High   : 2
  Medium : 0
  Low    : 0

------------------------------------------------------------

  [High]  Finding #1
  File : login.php  (line 8)
  Desc : Dynamic SQL query built directly from user input.
  Code : $query = "SELECT * FROM users WHERE id=" . $_GET['id'];

  [High]  Finding #2
  File : login.php  (line 12)
  Desc : Executing a dynamically built query stored in $query.
  Code : mysqli_query($conn, $query);
```

---

## Running Tests

```bash
python -m pytest tests/ -v
```

---

## Project Structure

```
sql-injection-scanner/
├── scanner/
│   ├── __init__.py       # Public API
│   ├── core.py           # Taint analysis engine
│   └── reporter.py       # Console, JSON, and text output
├── tests/
│   ├── test_scanner.py   # Unit & integration tests
│   └── samples/
│       ├── vulnerable.php
│       └── clean.php
├── main.py               # CLI entry point
├── requirements.txt
├── .gitignore
└── README.md
```

---

## Limitations

- Static analysis only — no runtime execution or data-flow tracing across functions
- Inter-procedural taint (variables passed through function calls) is not tracked
- Designed for educational and portfolio use; not a replacement for tools like Semgrep or Bandit in production

---

## Author

**محمد** — Cybersecurity student | Ethical Pentesting focus  
Portfolio project demonstrating static analysis and SQL Injection methodology.
