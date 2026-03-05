"""
core.py — Static analysis engine for SQL Injection detection.

Supports: PHP, Python, JavaScript, Java
"""

import os
import re

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

SUPPORTED_EXTENSIONS = {
    '.php': 'PHP',
    '.py': 'Python',
    '.js': 'JavaScript',
    '.java': 'Java',
}

# Patterns that indicate user-controlled input per language
INPUT_PATTERNS = {
    'PHP': [
        # Direct superglobal assignment:  $var = $_GET['x']
        (r'\$(?P<var>\w+)\s*=\s*\$_(GET|POST|REQUEST|COOKIE)\s*\[', 'direct_assignment'),
        # Inline superglobal usage (not assigned to a named var)
        (r'\$_(GET|POST|REQUEST|COOKIE)\s*\[', 'inline'),
    ],
    'Python': [
        # Flask / Django request data
        (r'request\.(args|form|values|json|data)\b', 'inline'),
        # Generic input()
        (r'\binput\s*\(', 'inline'),
    ],
    'JavaScript': [
        # Express req.body / req.query / req.params
        (r'req\.(body|query|params)\b', 'inline'),
        # window.location, URLSearchParams
        (r'(window\.location\.(search|hash)|new\s+URLSearchParams)', 'inline'),
    ],
    'Java': [
        # Servlet getParameter
        (r'request\.getParameter\s*\(', 'inline'),
        # Spring @RequestParam (usually safe, but worth flagging)
        (r'@RequestParam\b', 'inline'),
    ],
}

# Patterns that indicate a dynamic SQL query is being *built*
QUERY_BUILD_PATTERNS = {
    'PHP': [
        # $query = "SELECT ... " . $var
        r'\$(?P<var>\w+)\s*=\s*["\'].*?(SELECT|INSERT|UPDATE|DELETE|DROP|UNION).*?["\']\s*\.',
        # $query .= $var  (concatenation)
        r'\$(?P<var>\w+)\s*\.=\s*\$',
        # "SELECT ... " . $_GET
        r'["\'].*?(SELECT|INSERT|UPDATE|DELETE|DROP|UNION).*?["\']\s*\.\s*\$_(GET|POST|REQUEST)',
    ],
    'Python': [
        # query = "SELECT ... " + var
        r'(?P<var>\w+)\s*=\s*[f"\']{1,3}.*?(SELECT|INSERT|UPDATE|DELETE|DROP|UNION).*?["\'{].*?%|'
        r'(?P<var2>\w+)\s*=\s*["\'].*?(SELECT|INSERT|UPDATE|DELETE|DROP|UNION).*?["\']\s*\+',
        # f-string with SQL
        r'f["\'].*?(SELECT|INSERT|UPDATE|DELETE|DROP|UNION).*?\{',
    ],
    'JavaScript': [
        # const query = `SELECT ... ${var}`
        r'(const|let|var)\s+(?P<var>\w+)\s*=\s*`.*?(SELECT|INSERT|UPDATE|DELETE|DROP|UNION).*?\$\{',
        # query = "SELECT ... " + var
        r'(?P<var2>\w+)\s*=\s*["\'].*?(SELECT|INSERT|UPDATE|DELETE|DROP|UNION).*?["\']\s*\+',
    ],
    'Java': [
        # String query = "SELECT ... " + var
        r'String\s+(?P<var>\w+)\s*=\s*".*?(SELECT|INSERT|UPDATE|DELETE|DROP|UNION).*?"\s*\+',
        # query += var
        r'(?P<var2>\w+)\s*\+=\s*',
    ],
}

# Patterns that indicate SQL query *execution*
EXEC_PATTERNS = {
    'PHP': [
        r'mysqli_query\s*\(\s*\$\w+\s*,\s*\$(?P<var>\w+)\s*\)',
        r'\$\w+\s*->\s*query\s*\(\s*\$(?P<var>\w+)\s*\)',
        r'pg_query\s*\(\s*\$\w+\s*,\s*\$(?P<var>\w+)\s*\)',
        r'mysql_query\s*\(\s*\$(?P<var>\w+)\s*\)',
    ],
    'Python': [
        r'cursor\.(execute|executemany)\s*\(\s*(?P<var>\w+)',
        r'db\.(execute|run)\s*\(\s*(?P<var>\w+)',
        r'session\.(execute|run)\s*\(\s*(?P<var>\w+)',
    ],
    'JavaScript': [
        r'\bquery\s*\(\s*(?P<var>\w+)',
        r'\.execute\s*\(\s*(?P<var>\w+)',
        r'db\.(query|execute)\s*\(\s*(?P<var>\w+)',
        r'pool\.(query|execute)\s*\(\s*(?P<var>\w+)',
    ],
    'Java': [
        r'(prepareStatement|createStatement|executeQuery|executeUpdate)\s*\(\s*(?P<var>\w+)',
        r'\.execute\s*\(\s*(?P<var>\w+)',
    ],
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _detect_language(file_path: str) -> str | None:
    ext = os.path.splitext(file_path)[1].lower()
    return SUPPORTED_EXTENSIONS.get(ext)


def _extract_var(match) -> str | None:
    """Try to get a named group 'var' or 'var2' from a regex match."""
    try:
        return match.group('var')
    except IndexError:
        pass
    try:
        return match.group('var2')
    except IndexError:
        pass
    return None


# ---------------------------------------------------------------------------
# Core scanner
# ---------------------------------------------------------------------------

def scan_file(file_path: str) -> list[dict]:
    """
    Scan a single file for SQL injection vulnerabilities.

    Returns a list of vulnerability dicts:
        {
            'file':        str,
            'line':        int,
            'code':        str,
            'risk':        'High' | 'Medium' | 'Low',
            'description': str,
        }
    """
    language = _detect_language(file_path)
    if language is None:
        return []

    try:
        with open(file_path, 'r', errors='ignore') as fh:
            lines = fh.readlines()
    except OSError:
        return []

    vulnerabilities: list[dict] = []

    # Track variable names that carry user-controlled data
    tainted_vars: set[str] = set()
    # Track variable names that carry dynamically built SQL
    dynamic_query_vars: set[str] = set()

    input_pats  = INPUT_PATTERNS.get(language, [])
    build_pats  = QUERY_BUILD_PATTERNS.get(language, [])
    exec_pats   = EXEC_PATTERNS.get(language, [])

    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()

        # ---- 1. Detect user-input assignment --------------------------------
        for pattern, kind in input_pats:
            m = re.search(pattern, line, re.IGNORECASE)
            if m and kind == 'direct_assignment':
                var = _extract_var(m)
                if var:
                    tainted_vars.add(var)

        # ---- 2. Detect dynamic query construction ---------------------------
        for pattern in build_pats:
            m = re.search(pattern, line, re.IGNORECASE)
            if m:
                var = _extract_var(m)
                if var:
                    dynamic_query_vars.add(var)

                # Inline taint: query built directly from superglobal / input
                # e.g. "SELECT * FROM users WHERE id=" . $_GET['id']
                inline_input = any(
                    re.search(p, line, re.IGNORECASE)
                    for p, _ in input_pats
                )
                if inline_input:
                    vulnerabilities.append({
                        'file':        file_path,
                        'line':        lineno,
                        'code':        stripped,
                        'risk':        'High',
                        'description': 'Dynamic SQL query built directly from user input.',
                    })

        # ---- 3. Detect query execution with a dynamic/tainted variable ------
        for pattern in exec_pats:
            m = re.search(pattern, line, re.IGNORECASE)
            if m:
                var = _extract_var(m)
                if var:
                    # Skip if we already logged a finding for this exact line
                    already = any(
                        v['file'] == file_path and v['line'] == lineno
                        for v in vulnerabilities
                    )
                    if already:
                        continue
                    if var in dynamic_query_vars:
                        vulnerabilities.append({
                            'file':        file_path,
                            'line':        lineno,
                            'code':        stripped,
                            'risk':        'High',
                            'description': f'Executing a dynamically built query stored in ${var}.',
                        })
                    elif var in tainted_vars:
                        vulnerabilities.append({
                            'file':        file_path,
                            'line':        lineno,
                            'code':        stripped,
                            'risk':        'High',
                            'description': f'Executing a query with tainted (user-controlled) variable ${var}.',
                        })

        # ---- 4. Low-confidence: inline user input directly in execute -------
        exec_with_inline_input = any(
            re.search(p, line, re.IGNORECASE) for p in exec_pats
        ) and any(
            re.search(p, line, re.IGNORECASE) for p, _ in input_pats
        )
        if exec_with_inline_input:
            # Avoid duplicate if already added above
            already = any(
                v['file'] == file_path and v['line'] == lineno
                for v in vulnerabilities
            )
            if not already:
                vulnerabilities.append({
                    'file':        file_path,
                    'line':        lineno,
                    'code':        stripped,
                    'risk':        'High',
                    'description': 'User input used directly inside SQL execution call.',
                })

    return vulnerabilities


def scan_directory(directory: str) -> list[dict]:
    """
    Recursively scan all supported files in *directory*.

    Returns a combined list of vulnerability dicts.
    """
    all_vulns: list[dict] = []

    for root, _dirs, files in os.walk(directory):
        for filename in files:
            ext = os.path.splitext(filename)[1].lower()
            if ext in SUPPORTED_EXTENSIONS:
                file_path = os.path.join(root, filename)
                vulns = scan_file(file_path)
                all_vulns.extend(vulns)

    return all_vulns