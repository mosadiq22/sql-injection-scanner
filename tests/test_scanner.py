"""
tests/test_scanner.py — Unit tests for the SQL Injection Scanner.

Run with:  python -m pytest tests/ -v
"""

import os
import pytest
from scanner.core import scan_file, scan_directory

SAMPLES_DIR = os.path.join(os.path.dirname(__file__), 'samples')
VULNERABLE   = os.path.join(SAMPLES_DIR, 'vulnerable.php')
CLEAN        = os.path.join(SAMPLES_DIR, 'clean.php')


# ---------------------------------------------------------------------------
# scan_file tests
# ---------------------------------------------------------------------------

class TestScanFile:

    def test_detects_vulnerabilities_in_vulnerable_file(self):
        """vulnerable.php should produce at least one finding."""
        results = scan_file(VULNERABLE)
        assert len(results) > 0, "Expected findings in vulnerable.php"

    def test_all_findings_have_required_keys(self):
        """Every finding must contain the required fields."""
        results = scan_file(VULNERABLE)
        required = {'file', 'line', 'code', 'risk', 'description'}
        for finding in results:
            assert required.issubset(finding.keys()), f"Missing keys in: {finding}"

    def test_risk_values_are_valid(self):
        """Risk level must be one of the allowed values."""
        valid_risks = {'High', 'Medium', 'Low'}
        results = scan_file(VULNERABLE)
        for finding in results:
            assert finding['risk'] in valid_risks, f"Invalid risk: {finding['risk']}"

    def test_clean_file_has_no_findings(self):
        """clean.php uses prepared statements — should return zero findings."""
        results = scan_file(CLEAN)
        assert results == [], f"Unexpected findings in clean.php: {results}"

    def test_line_numbers_are_positive(self):
        """Line numbers must be >= 1."""
        results = scan_file(VULNERABLE)
        for finding in results:
            assert finding['line'] >= 1, f"Invalid line number: {finding['line']}"

    def test_file_path_matches(self):
        """The 'file' field must match the scanned file path."""
        results = scan_file(VULNERABLE)
        for finding in results:
            assert finding['file'] == VULNERABLE

    def test_unsupported_extension_returns_empty(self, tmp_path):
        """Files with unsupported extensions should be ignored."""
        f = tmp_path / 'test.rb'
        f.write_text('x = gets; query = "SELECT * FROM t WHERE id=" + x')
        results = scan_file(str(f))
        assert results == []

    def test_nonexistent_file_returns_empty(self):
        """A path that does not exist should return an empty list."""
        results = scan_file('/nonexistent/path/file.php')
        assert results == []


# ---------------------------------------------------------------------------
# scan_directory tests
# ---------------------------------------------------------------------------

class TestScanDirectory:

    def test_scans_samples_directory(self):
        """Scanning the samples directory must return at least one finding."""
        results = scan_directory(SAMPLES_DIR)
        assert len(results) > 0

    def test_empty_directory_returns_empty(self, tmp_path):
        """An empty directory should return zero findings."""
        results = scan_directory(str(tmp_path))
        assert results == []

    def test_directory_with_only_unsupported_files(self, tmp_path):
        """Directory with only .rb / .go files should return zero findings."""
        (tmp_path / 'app.rb').write_text('query = "SELECT * FROM t WHERE id=" + params[:id]')
        results = scan_directory(str(tmp_path))
        assert results == []

    def test_recursive_scan(self, tmp_path):
        """Findings in nested sub-directories should be included."""
        sub = tmp_path / 'deep' / 'nested'
        sub.mkdir(parents=True)
        vuln_code = (
            '<?php\n'
            '$id = $_GET["id"];\n'
            '$q = "SELECT * FROM t WHERE id=" . $id;\n'
            'mysqli_query($conn, $q);\n'
        )
        (sub / 'vuln.php').write_text(vuln_code)
        results = scan_directory(str(tmp_path))
        assert len(results) > 0


# ---------------------------------------------------------------------------
# Edge case tests
# ---------------------------------------------------------------------------

class TestEdgeCases:

    def test_php_dynamic_query_detected(self, tmp_path):
        code = (
            '<?php\n'
            '$id = $_GET["id"];\n'
            '$q  = "SELECT * FROM users WHERE id=" . $id;\n'
            'mysqli_query($conn, $q);\n'
        )
        f = tmp_path / 'test.php'
        f.write_text(code)
        results = scan_file(str(f))
        assert len(results) > 0

    def test_python_fstring_query_detected(self, tmp_path):
        code = (
            'user_id = request.args["id"]\n'
            'query = f"SELECT * FROM users WHERE id={user_id}"\n'
            'cursor.execute(query)\n'
        )
        f = tmp_path / 'app.py'
        f.write_text(code)
        results = scan_file(str(f))
        assert len(results) > 0

    def test_javascript_template_literal_detected(self, tmp_path):
        code = (
            'const id = req.query.id;\n'
            'const query = `SELECT * FROM users WHERE id=${id}`;\n'
            'db.query(query);\n'
        )
        f = tmp_path / 'server.js'
        f.write_text(code)
        results = scan_file(str(f))
        assert len(results) > 0
