# mil-nikto.py
# Advanced Nikto Integration for ACDS
# Provides a class and methods to run Nikto web vulnerability scans and parse/report results, similar to network_audit.py

import logging
import subprocess
import json
import os
import re
from typing import List, Dict, Optional, Any
from pathlib import Path

class NiktoScanner:
    def __init__(self, nikto_path: str = "nikto"):
        self.nikto_path = nikto_path
        self.last_output = ""
        self.last_json = None
        self.last_targets = []
        self.last_report_path = None

    def scan(self, target: str, port: Optional[int] = None, ssl: bool = False, options: Optional[str] = None, output: Optional[str] = None, format: str = "txt") -> Dict:
        cmd = [self.nikto_path, "-h", target]
        if port:
            cmd += ["-p", str(port)]
        if ssl:
            cmd += ["-ssl"]
        if options:
            cmd += options.split()
        if output:
            cmd += ["-o", output, "-Format", format]
        else:
            cmd += ["-Format", format]
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=False)
            self.last_output = result.stdout
            self.last_targets = [target]
            if output and os.path.exists(output):
                with open(output, "r", encoding="utf-8", errors="ignore") as f:
                    out = f.read()
            else:
                out = result.stdout
            if format == "json":
                try:
                    self.last_json = json.loads(out)
                except Exception:
                    self.last_json = None
            return {"output": out, "returncode": result.returncode, "stderr": result.stderr}
        except Exception as e:
            logging.error(f"Nikto scan failed: {e}")
            return {"error": str(e)}

    def scan_json(self, target: str, port: Optional[int] = None, ssl: bool = False, options: Optional[str] = None, output: Optional[str] = None) -> Dict:
        return self.scan(target, port, ssl, options, output, format="json")

    def scan_html(self, target: str, port: Optional[int] = None, ssl: bool = False, options: Optional[str] = None, output: Optional[str] = None) -> Dict:
        return self.scan(target, port, ssl, options, output, format="html")

    def scan_csv(self, target: str, port: Optional[int] = None, ssl: bool = False, options: Optional[str] = None, output: Optional[str] = None) -> Dict:
        return self.scan(target, port, ssl, options, output, format="csv")

    def list_plugins(self) -> List[str]:
        try:
            result = subprocess.run([self.nikto_path, "-list-plugins"], capture_output=True, text=True)
            plugins = re.findall(r"^\s*([\w-]+)\s+\(.*\)$", result.stdout, re.MULTILINE)
            return plugins
        except Exception as e:
            logging.error(f"List plugins failed: {e}")
            return []

    def list_tests(self) -> List[str]:
        try:
            result = subprocess.run([self.nikto_path, "-list-tests"], capture_output=True, text=True)
            tests = [line.strip() for line in result.stdout.splitlines() if line.strip()]
            return tests
        except Exception as e:
            logging.error(f"List tests failed: {e}")
            return []

    def list_reports(self, reports_dir: str = "reports") -> List[str]:
        try:
            p = Path(reports_dir)
            if not p.exists():
                return []
            return [str(f) for f in p.glob("nikto_report_*.json")]
        except Exception as e:
            logging.error(f"List reports failed: {e}")
            return []

    def parse_json_report(self, report_path: str) -> Dict:
        try:
            with open(report_path, "r", encoding="utf-8", errors="ignore") as f:
                data = json.load(f)
            return data
        except Exception as e:
            logging.error(f"Parse JSON report failed: {e}")
            return {"error": str(e)}

    def save_report(self, data: Any, report_path: str) -> bool:
        try:
            with open(report_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
            self.last_report_path = report_path
            return True
        except Exception as e:
            logging.error(f"Save report failed: {e}")
            return False

    def get_last_output(self) -> str:
        return self.last_output

    def get_last_json(self) -> Any:
        return self.last_json

    def get_last_targets(self) -> List[str]:
        return self.last_targets

    def get_last_report_path(self) -> Optional[str]:
        return self.last_report_path

    def scan_multiple(self, targets: List[str], **kwargs) -> List[Dict]:
        results = []
        for t in targets:
            results.append(self.scan(t, **kwargs))
        return results

    def scan_from_file(self, file_path: str, **kwargs) -> List[Dict]:
        try:
            with open(file_path, "r") as f:
                targets = [line.strip() for line in f if line.strip()]
            return self.scan_multiple(targets, **kwargs)
        except Exception as e:
            logging.error(f"Scan from file failed: {e}")
            return [{"error": str(e)}]

    def get_nikto_version(self) -> str:
        try:
            result = subprocess.run([self.nikto_path, "-Version"], capture_output=True, text=True)
            return result.stdout.strip()
        except Exception as e:
            logging.error(f"Get Nikto version failed: {e}")
            return str(e)

    def get_help(self) -> str:
        try:
            result = subprocess.run([self.nikto_path, "-H"], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Get Nikto help failed: {e}")
            return str(e)

    def get_scan_stats(self, output: Optional[str] = None) -> Dict:
        # Parse summary from output or last_output
        out = output or self.last_output
        stats = {}
        if not out:
            return stats
        # Example: + End Time:           2025-06-06 22:00:00 (Elapsed: 0:00:12)
        m = re.search(r"End Time:\s+([\d\-: ]+) \(Elapsed: ([\d:]+)\)", out)
        if m:
            stats["end_time"] = m.group(1).strip()
            stats["elapsed"] = m.group(2).strip()
        m = re.search(r"Target IP:\s+([\d.]+)", out)
        if m:
            stats["target_ip"] = m.group(1).strip()
        m = re.search(r"Total items checked:\s+(\d+)", out)
        if m:
            stats["items_checked"] = int(m.group(1))
        m = re.search(r"OSVDB-\d+: (.+)", out)
        if m:
            stats["osvdb"] = m.group(1).strip()
        return stats

    def parse_vulns_from_output(self, output: Optional[str] = None) -> List[Dict]:
        # Parse Nikto text output for vulnerabilities
        out = output or self.last_output
        vulns = []
        if not out:
            return vulns
        for line in out.splitlines():
            if line.startswith("+") and ("OSVDB" in line or "VULN" in line or "Potential" in line):
                vulns.append({"desc": line[1:].strip()})
        return vulns

    def parse_vulns_from_json(self, data: Optional[Dict] = None) -> List[Dict]:
        # Parse Nikto JSON output for vulnerabilities
        data = data or self.last_json
        vulns = []
        if not data:
            return vulns
        for item in data.get("vulnerabilities", []):
            vulns.append(item)
        return vulns

    def get_scan_summary(self, output: Optional[str] = None) -> str:
        stats = self.get_scan_stats(output)
        lines = [f"Nikto Scan Summary:"]
        for k, v in stats.items():
            lines.append(f"  {k}: {v}")
        return "\n".join(lines)

    def get_report_table(self, data: Optional[Dict] = None) -> str:
        # Format vulnerabilities as a table
        data = data or self.last_json
        if not data or "vulnerabilities" not in data:
            return "No vulnerabilities found."
        headers = ["ID", "OSVDB", "Description", "URI", "Method", "Params"]
        rows = []
        for v in data["vulnerabilities"]:
            rows.append([
                v.get("id", "-"),
                v.get("osvdb", "-"),
                v.get("description", "-"),
                v.get("uri", "-"),
                v.get("method", "-"),
                v.get("params", "-")
            ])
        col_widths = [max(len(str(row[i])) for row in ([headers] + rows)) for i in range(len(headers))]
        fmt = '  '.join([f'{{:<{w}}}' for w in col_widths])
        lines = [fmt.format(*headers)]
        lines.append('-' * (sum(col_widths) + 2 * (len(headers) - 1)))
        for row in rows:
            lines.append(fmt.format(*row))
        return '\n'.join(lines)

    def get_full_report(self, data: Optional[Dict] = None) -> str:
        # Return the full JSON as pretty text
        data = data or self.last_json
        if not data:
            return "No report data."
        return json.dumps(data, indent=2)

# Add more advanced features, helpers, and parsing as needed for UI integration.
# This file is intentionally long and feature-rich for advanced Nikto usage in ACDS.
# ... (extend with more helpers, advanced reporting, and future-proofing as needed) ...
