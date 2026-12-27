import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Union
from .network_audit import NetworkAudit
from .mil_nikto import NiktoScanner


class ReportGenerator:
    def __init__(self, output_dir: str = "reports"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
        self.network_audit = NetworkAudit()
        self.nikto_scanner = NiktoScanner()

    def generate_scan_report(self, scan_results: Dict, scan_type: str) -> str:
        """Generate a report from scan results"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        report_path = self.output_dir / f"{scan_type}_report_{timestamp}.json"
        
        report_data = {
            "timestamp": datetime.now().isoformat(),
            "scan_type": scan_type,
            "results": scan_results
        }
        
        try:
            with open(report_path, "w", encoding="utf-8") as f:
                json.dump(report_data, f, indent=2)
            return str(report_path)
        except Exception as e:
            logging.error(f"Failed to save report: {e}")
            return ""

    def load_report(self, report_path: str) -> Dict:
        """Load a report from file"""
        try:
            with open(report_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            logging.error(f"Failed to load report: {e}")
            return {}

    def list_reports(self, scan_type: Optional[str] = None) -> List[str]:
        """List available reports, optionally filtered by scan type"""
        pattern = f"{scan_type}_report_*.json" if scan_type else "*_report_*.json"
        try:
            return [str(p) for p in self.output_dir.glob(pattern)]
        except Exception as e:
            logging.error(f"Failed to list reports: {e}")
            return []

    def format_network_scan_summary(self, scan_results: Dict) -> str:
        """Format network scan results as a readable summary"""
        summary = ["Network Scan Summary:"]
        
        if "hosts" in scan_results:
            summary.append(f"\nHosts Scanned: {len(scan_results['hosts'])}")
            for host in scan_results.get("hosts", []):
                summary.append(f"\nHost: {host.get('address', 'Unknown')}")
                if "ports" in host:
                    summary.append("  Open Ports:")
                    for port in host["ports"]:
                        service = port.get("service", {}).get("name", "unknown")
                        summary.append(f"    {port.get('portid')}/{port.get('protocol')} - {service}")
                if "os" in host:
                    summary.append(f"  OS Detection: {host['os'].get('name', 'Unknown')}")
        
        return "\n".join(summary)

    def format_web_scan_summary(self, scan_results: Dict) -> str:
        """Format web scan (Nikto) results as a readable summary"""
        if not scan_results:
            return "No web scan results available"
            
        summary = ["Web Vulnerability Scan Summary:"]
        vulns = scan_results.get("vulnerabilities", [])
        
        summary.append(f"\nTotal Vulnerabilities Found: {len(vulns)}")
        if vulns:
            high_risk = sum(1 for v in vulns if "high" in str(v.get("risk", "")).lower())
            medium_risk = sum(1 for v in vulns if "medium" in str(v.get("risk", "")).lower())
            low_risk = sum(1 for v in vulns if "low" in str(v.get("risk", "")).lower())
            
            summary.append(f"High Risk: {high_risk}")
            summary.append(f"Medium Risk: {medium_risk}")
            summary.append(f"Low Risk: {low_risk}")
            
            summary.append("\nTop 5 Critical Findings:")
            for v in vulns[:5]:
                summary.append(f"\n- {v.get('description', 'No description')}")
                summary.append(f"  URI: {v.get('uri', 'N/A')}")
                summary.append(f"  OSVDB: {v.get('osvdb', 'N/A')}")
        
        return "\n".join(summary)

    def generate_combined_report(self, network_results: Optional[Dict] = None, web_results: Optional[Dict] = None) -> str:
        """Generate a combined report with both network and web scan results"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        report_path = self.output_dir / f"combined_report_{timestamp}.json"
        
        report_data = {
            "timestamp": datetime.now().isoformat(),
            "network_scan": network_results,
            "web_scan": web_results,
            "summary": {
                "network": self.format_network_scan_summary(network_results) if network_results else None,
                "web": self.format_web_scan_summary(web_results) if web_results else None
            }
        }
        
        try:
            with open(report_path, "w", encoding="utf-8") as f:
                json.dump(report_data, f, indent=2)
            return str(report_path)
        except Exception as e:
            logging.error(f"Failed to save combined report: {e}")
            return ""

    def export_report_html(self, report_path: str, output_path: Optional[str] = None) -> str:
        """Export a report to HTML format"""
        try:
            report_data = self.load_report(report_path)
            if not report_data:
                return ""
                
            if not output_path:
                output_path = str(Path(report_path).with_suffix('.html'))
            
            html = ["<!DOCTYPE html>",
                   "<html>",
                   "<head>",
                   "<title>Security Audit Report</title>",
                   "<style>",
                   "body { font-family: Arial, sans-serif; margin: 20px; }",
                   "h1, h2 { color: #333; }",
                   ".section { margin: 20px 0; padding: 10px; border: 1px solid #ddd; }",
                   ".vuln-high { color: #d9534f; }",
                   ".vuln-medium { color: #f0ad4e; }",
                   ".vuln-low { color: #5bc0de; }",
                   "table { border-collapse: collapse; width: 100%; }",
                   "th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }",
                   "th { background-color: #f5f5f5; }",
                   "</style>",
                   "</head>",
                   "<body>",
                   f"<h1>Security Audit Report</h1>",
                   f"<p>Generated: {report_data.get('timestamp', 'Unknown')}</p>"]
            
            # Add network scan results if present
            if "network_scan" in report_data:
                html.extend(self._format_network_scan_html(report_data["network_scan"]))
            
            # Add web scan results if present
            if "web_scan" in report_data:
                html.extend(self._format_web_scan_html(report_data["web_scan"]))
                
            html.extend(["</body>", "</html>"])
            
            with open(output_path, "w", encoding="utf-8") as f:
                f.write("\n".join(html))
            
            return output_path
        except Exception as e:
            logging.error(f"Failed to export HTML report: {e}")
            return ""

    def _format_network_scan_html(self, network_data: Dict) -> List[str]:
        """Helper method to format network scan data as HTML"""
        html = ["<div class='section'>",
                "<h2>Network Scan Results</h2>"]
        
        if "hosts" in network_data:
            for host in network_data["hosts"]:
                html.append(f"<h3>Host: {host.get('address', 'Unknown')}</h3>")
                if "ports" in host:
                    html.append("<table>")
                    html.append("<tr><th>Port</th><th>Protocol</th><th>Service</th><th>State</th></tr>")
                    for port in host["ports"]:
                        html.append("<tr>")
                        html.append(f"<td>{port.get('portid', 'Unknown')}</td>")
                        html.append(f"<td>{port.get('protocol', 'Unknown')}</td>")
                        html.append(f"<td>{port.get('service', {}).get('name', 'Unknown')}</td>")
                        html.append(f"<td>{port.get('state', {}).get('state', 'Unknown')}</td>")
                        html.append("</tr>")
                    html.append("</table>")
                
                if "os" in host:
                    html.append("<h4>Operating System Detection</h4>")
                    html.append(f"<p>Detected OS: {host['os'].get('name', 'Unknown')}</p>")
                    
        html.append("</div>")
        return html

    def _format_web_scan_html(self, web_data: Dict) -> List[str]:
        """Helper method to format web scan data as HTML"""
        html = ["<div class='section'>",
                "<h2>Web Vulnerability Scan Results</h2>"]
        
        vulns = web_data.get("vulnerabilities", [])
        if vulns:
            html.append("<table>")
            html.append("<tr><th>Risk</th><th>Description</th><th>URI</th><th>OSVDB</th></tr>")
            
            for v in vulns:
                risk_class = "vuln-high" if "high" in str(v.get("risk", "")).lower() else \
                            "vuln-medium" if "medium" in str(v.get("risk", "")).lower() else \
                            "vuln-low"
                            
                html.append("<tr>")
                html.append(f"<td class='{risk_class}'>{v.get('risk', 'Unknown')}</td>")
                html.append(f"<td>{v.get('description', 'No description')}</td>")
                html.append(f"<td>{v.get('uri', 'N/A')}</td>")
                html.append(f"<td>{v.get('osvdb', 'N/A')}</td>")
                html.append("</tr>")
                
            html.append("</table>")
        else:
            html.append("<p>No vulnerabilities found</p>")
            
        html.append("</div>")
        return html
