# network_audit.py
import logging
import nmap
import xml.etree.ElementTree as ET
import json
import subprocess
from typing import List, Dict, Optional, Any

class NetworkAudit:
    def __init__(self):
        self.nm = nmap.PortScanner()

    def ping_scan(self, targets: str) -> Dict:
        try:
            result = self.nm.scan(hosts=targets, arguments='-sn')
            hosts = [h for h in result['scan']]
            return {'live_hosts': hosts, 'raw': result}
        except Exception as e:
            logging.error(f"Ping scan failed: {e}")
            return {'error': str(e)}

    def port_scan(self, target: str, ports: Optional[str] = None, udp: bool = False, top_ports: Optional[int] = None) -> Dict:
        try:
            args = '-sU' if udp else '-sS'
            if top_ports:
                args += f' --top-ports {top_ports}'
            if ports:
                result = self.nm.scan(hosts=target, ports=ports, arguments=args)
            else:
                result = self.nm.scan(hosts=target, arguments=args)
            return {'scan': result['scan'], 'raw': result}
        except Exception as e:
            logging.error(f"Port scan failed: {e}")
            return {'error': str(e)}

    def full_connect_scan(self, target: str, ports: Optional[str] = None) -> Dict:
        try:
            args = '-sT'
            if ports:
                result = self.nm.scan(hosts=target, ports=ports, arguments=args)
            else:
                result = self.nm.scan(hosts=target, arguments=args)
            return {'scan': result['scan'], 'raw': result}
        except Exception as e:
            logging.error(f"Full connect scan failed: {e}")
            return {'error': str(e)}

    def fin_scan(self, target: str, ports: Optional[str] = None) -> Dict:
        try:
            args = '-sF'
            if ports:
                result = self.nm.scan(hosts=target, ports=ports, arguments=args)
            else:
                result = self.nm.scan(hosts=target, arguments=args)
            return {'scan': result['scan'], 'raw': result}
        except Exception as e:
            logging.error(f"FIN scan failed: {e}")
            return {'error': str(e)}

    def xmas_scan(self, target: str, ports: Optional[str] = None) -> Dict:
        try:
            args = '-sX'
            if ports:
                result = self.nm.scan(hosts=target, ports=ports, arguments=args)
            else:
                result = self.nm.scan(hosts=target, arguments=args)
            return {'scan': result['scan'], 'raw': result}
        except Exception as e:
            logging.error(f"XMAS scan failed: {e}")
            return {'error': str(e)}

    def null_scan(self, target: str, ports: Optional[str] = None) -> Dict:
        try:
            args = '-sN'
            if ports:
                result = self.nm.scan(hosts=target, ports=ports, arguments=args)
            else:
                result = self.nm.scan(hosts=target, arguments=args)
            return {'scan': result['scan'], 'raw': result}
        except Exception as e:
            logging.error(f"NULL scan failed: {e}")
            return {'error': str(e)}

    def ack_scan(self, target: str, ports: Optional[str] = None) -> Dict:
        try:
            args = '-sA'
            if ports:
                result = self.nm.scan(hosts=target, ports=ports, arguments=args)
            else:
                result = self.nm.scan(hosts=target, arguments=args)
            return {'scan': result['scan'], 'raw': result}
        except Exception as e:
            logging.error(f"ACK scan failed: {e}")
            return {'error': str(e)}

    def window_scan(self, target: str, ports: Optional[str] = None) -> Dict:
        try:
            args = '-sW'
            if ports:
                result = self.nm.scan(hosts=target, ports=ports, arguments=args)
            else:
                result = self.nm.scan(hosts=target, arguments=args)
            return {'scan': result['scan'], 'raw': result}
        except Exception as e:
            logging.error(f"Window scan failed: {e}")
            return {'error': str(e)}

    def maimon_scan(self, target: str, ports: Optional[str] = None) -> Dict:
        try:
            args = '-sM'
            if ports:
                result = self.nm.scan(hosts=target, ports=ports, arguments=args)
            else:
                result = self.nm.scan(hosts=target, arguments=args)
            return {'scan': result['scan'], 'raw': result}
        except Exception as e:
            logging.error(f"Maimon scan failed: {e}")
            return {'error': str(e)}

    def idle_scan(self, target: str, zombie: str, ports: Optional[str] = None) -> Dict:
        try:
            args = f'-sI {zombie}'
            if ports:
                result = self.nm.scan(hosts=target, ports=ports, arguments=args)
            else:
                result = self.nm.scan(hosts=target, arguments=args)
            return {'scan': result['scan'], 'raw': result}
        except Exception as e:
            logging.error(f"Idle scan failed: {e}")
            return {'error': str(e)}

    def list_scan(self, targets: str) -> Dict:
        try:
            result = self.nm.scan(hosts=targets, arguments='-sL')
            return {'scan': result['scan'], 'raw': result}
        except Exception as e:
            logging.error(f"List scan failed: {e}")
            return {'error': str(e)}

    def version_scan(self, target: str, ports: Optional[str] = None, intensity: int = 7) -> Dict:
        try:
            args = f'-sV --version-intensity {intensity}'
            if ports:
                result = self.nm.scan(hosts=target, ports=ports, arguments=args)
            else:
                result = self.nm.scan(hosts=target, arguments=args)
            return {'scan': result['scan'], 'raw': result}
        except Exception as e:
            logging.error(f"Version scan failed: {e}")
            return {'error': str(e)}

    def os_detection(self, target: str) -> Dict:
        try:
            result = self.nm.scan(hosts=target, arguments='-O')
            return {'scan': result['scan'], 'raw': result}
        except Exception as e:
            logging.error(f"OS detection failed: {e}")
            return {'error': str(e)}

    def traceroute(self, target: str) -> Dict:
        try:
            result = self.nm.scan(hosts=target, arguments='--traceroute')
            return {'scan': result['scan'], 'raw': result}
        except Exception as e:
            logging.error(f"Traceroute failed: {e}")
            return {'error': str(e)}

    def script_scan(self, target: str, script: str, ports: Optional[str] = None, args: Optional[str] = None) -> Dict:
        try:
            nmap_args = f'--script {script}'
            if args:
                nmap_args += f' --script-args {args}'
            if ports:
                result = self.nm.scan(hosts=target, ports=ports, arguments=nmap_args)
            else:
                result = self.nm.scan(hosts=target, arguments=nmap_args)
            return {'scan': result['scan'], 'raw': result}
        except Exception as e:
            logging.error(f"Script scan failed: {e}")
            return {'error': str(e)}

    def script_category_scan(self, target: str, category: str, ports: Optional[str] = None) -> Dict:
        try:
            nmap_args = f'--script {category}'
            if ports:
                result = self.nm.scan(hosts=target, ports=ports, arguments=nmap_args)
            else:
                result = self.nm.scan(hosts=target, arguments=nmap_args)
            return {'scan': result['scan'], 'raw': result}
        except Exception as e:
            logging.error(f"Script category scan failed: {e}")
            return {'error': str(e)}

    def vuln_scan(self, target: str, ports: Optional[str] = None) -> Dict:
        try:
            nmap_args = '--script vuln'
            if ports:
                result = self.nm.scan(hosts=target, ports=ports, arguments=nmap_args)
            else:
                result = self.nm.scan(hosts=target, arguments=nmap_args)
            return {'scan': result['scan'], 'raw': result}
        except Exception as e:
            logging.error(f"Vuln scan failed: {e}")
            return {'error': str(e)}

    def brute_scan(self, target: str, ports: Optional[str] = None) -> Dict:
        try:
            nmap_args = '--script brute'
            if ports:
                result = self.nm.scan(hosts=target, ports=ports, arguments=nmap_args)
            else:
                result = self.nm.scan(hosts=target, arguments=nmap_args)
            return {'scan': result['scan'], 'raw': result}
        except Exception as e:
            logging.error(f"Brute scan failed: {e}")
            return {'error': str(e)}

    def discovery_scan(self, target: str) -> Dict:
        try:
            nmap_args = '--script discovery'
            result = self.nm.scan(hosts=target, arguments=nmap_args)
            return {'scan': result['scan'], 'raw': result}
        except Exception as e:
            logging.error(f"Discovery scan failed: {e}")
            return {'error': str(e)}

    def dos_scan(self, target: str) -> Dict:
        try:
            nmap_args = '--script dos'
            result = self.nm.scan(hosts=target, arguments=nmap_args)
            return {'scan': result['scan'], 'raw': result}
        except Exception as e:
            logging.error(f"DoS scan failed: {e}")
            return {'error': str(e)}

    def malware_scan(self, target: str) -> Dict:
        try:
            nmap_args = '--script malware'
            result = self.nm.scan(hosts=target, arguments=nmap_args)
            return {'scan': result['scan'], 'raw': result}
        except Exception as e:
            logging.error(f"Malware scan failed: {e}")
            return {'error': str(e)}

    def exploit_scan(self, target: str) -> Dict:
        try:
            nmap_args = '--script exploit'
            result = self.nm.scan(hosts=target, arguments=nmap_args)
            return {'scan': result['scan'], 'raw': result}
        except Exception as e:
            logging.error(f"Exploit scan failed: {e}")
            return {'error': str(e)}

    def safe_scan(self, target: str) -> Dict:
        try:
            nmap_args = '--script safe'
            result = self.nm.scan(hosts=target, arguments=nmap_args)
            return {'scan': result['scan'], 'raw': result}
        except Exception as e:
            logging.error(f"Safe scan failed: {e}")
            return {'error': str(e)}

    def auth_scan(self, target: str) -> Dict:
        try:
            nmap_args = '--script auth'
            result = self.nm.scan(hosts=target, arguments=nmap_args)
            return {'scan': result['scan'], 'raw': result}
        except Exception as e:
            logging.error(f"Auth scan failed: {e}")
            return {'error': str(e)}

    def broadcast_scan(self, target: str) -> Dict:
        try:
            nmap_args = '--script broadcast'
            result = self.nm.scan(hosts=target, arguments=nmap_args)
            return {'scan': result['scan'], 'raw': result}
        except Exception as e:
            logging.error(f"Broadcast scan failed: {e}")
            return {'error': str(e)}

    def external_scan(self, target: str) -> Dict:
        try:
            nmap_args = '--script external'
            result = self.nm.scan(hosts=target, arguments=nmap_args)
            return {'scan': result['scan'], 'raw': result}
        except Exception as e:
            logging.error(f"External scan failed: {e}")
            return {'error': str(e)}

    def fuzzer_scan(self, target: str) -> Dict:
        try:
            nmap_args = '--script fuzzer'
            result = self.nm.scan(hosts=target, arguments=nmap_args)
            return {'scan': result['scan'], 'raw': result}
        except Exception as e:
            logging.error(f"Fuzzer scan failed: {e}")
            return {'error': str(e)}

    def intrusive_scan(self, target: str) -> Dict:
        try:
            nmap_args = '--script intrusive'
            result = self.nm.scan(hosts=target, arguments=nmap_args)
            return {'scan': result['scan'], 'raw': result}
        except Exception as e:
            logging.error(f"Intrusive scan failed: {e}")
            return {'error': str(e)}

    def malware_scan_all(self, target: str) -> Dict:
        try:
            nmap_args = '--script malware,exploit,backdoor,botnet'
            result = self.nm.scan(hosts=target, arguments=nmap_args)
            return {'scan': result['scan'], 'raw': result}
        except Exception as e:
            logging.error(f"Malware all scan failed: {e}")
            return {'error': str(e)}

    def custom_scan(self, target: str, arguments: str) -> Dict:
        try:
            result = self.nm.scan(hosts=target, arguments=arguments)
            return {'scan': result['scan'], 'raw': result}
        except Exception as e:
            logging.error(f"Custom scan failed: {e}")
            return {'error': str(e)}

    def save_scan_xml(self, target: str, arguments: str, filename: str) -> bool:
        try:
            cmd = ["nmap"] + arguments.split() + ["-oX", filename, target]
            subprocess.run(cmd, check=True)
            return True
        except Exception as e:
            logging.error(f"Save scan XML failed: {e}")
            return False

    def save_scan_grepable(self, target: str, arguments: str, filename: str) -> bool:
        try:
            cmd = ["nmap"] + arguments.split() + ["-oG", filename, target]
            subprocess.run(cmd, check=True)
            return True
        except Exception as e:
            logging.error(f"Save scan grepable failed: {e}")
            return False

    def save_scan_json(self, target: str, arguments: str, filename: str) -> bool:
        try:
            xmlfile = filename + ".xml"
            self.save_scan_xml(target, arguments, xmlfile)
            with open(xmlfile, 'r') as f:
                tree = ET.parse(f)
                root = tree.getroot()
                data = self._xml_to_dict(root)
            with open(filename, 'w') as f:
                json.dump(data, f, indent=2)
            return True
        except Exception as e:
            logging.error(f"Save scan JSON failed: {e}")
            return False

    def _xml_to_dict(self, elem) -> Any:
        d = {elem.tag: {}}
        children = list(elem)
        if children:
            dd = {}
            for dc in map(self._xml_to_dict, children):
                for k, v in dc.items():
                    if k in dd:
                        if not isinstance(dd[k], list):
                            dd[k] = [dd[k]]
                        dd[k].append(v)
                    else:
                        dd[k] = v
            d = {elem.tag: dd}
        if elem.attrib:
            d[elem.tag].update(('@' + k, v) for k, v in elem.attrib.items())
        if elem.text:
            text = elem.text.strip()
            if children or elem.attrib:
                if text:
                    d[elem.tag]['#text'] = text
            else:
                d[elem.tag] = text
        return d

    def parse_scan_ports(self, scan: Dict) -> List[Dict]:
        ports = []
        for host in scan:
            if 'tcp' in scan[host]:
                for port, data in scan[host]['tcp'].items():
                    ports.append({'host': host, 'port': port, 'state': data['state'], 'name': data.get('name', ''), 'product': data.get('product', ''), 'version': data.get('version', '')})
            if 'udp' in scan[host]:
                for port, data in scan[host]['udp'].items():
                    ports.append({'host': host, 'port': port, 'state': data['state'], 'name': data.get('name', ''), 'product': data.get('product', ''), 'version': data.get('version', '')})
        return ports

    def parse_scan_hosts(self, scan: Dict) -> List[str]:
        return list(scan.keys())

    def parse_scan_services(self, scan: Dict) -> List[Dict]:
        services = []
        for host in scan:
            for proto in scan[host]:
                if proto in ['tcp', 'udp']:
                    for port, data in scan[host][proto].items():
                        services.append({'host': host, 'proto': proto, 'port': port, 'name': data.get('name', ''), 'product': data.get('product', ''), 'version': data.get('version', '')})
        return services

    def get_nmap_version(self) -> str:
        return self.nm.nmap_version()

    def get_last_command(self) -> str:
        return self.nm.command_line()

    def get_scan_stats(self) -> Dict:
        return self.nm.scanstats()

    def get_all_hosts(self) -> List[str]:
        return self.nm.all_hosts()

    def has_host(self, host: str) -> bool:
        return self.nm.has_host(host)

    def get_host_state(self, host: str) -> str:
        return self.nm[host].state() if self.nm.has_host(host) else 'unknown'

    def get_hostnames(self, host: str) -> List[str]:
        return [h['name'] for h in self.nm[host].hostnames()] if self.nm.has_host(host) else []

    def get_host_os(self, host: str) -> Dict:
        return self.nm[host]['osmatch'] if self.nm.has_host(host) and 'osmatch' in self.nm[host] else {}

    def get_host_ports(self, host: str) -> List[int]:
        return self.nm[host].all_tcp() + self.nm[host].all_udp() if self.nm.has_host(host) else []

    def get_host_services(self, host: str) -> List[Dict]:
        services = []
        if self.nm.has_host(host):
            for proto in ['tcp', 'udp']:
                if proto in self.nm[host]:
                    for port, data in self.nm[host][proto].items():
                        services.append({'proto': proto, 'port': port, 'name': data.get('name', ''), 'product': data.get('product', ''), 'version': data.get('version', '')})
        return services

    def get_host_mac(self, host: str) -> str:
        return self.nm[host]['addresses'].get('mac', '') if self.nm.has_host(host) and 'addresses' in self.nm[host] else ''

    def get_host_ipv4(self, host: str) -> str:
        return self.nm[host]['addresses'].get('ipv4', '') if self.nm.has_host(host) and 'addresses' in self.nm[host] else ''

    def get_host_ipv6(self, host: str) -> str:
        return self.nm[host]['addresses'].get('ipv6', '') if self.nm.has_host(host) and 'addresses' in self.nm[host] else ''

    def get_host_vendor(self, host: str) -> str:
        return self.nm[host]['vendor'] if self.nm.has_host(host) and 'vendor' in self.nm[host] else ''

    def get_host_uptime(self, host: str) -> Dict:
        return self.nm[host]['uptime'] if self.nm.has_host(host) and 'uptime' in self.nm[host] else {}

    def get_host_tcp_ports(self, host: str) -> List[int]:
        return self.nm[host].all_tcp() if self.nm.has_host(host) else []

    def get_host_udp_ports(self, host: str) -> List[int]:
        return self.nm[host].all_udp() if self.nm.has_host(host) else []

    def get_host_open_ports(self, host: str) -> List[int]:
        ports = []
        if self.nm.has_host(host):
            for proto in ['tcp', 'udp']:
                if proto in self.nm[host]:
                    for port, data in self.nm[host][proto].items():
                        if data['state'] == 'open':
                            ports.append(port)
        return ports

    def get_host_closed_ports(self, host: str) -> List[int]:
        ports = []
        if self.nm.has_host(host):
            for proto in ['tcp', 'udp']:
                if proto in self.nm[host]:
                    for port, data in self.nm[host][proto].items():
                        if data['state'] == 'closed':
                            ports.append(port)
        return ports

    def get_host_filtered_ports(self, host: str) -> List[int]:
        ports = []
        if self.nm.has_host(host):
            for proto in ['tcp', 'udp']:
                if proto in self.nm[host]:
                    for port, data in self.nm[host][proto].items():
                        if data['state'] == 'filtered':
                            ports.append(port)
        return ports

    def get_host_script_results(self, host: str) -> Dict:
        return self.nm[host]['hostscript'] if self.nm.has_host(host) and 'hostscript' in self.nm[host] else {}

    def get_port_script_results(self, host: str, proto: str, port: int) -> Dict:
        if self.nm.has_host(host) and proto in self.nm[host] and port in self.nm[host][proto]:
            return self.nm[host][proto][port]['script'] if 'script' in self.nm[host][proto][port] else {}
        return {}

    def get_host_extras(self, host: str) -> Dict:
        extras = {}
        if self.nm.has_host(host):
            for k in self.nm[host]:
                if k not in ['tcp', 'udp', 'hostscript', 'addresses', 'hostnames', 'osmatch', 'uptime', 'vendor']:
                    extras[k] = self.nm[host][k]
        return extras

    def get_scan_raw(self) -> Dict:
        return self.nm._scan_result

    def get_scan_json(self) -> str:
        return json.dumps(self.nm._scan_result, indent=2)

    def get_scan_xml(self) -> str:
        return self.nm.get_nmap_last_output()

    def run_nmap_command(self, command: str) -> str:
        try:
            result = subprocess.run(command, shell=True, capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap command failed: {e}")
            return str(e)

    def run_zenmap(self) -> None:
        try:
            subprocess.Popen(['zenmap'])
        except Exception as e:
            logging.error(f"Run Zenmap failed: {e}")

    def run_nmap_script_list(self) -> List[str]:
        try:
            result = subprocess.run(['nmap', '--script-help'], capture_output=True, text=True)
            scripts = []
            for line in result.stdout.splitlines():
                if line.startswith(' '):
                    continue
                if '.nse' in line:
                    scripts.append(line.strip())
            return scripts
        except Exception as e:
            logging.error(f"Run nmap script list failed: {e}")
            return []

    def run_nmap_script_help(self, script: str) -> str:
        try:
            result = subprocess.run(['nmap', '--script-help', script], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap script help failed: {e}")
            return str(e)

    def run_nmap_update(self) -> str:
        try:
            result = subprocess.run(['nmap', '--script-updatedb'], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap update failed: {e}")
            return str(e)

    def run_nmap_version(self) -> str:
        try:
            result = subprocess.run(['nmap', '-V'], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap version failed: {e}")
            return str(e)

    def run_nmap_list_interfaces(self) -> str:
        try:
            result = subprocess.run(['nmap', '--iflist'], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap list interfaces failed: {e}")
            return str(e)

    def run_nmap_list_targets(self, targets: str) -> str:
        try:
            result = subprocess.run(['nmap', '-sL', targets], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap list targets failed: {e}")
            return str(e)

    def run_nmap_ping(self, targets: str) -> str:
        try:
            result = subprocess.run(['nmap', '-sn', targets], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap ping failed: {e}")
            return str(e)

    def run_nmap_top_ports(self, target: str, top_ports: int) -> str:
        try:
            result = subprocess.run(['nmap', f'--top-ports', str(top_ports), target], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap top ports failed: {e}")
            return str(e)

    def run_nmap_osscan_limit(self, target: str) -> str:
        try:
            result = subprocess.run(['nmap', '--osscan-limit', target], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap os scan limit failed: {e}")
            return str(e)

    def run_nmap_ipv6(self, target: str) -> str:
        try:
            result = subprocess.run(['nmap', '-6', target], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap ipv6 failed: {e}")
            return str(e)

    def run_nmap_no_dns(self, target: str) -> str:
        try:
            result = subprocess.run(['nmap', '-n', target], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap no dns failed: {e}")
            return str(e)

    def run_nmap_randomize_hosts(self, targets: str) -> str:
        try:
            result = subprocess.run(['nmap', '--randomize-hosts', targets], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap randomize hosts failed: {e}")
            return str(e)

    def run_nmap_spoof_mac(self, target: str, mac: str) -> str:
        try:
            result = subprocess.run(['nmap', '--spoof-mac', mac, target], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap spoof mac failed: {e}")
            return str(e)

    def run_nmap_decoy(self, target: str, decoys: str) -> str:
        try:
            result = subprocess.run(['nmap', '-D', decoys, target], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap decoy failed: {e}")
            return str(e)

    def run_nmap_fragment(self, target: str) -> str:
        try:
            result = subprocess.run(['nmap', '-f', target], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap fragment failed: {e}")
            return str(e)

    def run_nmap_data_length(self, target: str, length: int) -> str:
        try:
            result = subprocess.run(['nmap', '--data-length', str(length), target], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap data length failed: {e}")
            return str(e)

    def run_nmap_ip_options(self, target: str) -> str:
        try:
            result = subprocess.run(['nmap', '--ip-options', target], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap ip options failed: {e}")
            return str(e)

    def run_nmap_ttl(self, target: str, ttl: int) -> str:
        try:
            result = subprocess.run(['nmap', '--ttl', str(ttl), target], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap ttl failed: {e}")
            return str(e)

    def run_nmap_min_rate(self, target: str, rate: int) -> str:
        try:
            result = subprocess.run(['nmap', '--min-rate', str(rate), target], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap min rate failed: {e}")
            return str(e)

    def run_nmap_max_rate(self, target: str, rate: int) -> str:
        try:
            result = subprocess.run(['nmap', '--max-rate', str(rate), target], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap max rate failed: {e}")
            return str(e)

    def run_nmap_max_retries(self, target: str, retries: int) -> str:
        try:
            result = subprocess.run(['nmap', '--max-retries', str(retries), target], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap max retries failed: {e}")
            return str(e)

    def run_nmap_host_timeout(self, target: str, timeout: int) -> str:
        try:
            result = subprocess.run(['nmap', '--host-timeout', str(timeout), target], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap host timeout failed: {e}")
            return str(e)

    def run_nmap_scan_delay(self, target: str, delay: int) -> str:
        try:
            result = subprocess.run(['nmap', '--scan-delay', str(delay), target], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap scan delay failed: {e}")
            return str(e)

    def run_nmap_max_scan_delay(self, target: str, delay: int) -> str:
        try:
            result = subprocess.run(['nmap', '--max-scan-delay', str(delay), target], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap max scan delay failed: {e}")
            return str(e)

    def run_nmap_min_parallelism(self, target: str, minp: int) -> str:
        try:
            result = subprocess.run(['nmap', '--min-parallelism', str(minp), target], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap min parallelism failed: {e}")
            return str(e)

    def run_nmap_max_parallelism(self, target: str, maxp: int) -> str:
        try:
            result = subprocess.run(['nmap', '--max-parallelism', str(maxp), target], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap max parallelism failed: {e}")
            return str(e)

    def run_nmap_min_hostgroup(self, target: str, minhg: int) -> str:
        try:
            result = subprocess.run(['nmap', '--min-hostgroup', str(minhg), target], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap min hostgroup failed: {e}")
            return str(e)

    def run_nmap_max_hostgroup(self, target: str, maxhg: int) -> str:
        try:
            result = subprocess.run(['nmap', '--max-hostgroup', str(maxhg), target], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap max hostgroup failed: {e}")
            return str(e)

    def run_nmap_unprivileged(self, target: str) -> str:
        try:
            result = subprocess.run(['nmap', '--unprivileged', target], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap unprivileged failed: {e}")
            return str(e)

    def run_nmap_privileged(self, target: str) -> str:
        try:
            result = subprocess.run(['nmap', '--privileged', target], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap privileged failed: {e}")
            return str(e)

    def run_nmap_script_trace(self, target: str, script: str) -> str:
        try:
            result = subprocess.run(['nmap', '--script-trace', '--script', script, target], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap script trace failed: {e}")
            return str(e)

    def run_nmap_script_args(self, target: str, script: str, args: str) -> str:
        try:
            result = subprocess.run(['nmap', '--script', script, '--script-args', args, target], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap script args failed: {e}")
            return str(e)

    def run_nmap_script_categories(self, target: str, categories: str) -> str:
        try:
            result = subprocess.run(['nmap', '--script', categories, target], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap script categories failed: {e}")
            return str(e)

    def run_nmap_script_all(self, target: str) -> str:
        try:
            result = subprocess.run(['nmap', '--script', 'all', target], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap script all failed: {e}")
            return str(e)

    def run_nmap_script_update(self) -> str:
        try:
            result = subprocess.run(['nmap', '--script-updatedb'], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap script update failed: {e}")
            return str(e)

    def run_nmap_script_help_all(self) -> str:
        try:
            result = subprocess.run(['nmap', '--script-help', 'all'], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            logging.error(f"Run nmap script help all failed: {e}")
            return str(e)

    def run_nmap_script_output(self, target: str, script: str, filename: str) -> bool:
        try:
            cmd = ['nmap', '--script', script, '-oN', filename, target]
            subprocess.run(cmd, check=True)
            return True
        except Exception as e:
            logging.error(f"Run nmap script output failed: {e}")
            return False

    def run_nmap_script_output_xml(self, target: str, script: str, filename: str) -> bool:
        try:
            cmd = ['nmap', '--script', script, '-oX', filename, target]
            subprocess.run(cmd, check=True)
            return True
        except Exception as e:
            logging.error(f"Run nmap script output xml failed: {e}")
            return False

    def run_nmap_script_output_grep(self, target: str, script: str, filename: str) -> bool:
        try:
            cmd = ['nmap', '--script', script, '-oG', filename, target]
            subprocess.run(cmd, check=True)
            return True
        except Exception as e:
            logging.error(f"Run nmap script output grep failed: {e}")
            return False

    def run_nmap_script_output_json(self, target: str, script: str, filename: str) -> bool:
        try:
            xmlfile = filename + '.xml'
            self.run_nmap_script_output_xml(target, script, xmlfile)
            with open(xmlfile, 'r') as f:
                tree = ET.parse(f)
                root = tree.getroot()
                data = self._xml_to_dict(root)
            with open(filename, 'w') as f:
                json.dump(data, f, indent=2)
            return True
        except Exception as e:
            logging.error(f"Run nmap script output json failed: {e}")
            return False
