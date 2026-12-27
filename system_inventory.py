"""Read-only local diagnostics: no probes, shell commands or external requests."""
import datetime as dt
import os
from pathlib import Path
import platform
import socket
import sys
import time
import psutil

NA = 'Unavailable'

def size(n):
    if n is None: return NA
    for unit in ('B','KiB','MiB','GiB','TiB','PiB'):
        if abs(n)<1024 or unit=='PiB': return f'{n:,.1f} {unit}'
        n /= 1024

def read(fn, default=None):
    try: return fn()
    except (OSError, ValueError, AttributeError, NotImplementedError, psutil.Error): return default

def cpu_model():
    if platform.system()=='Linux':
        try:
            for line in Path('/proc/cpuinfo').read_text(encoding='utf8',errors='replace').splitlines():
                key,sep,value=line.partition(':')
                if sep and key.strip() in ('model name','Hardware') and value.strip(): return value.strip()
        except OSError: pass
    return os.environ.get('PROCESSOR_IDENTIFIER') or platform.machine() or NA

def collect(root, *, admin=False, qt_version=NA):
    """Return ordered groups of (label, value) pairs; partial failures remain visible."""
    groups = {}
    def section(name, pairs):
        groups[name]=[(str(k), str(v) if v is not None and v!='' else NA) for k,v in pairs]
    boot=read(psutil.boot_time)
    section('Overview', [('Collected at',dt.datetime.now().astimezone().isoformat(timespec='seconds')),
        ('Operating system',platform.system()),('OS release',platform.release()),('OS version',platform.version()),
        ('Architecture',platform.machine()),('Host name',read(socket.gethostname)),('Privilege mode','Administrator' if admin else 'Standard user'),
        ('Boot time',dt.datetime.fromtimestamp(boot).astimezone().isoformat(timespec='seconds') if boot is not None else NA),
        ('Uptime',str(dt.timedelta(seconds=max(0,int(time.time()-boot)))) if boot is not None else NA),
        ('Python',platform.python_version()),('Qt / PySide6',qt_version),('psutil',psutil.__version__)])
    freq=read(psutil.cpu_freq); cpu=read(lambda:psutil.cpu_percent(interval=None)); per=read(lambda:psutil.cpu_percent(interval=None,percpu=True),[])
    section('Processor',[('CPU model / identifier',cpu_model()),('Physical cores',read(lambda:psutil.cpu_count(logical=False))),('Logical cores',read(psutil.cpu_count)),('CPU utilization',f'{cpu:.1f}%' if cpu is not None else NA),('Current clock',f'{freq.current:,.0f} MHz' if freq else NA),('Maximum clock',f'{freq.max:,.0f} MHz' if freq and freq.max else NA),('Per-core utilization',', '.join(f'{i}: {v:.0f}%' for i,v in enumerate(per)) or NA),('Load average (1 / 5 / 15 min)',read(lambda:' / '.join(f'{v:.2f}' for v in psutil.getloadavg())))])
    vm=read(psutil.virtual_memory); swap=read(psutil.swap_memory)
    section('Memory',[(label,size(getattr(vm,key,None))) for label,key in [('Total RAM','total'),('Available RAM','available'),('Used RAM','used'),('Free RAM','free'),('Cached RAM','cached'),('Buffers','buffers')]]+[('RAM utilization',f'{vm.percent:.1f}%' if vm else NA),('Swap total',size(getattr(swap,'total',None))),('Swap used',size(getattr(swap,'used',None))),('Swap utilization',f'{swap.percent:.1f}%' if swap else NA)])
    disk=read(lambda:psutil.disk_usage(str(root))); io=read(psutil.disk_io_counters)
    disks=[('Application volume total',size(getattr(disk,'total',None))),('Application volume free',size(getattr(disk,'free',None))),('Application volume used',size(getattr(disk,'used',None))),('Application volume utilization',f'{disk.percent:.1f}%' if disk else NA),('Total bytes read since boot',size(getattr(io,'read_bytes',None))),('Total bytes written since boot',size(getattr(io,'write_bytes',None)))]
    # Mount metadata only; do not access arbitrary network-mounted volumes.
    for part in read(lambda:psutil.disk_partitions(all=False),[]):
        disks.append((f'Mount: {part.mountpoint}',f'{part.device} | {part.fstype or NA}'))
    section('Storage',disks)
    net=read(psutil.net_io_counters); stats=read(psutil.net_if_stats,{}) or {}; addresses=read(psutil.net_if_addrs,{}) or {}
    network=[('Bytes sent since boot',size(getattr(net,'bytes_sent',None))),('Bytes received since boot',size(getattr(net,'bytes_recv',None))),('Packets sent',getattr(net,'packets_sent',None)),('Packets received',getattr(net,'packets_recv',None)),('Receive / transmit errors',f'{net.errin} / {net.errout}' if net else NA),('Interfaces detected',len(set(stats)|set(addresses)))]
    for name in sorted(set(stats)|set(addresses)):
        s=stats.get(name); ips=[a.address for a in addresses.get(name,[]) if a.family in (socket.AF_INET,socket.AF_INET6)]
        network.append((name,('Up' if s.isup else 'Down')+f' | MTU {s.mtu} | '+(f'{s.speed} Mb/s' if s.speed>0 else 'Link speed unknown') if s else NA))
        network.append((f'{name} / local IPs',', '.join(ips) or 'No IP reported'))
    section('Network',network)
    battery=read(lambda:psutil.sensors_battery()); temps=read(lambda:psutil.sensors_temperatures(),{}) or {}; fans=read(lambda:psutil.sensors_fans(),{}) or {}
    sensors=[('Battery level',f'{battery.percent:.0f}%' if battery else NA),('External power',('Connected' if battery.power_plugged else 'Not connected') if battery and battery.power_plugged is not None else NA),('Battery runtime',str(dt.timedelta(seconds=battery.secsleft)) if battery and battery.secsleft>=0 else NA)]
    for chip,items in temps.items():
        for i,s in enumerate(items): sensors.append((f'{chip} / {s.label or i+1}',f'{s.current:.1f} °C' if s.current is not None else NA))
    if not temps: sensors.append(('Temperature sensors',NA))
    for chip,items in fans.items():
        for i,s in enumerate(items): sensors.append((f'{chip} fan / {s.label or i+1}',f'{s.current} RPM'))
    if not fans: sensors.append(('Fan sensors',NA))
    section('Power & sensors',sensors)
    proc=read(lambda:psutil.Process()); section('Application',[('Process ID',proc.pid if proc else NA),('Application RAM (RSS)',size(getattr(read(proc.memory_info) if proc else None,'rss',None))),('Application threads',read(proc.num_threads) if proc else NA),('Running process count',read(lambda:len(psutil.pids()))),('Python executable',sys.executable)])
    return groups

def format_report(groups):
    return '\n\n'.join(name.upper()+'\n'+'\n'.join(f'{k}: {v}' for k,v in rows) for name,rows in groups.items())+'\n'
