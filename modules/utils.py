"""
modules/utils.py
Military-grade, interactive terminal and cyber utility suite for ACDS.
This module provides a real, interactive terminal (PTY/ConPTY), advanced system/network/file utilities,
and a framework for live command execution, file transfer, and session management.
"""
import os
import sys
import platform
import socket
import datetime
import shutil
import subprocess
import getpass
import ctypes
import hashlib
import random
import string
import psutil
import pyperclip
from pathlib import Path
import threading
import time
import select

# ===================== INTERACTIVE TERMINAL CORE =====================
class RealTerminalSession:
    """
    Cross-platform interactive terminal session using PTY (Unix) or ConPTY (Windows 10+).
    Supports live command execution, output streaming, and session management.
    """
    def __init__(self, shell=None):
        self.platform = platform.system().lower()
        self.shell = shell or self._default_shell()
        self.process = None
        self._output_buffer = []
        self._running = False
        self._thread = None
        self._lock = threading.Lock()
        self._start_terminal()

    def _default_shell(self):
        if self.platform == 'windows':
            return os.environ.get('COMSPEC', 'cmd.exe')
        return os.environ.get('SHELL', '/bin/bash')

    def _start_terminal(self):
        print(f"[RealTerminalSession] Starting terminal: {self.shell}")
        if self.platform == 'windows':
            # Use subprocess for Windows (ConPTY is complex, fallback to Popen)
            self.process = subprocess.Popen(
                [self.shell],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                bufsize=0,
                creationflags=subprocess.CREATE_NEW_CONSOLE
            )
        else:
            import pty
            master, slave = pty.openpty()
            try:
                self.process = subprocess.Popen(
                    [self.shell], stdin=slave, stdout=slave, stderr=slave,
                    bufsize=0, close_fds=True
                )
            except Exception:
                os.close(master)
                raise
            finally:
                os.close(slave)
            self.master_fd = master
        self._running = True
        self._thread = threading.Thread(target=self._read_output, daemon=True)
        self._thread.start()

    def _read_output(self):
        if self.platform == 'windows':
            while self._running and self.process.poll() is None:
                try:
                    data = self.process.stdout.readline()
                    if data:
                        with self._lock:
                            self._output_buffer.append(data.decode(errors='ignore'))
                except Exception:
                    break
        else:
            while self._running and self.process.poll() is None:
                r, _, _ = select.select([self.master_fd], [], [], 0.1)
                if r:
                    try:
                        data = os.read(self.master_fd, 4096)
                        if data:
                            with self._lock:
                                self._output_buffer.append(data.decode(errors='ignore'))
                    except Exception:
                        break

    def send_command(self, cmd):
        if not cmd.endswith('\n'):
            cmd += '\n'
        if self.platform == 'windows':
            self.process.stdin.write(cmd.encode())
            self.process.stdin.flush()
        else:
            os.write(self.master_fd, cmd.encode())

    def get_output(self):
        with self._lock:
            out = ''.join(self._output_buffer)
            self._output_buffer.clear()
        return out

    def close(self):
        print("[RealTerminalSession] Closing terminal session.")
        self._running = False
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        if hasattr(self, 'master_fd'):
            fd = self.master_fd
            del self.master_fd
            try: os.close(fd)
            except OSError: pass

    def is_alive(self):
        """Return True if the terminal session is running."""
        return self.process is not None and self.process.poll() is None

    @property
    def connect_status(self):
        """Return a string representing the connection state for UI display."""
        if self.is_alive():
            return f"CONNECTED ({self.shell})"
        return "DISCONNECTED"

    def get_prompt(self):
        """Try to extract the shell prompt from the latest output (best effort)."""
        with self._lock:
            if self._output_buffer:
                last = self._output_buffer[-1]
                # Heuristic: prompt ends with >, $, or #
                for c in (">", "$", "#"):
                    if last.rstrip().endswith(c):
                        return last.rstrip()
        return None

    def __del__(self):
        self.close()

# ===================== SYSTEM INFO & ADMIN =====================
def get_system_info():
    """Return advanced system information."""
    return {
        'os': platform.system(),
        'os_version': platform.version(),
        'hostname': socket.gethostname(),
        'ip': get_ip(),
        'user': getpass.getuser(),
        'cwd': os.getcwd(),
        'python_version': platform.python_version(),
        'datetime': datetime.datetime.now().isoformat(),
        'is_admin': is_admin(),
        'cpu_count': os.cpu_count(),
        'ram_gb': round(psutil.virtual_memory().total / (1024**3), 2),
        'platform': platform.platform(),
        'architecture': platform.machine(),
    }

def is_admin():
    """Check if running as admin/root."""
    try:
        if os.name == 'nt':
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        else:
            return os.geteuid() == 0
    except Exception:
        return False

# ===================== FILESYSTEM =====================
def list_dir(path="."):
    """List files and directories in the given path."""
    try:
        return os.listdir(path)
    except Exception as e:
        return f"[ERROR] {e}"

def disk_usage(path="."):
    """Return disk usage statistics for the given path."""
    try:
        total, used, free = shutil.disk_usage(path)
        return {
            'total_gb': round(total / (1024**3), 2),
            'used_gb': round(used / (1024**3), 2),
            'free_gb': round(free / (1024**3), 2)
        }
    except Exception as e:
        return f"[ERROR] {e}"

def read_file(filepath):
    """Read and return the contents of a file."""
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            return f.read()
    except Exception as e:
        return f"[ERROR] {e}"

def write_file(filepath, content):
    """Write content to a file (overwrites)."""
    try:
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(content)
        return f"[OK] Wrote to {filepath}"
    except Exception as e:
        return f"[ERROR] {e}"

def secure_wipe(filepath, passes=3):
    """Securely wipe a file with multiple overwrite passes (military grade)."""
    try:
        if not os.path.isfile(filepath):
            return f"[ERROR] File does not exist: {filepath}"
        size = os.path.getsize(filepath)
        with open(filepath, 'ba+', buffering=0) as f:
            for _ in range(int(passes)):
                f.seek(0)
                f.write(os.urandom(size))
        os.remove(filepath)
        return f"[OK] Securely wiped: {filepath}"
    except Exception as e:
        return f"[ERROR] {e}"

# ===================== NETWORK =====================
def ping_host(host, count="2"):
    """Ping a host and return the result."""
    try:
        param = '-n' if platform.system().lower() == 'windows' else '-c'
        result = subprocess.run(["ping", param, str(count), host], capture_output=True, text=True, timeout=10)
        return result.stdout
    except Exception as e:
        return f"[ERROR] {e}"

def get_ip():
    """Return the local IP address."""
    try:
        return socket.gethostbyname(socket.gethostname())
    except Exception as e:
        return f"[ERROR] {e}"

def netstat():
    """Return active network connections."""
    try:
        if os.name == 'nt':
            cmd = 'netstat -ano'
        else:
            cmd = 'netstat -tunap'
        return subprocess.check_output(cmd, shell=True, text=True, timeout=10)
    except Exception as e:
        return f"[ERROR] {e}"

# ===================== TERMINAL & PROCESS =====================
def open_terminal(shell_type="powershell"):
    """Open a real system terminal window (PowerShell, CMD, Bash)."""
    try:
        if shell_type.lower().startswith("powershell"):
            subprocess.Popen(["powershell.exe"])
        elif shell_type.lower().startswith("cmd"):
            subprocess.Popen(["cmd.exe"])
        elif shell_type.lower().startswith("bash"):
            subprocess.Popen(["bash"])
        else:
            return f"[ERROR] Unknown shell type: {shell_type}"
        return f"[OK] Launched {shell_type} terminal."
    except Exception as e:
        return f"[ERROR] {e}"

def list_processes():
    """List running processes."""
    try:
        return [p.info for p in psutil.process_iter(['pid', 'name', 'username', 'status'])]
    except Exception as e:
        return f"[ERROR] {e}"

def kill_process(pid):
    """Kill a process by PID."""
    try:
        p = psutil.Process(int(pid))
        p.terminate()
        return f"[OK] Terminated process {pid}"
    except Exception as e:
        return f"[ERROR] {e}"

# ===================== ENVIRONMENT & COMMANDS =====================
def get_env(var=None):
    """Get environment variable(s). If var is None, return all as dict."""
    if var:
        return os.environ.get(var, f"[ERROR] {var} not set")
    return dict(os.environ)

def run_command(cmd):
    """Run a shell command and return its output."""
    try:
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=20)
        return result.stdout + result.stderr
    except Exception as e:
        return f"[ERROR] {e}"

def get_datetime():
    """Return the current date and time as a string."""
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def whoami():
    """Return the current user."""
    return getpass.getuser()

def help():
    """List all available utility functions."""
    return [f for f in globals() if callable(globals()[f]) and not f.startswith('_')]

# ===================== HI-TECH ADDITIONS =====================
def random_password(length=16):
    """Generate a random strong password."""
    chars = string.ascii_letters + string.digits + string.punctuation
    return ''.join(random.SystemRandom().choice(chars) for _ in range(int(length)))

def hash_file(filepath, algo='sha256'):
    """Return the hash of a file (sha256, sha1, md5)."""
    try:
        h = hashlib.new(algo)
        with open(filepath, 'rb') as f:
            for chunk in iter(lambda: f.read(4096), b''):
                h.update(chunk)
        return h.hexdigest()
    except Exception as e:
        return f"[ERROR] {e}"

def copy_to_clipboard(text):
    """Copy text to clipboard."""
    try:
        pyperclip.copy(text)
        return "[OK] Copied to clipboard."
    except Exception as e:
        return f"[ERROR] {e}"

def get_clipboard():
    """Get text from clipboard."""
    try:
        return pyperclip.paste()
    except Exception as e:
        return f"[ERROR] {e}"

def screenshot(filename=None):
    """Take a screenshot and save to file (requires pillow)."""
    try:
        from PIL import ImageGrab
        if not filename:
            filename = f"screenshot_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.png"
        img = ImageGrab.grab()
        img.save(filename)
        return f"[OK] Screenshot saved: {filename}"
    except Exception as e:
        return f"[ERROR] {e}"

# ===================== LIVE TERMINAL VIDEO DEMO (SIMULATED) =====================
def terminal_video_demo():
    """
    Simulate a live terminal session for UI video demo/testing.
    Returns a generator that yields (output, delay) tuples for UI playback.
    """
    demo = [
        ("BLACK VECTOR :: Real Terminal Demo\n", 0.5),
        ("Operator: " + whoami() + "\n", 0.4),
        ("Host: " + socket.gethostname() + "\n", 0.4),
        ("$ whoami\n", 0.3),
        (whoami() + "\n", 0.5),
        ("$ hostname\n", 0.3),
        (socket.gethostname() + "\n", 0.4),
        ("$ pwd\n", 0.3),
        (os.getcwd() + "\n", 0.4),
        ("$ ls\n", 0.3),
        ("...listing files...\n", 0.5),
        ("$ echo 'Mission Complete'\n", 0.3),
        ("Mission Complete\n", 0.5),
    ]
    for out, delay in demo:
        yield out, delay
        time.sleep(delay)
