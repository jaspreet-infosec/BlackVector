"""POSIX terminal process with a real controlling TTY; never auto-runs commands."""
import os, sys, subprocess, shutil, signal, errno
from pathlib import Path


def shells():
    return {name: path for name in ('bash','zsh','fish','sh') if (path:=shutil.which(name))} if os.name=='posix' else {}


class TerminalSession:
    def __init__(self, shell, cwd, rows=24, cols=80):
        if os.name!='posix': raise RuntimeError('Embedded PTY is supported on POSIX only.')
        import pty
        if shell not in shells().values(): raise ValueError('Choose an installed shell.')
        self.master, slave=pty.openpty(); self.proc=None
        try:
            self.resize(rows,cols)
            env=dict(os.environ,TERM='xterm-256color',COLORTERM='truecolor')
            self.proc=subprocess.Popen([sys.executable,str(Path(__file__).resolve()),'--child',shell],stdin=slave,stdout=slave,stderr=slave,cwd=cwd,env=env,start_new_session=True,close_fds=True)
            os.set_blocking(self.master,False)
        except BaseException:
            os.close(self.master); self.master=None; raise
        finally: os.close(slave)

    def resize(self,rows,cols):
        import fcntl,termios,struct
        if self.master is not None:
            fcntl.ioctl(self.master,termios.TIOCSWINSZ,struct.pack('HHHH',max(2,min(120,rows)),max(10,min(300,cols)),0,0))

    def read(self):
        if self.master is None: return b''
        try: return os.read(self.master,65536)
        except BlockingIOError: return None
        except OSError as e:
            if e.errno==errno.EIO: return b''
            raise

    def write(self,data):
        if self.master is None: return 0
        try: return os.write(self.master,data)
        except BlockingIOError: return 0

    def close(self):
        if self.master is not None: os.close(self.master); self.master=None
        if self.proc is not None and self.proc.poll() is None:
            try: os.killpg(self.proc.pid,signal.SIGHUP)
            except ProcessLookupError: pass
            try: self.proc.wait(timeout=.25)
            except subprocess.TimeoutExpired:
                try: os.killpg(self.proc.pid,signal.SIGKILL)
                except ProcessLookupError: pass
                self.proc.wait(timeout=1)


if __name__=='__main__' and len(sys.argv)==3 and sys.argv[1]=='--child':
    import fcntl,termios
    fcntl.ioctl(0,termios.TIOCSCTTY,0)
    shell=sys.argv[2]
    os.execv(shell,[shell,'-i'])
