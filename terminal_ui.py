"""Tabbed local terminal using a real PTY and pyte's VT screen model."""
import os, sys, codecs, shutil, subprocess, html
from pathlib import Path
from PySide6.QtCore import Qt,QTimer,QUrl,QEvent
from PySide6.QtGui import QFont,QFontMetrics,QKeySequence,QDesktopServices,QTextCursor
from PySide6.QtWidgets import (QWidget,QVBoxLayout,QHBoxLayout,QLabel,QComboBox,QLineEdit,QPushButton,QTextEdit,QTabWidget,QFileDialog,QMessageBox,QApplication)
from terminal_session import TerminalSession,shells

class ScreenView(QTextEdit):
    def __init__(self, owner):
        super().__init__(); self.owner=owner; self.setReadOnly(True); self.setLineWrapMode(QTextEdit.NoWrap); self.setMinimumHeight(330); self.setObjectName('TerminalScreen'); self.setAccessibleName('Interactive terminal screen')
    def event(self,e):
        if e.type()==QEvent.ShortcutOverride and self.owner.session and (e.modifiers() & Qt.ControlModifier or e.key() in (Qt.Key_Tab,Qt.Key_Backtab)):
            e.accept(); return True
        return super().event(e)
    def keyPressEvent(self,e):
        if e.matches(QKeySequence.Copy) and self.textCursor().hasSelection(): self.copy(); return
        if e.modifiers() & Qt.ControlModifier and e.modifiers() & Qt.ShiftModifier:
            if e.key()==Qt.Key_C: self.copy(); return
            if e.key()==Qt.Key_V: self.owner.paste(); return
        if e.modifiers() & Qt.ControlModifier and not e.modifiers() & Qt.AltModifier and Qt.Key_A<=e.key()<=Qt.Key_Z:
            self.owner.send(bytes([e.key()-Qt.Key_A+1])); return
        mapping={Qt.Key_Return:b'\r',Qt.Key_Enter:b'\r',Qt.Key_Backspace:b'\x7f',Qt.Key_Tab:b'\t',Qt.Key_Backtab:b'\x1b[Z',Qt.Key_Escape:b'\x1b',Qt.Key_Up:b'\x1b[A',Qt.Key_Down:b'\x1b[B',Qt.Key_Right:b'\x1b[C',Qt.Key_Left:b'\x1b[D',Qt.Key_Home:b'\x1b[H',Qt.Key_End:b'\x1b[F',Qt.Key_Delete:b'\x1b[3~',Qt.Key_PageUp:b'\x1b[5~',Qt.Key_PageDown:b'\x1b[6~'}
        if e.key() in mapping: self.owner.send(mapping[e.key()]); return
        if e.text() and not e.modifiers() & (Qt.ControlModifier|Qt.MetaModifier): self.owner.send(e.text().encode('utf8')); return
        super().keyPressEvent(e)
    def focusNextPrevChild(self,next):
        if self.owner.session: self.owner.send(b'\t' if next else b'\x1b[Z'); return False
        return super().focusNextPrevChild(next)
    def resizeEvent(self,e):
        super().resizeEvent(e); self.owner.resize_screen()

class TerminalTab(QWidget):
    def __init__(self, shell):
        super().__init__(); self.shell=shell; self.session=None; self.screen=None; self.stream=None; self.pending=b''; self.decoder=codecs.getincrementaldecoder('utf-8')('replace')
        layout=QVBoxLayout(self); layout.setSpacing(10)
        bar=QHBoxLayout(); self.select=QComboBox(); self.select.addItems(list(shells())); bar.addWidget(QLabel('Shell')); bar.addWidget(self.select)
        self.cwd=QLineEdit(str(Path.home())); self.cwd.setReadOnly(True); bar.addWidget(self.cwd,1); bar.addWidget(shell._button('Folder',self.folder)); layout.addLayout(bar)
        buttons=QHBoxLayout(); self.start=shell._button('Start session',self.connect_session,True); self.stop=shell._button('Disconnect',self.disconnect_session); self.stop.setEnabled(False); buttons.addWidget(self.start); buttons.addWidget(self.stop); buttons.addWidget(shell._button('Native terminal',self.native)); buttons.addStretch(); layout.addLayout(buttons)
        self.status=shell._label('DISCONNECTED / Select a shell and start a local session.','muted'); layout.addWidget(self.status)
        self.view=ScreenView(self); layout.addWidget(self.view,1); self.view.setPlainText('BLACK VECTOR / TERMINAL OPS\n\nClick Start session. Type directly in the terminal.\nArrow keys, tab completion and Ctrl+C are sent to the shell.\nCtrl+Shift+C / V: copy / paste. No commands are run automatically.')
        actions=QHBoxLayout(); actions2=QHBoxLayout()
        for label,fn in [('Interrupt',lambda:self.send(b'\x03')),('EOF',lambda:self.send(b'\x04')),('Clear screen',lambda:self.send(b'\x0c')),('Copy selection',self.view.copy),('Paste',self.paste),('History up',lambda:self.history(-1)),('History down',lambda:self.history(1)),('Save screen',self.save)]: (actions2 if label in ('History up','History down','Save screen') else actions).addWidget(shell._button(label,fn))
        layout.addLayout(actions); layout.addLayout(actions2); self.timer=QTimer(self); self.timer.setInterval(35); self.timer.timeout.connect(self.poll)
        if not shells(): self.start.setEnabled(False); self.status.setText('Embedded PTY unavailable on this platform. Use Native terminal.')
    def folder(self):
        if self.session: QMessageBox.information(self,'Session running','Disconnect first to change the starting folder.'); return
        d=QFileDialog.getExistingDirectory(self,'Starting folder',self.cwd.text());
        if d: self.cwd.setText(d)
    def dimensions(self):
        fm=QFontMetrics(self.view.font()); return max(8,min(100,self.view.viewport().height()//max(1,fm.lineSpacing())-1)),max(30,min(220,self.view.viewport().width()//max(1,fm.horizontalAdvance('M'))-2))
    def connect_session(self):
        if self.session: return
        try:
            import pyte
            r,c=self.dimensions(); self.screen=pyte.HistoryScreen(c,r,history=1000); self.stream=pyte.Stream(self.screen); self.decoder=codecs.getincrementaldecoder('utf-8')('replace'); self.pending=b''
            self.session=TerminalSession(shells()[self.select.currentText()],self.cwd.text(),r,c)
            self.start.setEnabled(False); self.stop.setEnabled(True); self.status.setText('CONNECTED / Local PTY • '+self.select.currentText()); self.timer.start(); self.view.setFocus()
        except Exception as e: QMessageBox.warning(self,'Terminal unavailable',str(e)+'\nInstall pyte or open a native terminal.')
    def resize_screen(self):
        if self.session and self.screen:
            r,c=self.dimensions(); self.session.resize(r,c); self.screen.resize(lines=r,columns=c)
    def send(self,data):
        if self.session:
            if len(self.pending)+len(data)>65536: self.status.setText('Input queue full; input not sent.'); return
            self.pending+=data; self.view.setFocus()
    def poll(self):
        if not self.session: return
        try:
            if self.pending: self.pending=self.pending[self.session.write(self.pending):]
            changed=False; ended=False
            for _ in range(4):
                data=self.session.read()
                if data is None: break
                if data==b'': ended=True; break
                self.stream.feed(self.decoder.decode(data)); changed=True
            if changed and not self.view.textCursor().hasSelection(): self.render_screen()
            if ended: self.disconnect_session()
        except Exception as e:
            self.disconnect_session(); self.status.setText('Terminal error / '+str(e))
    def render_screen(self):
        from appearance import colors
        c=colors(self.shell.prefs['theme'],self.shell.prefs); basic={'black':'#171a20','red':'#e98787','green':'#95d5a2','brown':'#e6b96e','blue':'#8ab4f8','magenta':'#c9a4ef','cyan':'#85cbd1','white':'#e7edf4','brightblack':'#838b96','brightwhite':'#ffffff','brightred':'#ffaaaa','brightgreen':'#b4f5bd','brightblue':'#a7c9ff','brightcyan':'#b4f0f0','brightmagenta':'#e1b9ff','brightbrown':'#ffdd93'}
        def color(value,default):
            import re
            return basic.get(value, '#'+value if re.fullmatch('[0-9a-fA-F]{6}',value) else default)
        lines=[]
        for y in range(self.screen.lines):
            row=[]; last_style=None; text=[]
            for x in range(self.screen.columns):
                ch=self.screen.buffer[y][x]; fg=color(ch.fg,c['text']); bg=color(ch.bg,c['panel']); reverse=ch.reverse or (not self.screen.cursor.hidden and self.screen.cursor.x==x and self.screen.cursor.y==y)
                if reverse: fg,bg=bg,fg
                style=f'color:{fg};background-color:{bg};font-weight:{"bold" if ch.bold else "normal"}'
                if style!=last_style:
                    if text: row.append(f'<span style="{last_style}">'+html.escape(''.join(text))+'</span>')
                    text=[]; last_style=style
                text.append(ch.data)
            if text: row.append(f'<span style="{last_style}">'+html.escape(''.join(text))+'</span>')
            lines.append(''.join(row))
        self.view.setHtml('<pre style="margin:0;white-space:pre;">'+'\n'.join(lines)+'</pre>')
    def history(self,direction):
        if self.screen:
            if direction<0: self.screen.prev_page()
            else: self.screen.next_page()
            self.render_screen()
    def disconnect_session(self):
        self.timer.stop(); session=self.session; self.session=None; self.pending=b''
        if session:
            try: session.close()
            except Exception as e: self.status.setText(str(e))
        self.start.setEnabled(bool(shells())); self.stop.setEnabled(False); self.status.setText('DISCONNECTED / Session closed')
    def paste(self):
        if not self.session: return
        text=QApplication.clipboard().text()
        if '\n' in text or '\r' in text:
            if QMessageBox.question(self,'Confirm multiline paste','Multiple lines may execute commands. Paste into this local shell?')!=QMessageBox.Yes: return
        self.send(text.encode('utf8'))
    def save(self):
        path,_=QFileDialog.getSaveFileName(self,'Save visible terminal screen','','Text (*.txt)')
        if path:
            try: Path(path).write_text(self.view.toPlainText(),encoding='utf8')
            except OSError as e: QMessageBox.warning(self,'Save failed',str(e))
    def native(self):
        try:
            if sys.platform=='win32': subprocess.Popen(['cmd.exe'],cwd=self.cwd.text(),creationflags=subprocess.CREATE_NEW_CONSOLE)
            elif sys.platform=='darwin': subprocess.Popen(['open','-a','Terminal',self.cwd.text()])
            else:
                program=next((shutil.which(x) for x in ('x-terminal-emulator','konsole','xfce4-terminal','gnome-terminal','xterm') if shutil.which(x)),None)
                if not program: raise RuntimeError('No supported desktop terminal found.')
                subprocess.Popen([program],cwd=self.cwd.text(),start_new_session=True)
        except Exception as e: QMessageBox.warning(self,'Native terminal',str(e))

class TerminalPage(QWidget):
    def __init__(self,shell):
        super().__init__(shell); self.shell=shell; self.counter=0; l=QVBoxLayout(self); l.setContentsMargins(24,22,24,24); card,b=shell._card('Terminal Ops / Interactive console','Real local shell sessions on Linux/macOS; native terminal fallback. Commands run with your current account privileges.'); l.addWidget(card)
        top=QHBoxLayout(); top.addWidget(shell._button('+ New terminal',self.add,True)); top.addWidget(shell._button('Close all sessions',self.close_all)); top.addStretch(); b.addLayout(top)
        self.tabs=QTabWidget(); self.tabs.setTabsClosable(True); self.tabs.tabCloseRequested.connect(self.remove); l.addWidget(self.tabs,1); self.add()
    def add(self):
        self.counter+=1; tab=TerminalTab(self.shell); self.tabs.setCurrentIndex(self.tabs.addTab(tab,'Session '+str(self.counter)))
    def remove(self,i):
        tab=self.tabs.widget(i)
        if tab: tab.disconnect_session(); self.tabs.removeTab(i); tab.deleteLater()
        if not self.tabs.count(): self.add()
    def close_all(self):
        for i in range(self.tabs.count()): self.tabs.widget(i).disconnect_session()
