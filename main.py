"""BLACK VECTOR application entry point."""
import sys, logging, datetime, json, os
from pathlib import Path
ROOT=Path(__file__).resolve().parent
os.chdir(ROOT)
from PySide6.QtWidgets import QApplication,QMainWindow,QMessageBox,QSplashScreen
from PySide6.QtGui import QIcon,QPixmap,QPainter,QColor,QFont
from PySide6.QtCore import Qt
from modules.secure_vault import log_audit
from modules.utils import is_admin
from ui import UiMain
from appearance import load, colors
from branding import PRODUCT, VERSION, CREDIT, GITHUB

class BlackVector(QMainWindow):
    def __init__(self):
        super().__init__(); self.setWindowTitle('BLACK VECTOR | BLACK OPS'); self.setWindowIcon(QIcon(str(ROOT/'assets/icon.png')))
        self.setMinimumSize(760,500); self.resize(1280,800); self.session_start=datetime.datetime.now(); self.ui=UiMain(); self.setCentralWidget(self.ui)
        try: log_audit('session_start',details={'admin':is_admin()})
        except Exception: logging.exception('Audit session start failed')
    def closeEvent(self,event):
        if not self.ui.confirm_close(): event.ignore(); return
        self.ui.close_sessions()
        try: log_audit('session_end',details={'duration':str(datetime.datetime.now()-self.session_start)})
        except Exception: logging.exception('Audit session end failed')
        event.accept()

# Compatibility alias for older launchers.
ArmyCyberDefenseSuite = BlackVector

def initialize_app():
    app=QApplication.instance() or QApplication(sys.argv); app.setStyle('Fusion'); app.setApplicationName(PRODUCT); app.setApplicationVersion(VERSION)
    (ROOT/'logs').mkdir(exist_ok=True); logging.basicConfig(level=logging.INFO,format='%(asctime)s %(levelname)s %(message)s',handlers=[logging.FileHandler(ROOT/'logs/acds.log',encoding='utf8'),logging.StreamHandler()])
    prefs=load(ROOT/'config'/'appearance.json'); c=colors(prefs['theme'],prefs)
    pix=QPixmap(600,290); pix.fill(QColor(c['bg'])); painter=QPainter(pix)
    painter.fillRect(0,0,600,5,QColor(c['accent']))
    painter.fillRect(30,34,3,164,QColor(c['accent']))
    painter.setPen(QColor(c['accent'])); painter.setFont(QFont('Monospace',11,QFont.Bold)); painter.drawText(49,61,'BLACK OPS EDITION  /  LOCAL OPERATIONS')
    painter.setPen(QColor(c['text'])); painter.setFont(QFont('Sans Serif',35,QFont.Bold)); painter.drawText(48,123,'BLACK VECTOR')
    painter.setPen(QColor(c['muted'])); painter.setFont(QFont('Sans Serif',13)); painter.drawText(49,158,'Advanced Cyber Operations')
    painter.drawText(49,187,VERSION+'  /  Intelligence. Security. Control.'); painter.setPen(QColor(c['accent'])); painter.drawText(49,218,CREDIT); painter.setFont(QFont('Sans Serif',10)); painter.drawText(49,239,GITHUB); painter.end()
    splash=QSplashScreen(pix); splash.showMessage('  Initializing workspace…  ',Qt.AlignBottom|Qt.AlignLeft,QColor(c['muted'])); splash.show(); app.processEvents()
    try: window=BlackVector()
    except Exception as e:
        splash.close(); logging.exception('Startup failed'); QMessageBox.critical(None,'Startup failed',str(e)+'\nSee logs/acds.log for the traceback.'); raise
    splash.close(); return app,window

if __name__=='__main__':
    app,window=initialize_app(); window.ui.apply_window_mode(); sys.exit(app.exec())
