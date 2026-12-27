"""Run existing local vault operations away from the GUI thread."""
from PySide6.QtCore import QThread, Slot, Qt
from PySide6.QtWidgets import QDialog, QVBoxLayout, QLabel, QProgressBar

class Task(QThread):
    def __init__(self, fn, parent):
        super().__init__(parent); self.fn=fn; self.error=None; self.value=None
    def run(self):
        try: self.value=self.fn()
        except Exception as exc: self.error=exc
        finally: self.fn=None

class BusyDialog(QDialog):
    def __init__(self, parent, label, fn):
        super().__init__(parent); self.setWindowTitle(label); self.setWindowModality(Qt.ApplicationModal)
        self.setWindowFlag(Qt.WindowCloseButtonHint,False); self.setMinimumWidth(340)
        layout=QVBoxLayout(self); layout.addWidget(QLabel(label+'…')); layout.addWidget(QLabel('Please keep the application open until the operation completes.'))
        bar=QProgressBar(); bar.setRange(0,0); layout.addWidget(bar)
        self.task=Task(fn,self); self.task.finished.connect(self.complete)
    @Slot()
    def complete(self): self.done(QDialog.Accepted)
    def reject(self):
        if not self.task.isRunning(): super().reject()
    def closeEvent(self,event):
        if self.task.isRunning(): event.ignore()
        else: super().closeEvent(event)

def run_local_task(parent,label,fn):
    dialog=BusyDialog(parent,label,fn); dialog.task.start(); dialog.exec(); dialog.task.wait()
    if dialog.task.error: raise dialog.task.error
    return dialog.task.value
