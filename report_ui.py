"""Report builder dialog with explicit reviewer notes and local export."""
from pathlib import Path
from datetime import datetime
from PySide6.QtCore import QUrl,Qt
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QDialog,QVBoxLayout,QFormLayout,QLineEdit,QTextEdit,QDialogButtonBox,QLabel,QFileDialog,QMessageBox
from vault_worker import run_local_task

def create_report(parent,data):
    if not isinstance(data,dict) or not {'columns','rows','title'}.issubset(data): raise ValueError('Select a structured assessment JSON report.')
    d=QDialog(parent); d.setWindowTitle('Build assessment report'); d.resize(650,560); l=QVBoxLayout(d)
    title=QLabel('Navy / white assessment report • '+str(data['title'])); title.setTextFormat(Qt.PlainText); title.setWordWrap(True); l.addWidget(title)
    f=QFormLayout(); project=QLineEdit('Authorized assessment'); reviewer=QLineEdit(); notes=QTextEdit(); notes.setPlaceholderText('Scope, evidence interpretation, manually validated findings…'); notes.setMaximumHeight(125); next_steps=QTextEdit(); next_steps.setPlainText('Validate observations, prioritize confirmed findings and document remediation and retest results.'); next_steps.setMaximumHeight(105)
    for label,w in [('Project / engagement',project),('Reviewer',reviewer),('Review notes',notes),('Recommendations',next_steps)]: f.addRow(label,w)
    l.addLayout(f); explanation=QLabel('Includes a linked section index, evidence source, timestamps, paginated tables and report limitations. Severity is not inferred. Review exported data before sharing.'); explanation.setWordWrap(True); l.addWidget(explanation)
    b=QDialogButtonBox(QDialogButtonBox.Ok|QDialogButtonBox.Cancel); b.button(QDialogButtonBox.Ok).setText('Choose PDF destination'); b.accepted.connect(d.accept); b.rejected.connect(d.reject); l.addWidget(b)
    if d.exec()!=QDialog.Accepted: return
    folder=Path(__file__).resolve().parent/'reports'; folder.mkdir(exist_ok=True); path,_=QFileDialog.getSaveFileName(parent,'Save assessment PDF',str(folder/('assessment-'+datetime.now().strftime('%Y%m%d-%H%M%S')+'.pdf')),'PDF (*.pdf)')
    if not path: return
    if not path.lower().endswith('.pdf'): path+='.pdf'
    values=(project.text()[:250],reviewer.text()[:250] or 'Not specified',notes.toPlainText()[:20000],next_steps.toPlainText()[:20000]);
    try:
        from assessment_pdf import write_pdf
        run_local_task(parent,'Building PDF',lambda:write_pdf(data,path,*values))
        if QMessageBox.question(parent,'Report created','PDF saved. Open it now?')==QMessageBox.Yes: QDesktopServices.openUrl(QUrl.fromLocalFile(path))
    except Exception as exc: QMessageBox.warning(parent,'PDF export failed',str(exc))
