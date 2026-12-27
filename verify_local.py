"""GUI smoke check + synthetic vault roundtrip in an isolated temporary copy.
Run after installing requirements. Does not run scanners or terminal commands.
"""
import os, sys, shutil, tempfile, subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parent
if '--isolated' not in sys.argv:
    with tempfile.TemporaryDirectory(prefix='black-vector-check-') as d:
        dst=Path(d)/'app'; dst.mkdir()
        for name in ('main.py','ui.py','legacy_ui.py','appearance.py','vault_worker.py','tactical.py','tactical_widgets.py','branding.py','system_inventory.py','assessment.py','assessment_ui.py','web_quick.py','web_quick_ui.py','intelligence.py','engagement.py','engagement_ui.py','assessment_pdf.py','report_ui.py','terminal_ui.py','terminal_session.py','modules','assets'):
            src=ROOT/name
            if src.is_dir(): shutil.copytree(src,dst/name,ignore=shutil.ignore_patterns('__pycache__'))
            else: shutil.copy2(src,dst/name)
        shutil.copy2(__file__,dst/'verify_local.py')
        env=dict(os.environ,QT_QPA_PLATFORM='offscreen')
        result=subprocess.run([sys.executable,str(dst/'verify_local.py'),'--isolated'],cwd=dst,env=env,timeout=120)
        sys.exit(result.returncode)
from PySide6.QtWidgets import QApplication,QMainWindow
from ui import UiMain
from appearance import PALETTES,LAYOUTS,DASHBOARD,snapshot,apply_profile
from modules import secure_vault as vault
from vault_worker import run_local_task
app=QApplication([]); app.setStyle('Fusion')
window=QMainWindow(); ui=UiMain(); window.setCentralWidget(ui); window.resize(1366,768); window.show(); app.processEvents()
assert not ui.page_errors, f'Pages failed: {ui.page_errors}'
for theme in PALETTES:
    ui._apply_theme(theme); app.processEvents(); assert ui.quick_theme.currentText()==theme
for layout in LAYOUTS:
    ui._change('layout',layout); app.processEvents(); assert ui.prefs['layout']==layout
for i in range(len(ui.page_names)):
    ui.navigate(i); app.processEvents(); assert ui.content.currentIndex()==i
ui.prefs['dashboard']=list(reversed(DASHBOARD)); ui.prefs['hidden']=['cpu']; ui._arrange_dashboard(); app.processEvents(); assert ui.dashboard_cards['cpu'].isHidden()
ui.prefs['profiles']['Smoke']=snapshot(ui.prefs); assert apply_profile(ui.prefs,'Smoke')['hidden']==['cpu']
ui.navigate(7); assert ui.system_snapshot and len(ui.system_tables)==7
ui.font_size.setValue(24); app.processEvents(); assert ui.prefs['font']==24
ui._adjust_font(0); app.processEvents(); assert ui.prefs['font']==15
assert ui.about_card is not None
ui.navigate(1)
assert ui.assessment.tools.count()==9
for i in range(ui.assessment.tools.count()):
    ui.assessment.tools.setCurrentRow(i); app.processEvents()
assert ui.assessment.active==8
assert len(ui.web_assessment.buttons)==10 and ui.app_assessment.tools.count()==7 and ui.api_assessment.tools.count()==4 and ui.vulnerability_assessment.tools.count()==5
assert ui.terminal_page.tabs.count()==1
assert len(ui.page_names)==15
project=ui.engagement_page.store.create_project('Synthetic smoke test','Local fixture only'); ui.engagement_page.refresh_projects(); ui.engagement_page.projects.setCurrentIndex(ui.engagement_page.projects.findData(project)); assert ui.engagement_page.project()==project
for category in ui.web_assessment.buttons:
    ui.web_assessment.select(category); app.processEvents(); assert ui.web_assessment.active==category
for page in (ui.app_assessment,ui.api_assessment,ui.vulnerability_assessment):
    for i in range(page.tools.count()): page.tools.setCurrentRow(i); app.processEvents()
from web_quick import analyze_response
ui.web_assessment.pages=analyze_response('https','example.com',443,200,'TLSv1.3',[])
ui.web_assessment.select('Port Analysis'); assert ui.web_assessment.table.rowCount()==1
ui.web_assessment.set_port_state('Closed'); assert ui.web_assessment.table.isRowHidden(0)
ui.web_assessment.set_port_state('Open'); assert not ui.web_assessment.table.isRowHidden(0)
ui.web_assessment.reset(); assert not ui.web_assessment.pages and ui.web_assessment.table.rowCount()==0
ui.assessment.tools.setCurrentRow(0)
print('PASS: page initialization, themes, layouts, dashboard and profile smoke checks')
assert run_local_task(ui,'Test worker',lambda: 42)==42
print('PASS: background worker completion')
source=ROOT/'synthetic.txt'; source.write_bytes(b'BLACK VECTOR synthetic verification data\n'*100)
name=vault.encrypt_and_store(str(source),'Test-only-Passphrase!42'); out=ROOT/'restored.txt'
vault.decrypt_file(name,str(out),'Test-only-Passphrase!42'); assert source.read_bytes()==out.read_bytes()
wrong=ROOT/'wrong.txt'
try: vault.decrypt_file(name,str(wrong),'Incorrect-Test-Password')
except Exception: pass
else: raise AssertionError('Wrong password accepted')
assert not wrong.exists(); vault.set_file_note(name,'Synthetic note'); assert vault.get_file_note(name)=='Synthetic note'
ui.refresh_vault_files(); assert ui.vault_table.rowCount()==1
vault.delete_file(name); ui.refresh_vault_files(); assert ui.vault_table.rowCount()==0
print('PASS: synthetic encryption/decryption, wrong password, note, table refresh and deletion')
ui.close_sessions(); window.close(); app.quit()
print('Local smoke checks completed. Scans, full terminal functionality and platform compatibility are not covered.')
