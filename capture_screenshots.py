"""Capture actual Qt widgets on a local installation. No scans are run."""
from pathlib import Path
import sys
from main import initialize_app
from PySide6.QtCore import QTimer
app,window=initialize_app()
window.resize(1440,900);window.showNormal()
output=Path(__file__).resolve().parent/'screenshots';output.mkdir(exist_ok=True)
ui=window.ui; original=ui.prefs.copy()
jobs=[('Black Ops',i,name) for i,name in enumerate(['overview','operations','vault','terminal','reports','audit','settings','system_intelligence','operator_notes','web_assessment','application_assessment','engagement_manager','api_security','vulnerability_intelligence','tool_manager'])]+[(theme,0,theme.lower().replace(' ','_')) for theme in ['Tactical Olive','War Room Blue','Radar Green','Arctic Light','Red Alert']]
jobs += [('Black Ops',1,'network_'+name,tool) for tool,name in enumerate(['target_ping','target_tcp','loopback_ping','local_tcp','ports','interfaces','dns','geoip','nmap_import'])]
from web_quick import CATEGORIES
jobs += [('Black Ops',9,'web_'+name.lower().replace(' ','_').replace('&','and'),name) for name in CATEGORIES]
jobs += [('Black Ops',10,'application_'+name,tool) for tool,name in enumerate(['sbom','osv','kev','findings','api_contract','technology','assets'])]
jobs += [('Black Ops',12,'api_'+name,tool) for tool,name in enumerate(['contract','headers','cookies','policy'])]
jobs += [('Black Ops',13,'vulnerability_'+name,tool) for tool,name in enumerate(['osv','tech_cve','kev','findings','sbom'])]
def step():
    if not jobs:
        ui.prefs=original;ui._apply_theme(original['theme']);ui._persist();window.close();app.quit();return
    job=jobs.pop(0); theme,index,name=job[:3];ui._apply_theme(theme);ui.navigate(index)
    for page_index,attr in [(1,'assessment'),(9,'web_assessment'),(10,'app_assessment'),(12,'api_assessment'),(13,'vulnerability_assessment')]:
        if index==page_index and hasattr(ui,attr):
            page=getattr(ui,attr)
            if index==9: page.select(job[3] if len(job)>3 else 'Overview')
            else: page.tools.setCurrentRow(job[3] if len(job)>3 else 0)
    def snap():
        if not window.grab().save(str(output/(name+'.png'))): print('Failed to save',name)
        else: print('Captured',name)
        QTimer.singleShot(100,step)
    QTimer.singleShot(450,snap)
QTimer.singleShot(500,step)
sys.exit(app.exec())
