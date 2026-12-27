"""BLACK VECTOR workspace: new shell around the existing operational widgets."""
from pathlib import Path
import datetime, json, logging, shutil, time
import psutil
from PySide6.QtCore import Qt, QTimer, QSignalBlocker, QUrl, qVersion
from PySide6.QtGui import QIcon, QPixmap, QColor, QFont, QShortcut, QKeySequence, QDesktopServices, QFontDatabase
from PySide6.QtWidgets import (QApplication, QWidget, QFrame, QVBoxLayout, QHBoxLayout, QGridLayout,
    QLabel, QPushButton, QComboBox, QStackedWidget, QScrollArea, QProgressBar, QGroupBox,
    QFormLayout, QSpinBox, QColorDialog, QInputDialog, QFileDialog, QTextEdit, QLineEdit,
    QTableWidget, QTableWidgetItem, QHeaderView, QMessageBox, QCheckBox, QListWidget, QListWidgetItem, QAbstractItemView, QSizePolicy, QDialog, QStyle, QTabWidget)
from legacy_ui import UiMain as OriginalUi
from modules.utils import is_admin
from modules.secure_vault import get_vault_stats, VAULT_DIR
from appearance import PALETTES, KEYS, DEFAULT, DEFAULTS, LAYOUTS, load, save, palette, colors, DASHBOARD, snapshot, apply_profile, font_family

from tactical import PRESETS, PAGES, search_pages, RateSampler, save_notes
from tactical_widgets import TelemetryPlot
from branding import PRODUCT, VERSION, CREDIT, GITHUB
from system_inventory import collect, format_report
from assessment_ui import AssessmentPage
from web_quick_ui import QuickWebPage
from terminal_ui import TerminalPage
from report_ui import create_report
from engagement import Store
from engagement_ui import EngagementPage, ToolPage

ROOT = Path(__file__).resolve().parent
PREFS = ROOT/'config'/'appearance.json'

class UiMain(OriginalUi):
    def __init__(self):
        QWidget.__init__(self)
        self.prefs = load(PREFS)
        self.themes = {**PALETTES, **self.prefs['custom']}
        self.started = time.monotonic()
        self.rate_sampler=RateSampler(); self._last_notes=""
        self._build_ui()
        self._apply_theme(self.prefs['theme'])
        self._set_layout()
        self._update_hud()
        self._refresh_dashboard()
        self.dashboard_timer = QTimer(self)
        self.dashboard_timer.timeout.connect(self._refresh_dashboard)
        self.dashboard_timer.start(2000)

    def _label(self, value, role=''):
        w=QLabel(value); w.setTextFormat(Qt.PlainText)
        if role: w.setProperty('role',role)
        w.setWordWrap(True)
        return w

    def _button(self, text, fn, primary=False):
        w=QPushButton(text); w.clicked.connect(fn)
        if primary: w.setProperty('primary',True)
        return w

    def _developer_link(self):
        button=self._button(CREDIT+'  •  GitHub',lambda:QDesktopServices.openUrl(QUrl(GITHUB)))
        button.setObjectName('DeveloperLink'); button.setToolTip(GITHUB)
        button.setAccessibleName(CREDIT+' — open GitHub profile')
        return button

    def _card(self, heading, detail=None):
        w=QFrame(); w.setObjectName('Card'); l=QVBoxLayout(w); l.setContentsMargins(16,14,16,14); l.setSpacing(8)
        l.addWidget(self._label(heading,'section'))
        if detail: l.addWidget(self._label(detail,'muted'))
        return w,l

    def _build_ui(self):
        self.shell=QVBoxLayout(self); self.shell.setContentsMargins(0,0,0,0); self.shell.setSpacing(0)
        self.body=QWidget(); self.body_layout=QHBoxLayout(self.body); self.body_layout.setContentsMargins(0,0,0,0); self.body_layout.setSpacing(0)
        self.sidebar=QFrame(); self.sidebar.setObjectName('Sidebar'); self.nav=QVBoxLayout(self.sidebar); self.nav.setContentsMargins(12,18,12,14); self.nav.setSpacing(6)
        self.brand=self._label('BLACK VECTOR','brand'); self.nav.addWidget(self.brand)
        self.brand_sub=self._label('BLACK OPS  /  LOCAL OPS','muted'); self.nav.addWidget(self.brand_sub)
        self.nav.addSpacing(14)
        self.buttons={}
        self.page_names=list(PAGES)
        self.page_short=['Home','Tools','Vault','Shell','Reports','Logs','Setup','Intel','Notes','Web','Apps','Projects','API','CVEs','Tools']
        self.nav_groups=[]
        icons=[QStyle.SP_ComputerIcon,QStyle.SP_DriveNetIcon,QStyle.SP_DriveHDIcon,QStyle.SP_CommandLink,QStyle.SP_FileIcon,QStyle.SP_FileDialogDetailedView,QStyle.SP_FileDialogContentsView,QStyle.SP_DesktopIcon,QStyle.SP_FileDialogNewFolder,QStyle.SP_DriveNetIcon,QStyle.SP_FileDialogInfoView,QStyle.SP_DirIcon,QStyle.SP_FileDialogContentsView,QStyle.SP_MessageBoxWarning,QStyle.SP_FileDialogDetailedView]
        for group,indices in [('01  /  COMMAND',(0,11)),('02  /  ASSESSMENT',(9,1,10,12,13)),('03  /  OPERATIONS',(2,3,7,8)),('04  /  REPORTING',(4,5)),('05  /  CONTROL',(14,6))]:
            section=self._label(group,'eyebrow'); self.nav_groups.append(section); self.nav.addWidget(section)
            for i in indices:
                name=self.page_names[i]; b=self._button(name,lambda checked=False,i=i:self.navigate(i)); b.setObjectName('NavButton'); b.setCheckable(True); b.setIcon(self.style().standardIcon(icons[i])); b.setToolTip(name); self.buttons[name]=b; self.nav.addWidget(b)
        self.nav_picker=QComboBox(); self.nav_picker.addItems(self.page_names); self.nav_picker.currentIndexChanged.connect(self.navigate); self.nav.addWidget(self.nav_picker); self.nav_picker.hide()
        self.nav.addStretch()
        self.operator_badge=self._label('LOCAL OPERATOR  /  '+('ADMIN' if is_admin() else 'STANDARD'),'muted'); self.nav.addWidget(self.operator_badge)
        self.nav.addWidget(self._button('Exit workspace',self.exit_application))
        self.work=QWidget(); work=QVBoxLayout(self.work); work.setContentsMargins(0,0,0,0); work.setSpacing(0)
        top=QFrame(); top.setObjectName('Header'); header=QVBoxLayout(top); header.setContentsMargins(18,8,18,8); header.setSpacing(5)
        identity=QHBoxLayout(); self.crumb=self._label('BLACK VECTOR  /  COMMAND CENTER','muted'); identity.addWidget(self.crumb,1); identity.addWidget(self._developer_link()); header.addLayout(identity)
        self.toolbar_content=QWidget(); h=QHBoxLayout(self.toolbar_content); h.setContentsMargins(0,0,0,0); h.addStretch(1)
        self.toolbar_scroll=QScrollArea(); self.toolbar_scroll.setWidgetResizable(True); self.toolbar_scroll.setFrameShape(QFrame.NoFrame); self.toolbar_scroll.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff); self.toolbar_scroll.setWidget(self.toolbar_content); header.addWidget(self.toolbar_scroll)
        self.quick_theme=QComboBox(); self.quick_theme.addItems(list(self.themes)); self.quick_theme.setMaximumWidth(180); self.quick_theme.currentTextChanged.connect(self._apply_theme); h.addWidget(self.quick_theme)
        h.addWidget(self._button('Find tool',self._command_palette)); h.addWidget(self._button('Capture',self._capture_dashboard)); h.addWidget(self._button('A−',lambda:self._adjust_font(-1))); h.addWidget(self._button('A+',lambda:self._adjust_font(1)))
        h.addWidget(self._button('Settings',lambda:self.navigate(6))); h.addWidget(self._button('About',self._show_about)); work.addWidget(top)
        self.page_errors=[]; self.content=QStackedWidget(); work.addWidget(self.content,1)
        pages=[self._dashboard,self._assessment_page,self._build_secure_vault_page,self._build_terminal_ops_page,self._reports,self._audit_page,self._settings,self._system_page,self._notes_page,self._web_page,self._application_page,self._engagement_page,self._api_page,self._vulnerability_page,self._tool_page]
        for name,builder in zip(self.page_names,pages):
            try: page=builder()
            except Exception:
                self.page_errors.append(name); logging.exception('Page initialization failed: %s',name)
                page=QWidget(); lay=QVBoxLayout(page); lay.addWidget(self._label(name,'hero')); lay.addWidget(self._label('This page could not be initialized. Check logs/acds.log for the error.')); lay.addStretch()
            sc=QScrollArea(); sc.setWidgetResizable(True); sc.setFrameShape(QFrame.NoFrame); sc.setWidget(page); self.content.addWidget(sc)
        self.sidebar_scroll=QScrollArea(); self.sidebar_scroll.setWidgetResizable(True); self.sidebar_scroll.setFrameShape(QFrame.NoFrame); self.sidebar_scroll.setWidget(self.sidebar); self.sidebar_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAsNeeded); self.body_layout.addWidget(self.sidebar_scroll); self.body_layout.addWidget(self.work,1); self.shell.addWidget(self.body,1)
        footer=QFrame(); footer.setObjectName('Header'); fl=QHBoxLayout(footer); fl.setContentsMargins(16,6,16,6)
        self.footer_status=self._label('Workspace ready','muted'); fl.addWidget(self.footer_status,1); self.footer_clock=self._label('','muted'); fl.addWidget(self.footer_clock); fl.addWidget(self._label('BV  /  BLACK OPS  /  '+VERSION,'muted')); fl.addWidget(self._developer_link()); self.shell.addWidget(footer); self.footer=footer; self.footer.setVisible(self.prefs['footer'])
        self.navigate(0)
        self.command_shortcut=QShortcut(QKeySequence('Ctrl+K'),self); self.command_shortcut.activated.connect(self._command_palette)
        self.font_shortcuts=[]
        for sequence,step in [('Ctrl++',1),('Ctrl+=',1),('Ctrl+-',-1),('Ctrl+0',0)]:
            shortcut=QShortcut(QKeySequence(sequence),self); shortcut.activated.connect(lambda step=step:self._adjust_font(step)); self.font_shortcuts.append(shortcut)
        # Remove legacy local neon styles so the centralized palette reaches every page.
        self._normalize_styles(self)

    def _normalize_styles(self, root):
        for w in root.findChildren(QWidget):
            if w.styleSheet(): w.setStyleSheet('')
            if isinstance(w,QLabel):
                w.setFont(QFont())
            if isinstance(w,QTextEdit) and w is not getattr(self,'notes_edit',None):
                w.setProperty('console',True)
            if isinstance(w,QPushButton) and w.text() in ['Run Scan','Run Nikto Scan','🔒 Encrypt & Store in Vault','CONNECT','SEND']:
                w.setProperty('primary',True)
        if hasattr(self,'vault_table'):
            self.vault_table.setAlternatingRowColors(True); self.vault_table.verticalHeader().hide(); self.vault_table.verticalHeader().setDefaultSectionSize(42)

    def navigate(self, idx):
        if not 0<=idx<len(self.page_names): return
        self.content.setCurrentIndex(idx); self.crumb.setText('BLACK VECTOR  /  '+self.page_names[idx].upper())
        for name,b in self.buttons.items(): b.setChecked(name==self.page_names[idx])
        with QSignalBlocker(self.nav_picker): self.nav_picker.setCurrentIndex(idx)
        if idx==7 and hasattr(self,'system_text'): self._refresh_system()
        if idx==4 and hasattr(self,'report_list'): self._refresh_reports()
        if idx==5 and hasattr(self,'audit_view'): self._refresh_audit()
        if idx==11 and hasattr(self,'engagement_page'): self.engagement_page.refresh_projects()

    def show_network_monitor(self): self.navigate(1)
    def show_terminal_ops(self): self.navigate(3)
    def _assessment_page(self):
        self.assessment = AssessmentPage(self,"network")
        return self.assessment

    def _web_page(self):
        self.web_assessment=QuickWebPage(self); return self.web_assessment

    def _application_page(self):
        self.app_assessment=AssessmentPage(self,'application'); return self.app_assessment

    def _engagement_page(self):
        self.engagement_page=EngagementPage(self,Store(ROOT/'data'/'engagements.sqlite3')); return self.engagement_page

    def _api_page(self):
        self.api_assessment=AssessmentPage(self,'api'); return self.api_assessment

    def _vulnerability_page(self):
        self.vulnerability_assessment=AssessmentPage(self,'vulnerability'); return self.vulnerability_assessment

    def _tool_page(self):
        return ToolPage(self)

    def _build_terminal_ops_page(self):
        self.terminal_page=TerminalPage(self); return self.terminal_page

    def _dashboard(self):
        page=QWidget(); l=QVBoxLayout(page); l.setContentsMargins(24,22,24,24); l.setSpacing(14)
        banner=QFrame(); banner.setObjectName('MissionBanner'); bl=QVBoxLayout(banner); bl.setContentsMargins(20,16,20,16)
        bl.addWidget(self._label('01  /  CYBER OPERATIONS  •  LOCAL WORKSPACE','eyebrow'))
        bl.addWidget(self._label('Cyber Command Center','hero')); credit_row=QHBoxLayout(); credit_row.addWidget(self._developer_link()); credit_row.addStretch(); bl.addLayout(credit_row)
        self.mission_summary=self._label('Telemetry initializing  /  Threat posture not assessed','muted'); bl.addWidget(self.mission_summary)
        actions=QHBoxLayout(); actions.addWidget(self._button('Web assessment',lambda:self.navigate(9),True)); actions.addWidget(self._button('Engagements',lambda:self.navigate(11)));  actions.addWidget(self._button('System intelligence',lambda:self.navigate(7))); actions.addStretch(); bl.addLayout(actions); l.addWidget(banner)
        self.metrics={}; self.dashboard_cards={}; self.dashboard_grid=QGridLayout(); self.dashboard_grid.setSpacing(12)
        for key,title in [('cpu','CPU load'),('ram','Memory usage'),('disk','Disk utilization'),('vault','Vault files')]:
            card,cl=self._card(title); val=self._label('—','metric'); cl.addWidget(val); bar=QProgressBar(); bar.setTextVisible(False); bar.setFixedHeight(7)
            if key!='vault': cl.addWidget(bar)
            else: cl.addWidget(self._label('Encrypted records','muted'))
            self.metrics[key]=(val,bar); self.dashboard_cards[key]=card
        card,c=self._card('Module availability','Detected locally; presence does not imply a completed security check.'); self.availability=self._label('Checking dependencies…'); c.addWidget(self.availability); c.addStretch(); self.dashboard_cards['availability']=card
        card,c=self._card('Quick actions','Open an existing tool without leaving your workspace.')
        for text,index in [('Network assessment',1),('Web assessment',9),('Application assessment',10),('Engagement manager',11),('Vulnerability intelligence',13),('Manage encrypted files',2),('Open local terminal',3),('Personalize workspace',6)]: c.addWidget(self._button(text,lambda checked=False,i=index:self.navigate(i)))
        self.dashboard_cards['actions']=card
        card,c=self._card('Recent audit activity','Recorded local events only. No simulated threats or scores.')
        self.recent=self._label('No events loaded.','muted'); c.addWidget(self.recent); c.addWidget(self._button('View audit activity',lambda:self.navigate(5))); self.dashboard_cards['activity']=card
        card,c=self._card('Live resource telemetry','CPU (solid) / RAM (dashed) • utilization %'); self.resource_plot=TelemetryPlot(('CPU','RAM'),100); c.addWidget(self.resource_plot); self.dashboard_cards['telemetry']=card
        card,c=self._card('Network throughput','Sent (solid) / received (dashed) • KiB/s, local counters'); self.network_rate=self._label('Waiting for second sample','mono'); c.addWidget(self.network_rate); self.network_plot=TelemetryPlot(('Sent','Received')); c.addWidget(self.network_plot); self.dashboard_cards['network']=card
        l.addLayout(self.dashboard_grid); l.addStretch();
        for card in self.dashboard_cards.values(): card.setParent(page)
        self._arrange_dashboard(); return page

    def _arrange_dashboard(self):
        while self.dashboard_grid.count(): self.dashboard_grid.takeAt(0)
        available=self.width()-(0 if self.prefs['layout']=='Top navigation' else max(112,self.prefs['font']*6) if self.prefs['layout']=='Compact rail' else max(self.prefs['sidebar'],self.prefs['font']*13))
        cols=4 if available>=max(1000,self.prefs['font']*72) else 2
        self._grid_columns=cols; row=col=0
        for key in self.prefs['dashboard']:
            card=self.dashboard_cards[key]; visible=key not in self.prefs['hidden']; card.setVisible(visible)
            if not visible: continue
            span=1 if key in self.metrics else cols//2
            if col+span>cols: row+=1; col=0
            self.dashboard_grid.addWidget(card,row,col,1,span); col+=span
            if col==cols: row+=1; col=0
        for index in range(4): self.dashboard_grid.setColumnStretch(index,1 if index<cols else 0)

    def resizeEvent(self,event):
        super().resizeEvent(event)
        if hasattr(self,'_grid_columns'):
            available=self.width()-(0 if self.prefs['layout']=='Top navigation' else max(112,self.prefs['font']*6) if self.prefs['layout']=='Compact rail' else max(self.prefs['sidebar'],self.prefs['font']*13))
            if self._grid_columns!=(4 if available>=max(1000,self.prefs['font']*72) else 2): self._arrange_dashboard()

    def _dashboard_controls(self):
        card,c=self._card('Dashboard arrangement','Drag rows to change the card order. Uncheck a row to hide its card.')
        self.dashboard_list=QListWidget(); self.dashboard_list.setDragDropMode(QAbstractItemView.InternalMove); self.dashboard_list.setMinimumHeight(220)
        c.addWidget(self.dashboard_list); self._sync_dashboard_list()
        self.dashboard_list.model().rowsMoved.connect(self._dashboard_changed); self.dashboard_list.itemChanged.connect(self._dashboard_changed)
        self.dashboard_list.model().rowsRemoved.connect(lambda *args: QTimer.singleShot(0,self._dashboard_changed))
        return card

    def _sync_dashboard_list(self):
        labels={'cpu':'CPU load','ram':'Memory usage','disk':'Disk utilization','vault':'Vault files','availability':'Module availability','actions':'Quick actions','activity':'Recent audit activity','telemetry':'Live resource telemetry','network':'Network throughput'}
        with QSignalBlocker(self.dashboard_list):
            self.dashboard_list.clear()
            for key in self.prefs['dashboard']:
                item=QListWidgetItem(labels[key]); item.setData(Qt.UserRole,key); item.setFlags((item.flags()|Qt.ItemIsUserCheckable|Qt.ItemIsDragEnabled)&~Qt.ItemIsDropEnabled); item.setCheckState(Qt.Unchecked if key in self.prefs['hidden'] else Qt.Checked); self.dashboard_list.addItem(item)

    def _dashboard_changed(self,*args):
        items=[self.dashboard_list.item(i) for i in range(self.dashboard_list.count())]
        if len(items)!=len(DASHBOARD) or {x.data(Qt.UserRole) for x in items}!=set(DASHBOARD): return
        self.prefs['dashboard']=[x.data(Qt.UserRole) for x in items]; self.prefs['hidden']=[x.data(Qt.UserRole) for x in items if x.checkState()!=Qt.Checked]; self._arrange_dashboard(); self._persist()

    def _refresh_dashboard(self):
        if not hasattr(self,'metrics'): return
        try:
            values={'cpu':psutil.cpu_percent(),'ram':psutil.virtual_memory().percent,'disk':psutil.disk_usage(str(ROOT)).percent}
            for k,v in values.items(): self.metrics[k][0].setText(f'{v:.0f}%'); self.metrics[k][1].setValue(int(v))
            self.resource_plot.append(values['cpu'],values['ram'])
            net=psutil.net_io_counters(); rate=self.rate_sampler.sample(net.bytes_sent,net.bytes_recv,time.monotonic()) if net else None
            if rate is not None:
                self.network_plot.append(*rate); self.network_rate.setText(f'TX {rate[0]:.1f}  /  RX {rate[1]:.1f} KiB/s')
            elif net is None: self.network_rate.setText('Network counters unavailable')
            self.mission_summary.setText('LOCAL TELEMETRY ACTIVE  /  '+('ADMINISTRATOR' if is_admin() else 'STANDARD OPERATOR')+'  /  THREAT POSTURE NOT ASSESSED')
            try:
                if QApplication.activeModalWidget() is None: self.metrics['vault'][0].setText(str(get_vault_stats()['total_files']))
            except Exception: self.metrics['vault'][0].setText('Unavailable')
            self.availability.setText('\n'.join(f'{n}: '+('Available' if shutil.which(binary) else 'Not installed / not on PATH') for n,binary in [('Nmap','nmap'),('Nikto','nikto')])+'\nExternal scanner launchers are not enabled in this workspace.\nLocal terminal: '+('Windows' if __import__('os').name=='nt' else 'Unix shell'))
            events=self._events()[-3:]; self.recent.setText('\n'.join(f"{str(e.get('timestamp',''))[:16].replace('T',' ')}   ·   {e.get('action','Unknown')}" for e in reversed(events)) or 'No audit events recorded.')
            self.footer_clock.setText(datetime.datetime.now().strftime('%d %b  %H:%M:%S'))
            self._update_hud()
            self.footer_status.setText(f"CPU {values['cpu']:.0f}%   ·   RAM {values['ram']:.0f}%   ·   Session {str(datetime.timedelta(seconds=int(time.monotonic()-self.started)))}")
        except Exception: logging.exception('Telemetry refresh failed')

    def _update_hud(self):
        if hasattr(self,'cpu_label'): self.cpu_label.setText(f'CPU: {psutil.cpu_percent()}%')
        if hasattr(self,'ram_label'): self.ram_label.setText(f'RAM: {psutil.virtual_memory().percent}%')
        if hasattr(self,'mission_timer'): self.mission_timer.setText('Session: '+str(datetime.timedelta(seconds=int(time.monotonic()-self.started))))
        if hasattr(self,'net_label'):
            current=psutil.net_io_counters(); old=getattr(self,'_last_net',current)
            self.net_label.setText(f'NET: {max(0,(current.bytes_sent+current.bytes_recv-old.bytes_sent-old.bytes_recv))/1024:.1f} KB/s'); self._last_net=current

    def _events(self):
        from collections import deque
        try:
            with (VAULT_DIR/'vault_audit.log').open(encoding='utf8') as f: lines=deque(f,maxlen=500)
        except OSError: return []
        result=[]
        for line in lines:
            try:
                obj=json.loads(line)
                if isinstance(obj,dict): result.append(obj)
            except ValueError: pass
        return result

    def _audit_page(self):
        p=QWidget(); l=QVBoxLayout(p); l.setContentsMargins(24,22,24,24); l.addWidget(self._label('Audit activity','hero')); l.addWidget(self._label('Most recent 500 readable vault audit events.','muted'))
        self.audit_search=QLineEdit(); self.audit_search.setPlaceholderText('Filter by date, action or file'); self.audit_search.textChanged.connect(self._refresh_audit); l.addWidget(self.audit_search)
        self.audit_view=QTableWidget(0,3); self.audit_view.setHorizontalHeaderLabels(['Time','Action','File']); self.audit_view.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch); self.audit_view.setEditTriggers(QTableWidget.NoEditTriggers); self.audit_view.setMinimumHeight(280); l.addWidget(self.audit_view,1); l.addWidget(self._button('Refresh',self._refresh_audit)); self._refresh_audit(); return p

    def _refresh_audit(self):
        q=self.audit_search.text().lower(); rows=[]
        for e in reversed(self._events()):
            vals=[str(e.get(k) or '') for k in ('timestamp','action','file')]
            if q in ' '.join(vals).lower(): rows.append(vals)
        self.audit_view.setRowCount(len(rows))
        for i,vals in enumerate(rows):
            for j,v in enumerate(vals): self.audit_view.setItem(i,j,QTableWidgetItem(v))

    def _reports(self):
        p=QWidget(); l=QVBoxLayout(p); l.setContentsMargins(24,22,24,24); l.addWidget(self._label('Reports viewer','hero')); l.addWidget(self._label('Open local reports, preview JSON evidence, and generate a professional PDF.','muted'))
        self.report_list=QComboBox(); l.addWidget(self.report_list); self.report_list.currentIndexChanged.connect(self._read_report)
        self.report_text=QTextEdit(); self.report_text.setReadOnly(True); self.report_text.setMinimumHeight(280); l.addWidget(self.report_text,1); actions=QHBoxLayout(); actions.addWidget(self._button('Refresh local reports',self._refresh_reports)); actions.addWidget(self._button('Open report',self._open_report)); actions.addWidget(self._button('Create PDF from JSON',self._pdf_report,True)); l.addLayout(actions); self._refresh_reports(); return p

    def _refresh_reports(self):
        with QSignalBlocker(self.report_list):
            self.report_list.clear(); self.report_list.addItem('Choose a report',None)
            for path in sorted((ROOT/'reports').glob('*')):
                if path.is_file() and not path.is_symlink() and path.suffix.lower() in ('.json','.txt','.csv','.html','.xml','.pdf'): self.report_list.addItem(path.name,str(path))
        self._read_report()

    def _read_report(self,*args):
        if not hasattr(self,'report_text'): return
        path=self.report_list.currentData()
        try:
            if path and Path(path).suffix.lower()=='.pdf':
                self.report_text.setPlainText('PDF selected. Click Open report to view its pages and navigation.'); return
            if path:
                with open(path,encoding='utf8',errors='replace') as f: text=f.read(500000)
                self.report_text.setPlainText(text)
            else: self.report_text.setPlainText('Select an existing report. No report is generated automatically.')
        except OSError as e: self.report_text.setPlainText(str(e))

    def _open_report(self):
        path=self.report_list.currentData()
        if path: QDesktopServices.openUrl(QUrl.fromLocalFile(path))

    def _pdf_report(self):
        path=self.report_list.currentData()
        if not path or Path(path).suffix.lower()!='.json': QMessageBox.information(self,'Choose JSON','Choose an assessment JSON report first.'); return
        try:
            from assessment import read_evidence
            data=json.loads(read_evidence(path)); create_report(self,data); self._refresh_reports()
        except Exception as e: QMessageBox.warning(self,'Report error',str(e))

    def _settings(self):
        p=QWidget(); l=QVBoxLayout(p); l.setContentsMargins(24,22,24,24); l.setSpacing(14); l.addWidget(self._label('Personalize your workspace','hero')); l.addWidget(self._label('Changes apply immediately and are saved locally.','muted'))
        card,c=self._card('Appearance'); form=QFormLayout(); self.settings_theme=QComboBox(); self.settings_theme.addItems(list(self.themes)); self.settings_theme.currentTextChanged.connect(self._apply_theme); form.addRow('Theme',self.settings_theme)
        self.density=QComboBox(); self.density.addItems(['Compact','Comfortable','Spacious']); self.density.setCurrentText(self.prefs['density']); self.density.currentTextChanged.connect(lambda v:self._change('density',v)); form.addRow('Density',self.density)
        self.font_size=QSpinBox(); self.font_size.setRange(11,28); self.font_size.setValue(self.prefs['font']); self.font_size.valueChanged.connect(lambda v:self._change('font',v)); form.addRow('Text size (px)',self.font_size)
        families=sorted({font_family(x,'') for x in QFontDatabase.families()}-{'','System default','monospace'},key=str.casefold)
        self.family_choice=QComboBox(); self.family_choice.addItems(['System default',*families]); self._select_font(self.family_choice,self.prefs['font_family']); self.family_choice.currentTextChanged.connect(lambda v:self._change('font_family',v)); form.addRow('Interface font',self.family_choice)
        self.console_choice=QComboBox(); self.console_choice.addItems(['monospace',*families]); self._select_font(self.console_choice,self.prefs['console_font']); self.console_choice.currentTextChanged.connect(lambda v:self._change('console_font',v)); form.addRow('Terminal / telemetry font',self.console_choice)
        c.addLayout(form); c.addWidget(self._label('Ctrl++ / Ctrl+- adjusts size; Ctrl+0 resets text size. Changes apply immediately and are saved with workspace profiles.','muted')); c.addWidget(self._label('BLACK VECTOR  /  Typography preview  0123456789','section')); l.addWidget(card)
        card,c=self._card('Workspace layout'); form=QFormLayout(); self.layout_choice=QComboBox(); self.layout_choice.addItems(LAYOUTS); self.layout_choice.setCurrentText(self.prefs['layout']); self.layout_choice.currentTextChanged.connect(lambda v:self._change('layout',v)); form.addRow('Navigation',self.layout_choice)
        self.width_choice=QSpinBox(); self.width_choice.setRange(175,380); self.width_choice.setValue(self.prefs['sidebar']); self.width_choice.valueChanged.connect(lambda v:self._change('sidebar',v)); form.addRow('Sidebar width',self.width_choice)
        self.window_choice=QComboBox(); self.window_choice.addItems(['Maximized','Windowed','Full screen']); self.window_choice.setCurrentText(self.prefs['window']); self.window_choice.currentTextChanged.connect(lambda v:self._change('window',v)); form.addRow('Window mode',self.window_choice); c.addLayout(form); self.footer_choice=QCheckBox('Show session status bar'); self.footer_choice.setChecked(self.prefs['footer']); self.footer_choice.toggled.connect(lambda v:self._change('footer',v)); c.addWidget(self.footer_choice); l.addWidget(card)
        card,c=self._card('Operational workspace presets','Apply a visual mode without changing tools, privileges or security settings.'); preset=QComboBox(); preset.addItems(list(PRESETS)); c.addWidget(preset); c.addWidget(self._button('Apply workspace preset',lambda:self._apply_preset(preset.currentText()),True)); l.addWidget(card)
        l.addWidget(self._dashboard_controls()); l.addWidget(self._profile_controls())
        card,c=self._card('Custom theme studio','Pick colors, name a custom palette, and switch instantly.'); self.swatch_buttons={}; self.edit_colors=colors(self.prefs['theme'],self.prefs).copy(); g=QGridLayout()
        for i,k in enumerate(KEYS):
            b=self._button(k.title(),lambda checked=False,k=k:self._pick(k)); self.swatch_buttons[k]=b; g.addWidget(b,i//4,i%4)
        c.addLayout(g); row=QHBoxLayout(); row.addWidget(self._button('Save custom theme',self._save_custom,True)); row.addWidget(self._button('Import JSON',self._import_theme)); row.addWidget(self._button('Export JSON',self._export_theme)); c.addLayout(row); c.addWidget(self._button('Delete selected custom theme',self._delete_custom)); l.addWidget(card); l.addWidget(self._button('Reset appearance',self._reset)); self.about_card=self._about(); l.addWidget(self.about_card); l.addStretch(); self._swatches(); return p

    def _show_about(self):
        self.navigate(6)
        if hasattr(self,'about_card'): self.content.widget(6).ensureWidgetVisible(self.about_card)

    def _about(self):
        card,c=self._card('About BLACK VECTOR','Advanced Cyber Operations • Black Ops Edition')
        c.addWidget(self._label(PRODUCT+'  /  v'+VERSION,'hero'))
        c.addWidget(self._label(CREDIT,'section')); c.addWidget(self._developer_link())
        url=self._label(GITHUB,'muted'); url.setTextInteractionFlags(Qt.TextSelectableByMouse); c.addWidget(url)
        c.addWidget(self._label('Intelligence. Security. Control.','eyebrow'))
        c.addWidget(self._label('Local cybersecurity workspace with system diagnostics, secure vault, audit activity and operational tools. Use only on systems you are authorized to assess.'))
        c.addWidget(self._label('Python / PySide6 • Local desktop application • Runtime review build','muted'))
        return card

    def _select_font(self,combo,value):
        with QSignalBlocker(combo):
            if combo.findText(value)<0: combo.addItem(value)
            combo.setCurrentText(value)

    def _adjust_font(self,step):
        value=DEFAULTS['font'] if step==0 else max(11,min(28,self.prefs['font']+step))
        if hasattr(self,'font_size'):
            self.font_size.setValue(value)
        else: self._change('font',value)

    def _profile_controls(self):
        card,c=self._card('Workspace profiles','Save and restore named combinations of theme, layout, density and dashboard preferences.')
        self.profile_combo=QComboBox(); self.profile_combo.addItems(sorted(self.prefs['profiles'])); c.addWidget(self.profile_combo)
        row=QHBoxLayout()
        for text,fn in [('Save profile',self._save_profile),('Apply',self._load_profile),('Delete',self._delete_profile)]: row.addWidget(self._button(text,fn))
        c.addLayout(row); return card

    def _save_profile(self):
        name,ok=QInputDialog.getText(self,'Workspace profile','Profile name:'); name=name.strip()
        if not ok or not name or len(name)>60: return
        if name in self.prefs['profiles'] and QMessageBox.question(self,'Replace profile',f'Replace {name}?')!=QMessageBox.Yes: return
        self.prefs['profiles'][name]=snapshot(self.prefs); self.profile_combo.clear(); self.profile_combo.addItems(sorted(self.prefs['profiles'])); self.profile_combo.setCurrentText(name); self._persist()

    def _load_profile(self):
        name=self.profile_combo.currentText()
        if name in self.prefs['profiles']:
            self.prefs=apply_profile(self.prefs,name); self._restore_controls()

    def _delete_profile(self):
        name=self.profile_combo.currentText()
        if name in self.prefs['profiles'] and QMessageBox.question(self,'Delete profile',f'Delete {name}?')==QMessageBox.Yes:
            del self.prefs['profiles'][name]; self.profile_combo.removeItem(self.profile_combo.currentIndex()); self._persist()

    def _delete_custom(self):
        name=self.prefs['theme']
        if name not in self.prefs['custom']:
            self._show_warning('Select a custom theme first. Built-in themes cannot be deleted.'); return
        if QMessageBox.question(self,'Delete theme',f'Delete {name}?')!=QMessageBox.Yes: return
        del self.prefs['custom'][name]
        for profile in self.prefs['profiles'].values():
            if profile['theme']==name: profile['theme']=DEFAULT
        self.prefs['theme']=DEFAULT; self.themes={**PALETTES,**self.prefs['custom']}; self._sync_themes(); self._apply_theme(DEFAULT)

    def _pick(self,k):
        color=QColorDialog.getColor(QColor(self.edit_colors[k]),self,k.title())
        if color.isValid(): self.edit_colors[k]=color.name(); self._swatches()
    def _swatches(self):
        for k,b in self.swatch_buttons.items():
            v=self.edit_colors[k]; fg='#ffffff' if QColor(v).lightness()<135 else '#111111'; b.setText(k.title()+'  '+v); b.setStyleSheet(f'background:{v};color:{fg};border:1px solid #718096;')
    def _save_custom(self):
        name,ok=QInputDialog.getText(self,'Custom theme','Theme name:')
        if ok: self._register(name.strip(),self.edit_colors)
    def _register(self,name,values):
        try:
            if not name or len(name)>60 or name in PALETTES: raise ValueError('Use a unique custom name, 1–60 characters.')
            if name in self.prefs['custom'] and QMessageBox.question(self,'Replace theme',f'Replace {name}?')!=QMessageBox.Yes: return
            self.prefs['custom'][name]=palette(values); self.themes={**PALETTES,**self.prefs['custom']}; self._sync_themes(); self._apply_theme(name)
        except ValueError as e: self._show_warning(str(e))
    def _sync_themes(self):
        for key in ('settings_theme','quick_theme','theme_combo'):
            combo=getattr(self,key,None)
            if combo is not None:
                with QSignalBlocker(combo): combo.clear(); combo.addItems(list(self.themes)); combo.setCurrentText(self.prefs['theme'])
    def _import_theme(self):
        f,_=QFileDialog.getOpenFileName(self,'Import theme',filter='JSON (*.json)')
        if f:
            try:
                obj=json.loads(Path(f).read_text()); self._register(str(obj['name']).strip(),obj['colors'])
            except (OSError,ValueError,KeyError,TypeError) as e: self._show_warning(f'Invalid theme: {e}')
    def _export_theme(self):
        f,_=QFileDialog.getSaveFileName(self,'Export theme',filter='JSON (*.json)')
        if f:
            try: Path(f).write_text(json.dumps({'name':self.prefs['theme'],'colors':colors(self.prefs['theme'],self.prefs)},indent=2))
            except OSError as e: self._show_warning(str(e))
    def _persist(self):
        try: save(PREFS,self.prefs)
        except OSError: logging.exception('Appearance settings could not be saved')
    def _change(self,k,v):
        self.prefs[k]=v; self._persist()
        if k in ('layout','sidebar'): self._set_layout()
        elif k=='window': self.apply_window_mode()
        elif k=='footer': self.footer.setVisible(v)
        else:
            self._apply_theme(self.prefs['theme'])
            if k in ('font','font_family','console_font'): self._set_layout()
    def _reset(self):
        from copy import deepcopy
        self.prefs=dict(deepcopy(DEFAULTS),custom=self.prefs['custom'],profiles=self.prefs['profiles']); self._restore_controls()
    def _restore_controls(self):
        self._sync_themes()
        for w,k in [(self.density,'density'),(self.layout_choice,'layout'),(self.window_choice,'window')]:
            with QSignalBlocker(w): w.setCurrentText(self.prefs[k])
        for w,k in [(self.font_size,'font'),(self.width_choice,'sidebar')]:
            with QSignalBlocker(w): w.setValue(self.prefs[k])
        self._select_font(self.family_choice,self.prefs['font_family']); self._select_font(self.console_choice,self.prefs['console_font'])
        with QSignalBlocker(self.footer_choice): self.footer_choice.setChecked(self.prefs['footer'])
        self.footer.setVisible(self.prefs['footer']); self._sync_dashboard_list(); self._arrange_dashboard(); self._apply_theme(self.prefs['theme']); self._set_layout(); self.apply_window_mode()
    def apply_window_mode(self):
        w=self.window(); mode=self.prefs['window']
        if mode=='Full screen': w.showFullScreen()
        elif mode=='Windowed': w.showNormal()
        else: w.showMaximized()
    def _set_layout(self):
        mode=self.prefs['layout']; top=mode=='Top navigation'; compact=mode=='Compact rail'
        self.body_layout.setDirection(QHBoxLayout.TopToBottom if top else QHBoxLayout.RightToLeft if mode=='Right sidebar' else QHBoxLayout.LeftToRight)
        self.nav.setDirection(QVBoxLayout.LeftToRight if top else QVBoxLayout.TopToBottom)
        if top:
            self.sidebar.setMinimumWidth(0); self.sidebar.setMaximumWidth(16777215); self.sidebar_scroll.setMinimumWidth(0); self.sidebar_scroll.setMaximumWidth(16777215); self.sidebar_scroll.setFixedHeight(max(76,self.prefs['font']*3+32))
        else:
            self.sidebar_scroll.setMinimumHeight(0); self.sidebar_scroll.setMaximumHeight(16777215); self.sidebar.setMinimumWidth(0); self.sidebar.setMaximumWidth(16777215)
            width=max(112,self.prefs['font']*6) if compact else max(self.prefs['sidebar'],self.prefs['font']*13)
            self.sidebar_scroll.setFixedWidth(width)
        self.nav_picker.setVisible(top); self.brand_sub.setVisible(not compact and not top); self.brand.setVisible(not top); self.brand.setText('BV' if compact else 'BLACK VECTOR')
        self.operator_badge.setVisible(not compact and not top)
        for g in self.nav_groups: g.setVisible(not compact and not top)
        for i,name in enumerate(self.page_names):
            b=self.buttons[name]; b.setVisible(not top); b.setText(self.page_short[i] if compact else name)
        self._arrange_dashboard()

    def _apply_preset(self,name):
        if name in PRESETS: self.prefs.update(PRESETS[name]); self._restore_controls()

    def _command_palette(self):
        dialog=QDialog(self); dialog.setWindowTitle('BLACK VECTOR / Find a tool'); dialog.resize(490,400); l=QVBoxLayout(dialog); l.addWidget(self._label('Command palette','hero')); query=QLineEdit(); query.setPlaceholderText('Search pages, tools or settings…'); l.addWidget(query); results=QListWidget(); l.addWidget(results)
        def refresh():
            results.clear()
            for index in search_pages(query.text()):
                item=QListWidgetItem(self.page_names[index]); item.setData(Qt.UserRole,index); results.addItem(item)
            if results.count(): results.setCurrentRow(0)
        def activate():
            item=results.currentItem()
            if item: self.navigate(item.data(Qt.UserRole)); dialog.accept()
        query.textChanged.connect(refresh); query.returnPressed.connect(activate); results.itemActivated.connect(lambda item:activate()); l.addWidget(self._button('Open selected page',activate,True)); refresh(); query.setFocus(); dialog.exec()

    def _capture_dashboard(self):
        path,_=QFileDialog.getSaveFileName(self,'Save workspace screenshot','black-vector-workspace.png','PNG (*.png)')
        if path:
            if not path.lower().endswith('.png'): path+='.png'
            if not self.window().grab().save(path,'PNG'): QMessageBox.warning(self,'Capture failed','Could not save screenshot.')
            else: QMessageBox.information(self,'Capture saved','Review for sensitive local details before sharing.')

    def _system_page(self):
        page=QWidget(); l=QVBoxLayout(page); l.setContentsMargins(24,22,24,24); l.setSpacing(12)
        l.addWidget(self._label('02  /  LOCAL HOST DIAGNOSTICS','eyebrow')); l.addWidget(self._label('System intelligence','hero'))
        l.addWidget(self._label('Read-only local inventory. No network probes, external requests or shell commands.','muted'))
        self.system_status=self._label('Select Refresh to collect a snapshot.','mono'); l.addWidget(self.system_status)
        controls=QHBoxLayout(); controls.addWidget(self._button('Refresh',self._refresh_system,True)); controls.addWidget(self._button('Copy report',self._copy_system)); controls.addWidget(self._button('Export TXT',self._export_system)); controls.addStretch(); l.addLayout(controls)
        self.system_tabs=QTabWidget(); self.system_tabs.setDocumentMode(True); self.system_tabs.setUsesScrollButtons(True); self.system_tabs.setMinimumHeight(380); l.addWidget(self.system_tabs,1)
        self.system_tables={}; self.system_snapshot={}; self.system_text=self.system_tabs  # navigation compatibility
        for name in ('Overview','Processor','Memory','Storage','Network','Power & sensors','Application'):
            table=QTableWidget(0,2); table.setHorizontalHeaderLabels(['Metric','Local reading']); table.setEditTriggers(QAbstractItemView.NoEditTriggers); table.setAlternatingRowColors(True); table.setWordWrap(True); table.verticalHeader().hide(); table.horizontalHeader().setSectionResizeMode(0,QHeaderView.ResizeToContents); table.horizontalHeader().setSectionResizeMode(1,QHeaderView.Stretch); self.system_tabs.addTab(table,name); self.system_tables[name]=table
        self.system_filter=QLineEdit(); self.system_filter.setPlaceholderText('Filter all diagnostics by metric or value…'); self.system_filter.textChanged.connect(self._filter_system); l.insertWidget(l.indexOf(self.system_tabs),self.system_filter)
        l.addWidget(self._label('Snapshots may contain local host names, IP addresses and filesystem paths. Review before copying or sharing. Unsupported sensors show Unavailable.','muted'))
        return page

    def _refresh_system(self):
        try:
            self.system_snapshot=collect(ROOT,admin=is_admin(),qt_version=qVersion())
            for name,table in self.system_tables.items():
                rows=self.system_snapshot.get(name,[]); table.setRowCount(len(rows))
                for i,(key,value) in enumerate(rows):
                    table.setItem(i,0,QTableWidgetItem(key)); table.setItem(i,1,QTableWidgetItem(value))
                table.resizeRowsToContents()
            self._filter_system(self.system_filter.text()); self.system_status.setText(f'{sum(map(len,self.system_snapshot.values()))} readings  /  Updated {datetime.datetime.now():%H:%M:%S}')
        except Exception:
            logging.exception('System inventory failed'); self.system_status.setText('Inventory refresh failed; see application log.')

    def _filter_system(self,text):
        needle=text.casefold().strip()
        for name,table in self.system_tables.items():
            for i in range(table.rowCount()):
                hay=' '.join(table.item(i,j).text() if table.item(i,j) else '' for j in range(2)).casefold(); table.setRowHidden(i,needle not in (name.casefold()+' '+hay))

    def _copy_system(self):
        if self.system_snapshot: QApplication.clipboard().setText(format_report(self.system_snapshot)); self.system_status.setText('Full local snapshot copied. Review before sharing.')

    def _export_system(self):
        if not self.system_snapshot: return
        path,_=QFileDialog.getSaveFileName(self,'Export local system snapshot','black-vector-system.txt','Text files (*.txt)')
        if path:
            try: Path(path).write_text(format_report(self.system_snapshot),encoding='utf8'); self.system_status.setText('System snapshot exported. Review before sharing.')
            except OSError as exc: QMessageBox.warning(self,'Export failed',str(exc))

    def _notes_page(self):
        page=QWidget(); l=QVBoxLayout(page); l.setContentsMargins(24,22,24,24); l.addWidget(self._label('Operator notes','hero')); l.addWidget(self._label('Local plaintext notebook. Do not enter classified information, credentials or sensitive target details.','muted')); self.notes_path=ROOT/'data'/'operator_notes.txt'; self.notes_edit=QTextEdit(); self.notes_edit.setAcceptRichText(False); self.notes_edit.setMinimumHeight(260)
        try: self._last_notes=self.notes_path.read_text(encoding='utf8')[:50000]
        except (OSError,UnicodeError): self._last_notes=''
        self.notes_edit.setPlainText(self._last_notes); l.addWidget(self.notes_edit,1); self.notes_status=self._label('Saved locally' if self._last_notes else 'No saved notes','muted'); l.addWidget(self.notes_status); self.notes_edit.textChanged.connect(lambda:self.notes_status.setText('Unsaved changes' if self.notes_edit.toPlainText()!=self._last_notes else 'Saved locally')); l.addWidget(self._button('Save notes',self._save_notes,True)); return page

    def _save_notes(self):
        try:
            text=self.notes_edit.toPlainText(); save_notes(self.notes_path,text); self._last_notes=text; self.notes_status.setText('Saved locally'); return True
        except (OSError,ValueError) as exc: QMessageBox.warning(self,'Notes not saved',str(exc)); return False

    def confirm_close(self):
        if not hasattr(self,'notes_edit') or self.notes_edit.toPlainText()==self._last_notes: return True
        choice=QMessageBox.question(self,'Unsaved operator notes','Save your notes before closing?',QMessageBox.Save|QMessageBox.Discard|QMessageBox.Cancel,QMessageBox.Save)
        if choice==QMessageBox.Save: return self._save_notes()
        return choice==QMessageBox.Discard

    def _apply_theme(self,name):
        if name not in self.themes: return
        self.prefs['theme']=name; c=colors(name,self.prefs); pad={'Compact':6,'Comfortable':9,'Spacious':12}[self.prefs['density']]; f=self.prefs['font']; fg='#0a1420' if QColor(c['accent']).lightness()>150 else '#ffffff'
        family=font_family(self.prefs['font_family']); family=font_family(QFontDatabase.systemFont(QFontDatabase.SystemFont.GeneralFont).family(),'Sans Serif') if family=='System default' else family
        console=font_family(self.prefs['console_font'],'monospace')
        q=f'''QWidget {{ background:{c['bg']}; color:{c['text']}; font-family: "{family}"; font-size:{f}px; }}
        QPushButton#DeveloperLink {{background:transparent; color:{c['accent']}; border:0; padding:4px; text-align:left;}} QPushButton#DeveloperLink:hover {{text-decoration:underline;}}
        QFrame#Sidebar,QFrame#Header {{background:{c['panel']}; border:1px solid {c['border']};}}
        QFrame#Card,QGroupBox {{background:{c['panel']};border:1px solid {c['border']};border-radius:6px;}}
        QFrame#MissionBanner {{background:{c['panel']};border:1px solid {c['border']};border-left:4px solid {c['accent']};border-radius:5px;}} QLabel[role="mono"] {{font-family:"{console}";color:{c['accent']};}}
        QGroupBox {{margin-top:14px;padding:12px;}} QGroupBox::title {{subcontrol-origin:margin;left:14px;padding:0 5px;}}
        QLabel {{background:transparent;}} QLabel[role="muted"] {{color:{c['muted']};}} QLabel[role="eyebrow"] {{color:{c['accent']};font-weight:700;}} QLabel[role="brand"] {{font-weight:800;font-size:{f+3}px;}} QLabel[role="hero"] {{font-weight:700;font-size:{f+16}px;}} QLabel[role="section"] {{font-weight:650;font-size:{f+2}px;}} QLabel[role="metric"] {{font-size:{f+19}px;font-weight:700;}} QLabel[role="pill"] {{background:{c['raised']};padding:6px 10px;border-radius:6px;}}
        QPushButton,QComboBox,QLineEdit,QSpinBox {{background:{c['raised']};border:1px solid {c['border']};border-radius:4px;padding:{pad}px;}}
        QPushButton:hover,QComboBox:hover {{border-color:{c['accent']};}} QPushButton:focus,QLineEdit:focus,QComboBox:focus {{border:2px solid {c['accent']};}} QPushButton:disabled {{color:{c['muted']};background:{c['panel']};}}
        QPushButton[primary="true"] {{background:{c['accent']};color:{fg};font-weight:700;}}
        QPushButton#NavButton {{text-align:left;background:transparent;border:1px solid transparent;padding:{pad+2}px;}} QPushButton#NavButton:checked {{background:{c['raised']};border-color:{c['border']};border-left:3px solid {c['accent']};color:{c['accent']};font-weight:700;}}
        QLineEdit,QTextEdit,QTableWidget,QListWidget {{background:{c['panel']};selection-background-color:{c['accent']};selection-color:{fg};border:1px solid {c['border']};border-radius:4px;}}
        QTextEdit {{padding:8px;}} QTextEdit#TerminalScreen,QTextEdit[console="true"] {{font-family:"{console}";}} QTableWidget {{alternate-background-color:{c['raised']};gridline-color:{c['border']};}} QHeaderView::section {{background:{c['raised']};color:{c['muted']};padding:8px;border:0;border-bottom:1px solid {c['border']};}}
        QTabWidget::pane {{border:1px solid {c['border']};border-radius:8px;}} QTabBar::tab {{background:{c['panel']};padding:9px 14px;margin:3px;border-radius:6px;}} QTabBar::tab:selected {{background:{c['raised']};color:{c['accent']};}}
        QProgressBar {{background:{c['raised']};border:0;border-radius:3px;}} QProgressBar::chunk {{background:{c['accent']};border-radius:3px;}}
        QScrollArea {{border:0;}} QScrollBar:vertical {{background:{c['bg']};width:10px;}} QScrollBar::handle:vertical {{background:{c['border']};min-height:25px;border-radius:4px;}} QScrollBar::add-line:vertical,QScrollBar::sub-line:vertical {{height:0;}} QScrollBar:horizontal {{background:{c['bg']};height:10px;}} QScrollBar::handle:horizontal {{background:{c['border']};min-width:25px;border-radius:4px;}} QScrollBar::add-line:horizontal,QScrollBar::sub-line:horizontal {{width:0;}}
        QToolTip {{background:{c['raised']};color:{c['text']};border:1px solid {c['border']};padding:6px;}}'''
        if name == 'Black Ops':
            q += f"""QFrame#Sidebar {{border:0;border-right:1px solid {c['border']};}}
            QFrame#Header {{border:0;border-bottom:1px solid {c['border']};}}
            QFrame#Card,QGroupBox {{border-radius:3px;}}
            QFrame#MissionBanner {{border-radius:2px;border-left:4px solid {c['accent']};}}
            QLabel[role="brand"] {{color:{c['accent']};font-family:"{console}";font-size:{f+2}px;}}
            QLabel[role="eyebrow"] {{font-family:"{console}";font-size:{max(10,f-2)}px;}}
            QLabel[role="metric"] {{font-family:"{console}";}}
            QPushButton#NavButton:hover {{background:{c['raised']};border-color:{c['border']};}}
            QPushButton#CategoryButton {{text-align:left;background:{c['raised']};border:1px solid {c['border']};padding:{pad+4}px;}} QPushButton#CategoryButton:checked {{border:2px solid {c['accent']};color:{c['accent']};font-weight:700;}} QPushButton#CategoryButton:hover {{border-color:{c['accent']};}}
            QPushButton#NavButton:checked {{border-left:3px solid {c['accent']};}}
            QPushButton[primary="true"]:hover {{background:#f3cf91;border-color:#f3cf91;}}
            QTabBar::tab:selected {{border-bottom:2px solid {c['accent']};}}
            """
        QApplication.instance().setStyleSheet(q)
        self.toolbar_scroll.setFixedHeight(max(48,self.toolbar_content.sizeHint().height()+18))
        for plot in self.findChildren(TelemetryPlot): plot.set_palette(c); plot.set_typography(console,f)
        for table in getattr(self,'system_tables',{}).values(): table.resizeRowsToContents()
        if hasattr(self,'vault_table'): self.vault_table.verticalHeader().setDefaultSectionSize(max(42,f*2+10))
        for key in ('quick_theme','settings_theme','theme_combo'):
            combo=getattr(self,key,None)
            if combo is not None:
                with QSignalBlocker(combo): combo.setCurrentText(name)
        if hasattr(self,'swatch_buttons'): self.edit_colors=c.copy(); self._swatches()
        self._persist()
    def _switch_terminal_theme(self,name): self._apply_theme(name)
    def close_sessions(self):
        if hasattr(self,'terminal_page'): self.terminal_page.close_all()
    def exit_application(self):
        if QMessageBox.question(self,'Exit BLACK VECTOR','Close the workspace and terminal sessions?')==QMessageBox.Yes: self.window().close()
