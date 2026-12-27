"""URL-first Black Ops interface. Switching categories never sends network requests."""
from pathlib import Path
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QWidget,QVBoxLayout,QHBoxLayout,QGridLayout,QLineEdit,
    QCheckBox,QTableWidget,QTableWidgetItem,QHeaderView,QAbstractItemView,QMessageBox,
    QFrame,QFileDialog,QApplication,QButtonGroup,QStyle)
from web_quick import CATEGORIES,check_website,combined,check_mail_policy,parse_url
from assessment import export_report
from vault_worker import run_local_task

class QuickWebPage(QWidget):
    def __init__(self,shell):
        super().__init__(shell); self.shell=shell; self.pages={}; self.active='Overview'; self.port_state='All'; self.buttons={}
        layout=QVBoxLayout(self); layout.setContentsMargins(24,22,24,24); layout.setSpacing(12)
        banner=QFrame(); banner.setObjectName('MissionBanner'); b=QVBoxLayout(banner)
        b.addWidget(shell._label('02 / ASSESSMENT  •  WEB COMMAND','eyebrow'))
        b.addWidget(shell._label('Website Assessment','hero'))
        b.addWidget(shell._label('One URL. Clear categories. Direct configuration observations.','muted')); layout.addWidget(banner)
        card,c=shell._card('Website target'); layout.addWidget(card)
        line=QHBoxLayout(); self.url=QLineEdit(); self.url.setMaxLength(2048); self.url.setPlaceholderText('https://example.com'); line.addWidget(self.url,1)
        self.run_button=shell._button('CHECK WEBSITE',self.run,True); line.addWidget(self.run_button); line.addWidget(shell._button('Clear',self.reset)); c.addLayout(line)
        self.authorized=QCheckBox('I am authorized to assess this website.'); c.addWidget(self.authorized)
        self.url.textChanged.connect(self.changed); self.url.returnPressed.connect(self.run)
        self.status=shell._label('Ready • enter a URL and confirm scope','muted'); c.addWidget(self.status)
        metrics=QGridLayout(); self.metrics={}
        for i,(name,label) in enumerate([('http','HTTP response'),('port','Web port'),('cookies','Cookies observed'),('findings','Review candidates')]):
            tile,l=shell._card(label); v=shell._label('—','metric'); l.addWidget(v); metrics.addWidget(tile,i//4,i%4); self.metrics[name]=v
        layout.addLayout(metrics)
        categories,cl=shell._card('Assessment categories','Select a category. No new request is sent when switching.'); layout.addWidget(categories)
        grid=QGridLayout(); self.group=QButtonGroup(self); self.group.setExclusive(True)
        icons=(QStyle.SP_ComputerIcon,QStyle.SP_DirIcon,QStyle.SP_DriveNetIcon,QStyle.SP_FileDialogDetailedView,QStyle.SP_DriveNetIcon,QStyle.SP_MessageBoxInformation,QStyle.SP_DialogApplyButton,QStyle.SP_FileIcon,QStyle.SP_FileDialogContentsView,QStyle.SP_MessageBoxWarning)
        for i,name in enumerate(CATEGORIES):
            btn=shell._button(name,lambda checked=False,n=name:self.select(n)); btn.setCheckable(True); btn.setMinimumHeight(42); btn.setObjectName('CategoryButton'); btn.setIcon(self.style().standardIcon(icons[i])); self.group.addButton(btn); self.buttons[name]=btn; grid.addWidget(btn,i//3,i%3)
        cl.addLayout(grid)
        card,rl=shell._card('Results'); layout.addWidget(card,1)
        self.heading=shell._label('Overview','section'); rl.addWidget(self.heading)
        self.note=shell._label('Run a website check to populate direct observations.','muted'); rl.addWidget(self.note)
        self.extra_button=shell._button('Check email policies',self.extra_action); rl.addWidget(self.extra_button); self.extra_button.hide()
        self.port_panel=QWidget(); pg=QGridLayout(self.port_panel); self.port_buttons={}; self.port_group=QButtonGroup(self); self.port_group.setExclusive(True)
        for i,state in enumerate(('All','Open','Closed','Filtered','Open|filtered','Other / uncertain')):
            btn=shell._button(state,lambda checked=False,s=state:self.set_port_state(s)); btn.setCheckable(True); btn.setObjectName('NavButton'); self.port_group.addButton(btn); pg.addWidget(btn,i//3,i%3); self.port_buttons[state]=btn
        rl.addWidget(self.port_panel)
        self.search=QLineEdit(); self.search.setPlaceholderText('Filter current results…'); self.search.textChanged.connect(self.filter_rows); rl.addWidget(self.search)
        self.table=QTableWidget(); self.table.setMinimumHeight(240); self.table.setAlternatingRowColors(True); self.table.setEditTriggers(QAbstractItemView.NoEditTriggers); self.table.setSelectionBehavior(QAbstractItemView.SelectRows); self.table.verticalHeader().hide(); self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive); self.table.horizontalHeader().setStretchLastSection(True); rl.addWidget(self.table,1)
        self.count=shell._label('0 rows','muted'); rl.addWidget(self.count)
        actions=QGridLayout(); self.copy=shell._button('Copy category',self.copy_rows); self.export=shell._button('Export category',self.export_rows); self.pdf=shell._button('Create full PDF',self.make_pdf,True)
        for i,btn in enumerate((self.copy,self.export,self.pdf)): actions.addWidget(btn,0,i)
        rl.addLayout(actions); self.select('Overview')

    def changed(self):
        self.authorized.setChecked(False); self.pages={}
        for v in self.metrics.values(): v.setText('—')
        self.status.setText('Ready • target changed'); self.select(self.active)

    def reset(self):
        self.url.clear(); self.changed(); self.select('Overview')

    def run(self):
        if not self.authorized.isChecked():
            QMessageBox.information(self,'Confirm scope','Confirm authorization for this specific website.'); return
        self.pages={}; self.select(self.active)
        for v in self.metrics.values(): v.setText('—')
        self.run_button.setEnabled(False); self.status.setText('Checking website…')
        target=self.url.text()
        try:
            self.pages=run_local_task(self,'Checking one website response',lambda:check_website(target))
            overview=dict(self.pages['Overview']['rows']); self.metrics['http'].setText(overview['HTTP status']); self.metrics['port'].setText(overview['Web service port']); self.metrics['cookies'].setText(str(len(self.pages['Cookie Security']['rows']))); self.metrics['findings'].setText(str(len(self.pages['Findings']['rows'])))
            self.status.setText('Complete • one HTTP response; no additional scan performed'); self.select(self.active)
        except Exception as exc:
            self.status.setText('Check failed • no results'); self.note.setText('No response available. Check the URL, connectivity and certificate validity.'); QMessageBox.warning(self,'Website check failed',str(exc))
        finally: self.run_button.setEnabled(True)

    def select(self,name):
        self.active=name; self.buttons[name].setChecked(True); self.heading.setText(name); self.port_state='All'; self.port_buttons['All'].setChecked(True); self.port_panel.setVisible(name=='Port Analysis'); self.extra_button.setVisible(name in ('Email Security','IP & DNS')); self.extra_button.setText('Check SPF / DMARC' if name=='Email Security' else 'Open DNS lookup'); self.extra_button.setEnabled(bool(self.pages))
        self.search.clear(); self.table.setSortingEnabled(False); self.table.clear(); data=self.pages.get(name)
        for state,button in self.port_buttons.items():
            label=('1 observed' if state=='Open' else '1 checked' if state=='All' else 'Not tested') if self.pages else '—'
            button.setText(state+' • '+label)
        self.table.setRowCount(len(data['rows']) if data else 0); self.table.setColumnCount(len(data['columns']) if data else 0)
        if data:
            self.table.setHorizontalHeaderLabels(data['columns']); self.note.setText(data['note'])
            for r,row in enumerate(data['rows']):
                for c,value in enumerate(row): self.table.setItem(r,c,QTableWidgetItem(value))
            self.table.resizeColumnsToContents()
            for c in range(self.table.columnCount()): self.table.setColumnWidth(c,min(380,max(100,self.table.columnWidth(c))))
        else: self.note.setText('Run a website check to view this category.')
        self.table.setSortingEnabled(True)
        for btn in (self.copy,self.export,self.pdf): btn.setEnabled(bool(data))
        self.filter_rows()

    def extra_action(self):
        if not self.pages or not self.authorized.isChecked(): return
        if self.active=='IP & DNS':
            _,host,_,_=parse_url(self.url.text()); page=self.shell.assessment
            page.tools.setCurrentRow(page.indices.index(4)); page.target.setText(host); self.shell.navigate(1); return
        if self.active!='Email Security': return
        try:
            target=self.url.text(); self.pages['Email Security']=run_local_task(self,'Checking domain mail policies',lambda:check_mail_policy(target)); self.select(self.active); self.status.setText('Mail policy review complete')
        except Exception as exc: QMessageBox.warning(self,'Mail policy check failed',str(exc))

    def set_port_state(self,state):
        self.port_state=state; self.filter_rows()

    def filter_rows(self,*_):
        terms=self.search.text().casefold().split(); visible=0
        for r in range(self.table.rowCount()):
            hay=' '.join(self.table.item(r,c).text() for c in range(self.table.columnCount()) if self.table.item(r,c)).casefold()
            show=all(term in hay for term in terms) and (self.active!='Port Analysis' or self.port_state in ('All','Open'))
            self.table.setRowHidden(r,not show); visible+=int(show)
        self.count.setText(f'{visible} / {self.table.rowCount()} rows • exports contain the complete category')

    def copy_rows(self):
        data=self.pages.get(self.active)
        if data: QApplication.clipboard().setText('\n'.join(['\t'.join(data['columns'])]+['\t'.join(r) for r in data['rows']]))

    def export_rows(self):
        data=self.pages.get(self.active)
        if not data: return
        path,fmt=QFileDialog.getSaveFileName(self,'Export category','website-check.json','JSON (*.json);;CSV (*.csv)')
        if not path: return
        if not Path(path).suffix: path+=('.csv' if fmt.startswith('CSV') else '.json')
        try: export_report(data,path); self.status.setText('Category exported')
        except Exception as exc: QMessageBox.warning(self,'Export failed',str(exc))

    def make_pdf(self):
        if self.pages:
            from report_ui import create_report
            create_report(self,combined(self.pages))
