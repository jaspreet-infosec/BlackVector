"""Project, findings, coverage and evidence workspace; no network actions."""
from pathlib import Path
import json
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QWidget,QVBoxLayout,QHBoxLayout,QGridLayout,QComboBox,QLineEdit,QTextEdit,QTableWidget,QTableWidgetItem,QHeaderView,QAbstractItemView,QTabWidget,QDialog,QDialogButtonBox,QFormLayout,QMessageBox,QFileDialog,QProgressBar)
from engagement import Store,STATES,CONTROL_STATES
from intelligence import SEVERITIES,tool_inventory
from assessment import read_evidence
from report_ui import create_report

class EngagementPage(QWidget):
    def __init__(self,shell,store):
        super().__init__(shell);self.shell=shell;self.store=store
        l=QVBoxLayout(self);l.setContentsMargins(24,22,24,24);l.addWidget(shell._label('03 / ENGAGEMENT MANAGEMENT','eyebrow'));l.addWidget(shell._label('Assessment projects','hero'));l.addWidget(shell._label('Separate scope, reviewer findings, evidence and coverage per project. Local database; not encrypted.','muted'))
        card,c=shell._card('Active engagement');l.addWidget(card);r=QHBoxLayout();self.projects=QComboBox();r.addWidget(self.projects,1);r.addWidget(shell._button('New engagement',self.new_project,True));r.addWidget(shell._button('Refresh',self.refresh_projects));c.addLayout(r);self.scope=shell._label('No engagement selected','muted');c.addWidget(self.scope)
        self.metrics={};g=QGridLayout();c.addLayout(g)
        for i,s in enumerate(SEVERITIES):
            box,b=shell._card(s);value=shell._label('—','metric');b.addWidget(value);self.metrics[s]=value;g.addWidget(box,i//3,i%3)
        c.addWidget(shell._label('Counts reflect reviewer-confirmed findings only.','muted'))
        self.tabs=QTabWidget();l.addWidget(self.tabs,1)
        self.finding_table=self.tab('Findings',['ID','Title','Severity','Status','Asset','Updated'], [('New finding',self.new_finding),('Edit selected',self.edit_finding)])
        self.evidence_table=self.tab('Evidence',['ID','Title','SHA-256','Created'],[('Import assessment JSON',self.import_evidence),('Inspect selected',self.inspect_evidence)])
        self.control_table=self.tab('Coverage',['Control','Status','Notes'],[('Update selected control',self.edit_control)])
        self.coverage=shell._label('Coverage not assessed','muted');l.addWidget(self.coverage)
        self.coverage_bar=QProgressBar();l.addWidget(self.coverage_bar)
        r=QHBoxLayout();r.addWidget(shell._button('Build consolidated PDF',self.pdf,True));r.addWidget(shell._button('Export register JSON',self.export));l.addLayout(r);self.projects.currentIndexChanged.connect(self.refresh);self.refresh_projects()
    def tab(self,name,columns,actions):
        page=QWidget();l=QVBoxLayout(page);r=QHBoxLayout()
        for name2,fn in actions:r.addWidget(self.shell._button(name2,fn))
        r.addStretch();l.addLayout(r);t=QTableWidget(0,len(columns));t.setHorizontalHeaderLabels(columns);t.setSelectionBehavior(QAbstractItemView.SelectRows);t.setSelectionMode(QAbstractItemView.SingleSelection);t.setEditTriggers(QAbstractItemView.NoEditTriggers);t.setAlternatingRowColors(True);t.verticalHeader().hide();t.horizontalHeader().setStretchLastSection(True);t.setMinimumHeight(260);l.addWidget(t);self.tabs.addTab(page,name);return t
    def fill(self,table,rows):
        table.setSortingEnabled(False);table.setRowCount(len(rows))
        for i,row in enumerate(rows):
            for j,val in enumerate(row):table.setItem(i,j,QTableWidgetItem(str(val)))
        table.resizeColumnsToContents()
        for i in range(table.columnCount()):table.setColumnWidth(i,min(340,max(90,table.columnWidth(i))))
        table.setSortingEnabled(True)
    def project(self):
        p=self.projects.currentData()
        if p is None:raise ValueError('Create or select an engagement first.')
        return p
    def refresh_projects(self):
        selected=self.projects.currentData();self.projects.blockSignals(True);self.projects.clear();self.projects.addItem('Select an engagement',None)
        for p in self.store.projects():self.projects.addItem(p['name'],p['id'])
        idx=self.projects.findData(selected);self.projects.setCurrentIndex(max(0,idx));self.projects.blockSignals(False);self.refresh()
    def refresh(self,*args):
        p=self.projects.currentData();fs=self.store.findings(p) if p else [];ev=self.store.evidence(p) if p else [];co=self.store.controls(p) if p else []
        projects=self.store.projects();self.scope.setText(next((x['scope'] for x in projects if x['id']==p),'No engagement selected'))
        for s,w in self.metrics.items():w.setText(str(sum(f['severity']==s and f['status']=='Confirmed' for f in fs)) if p else '—')
        self.fill(self.finding_table,[[f[k] for k in ('id','title','severity','status','asset','updated')] for f in fs]);self.fill(self.evidence_table,[[e[k] for k in ('id','title','sha','created')] for e in ev]);self.fill(self.control_table,[[c[k] for k in ('name','status','notes')] for c in co]);completed=sum(c['status'] in ('Pass','Fail','Not applicable') for c in co);self.coverage.setText(f'{completed} / {len(co)} controls reviewed (Pass, Fail, or Not applicable)');self.coverage_bar.setRange(0,max(1,len(co)));self.coverage_bar.setValue(completed)
    def alert(self,exc):QMessageBox.warning(self,'Engagement action',str(exc))
    def form(self,title,fields):
        d=QDialog(self);d.setWindowTitle(title);d.resize(620,500);l=QVBoxLayout(d);f=QFormLayout();widgets={}
        for label,kind,value in fields:
            if isinstance(kind,tuple):w=QComboBox();w.addItems(kind);w.setCurrentText(value)
            elif kind=='multi':w=QTextEdit();w.setPlainText(value);w.setMaximumHeight(130)
            else:w=QLineEdit(value)
            widgets[label]=w;f.addRow(label,w)
        l.addLayout(f);b=QDialogButtonBox(QDialogButtonBox.Ok|QDialogButtonBox.Cancel);b.accepted.connect(d.accept);b.rejected.connect(d.reject);l.addWidget(b)
        if d.exec()!=QDialog.Accepted:return None
        return [w.currentText() if isinstance(w,QComboBox) else w.toPlainText() if isinstance(w,QTextEdit) else w.text() for w in widgets.values()]
    def new_project(self):
        v=self.form('New authorized engagement',[('Project name','line',''),('Authorized scope / exclusions','multi','')])
        if v is None:return
        try:p=self.store.create_project(*v);self.refresh_projects();self.projects.setCurrentIndex(self.projects.findData(p))
        except Exception as e:self.alert(e)
    def selection(self,t):
        if t.currentRow()<0:raise ValueError('Select a row first.')
        return t.item(t.currentRow(),0).text()
    def new_finding(self):self.finding_dialog(None)
    def edit_finding(self):
        try:
            id=int(self.selection(self.finding_table));self.finding_dialog(next(f for f in self.store.findings(self.project()) if f['id']==id))
        except Exception as e:self.alert(e)
    def finding_dialog(self,old):
        try:
            p=self.project();old=old or {};fields=[('Title','line',old.get('title','')),('Severity',SEVERITIES,old.get('severity','Unrated')),('Status',STATES,old.get('status','Unverified')),('Affected asset','line',old.get('asset','')),('Redacted evidence / validation','multi',old.get('evidence','')),('Remediation','multi',old.get('remediation',''))];v=self.form('Reviewer finding',fields)
            if v is not None:self.store.finding(p,*v,id=old.get('id'));self.refresh()
        except Exception as e:self.alert(e)
    def edit_control(self):
        try:
            p=self.project();name=self.selection(self.control_table);old=next(c for c in self.store.controls(p) if c['name']==name);v=self.form(name,[('Review status',CONTROL_STATES,old['status']),('Evidence / notes','multi',old['notes'])]);
            if v is not None:self.store.set_control(p,name,*v);self.refresh()
        except Exception as e:self.alert(e)
    def import_evidence(self):
        try:
            p=self.project();path,_=QFileDialog.getOpenFileName(self,'Import redacted assessment JSON','','JSON (*.json)')
            if path:self.store.attach(p,json.loads(read_evidence(path)));self.refresh()
        except Exception as e:self.alert(e)
    def inspect_evidence(self):
        try:
            data=self.store.get_evidence(self.project(),int(self.selection(self.evidence_table)));d=QDialog(self);d.resize(760,550);d.setWindowTitle('Evidence / integrity verified');l=QVBoxLayout(d);t=QTextEdit();t.setReadOnly(True);t.setPlainText(json.dumps(data,indent=2,ensure_ascii=False));l.addWidget(t);b=QDialogButtonBox(QDialogButtonBox.Close);b.rejected.connect(d.reject);l.addWidget(b);d.exec()
        except Exception as e:self.alert(e)
    def pdf(self):
        try:create_report(self,self.store.consolidated(self.project()))
        except Exception as e:self.alert(e)
    def export(self):
        try:
            data=self.store.consolidated(self.project());path,_=QFileDialog.getSaveFileName(self,'Save engagement register','engagement.json','JSON (*.json)')
            if path:Path(path).write_text(json.dumps(data,indent=2,ensure_ascii=False),encoding='utf8')
        except Exception as e:self.alert(e)

class ToolPage(QWidget):
    def __init__(self,shell):
        super().__init__(shell);l=QVBoxLayout(self);l.setContentsMargins(24,22,24,24);l.addWidget(shell._label('Tool Manager','hero'));l.addWidget(shell._label('Local executable availability • import workflows only • no automatic installation or execution','muted'));self.table=QTableWidget();self.table.setEditTriggers(QAbstractItemView.NoEditTriggers);self.table.setAlternatingRowColors(True);self.table.horizontalHeader().setStretchLastSection(True);l.addWidget(shell._button('Refresh local availability',self.refresh,True));l.addWidget(self.table,1);self.refresh()
    def refresh(self):
        d=tool_inventory();self.table.setColumnCount(len(d['columns']));self.table.setHorizontalHeaderLabels(d['columns']);self.table.setRowCount(len(d['rows']))
        for i,row in enumerate(d['rows']):
            for j,v in enumerate(row):self.table.setItem(i,j,QTableWidgetItem(v))
        self.table.resizeColumnsToContents()
