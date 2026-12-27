"""Black Ops assessment workspace; uses the application's existing theme tokens."""
from pathlib import Path
from PySide6.QtCore import Qt, Slot
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit,
    QComboBox, QPushButton, QListWidget, QTableWidget, QTableWidgetItem, QHeaderView,
    QAbstractItemView, QFileDialog, QMessageBox, QFrame, QCheckBox, QInputDialog, QApplication, QSpinBox, QGridLayout, QProgressBar)
import assessment as engine
import intelligence as intel
from vault_worker import run_local_task

# title, explanation, target label, placeholder, choices, evidence filter, file required
TOOLS = [
 ('Ping / connectivity','Check the local IP stack with one loopback ping.','', '', (), '', False),
 ('Port scanner / TCP check','Check one TCP port on 127.0.0.1. The result can be open, refused or indeterminate.','Local TCP port','443',(),'',False),
 ('TCP / UDP port inventory','List all visible local TCP listeners and UDP bindings, with local IP and PID.','', '', ('All','TCP','UDP'), '', False),
 ('Network information','List local IPv4/IPv6 interfaces, netmasks, link state and MTU.','', '', (), '', False),
 ('DNS / name servers','Query the entered DNS name through your configured resolver. Includes A, AAAA, NS, MX, SOA, CAA, TXT and CNAME.','DNS name','example.com',('All','A','AAAA','NS','MX','SOA','CAA','TXT','CNAME'),'',False),
 ('IP / GeoIP information','Classify an IP address. Optionally select a local network,country,city CSV for approximate GeoIP.','IP address','192.0.2.1',(),'GeoIP CSV (*.csv)',False),
 ('Website technology stack','Import a Wappalyzer-style technology JSON export, saved HTML or HTTP response headers. No site requests or hidden backend guesses.','', '', (), 'Web evidence (*.json *.html *.htm *.txt)', True),
 ('Subdomains / asset inventory','Import an authorized one-hostname-per-line inventory. Keep only names within the specified root domain.','Root domain','example.com',(),'Asset list (*.txt *.csv)',True),
 ('Nmap report / port states','Import saved Nmap XML from authorized assessments. View TCP/UDP states, reasons and reported service/version information.','', '', (), 'Nmap XML (*.xml)', True),
 ('Target TCP / service reachability','Check one explicitly entered IP address and TCP port. No ranges or automated sweeps.','Target IP address','192.0.2.10',(),'',False),
 ('Web response / security headers','Inspect one HTTP(S) response, TLS protocol and selected response headers; no crawling or redirects.','Website URL','https://example.com/',(),'',False),
 ('Application component inventory','Import a CycloneDX JSON software bill of materials. Review component names and reported versions.','','',(),'CycloneDX SBOM (*.json)',True),
 ('Target ping / connectivity','Send one ICMP echo request to the entered IP address. No host discovery.','Target IP address','192.0.2.10',(),'',False),
 ('Cookie security','Review flags from a saved HTTP header capture. Cookie values and names are omitted.','','',(),'HTTP headers (*.txt)',True),
 ('HTTP policy / CORS review','Review the presence of selected security headers in a saved response. No raw sensitive values retained.','','',(),'HTTP headers (*.txt)',True),
 ('API contract security','Import an OpenAPI / Swagger JSON contract and review declared authentication. No requests sent.','','',(),'API contract (*.json)',True),
 ('Email security / SPF DKIM DMARC','Review supplied DNS TXT records. No address harvesting.','','',(),'DNS TXT records (*.txt)',True),
 ('CVE / package advisory correlation','Match explicit affected OSV versions to package identities from a CycloneDX SBOM. Select SBOM below, then OSV JSON.','','',(),'CycloneDX SBOM (*.json)',True),
 ('CISA KEV catalog','Review an offline known-exploited vulnerability catalog. Not a target match.','','',(),'CISA KEV JSON (*.json)',True),
 ('Imported vulnerability findings','Review summary fields from authorized ZAP JSON or SARIF 2.1.0 files; no payloads or raw evidence.','','',(),'Scanner report (*.json *.sarif)',True),
 ('Technology / CVE cross-reference','Compare Wappalyzer-style JSON against an operator-curated exact technology/version advisory list. Choose technology JSON and then advisory JSON.','','',(),'Technology JSON (*.json)',True),
]

class AssessmentPage(QWidget):
    def __init__(self, shell, category="network"):
        super().__init__(shell)
        self.shell=shell; self.data=None; self.file=''; self.advisory_file=''; self.active=0; self.indices={'network':[12,9,0,1,2,3,4,5,8],'web':[7,8,6,20,5,4,16,10,13,14,15,17,18,19],'application':[11,17,18,19,15,6,7],'api':[15,10,13,14],'vulnerability':[17,20,18,19,11]}[category]; self.category=category
        layout=QVBoxLayout(self); layout.setContentsMargins(24,22,24,24); layout.setSpacing(12)
        banner=QFrame(); banner.setObjectName('MissionBanner'); b=QVBoxLayout(banner)
        b.addWidget(shell._label('01 / OPERATIONS  •  ASSESSMENT WORKBENCH','eyebrow'))
        b.addWidget(shell._label({'network':'Network Assessment','web':'Web Assessment','application':'Application Assessment','api':'API Security','vulnerability':'Vulnerability Intelligence'}[category],'hero'))
        b.addWidget(shell._label('Explicit targets  /  authorized checks  /  imported evidence  /  structured results','muted')); layout.addWidget(banner)
        row=QHBoxLayout(); layout.addLayout(row,1)
        content=QVBoxLayout(); row.addLayout(content,1)
        card,c=shell._card('Assessment configuration'); content.addWidget(card)
        self.heading=shell._label('','section'); c.addWidget(self.heading)
        self.description=shell._label('','muted'); c.addWidget(self.description)
        self.target_label=shell._label(''); self.target=QLineEdit(); self.target.setMaxLength(2048); c.addWidget(self.target_label); c.addWidget(self.target)
        self.port_label=shell._label('TCP service port'); self.port=QSpinBox(); self.port.setRange(1,65535); self.port.setValue(443); c.addWidget(self.port_label); c.addWidget(self.port); self.choices=QComboBox(); c.addWidget(self.choices)
        self.file_row=QWidget(); fl=QHBoxLayout(self.file_row); fl.setContentsMargins(0,0,0,0)
        self.file_label=shell._label('No file selected','muted'); fl.addWidget(self.file_label,1)
        fl.addWidget(shell._button('Choose evidence',self.choose_file)); fl.addWidget(shell._button('Clear',self.clear_file)); c.addWidget(self.file_row)
        self.advisory_button=shell._button('Choose OSV advisory JSON',self.choose_advisory); c.addWidget(self.advisory_button); self.advisory_button.hide()
        self.authorized=QCheckBox('I am authorized to assess this specific target.'); c.addWidget(self.authorized); self.target.textChanged.connect(lambda:self.authorized.setChecked(False)); self.port.valueChanged.connect(lambda:self.authorized.setChecked(False))
        self.run_button=shell._button('Run selected check',self.run,True); c.addWidget(self.run_button)
        self.status=shell._label('Ready','muted'); c.addWidget(self.status)
        results,rl=shell._card('Assessment results'); content.addWidget(results,1)
        self.note=shell._label('No results yet. Select a tool and run a check or import evidence.','muted'); rl.addWidget(self.note)
        self.search=QLineEdit(); self.search.setPlaceholderText('Filter result rows…'); self.search.textChanged.connect(self.filter_rows); rl.addWidget(self.search); self.state_filter=QComboBox(); self.state_filter.addItems(['All states','Open','Closed','Filtered','Unfiltered','Open|filtered','Closed|filtered','Other / uncertain']); self.state_filter.currentTextChanged.connect(lambda _:self.filter_rows(self.search.text())); self.state_filter.hide(); rl.addWidget(self.state_filter); self.port_panel=QWidget(); grid=QGridLayout(self.port_panel); self.state_buttons={}; self.state_bars={}
        for n,state in enumerate(['Open','Closed','Filtered','Unfiltered','Open|filtered','Closed|filtered','Other / uncertain']):
            btn=shell._button(state+'  0',lambda checked=False,state=state:self.state_filter.setCurrentText(state));grid.addWidget(btn,2*(n//3),n%3);self.state_buttons[state]=btn; bar=QProgressBar();bar.setTextVisible(False);bar.setFixedHeight(6);grid.addWidget(bar,2*(n//3)+1,n%3);self.state_bars[state]=bar
        rl.addWidget(self.port_panel); self.port_panel.hide(); self.count_label=shell._label('0 records','muted'); rl.addWidget(self.count_label)
        self.table=QTableWidget(); self.table.setMinimumHeight(260); self.table.setAlternatingRowColors(True); self.table.setEditTriggers(QAbstractItemView.NoEditTriggers); self.table.setSelectionBehavior(QAbstractItemView.SelectRows); self.table.verticalHeader().hide(); self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive); self.table.horizontalHeader().setStretchLastSection(True); rl.addWidget(self.table,1)
        buttons=QHBoxLayout(); self.export_button=shell._button('Export JSON / CSV',self.export); self.export_button.setEnabled(False); buttons.addWidget(self.export_button); self.pdf_button=shell._button('Create PDF report',self.pdf,True); self.pdf_button.setEnabled(False); buttons.addWidget(self.pdf_button); buttons.addWidget(shell._button('Copy results',self.copy_results)); buttons.addWidget(shell._button('Clear results',self.clear_results)); buttons.addWidget(shell._button('Add to engagement',self.attach)); rl.addLayout(buttons)
        right,rr=shell._card('Assessment modules','Select a category'); right.setMinimumWidth(180); right.setMaximumWidth(310); row.addWidget(right)
        self.tools=QListWidget(); self.tools.setWordWrap(True); self.tools.setSpacing(5); self.tools.addItems([TOOLS[i][0] for i in self.indices]); rr.addWidget(self.tools,1)
        rr.addWidget(shell._label('SCOPE / Single-target checks and evidence imports. No intrusive or stealth scan automation.','muted'))
        if category=='web':
            categories=QGridLayout(); layout.insertLayout(1,categories)
            for pos,(label,idx) in enumerate([('01 / Assets',7),('02 / Ports',8),('03 / Stack',6),('04 / IP & DNS',5),('05 / Email policy',16),('06 / HTTP & TLS',10),('07 / Cookies',13),('08 / API',15),('09 / Findings',19)]):
                button=shell._button(label,lambda checked=False,idx=idx:self.tools.setCurrentRow(self.indices.index(idx))); categories.addWidget(button,pos//3,pos%3)
        self.tools.currentRowChanged.connect(self.select_tool); self.tools.setCurrentRow(0)

    @Slot(int)
    def select_tool(self,index):
        if not 0<=index<len(self.indices): return
        index=self.indices[index]; self.active=index; name,description,label,placeholder,choices,_,_=TOOLS[index]
        self.heading.setText(name); self.description.setText(description); self.target_label.setText(label); self.target.setPlaceholderText(placeholder); self.target.clear()
        self.target_label.setVisible(bool(label)); self.target.setVisible(bool(label)); self.choices.clear(); self.choices.addItems(choices); self.choices.setVisible(bool(choices)); self.file_row.setVisible(bool(TOOLS[index][5])); self.port_label.setVisible(index==9); self.port.setVisible(index==9); self.authorized.setVisible(index in (4,9,10,12)); self.authorized.setChecked(False); self.clear_file(); self.clear_results()
        self.run_button.setText('Import evidence' if TOOLS[index][6] else 'Run selected check')
        self.advisory_file=''; self.advisory_button.setText('Choose OSV advisory JSON'); self.advisory_button.setVisible(index in (17,20)); self.advisory_button.setText('Choose curated advisory JSON' if index==20 else 'Choose OSV advisory JSON'); self.status.setText('Ready')

    def choose_advisory(self):
        path,_=QFileDialog.getOpenFileName(self,'Choose advisory JSON','','JSON (*.json)')
        if path: self.advisory_file=path; self.advisory_button.setText('Advisory: '+Path(path).name)

    def attach(self):
        if not self.data: return
        try:
            from engagement_ui import EngagementPage
            page=self.shell.engagement_page
            projects=page.store.projects()
            if not projects: raise ValueError('Create an engagement first.')
            labels=[str(p['id'])+' / '+p['name'] for p in projects]
            label,ok=QInputDialog.getItem(self,'Add redacted evidence','Select engagement (review data before saving)',labels,0,False)
            if ok: page.store.attach(projects[labels.index(label)]['id'],self.data); page.refresh(); self.status.setText('Evidence saved to engagement')
        except Exception as exc: QMessageBox.warning(self,'Evidence action',str(exc))

    def clear_file(self):
        self.file=''; self.file_label.setText('No file selected')

    def choose_file(self):
        path,_=QFileDialog.getOpenFileName(self,'Choose evidence','',TOOLS[self.active][5]);
        if path: self.file=path; self.file_label.setText(Path(path).name)

    def clear_results(self):
        self.data=None; self.table.setSortingEnabled(False); self.table.clear(); self.table.setRowCount(0); self.table.setColumnCount(0); self.search.clear(); self.state_filter.setCurrentIndex(0); self.state_filter.hide(); self.port_panel.hide(); self.count_label.setText('0 records'); self.export_button.setEnabled(False); self.pdf_button.setEnabled(False); self.note.setText('No results yet.')

    def run(self):
        i=self.active; target=self.target.text(); choice=self.choices.currentText(); path=self.file; port=str(self.port.value())
        if TOOLS[i][6] and not path: QMessageBox.warning(self,'Evidence required','Choose a local evidence file.'); return
        if i in (4,9,10,12) and not self.authorized.isChecked(): QMessageBox.warning(self,'Authorization required','Confirm authorization for this specific target.'); return
        tasks=[engine.loopback_ping,lambda:engine.local_tcp(target),lambda:engine.local_ports(choice),engine.network_info,lambda:engine.dns_records(target,choice),lambda:engine.ip_details(target,path or None),lambda:engine.web_evidence(path),lambda:engine.assets_evidence(path,target),lambda:engine.nmap_evidence(path),lambda:engine.target_tcp(target,port),lambda:engine.web_headers(target),lambda:engine.sbom_evidence(path),lambda:engine.target_ping(target),lambda:intel.cookie_review(path),lambda:intel.header_review(path),lambda:intel.api_review(path),lambda:intel.email_policy(path),lambda:intel.osv_matches(path,self.advisory_file),lambda:intel.advisory_catalog(path),lambda:intel.scanner_report(path),lambda:intel.technology_advisories(path,self.advisory_file)]
        if i in (17,20) and not self.advisory_file: QMessageBox.warning(self,'Advisory required','Choose the advisory JSON.'); return
        self.clear_results(); self.run_button.setEnabled(False); self.status.setText('Working…')
        try:
            data=run_local_task(self,TOOLS[i][0],tasks[i]); self.render(data)
            self.status.setText('Complete / '+str(len(data['rows']))+' records')
        except Exception as exc:
            self.status.setText('Check failed / no result'); self.note.setText(str(exc)); QMessageBox.warning(self,'Assessment check failed',str(exc))
        finally: self.run_button.setEnabled(True)

    def render(self,data):
        self.data=data; self.table.setSortingEnabled(False); self.table.setColumnCount(len(data['columns'])); self.table.setHorizontalHeaderLabels(data['columns']); self.table.setRowCount(len(data['rows']))
        for r,values in enumerate(data['rows']):
            for c,value in enumerate(values):
                item=QTableWidgetItem(value); self.table.setItem(r,c,item)
                if self.active in (1,2,8,9) and data['columns'][c]=='State':
                    kind=self.state_kind(value); item.setToolTip('Reported state: '+value)
                    if kind=='Open': item.setForeground(QColor('#38935a'))
                    elif kind=='Closed': item.setForeground(QColor('#c45757'))
                    elif kind!='Open': item.setForeground(QColor('#bb8b37'))
        self.table.resizeColumnsToContents()
        for c in range(self.table.columnCount()): self.table.setColumnWidth(c,min(340,max(90,self.table.columnWidth(c))))
        self.table.setSortingEnabled(True); self.state_filter.setVisible(self.active in (1,2,8,9)); self.port_panel.setVisible(self.active in (1,2,8,9)); counts=intel.port_counts(data)
        for state,btn in self.state_buttons.items():
            n=counts.get(state,0); btn.setText(state+'  '+str(n)); btn.setToolTip('Number of evidence records, not individual ports. Aggregated Nmap entries count as one record.'); self.state_bars[state].setRange(0,max(1,sum(counts.values())));self.state_bars[state].setValue(n)
        self.filter_rows(self.search.text()); self.note.setText(data['title']+'  /  '+data['source']+'\n'+data['note']+'\n'+data['timestamp']); self.export_button.setEnabled(True); self.pdf_button.setEnabled(True)

    @staticmethod
    def state_kind(value):
        return intel.state_bucket(value)

    @Slot(str)
    def filter_rows(self,text):
        terms=text.casefold().split(); visible=0; col=self.data['columns'].index('State') if self.data and self.active in (1,2,8,9) and 'State' in self.data['columns'] else None
        for row in range(self.table.rowCount()):
            value=' '.join(self.table.item(row,c).text() for c in range(self.table.columnCount()) if self.table.item(row,c))
            show=all(t in value.casefold() for t in terms)
            if col is not None and self.state_filter.currentIndex()>0: show=show and self.state_kind(self.table.item(row,col).text())==self.state_filter.currentText()
            self.table.setRowHidden(row,not show); visible+=int(show)
        self.count_label.setText(f'{visible} / {self.table.rowCount()} records shown • exports include all rows')

    def export(self):
        if not self.data: return
        from datetime import datetime
        folder=Path(__file__).resolve().parent/'reports'; folder.mkdir(exist_ok=True)
        name='assessment-'+datetime.now().strftime('%Y%m%d-%H%M%S')+'.json'
        path,fmt=QFileDialog.getSaveFileName(self,'Export assessment',str(folder/name),'JSON (*.json);;CSV (*.csv)')
        if not path: return
        if not Path(path).suffix: path+=('.csv' if fmt.startswith('CSV') else '.json')
        try:
            engine.export_report(self.data,path); self.status.setText('Exported locally / '+Path(path).name)
        except (OSError,ValueError) as exc: QMessageBox.warning(self,'Export failed',str(exc))

    def copy_results(self):
        if self.data: QApplication.clipboard().setText('\n'.join(['\t'.join(self.data['columns'])]+['\t'.join(row) for row in self.data['rows']]))

    def pdf(self):
        if not self.data: return
        from report_ui import create_report
        create_report(self,self.data)
