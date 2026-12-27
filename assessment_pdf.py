"""Navy and white evidence report, with bookmarks and a linked section index."""
from pathlib import Path
from xml.sax.saxutils import escape
import datetime, re, os, tempfile
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet,ParagraphStyle
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, LongTable

NAVY=colors.HexColor('#112A46'); BLUE=colors.HexColor('#1E507D'); INK=colors.HexColor('#24384D'); PALE=colors.HexColor('#EAF1F8'); GRAY=colors.HexColor('#53677B')

def clean(value):
    return escape(re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]','',str(value))).replace('\n','<br/>')

def write_pdf(data,path,project='Authorized assessment',reviewer='Not specified',notes='',recommendations='Validate observations against the agreed scope; review evidence manually and document remediation where applicable.'):
    if not data.get('columns') or not isinstance(data.get('rows'),list): raise ValueError('Expected structured assessment results.')
    if len(data['columns'])>12 or len(data['rows'])>10000: raise ValueError('Report exceeds supported table size.')
    if any(len(row)!=len(data['columns']) for row in data['rows']): raise ValueError('Inconsistent report row width.')
    path=Path(path); path.parent.mkdir(parents=True,exist_ok=True)
    styles=getSampleStyleSheet(); body=ParagraphStyle('BodyBV',fontName='Helvetica',fontSize=10,leading=15,textColor=INK,spaceAfter=8,splitLongWords=True); small=ParagraphStyle('SmallBV',parent=body,fontSize=8,leading=11,spaceAfter=0); head=ParagraphStyle('HeadingBV',parent=body,fontName='Helvetica-Bold',fontSize=19,leading=24,textColor=NAVY,spaceAfter=12); cell=ParagraphStyle('CellBV',parent=small,fontSize=8,leading=11); white=ParagraphStyle('WhiteBV',parent=cell,fontName='Helvetica-Bold',textColor=colors.white)
    wide=len(data['columns'])>5; size=landscape(A4) if wide else A4; width=size[0]-36*mm-12
    def p(v,style=body): return Paragraph(clean(v),style)
    def section(title,key):
        para=Paragraph('<a name="'+key+'"/>'+clean(title),head); para.bv_outline=(title,key); return para
    class ReportDoc(SimpleDocTemplate):
        def afterFlowable(self,flowable):
            item=getattr(flowable,'bv_outline',None)
            if item:
                title,key=item; self.canv.addOutlineEntry(title,key,level=0,closed=False)
    story=[Spacer(1,4*mm),p('BLACK VECTOR  /  ASSESSMENT REPORT',ParagraphStyle('Eyebrow',parent=body,textColor=BLUE,fontName='Helvetica-Bold',fontSize=11)),p(project,ParagraphStyle('Cover',parent=head,fontSize=30,leading=35)),p(data.get('title','Evidence report'),head),p('CONFIDENTIAL - assessment evidence; distribute only to authorized recipients.',small),Spacer(1,5*mm)]
    meta=[('Report owner / reviewer',reviewer),('Evidence source',data.get('source','Not recorded')),('Evidence time (UTC)',data.get('timestamp','Not recorded')),('Generated (UTC)',datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')),('Records included',len(data['rows'])),('Status','Evidence report - not a penetration-test certification')]
    t=Table([[p(k,small),p(v)] for k,v in meta],colWidths=[width*.34,width*.66]); t.setStyle(TableStyle([('BACKGROUND',(0,0),(0,-1),PALE),('VALIGN',(0,0),(-1,-1),'TOP'),('LINEBELOW',(0,0),(-1,-1),.35,colors.HexColor('#D6E1EC')),('TOPPADDING',(0,0),(-1,-1),5),('BOTTOMPADDING',(0,0),(-1,-1),6)])); story += [t,Spacer(1,4*mm),p('REPORT NAVIGATION',small)]
    for label,key in [('01  Executive summary & scope','summary'),('02  Evidence register','evidence'),('03  Review notes & next steps','review')]: story.append(Paragraph(f'<link href="#{key}" color="#1E507D"><u>{label}</u></link>',body))
    story += [Spacer(1,2*mm),Paragraph('Developed by JASPREET  |  <link href="https://github.com/jaspreet-infosec" color="#1E507D">GitHub: jaspreet-infosec</link>',small),PageBreak(),section('01  Executive summary & scope','summary'),p(data.get('note','No scope statement recorded.')),p('This report preserves the observations supplied by the selected assessment module. A port state, product label, or missing response header does not by itself establish a vulnerability. Severity and exploitability have not been automatically assigned.'),p(f'Evidence records: {len(data["rows"])}'),Spacer(1,5*mm),section('02  Evidence register','evidence')]
    # Optional reviewer-confirmed severity distribution for engagement reports.
    counts=data.get('severity_counts')
    if isinstance(counts,dict):
        from reportlab.graphics.shapes import Drawing, Rect, String
        names=['Critical','High','Medium','Low','Informational','Unrated']; shades=['#B42318','#C65312','#A77706','#2464A0','#53677B','#737B85']; nums=[max(0,int(counts.get(k,0))) for k in names]; maximum=max(1,*nums)
        chart=Drawing(width,112)
        for i,(name,n,shade) in enumerate(zip(names,nums,shades)):
            y=96-i*17; chart.add(String(0,y+2,name,fontSize=8,fillColor=INK)); chart.add(Rect(85,y,width-115,10,fillColor=PALE,strokeColor=None)); chart.add(Rect(85,y,(width-115)*n/maximum,10,fillColor=colors.HexColor(shade),strokeColor=None)); chart.add(String(width-22,y+2,str(n),fontSize=8,fillColor=INK))
        # Insert in executive overview, before the evidence heading.
        idx=len(story)-1; story[idx:idx]=[p('Reviewer-confirmed findings by severity',small),chart,Spacer(1,3*mm)]
    # Split long values into multiple rows to prevent oversized table cells. No data is silently truncated.
    from textwrap import wrap
    table_rows=[[p(c,white) for c in data['columns']]]
    for row in data['rows']:
        chunks=[]
        for v in row:
            lines=[]
            for line in str(v).split('\n'): lines.extend(wrap(line,width=max(15,int(width/len(row)/4.5)),replace_whitespace=False,drop_whitespace=False) or [''])
            chunks.append(['\n'.join(lines[i:i+14]) for i in range(0,len(lines),14)] or [''])
        for idx in range(max(map(len,chunks))): table_rows.append([p(x[idx] if idx<len(x) else '',cell) for x in chunks])
    if len(table_rows)==1: story.append(p('No records were returned. This does not establish absence of risk.'))
    else:
        table=LongTable(table_rows,colWidths=[width/len(data['columns'])]*len(data['columns']),repeatRows=1,hAlign='LEFT'); table.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),NAVY),('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white,PALE]),('VALIGN',(0,0),(-1,-1),'TOP'),('TOPPADDING',(0,0),(-1,-1),7),('BOTTOMPADDING',(0,0),(-1,-1),7),('LINEBELOW',(0,0),(-1,-1),.25,colors.HexColor('#D6E1EC'))])); story.append(table)
    story += [PageBreak(),section('03  Review notes & next steps','review'),p('Operator notes',head),p(notes or 'No operator notes supplied.'),p('Recommended next steps',head),p(recommendations),p('Report limitations',head),p('Results reflect the source, time and scope recorded above. Imported reports are not independently verified. Review and approve all findings before using this report as a formal assessment deliverable.')]
    def decorate(canvas,doc):
        w,h=doc.pagesize; canvas.setFillColor(NAVY); canvas.rect(0,h-15*mm,w,15*mm,fill=1,stroke=0); canvas.setFillColor(colors.white); canvas.setFont('Helvetica-Bold',9); canvas.drawString(18*mm,h-9*mm,'BLACK VECTOR  /  SECURITY ASSESSMENT'); canvas.setFont('Helvetica',8); canvas.drawRightString(w-18*mm,h-9*mm,'BLACK OPS | 3.1'); canvas.setStrokeColor(BLUE); canvas.line(18*mm,17*mm,w-18*mm,17*mm); canvas.setFillColor(GRAY); canvas.drawString(18*mm,11*mm,'CONFIDENTIAL  /  Developed by JASPREET'); canvas.drawRightString(w-18*mm,11*mm,f'Page {doc.page}'); canvas.setTitle('BLACK VECTOR - '+project); canvas.setAuthor('BLACK VECTOR / JASPREET')
    fd,tmp=tempfile.mkstemp(suffix='.pdf',dir=path.parent); os.close(fd)
    try:
        ReportDoc(tmp,pagesize=size,leftMargin=18*mm,rightMargin=18*mm,topMargin=23*mm,bottomMargin=23*mm).build(story,onFirstPage=decorate,onLaterPages=decorate); os.replace(tmp,path)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
