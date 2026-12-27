"""Lightweight theme-aware Qt rendering for live local telemetry."""
from PySide6.QtCore import Qt, QPointF, QRectF
from PySide6.QtGui import QColor, QPainter, QPen, QPainterPath, QFont
from PySide6.QtWidgets import QWidget
from collections import deque
from tactical import history_append

class TelemetryPlot(QWidget):
    def __init__(self, labels, fixed_max=None, parent=None):
        super().__init__(parent); self.labels=labels; self.fixed_max=fixed_max
        self.series=[deque(maxlen=60) for _ in labels]; self.colors={}; self.font_family="monospace"; self.font_px=13; self.setMinimumHeight(140); self.setAccessibleName('Live chart: '+', '.join(labels))
    def set_palette(self,colors): self.colors=colors.copy(); self.update()
    def set_typography(self,family,pixels):
        self.font_family=family; self.font_px=pixels; self.setMinimumHeight(max(140,pixels*9)); self.update()
    def append(self,*values):
        for history,value in zip(self.series,values): history_append(history,value)
        self.update()
    def paintEvent(self,event):
        if not self.colors: return
        c=self.colors; p=QPainter(self); p.setRenderHint(QPainter.Antialiasing); p.fillRect(self.rect(),QColor(c['panel']))
        margin=max(38,self.font_px*3); rect=QRectF(margin,16,max(1,self.width()-margin-13),max(1,self.height()-self.font_px*3)); ceiling=self.fixed_max or max(1, max((max(s,default=0) for s in self.series),default=0)*1.1)
        font=QFont(self.font_family); font.setPixelSize(max(10,self.font_px-3)); p.setFont(font); p.setPen(QColor(c['muted']))
        for i in range(5):
            y=rect.top()+rect.height()*i/4; p.setPen(QColor(c['border'])); p.drawLine(QPointF(rect.left(),y),QPointF(rect.right(),y)); p.setPen(QColor(c['muted'])); p.drawText(QRectF(0,y-self.font_px/2,margin-4,self.font_px),Qt.AlignRight|Qt.AlignVCenter,f'{ceiling*(1-i/4):.0f}')
        for i in range(7):
            x=rect.left()+rect.width()*i/6; p.setPen(QColor(c['border'])); p.drawLine(QPointF(x,rect.top()),QPointF(x,rect.bottom()))
        accents=[QColor(c['accent']),QColor(c['text'])]
        p.save(); p.setClipRect(rect)
        for i,s in enumerate(self.series):
            if not s: continue
            color=accents[i%len(accents)]; p.setPen(QPen(color,1.8,Qt.SolidLine if i==0 else Qt.DashLine)); path=QPainterPath()
            for j,v in enumerate(s):
                x=rect.right()-(len(s)-1-j)*rect.width()/59; y=rect.bottom()-min(v/ceiling,1)*rect.height()
                if j==0: path.moveTo(x,y)
                else: path.lineTo(x,y)
            p.drawPath(path)
            p.drawEllipse(QPointF(rect.right(),rect.bottom()-min(s[-1]/ceiling,1)*rect.height()),2.5,2.5)
        p.restore(); p.setPen(QColor(c['muted'])); p.drawText(QRectF(rect.left(),rect.bottom()+5,rect.width(),self.font_px+4),Qt.AlignLeft,'~ 2 MIN HISTORY'); p.drawText(QRectF(rect.left(),rect.bottom()+5,rect.width(),self.font_px+4),Qt.AlignRight,'NOW')
        p.end()
