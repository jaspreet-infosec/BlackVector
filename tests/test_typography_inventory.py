import unittest
from unittest.mock import patch
from appearance import validate, snapshot, apply_profile, DEFAULTS, font_family
from branding import CREDIT,GITHUB,VERSION
from system_inventory import collect,format_report,size,NA

class TypographyTests(unittest.TestCase):
    def test_defaults(self):
        self.assertEqual(validate({})['font'],15)
        self.assertEqual(validate({})['font_family'],'System default')
    def test_range_and_legacy(self):
        self.assertEqual(validate({'font':13})['font'],13)
        self.assertEqual(validate({'font':99})['font'],28)
        self.assertEqual(validate({'font':0})['font'],11)
    def test_font_names(self):
        self.assertEqual(font_family('Noto Sans'),'Noto Sans')
        self.assertEqual(validate({'font_family':'x"; color:red'})['font_family'],'System default')
        self.assertEqual(validate({'console_font':None})['console_font'],'monospace')
    def test_profile(self):
        p=validate({'font':24,'font_family':'DejaVu Sans','console_font':'JetBrains Mono'})
        p['profiles']['Large']=snapshot(p)
        p.update(font=15,font_family='System default',console_font='monospace')
        result=apply_profile(p,'Large')
        self.assertEqual((result['font'],result['font_family'],result['console_font']),(24,'DejaVu Sans','JetBrains Mono'))
    def test_brand(self):
        self.assertEqual(CREDIT,'Developed by JASPREET'); self.assertEqual(GITHUB,'https://github.com/jaspreet-infosec')

class InventoryTests(unittest.TestCase):
    def test_units(self):
        self.assertEqual(size(None),NA); self.assertEqual(size(1024),'1.0 KiB')
    def test_local_snapshot(self):
        snapshot=collect('.',qt_version='test')
        self.assertEqual(len(snapshot),7)
        for group, rows in snapshot.items():
            self.assertTrue(rows)
            self.assertTrue(all(isinstance(k,str) and isinstance(v,str) for k,v in rows))
        report=format_report(snapshot)
        self.assertIn('PROCESSOR',report); self.assertIn('Qt / PySide6: test',report)
    def test_unavailable(self):
        with patch('system_inventory.psutil.virtual_memory',side_effect=OSError('unsupported')), patch('system_inventory.psutil.net_if_stats',side_effect=OSError('denied')):
            result=collect('.')
        self.assertEqual(dict(result['Memory'])['Total RAM'],NA); self.assertIn('Network',result)
