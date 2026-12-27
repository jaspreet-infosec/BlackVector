import unittest, tempfile, json
from pathlib import Path
from appearance import PALETTES, KEYS, DEFAULT, load, save, palette, colors
class TestAppearance(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup); self.path=Path(self.tmp.name)/'settings.json'
    def test_defaults(self):
        self.assertEqual(load(self.path)['theme'],DEFAULT)
    def test_all_palettes_valid(self):
        for values in PALETTES.values(): self.assertEqual(palette(dict(zip(KEYS,values))),dict(zip(KEYS,values)))
    def test_persistence(self):
        p=load(self.path);p['theme']='Nord';p['layout']='Right sidebar';save(self.path,p);self.assertEqual(load(self.path),p)
    def test_custom_palette(self):
        p=load(self.path);p['custom']['My theme']=colors(DEFAULT,p);p['theme']='My theme';save(self.path,p);self.assertEqual(colors('My theme',load(self.path)),p['custom']['My theme'])
    def test_corrupt_config(self):
        self.path.write_text('{ broken');self.assertEqual(load(self.path)['theme'],DEFAULT)
    def test_invalid_values(self):
        self.path.write_text(json.dumps({'theme':'missing','font':99,'layout':'bogus','custom':{'Bad':{'bg':'red'}}}));p=load(self.path);self.assertEqual(p['theme'],DEFAULT);self.assertEqual(p['font'],28);self.assertEqual(p['custom'],{})
    def test_qss_injection_rejected(self):
        with self.assertRaises(ValueError): palette(dict.fromkeys(KEYS,'#ffffff; color: red'))
if __name__=='__main__':unittest.main()
