import unittest
from appearance import DEFAULT, DEFAULTS, validate, colors, PALETTES
from tactical import PRESETS

class BlackOpsTests(unittest.TestCase):
    def test_fresh_default(self):
        self.assertEqual(DEFAULT, 'Black Ops')
        self.assertEqual(validate({})['theme'], 'Black Ops')
        self.assertEqual(DEFAULTS['layout'], 'Left sidebar')
        self.assertEqual(next(iter(PALETTES)), 'Black Ops')
    def test_preset_matches_defaults(self):
        for key,value in PRESETS['Black Ops'].items():
            self.assertEqual(DEFAULTS[key], value)
    def test_preserve_existing_theme(self):
        self.assertEqual(validate({'theme':'Tactical Olive'})['theme'], 'Tactical Olive')
    def test_contrast(self):
        def lum(color):
            channels=[int(color[i:i+2],16)/255 for i in (1,3,5)]
            return sum(k*(x/12.92 if x<=.04045 else ((x+.055)/1.055)**2.4) for k,x in zip((.2126,.7152,.0722),channels))
        c=colors('Black Ops',validate({}))
        for fg in ('text','muted','accent'):
            for bg in ('bg','panel','raised'):
                self.assertGreaterEqual((lum(c[fg])+.05)/(lum(c[bg])+.05),4.5)
