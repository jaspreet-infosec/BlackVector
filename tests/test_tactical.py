import unittest,tempfile
from pathlib import Path
from collections import deque
from tactical import RateSampler,search_pages,save_notes,history_append,PRESETS
from appearance import validate,PALETTES,DASHBOARD,LEGACY_DASHBOARD
class TacticalTests(unittest.TestCase):
    def test_search(self):
        self.assertEqual(search_pages('vault'),[2]); self.assertEqual(search_pages('system diagnostics'),[7]); self.assertEqual(search_pages('does-not-exist'),[])
    def test_rate_elapsed(self):
        r=RateSampler(); self.assertIsNone(r.sample(0,0,10)); self.assertEqual(r.sample(2048,4096,12),(1,2)); self.assertIsNone(r.sample(0,0,13)); self.assertEqual(r.sample(1024,1024,14),(1,1))
    def test_invalid_delta(self):
        r=RateSampler(); r.sample(0,0,1); self.assertIsNone(r.sample(1024,1024,1))
    def test_history(self):
        d=deque(maxlen=2); [history_append(d,x) for x in [1,2,float('nan'),-1]]; self.assertEqual(list(d),[2,0])
    def test_notes(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'data'/'notes.txt'; save_notes(p,'Test note'); self.assertEqual(p.read_text(),'Test note'); save_notes(p,'Updated'); self.assertEqual(p.read_text(),'Updated')
            with self.assertRaises(ValueError): save_notes(p,'x'*50001)
            self.assertEqual(p.read_text(),'Updated')
    def test_legacy_order_migration(self):
        order=list(reversed(LEGACY_DASHBOARD)); p=validate({'dashboard':order}); self.assertEqual(p['dashboard'][:7],order); self.assertEqual(set(p['dashboard']),set(DASHBOARD))
    def test_presets_valid(self):
        for preset in PRESETS.values(): self.assertIn(preset['theme'],PALETTES); self.assertEqual(validate(preset)['layout'],preset['layout'])
