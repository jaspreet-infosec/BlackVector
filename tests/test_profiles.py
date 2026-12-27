import unittest,tempfile
from pathlib import Path
from appearance import validate,save,load,snapshot,apply_profile,DASHBOARD,DEFAULT
class TestProfiles(unittest.TestCase):
    def test_profile_roundtrip(self):
        p=validate({}); p['theme']='Nord'; p['dashboard']=list(reversed(DASHBOARD)); p['hidden']=['cpu']; p['footer']=False; p['profiles']['Desk']=snapshot(p)
        p['theme']='Arctic Light'; p['hidden']=[]; p['footer']=True
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'appearance.json'; save(path,p); restored=apply_profile(load(path),'Desk')
        self.assertEqual(restored['theme'],'Nord'); self.assertEqual(restored['hidden'],['cpu']); self.assertFalse(restored['footer']); self.assertEqual(restored['dashboard'],list(reversed(DASHBOARD)))
    def test_malformed_dashboard(self):
        self.assertEqual(validate({'dashboard':['cpu']*7})['dashboard'],list(DASHBOARD))
        self.assertEqual(validate({'hidden':['cpu','bogus','cpu']})['hidden'],['cpu'])
    def test_profile_invalid_theme(self):
        self.assertEqual(validate({'profiles':{'Desk':{'theme':'deleted'}}})['profiles']['Desk']['theme'],DEFAULT)
    def test_snapshot_independent(self):
        p=validate({}); q=snapshot(p); p['hidden'].append('ram'); self.assertEqual(q['hidden'],[])
    def test_malformed_custom_does_not_discard_settings(self):
        self.assertEqual(validate({'custom':None,'theme':'Nord'})['theme'],'Nord')
