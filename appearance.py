"""Validated color palettes and persistent workspace preferences."""
import json
import re
from pathlib import Path

PALETTES = {
    'Black Ops': ('#080b0e','#12171d','#1c242c','#edf1f5','#aab6c2','#343f49','#e6b96e'),
    'Tactical Olive': ('#0d1512','#151f19','#202d24','#e4ebdf','#a3b29e','#394d3e','#b6d58c'),
    'Radar Green': ('#071410','#0d2118','#163126','#e2f6e8','#9ac2a9','#315645','#76e7a6'),
    'War Room Blue': ('#0b1420','#142233','#1b3044','#e6eff8','#a3b8cc','#354e65','#81c8ec'),
    'Red Alert': ('#190e10','#27171a','#382126','#f8e8e6','#cba9aa','#663c42','#ff9b91'),
    'Stealth Black': ('#070909','#111616','#1b2221','#eef2ed','#a9b4b0','#35413f','#b3c7bd'),

    'Midnight Command': ('#0d1422','#141f30','#1c2b40','#e8eef8','#9aaec5','#33465e','#70b6ff'),
    'Arctic Light': ('#edf2f7','#ffffff','#e3eaf2','#172438','#52647a','#c9d5e1','#235da5'),
    'Military Olive': ('#161c17','#222b23','#303c30','#edf1df','#a9b49a','#455447','#a7c080'),
    'Obsidian': ('#101014','#191a20','#25262e','#f4f3f8','#a9a8b6','#393b49','#b3a1ff'),
    'AMOLED': ('#000000','#0d0d0f','#17171b','#f6f6fa','#adadb9','#35353b','#86dce5'),
    'Nord': ('#2e3440','#3b4252','#434c5e','#eceff4','#c3cbd8','#58677e','#88c0d0'),
    'Desert': ('#221d18','#312920','#403528','#f5ead9','#c6b7a1','#5c4c39','#efc681'),
    'High Contrast': ('#000000','#080808','#141414','#ffffff','#e2e2e2','#ffffff','#ffff00'),
    'Graphite': ('#1c2024','#252a30','#343b43','#f0f4f8','#bac3ce','#4a5663','#8ed3ae'),
    'Solarized Light': ('#fdf6e3','#fffdf4','#eee8d5','#30484e','#586e75','#c7c0ac','#17689a'),
    'Solarized Dark': ('#002b36','#073642','#12434f','#eee8d5','#a2b7b7','#36616b','#81c8dc'),
    'Dracula': ('#20212c','#282a36','#343746','#f8f8f2','#b9b9ca','#505369','#bd93f9'),
    'Marcos': ('#141d28','#203043','#293d50','#e9f2f9','#a3b8c8','#435e75','#7fe1ca'),
    'Classic Green': ('#0d1a17','#162a24','#20392f','#e4f5e8','#aacbb8','#375747','#7ce9a3'),
}
KEYS = ('bg','panel','raised','text','muted','border','accent')
DEFAULT = 'Black Ops'
LEGACY_DASHBOARD = ('cpu','ram','disk','vault','availability','actions','activity')
DASHBOARD = ('cpu','ram','disk','vault','telemetry','network','availability','activity','actions')
PROFILE_KEYS = ('theme','layout','density','font','font_family','console_font','sidebar','window','dashboard','hidden','footer')
DEFAULTS = {'dashboard':list(DASHBOARD), 'hidden':[], 'footer':True, 'profiles':{}, 'theme': DEFAULT, 'layout':'Left sidebar', 'density':'Comfortable', 'font':15, 'font_family':'System default', 'console_font':'monospace', 'sidebar':260, 'custom':{}, 'window':'Maximized'}
LAYOUTS = ['Left sidebar','Right sidebar','Top navigation','Compact rail']
def palette(values):
    if not isinstance(values, dict) or any(not isinstance(values.get(k),str) or not re.fullmatch(r'#[0-9a-fA-F]{6}',values[k]) for k in KEYS):
        raise ValueError('Each palette color must be #RRGGBB')
    return {k:values[k] for k in KEYS}
def font_family(value, fallback='System default'):
    # Quoted QSS family names must not contain control characters or CSS syntax.
    if isinstance(value,str) and 0<len(value)<=100 and all(c.isalnum() or c in ' -_().+' for c in value) and value.strip():
        return value.strip()
    return fallback

def validate(raw, *, profiles=True):
    result = dict(DEFAULTS, custom={}, profiles={}, dashboard=list(DASHBOARD), hidden=[])
    try:
        if not isinstance(raw,dict): return result
        custom=raw.get('custom',{})
        for name, colors in (custom.items() if isinstance(custom,dict) else []):
            if isinstance(name,str) and 0<len(name)<=60 and name not in PALETTES:
                try: result['custom'][name]=palette(colors)
                except ValueError: pass
        if raw.get('theme') in [*PALETTES,*result['custom']]: result['theme']=raw['theme']
        for key, choices in [('layout',LAYOUTS),('density',['Compact','Comfortable','Spacious']),('window',['Maximized','Windowed','Full screen'])]:
            if raw.get(key) in choices: result[key]=raw[key]
        for key, lo, hi in [('font',11,28),('sidebar',175,380)]:
            if type(raw.get(key)) is int: result[key]=max(lo,min(hi,raw[key]))
        for key in ('font_family','console_font'):
            result[key]=font_family(raw.get(key),DEFAULTS[key])
        order=raw.get('dashboard')
        if isinstance(order,list) and all(isinstance(x,str) for x in order) and len(order)==len(set(order)) and set(order).issubset(DASHBOARD) and set(LEGACY_DASHBOARD).issubset(order): result['dashboard']=order+[x for x in DASHBOARD if x not in order]
        hidden=raw.get('hidden')
        if isinstance(hidden,list): result['hidden']=[x for x in DASHBOARD if x in hidden]
        if type(raw.get('footer')) is bool: result['footer']=raw['footer']
        saved=raw.get('profiles')
        if profiles and isinstance(saved,dict):
            for name, settings in saved.items():
                if isinstance(name,str) and 0<len(name)<=60 and isinstance(settings,dict):
                    validated=validate(dict(settings,custom=result['custom']),profiles=False)
                    result['profiles'][name]={k:validated[k] for k in PROFILE_KEYS}
    except (OSError,ValueError,TypeError,AttributeError): pass
    return result

def load(path):
    try: return validate(json.loads(Path(path).read_text()))
    except (OSError,ValueError): return validate({})

def snapshot(prefs):
    from copy import deepcopy
    return {k:deepcopy(prefs[k]) for k in PROFILE_KEYS}

def apply_profile(prefs,name):
    from copy import deepcopy
    return validate(dict(deepcopy(prefs),**deepcopy(prefs['profiles'][name])))
def save(path, data):
    path=Path(path); path.parent.mkdir(parents=True,exist_ok=True)
    tmp=path.with_suffix('.tmp'); tmp.write_text(json.dumps(data,indent=2)); tmp.replace(path)
def colors(name, prefs):
    return dict(zip(KEYS, PALETTES[name])) if name in PALETTES else prefs['custom'][name]
