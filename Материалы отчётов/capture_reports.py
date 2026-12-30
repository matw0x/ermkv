"""Capture the existing Tk interfaces and ordinary validation results.

No application source is changed. All sample keys are generated for this run.
Run with Python 3 on macOS with permission to open windows and capture the screen.
"""
import sys
import time
import json
import hashlib
import subprocess
import importlib.util
from pathlib import Path
from datetime import datetime
import tkinter as tk
import ctypes

BASE = Path(__file__).resolve().parents[1]
OUT = BASE / 'Материалы отчётов'
SHOTS = OUT / 'Скриншоты'
SHOTS.mkdir(exist_ok=True)
sys.path.insert(0, str(BASE / 'ПР5'))
import primes
import elgamal
import gui

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

m5 = load('report_main5', BASE / 'ПР5/main.py')
root = tk.Tk()
root.withdraw()
results = {'date': datetime.now().isoformat(), 'python': sys.version, 'screens': [], 'checks': []}

def pump(seconds=.4):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        root.update()
        time.sleep(.015)

def until(predicate, seconds=100):
    end = time.monotonic() + seconds
    while not predicate():
        if time.monotonic() > end:
            raise TimeoutError('GUI operation did not complete')
        pump(.1)
    pump(.3)

def capture(window, name):
    for w in root.winfo_children():
        if isinstance(w, tk.Toplevel) and w is not window:
            w.withdraw()
    if window is not root:
        root.withdraw()
    window.deiconify()
    width = min(1400, root.winfo_screenwidth()-60)
    height = min(880, root.winfo_screenheight()-110)
    if window is not root:
        window.geometry(f'{width}x{height}+25+55')
    window.lift()
    window.focus_force()
    pump(.6)
    x, y = window.winfo_rootx(), window.winfo_rooty()
    w, h = window.winfo_width(), window.winfo_height()
    path = SHOTS / (name + '.png')
    cg = ctypes.CDLL('/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics')
    cg.CGPreflightScreenCaptureAccess.restype = ctypes.c_bool
    if not cg.CGPreflightScreenCaptureAccess():
        results['screens'].append({'file': path.name, 'title': window.title(), 'status': 'macOS permission missing'})
        print('SCREEN_PERMISSION_MISSING', name, flush=True)
        return
    subprocess.run(['/usr/sbin/screencapture', '-x', '-R', f'{x},{max(0,y-28)},{w},{h+28}', str(path)], check=True)
    results['screens'].append({'file': path.name, 'title': window.title()})
    print('CAPTURE', name, flush=True)

now = datetime.now()
seed = m5.seed_from_time(now)
primes.set_seed(seed)
primes.seed_info = f'время {now:%H:%M:%S.%f} → зерно {seed} из множества 0…{m5.SEED_SET_SIZE-1}'
results['lcg'] = {'seed': seed, 'seed_info': primes.seed_info, 'A': primes.LCG_A, 'C': primes.LCG_C, 'M': primes.LCG_M}

m5.show_launcher(root)
capture(root, 'pr5_01_launcher')
for w in root.winfo_children():
    if not isinstance(w, tk.Toplevel):
        w.destroy()
root.withdraw()
alice = gui.PeerWindow(root, 'Алиса')
bob = gui.PeerWindow(root, 'Боб')
for peer in (alice, bob):
    peer.keys_log = []
    peer.my_keys = elgamal.generate_keys(256, peer.keys_log)
    peer.update_keys_status()
port = alice.start_listen(0)
bob.start_connect('127.0.0.1', port)
pump(.5)
alice.on_send_keys()
bob.on_send_keys()
until(lambda: alice.partner_keys is not None and bob.partner_keys is not None)
text = 'Документ № 5. Передать 100 единиц. Проверка ЭЦП.'
gui.set_text(alice.message_input, text)
alice.on_sign_encrypt()
alice.on_send_packet()
until(lambda: gui.get_text(bob.restored_text) == text)
capture(alice, 'pr5_02_send')
capture(bob, 'pr5_03_receive')
alice.show_keys()
capture(alice.keys_window, 'pr5_04_keys')
pw = gui.PrimesWindow(alice)
pw.on_generate()
capture(pw, 'pr5_05_primes_window')
pw.withdraw()

H, sig = elgamal.sign(text, alice.my_keys)
cases = [
    ('pr5_06_text_hash_mismatch', text + ' Исправление.', H, sig),
    ('pr5_07_text_hash_matches', text + ' Исправление.', elgamal.hash_message(text + ' Исправление.'), sig),
    ('pr5_08_invalid_signature', text, H, (sig[0], 0)),
]
for name, received, transmitted_hash, signature in cases:
    gui.set_text(bob.restored_text, received)
    bob.recv_hash.set(elgamal.hash_hex(transmitted_hash))
    bob.recv_r.set(str(signature[0]))
    bob.recv_s.set(str(signature[1]))
    bob.check_signature(received, ['Контрольный ввод для проверки корректности:'])
    ok = elgamal.verify(received, signature, bob.partner_keys)
    assert not ok
    results['checks'].append({'id': name, 'signature_ok': ok, 'hash_ok': elgamal.hash_message(received) == transmitted_hash})
    capture(bob, name)
aw = gui.AttackWindow(alice)
capture(aw, 'pr5_09_controls')
aw.withdraw()
results['pr5_sample'] = {'text': text, 'utf8_bytes': len(text.encode()), 'p': alice.my_keys.p, 'q': alice.my_keys.q,
                        'g': alice.my_keys.g, 'x_sign': alice.my_keys.x_sign, 'y_sign': alice.my_keys.y_sign,
                        'x_enc': alice.my_keys.x_enc, 'y_enc': alice.my_keys.y_enc,
                        'hash': elgamal.hash_hex(H), 'r': sig[0], 's': sig[1],
                        'block_size': elgamal.block_size(bob.my_keys.p), 'packet': alice.packet,
                        'key_log': alice.keys_log}
alice.conn.close()
bob.conn.close()
for w in list(root.winfo_children()):
    w.destroy()
pump(.1)

sys.path.insert(0, str(BASE / 'ПР6'))
import pr5
import ca
import gost_rng
import client_window as cw
import ca_window as caw
m6 = load('report_main6', BASE / 'ПР6/main.py')
gost_rng.configure_rng('lcg', lcg_seed_info=primes.seed_info)
m6.show_launcher(root, 'lcg')
capture(root, 'pr6_01_launcher')
for w in root.winfo_children():
    if not isinstance(w, tk.Toplevel):
        w.destroy()
root.withdraw()
ca1 = caw.CAWindow(root, 'УЦ-1', 256)
ca2 = caw.CAWindow(root, 'УЦ-2', 256)
p1 = ca1.start(0)
p2 = ca2.start(0)
until(lambda: ca1.panel.ca is not None and ca2.panel.ca is not None)
authorities = [('УЦ-1', '127.0.0.1', p1), ('УЦ-2', '127.0.0.1', p2)]
a = cw.PeerWindow(root, 'Алиса', authorities, 0)
b = cw.PeerWindow(root, 'Боб', authorities, 0)
p = a.start_listen(0)
b.start_connect('127.0.0.1', p)
pump(.4)
a.on_register()
until(lambda: a.my_cert is not None)
b.on_register()
until(lambda: b.my_cert is not None)
capture(a, 'pr6_02_registration')
a.on_send_cert()
b.on_send_cert()
until(lambda: b.partner_check is not None and a.partner_check is not None)
capture(b, 'pr6_03_same_ca')
gui.set_text(a.message_input, 'Документ № 6. Обмен внутри одного УЦ.')
a.on_sign_encrypt()
a.on_send_packet()
until(lambda: b.msg_check is not None)
capture(b, 'pr6_04_message')
ca1.panel.tabs.select(0)
ca1.panel.refresh_registry()
capture(ca1, 'pr6_05_registry')
ca1.panel.tabs.select(3)
capture(ca1, 'pr6_06_generation_lcg')
b.tabs.select(3)
capture(b, 'pr6_07_network')

# Only validation fixtures follow: a copy of a certificate with an altered field,
# and an otherwise valid certificate whose prescribed validity interval has ended.
for name, field, value in [
    ('pr6_08_changed_role', ca.F_ROLE, 'Контрольное изменение поля'),
    ('pr6_09_changed_key', ca.F_Y_SIGN, str(a.my_keys.y_sign + 1)),
]:
    fields = dict(a.my_cert.fields)
    fields[field] = value
    sample = ca.Certificate(fields, a.my_cert.signature)
    lines = []
    checked = ca.check_certificate(sample, b.my_cert, cw.now_text(), log=lines)
    assert not checked.ok
    b.partner_cert = sample
    gui.set_text(b.partner_cert_box, sample.to_text())
    b.on_checked('cert', sample, checked, lines)
    b.tabs.select(b.tab_partner)
    results['checks'].append({'id': name, 'ok': checked.ok, 'reason': checked.reason})
    capture(b, name)

expired = ca1.panel.ca.issue(ca.KIND_CLIENT, 'Алиса', cw.DEFAULT_ROLE, a.my_cert.subject_keys(),
                           '2020-01-01 00:00:00', '2020-01-02 00:00:00')
lines = []
checked = ca.check_certificate(expired, b.my_cert, cw.now_text(), log=lines)
assert not checked.ok
b.partner_cert = expired
gui.set_text(b.partner_cert_box, expired.to_text())
b.on_checked('cert', expired, checked, lines)
b.tabs.select(b.tab_partner)
capture(b, 'pr6_10_expired')
results['checks'].append({'id': 'pr6_10_expired', 'ok': checked.ok, 'reason': checked.reason})

b.ca_choice.current(1)
b.on_register()
until(lambda: b.my_cert.issuer == 'УЦ-2')
b.partner_cert = a.my_cert
gui.set_text(b.partner_cert_box, a.my_cert.to_text())
b.on_recheck()
until(lambda: b.partner_check is not None and not b.partner_check.ok)
b.tabs.select(b.tab_partner)
capture(b, 'pr6_11_no_trust')
ca1.panel.other_address.set(f'127.0.0.1:{p2}')
ca1.panel.on_cross()
until(lambda: bool(ca1.panel.ca.cross) and bool(ca2.panel.ca.cross))
b.on_recheck()
until(lambda: b.partner_check is not None and b.partner_check.ok)
b.tabs.select(b.tab_partner)
capture(b, 'pr6_12_cross_trust')

aw = cw.AttackWindow(a)
capture(aw, 'pr6_13_controls')
aw.withdraw()

hier = caw.HierarchyCAWindow(root, 256, base_port=0)
until(lambda: all(p.ca is not None for p in hier.panels))
hier.panels[0].on_certify_all_subs()
until(lambda: all(p.ca.parent_cert is not None for p in hier.panels[1:]))
capture(hier, 'pr6_14_hierarchy')

gost_rng.configure_rng('gost')
gost_ca = caw.CAWindow(root, 'УЦ-ГОСТ', 256)
until(lambda: gost_ca.panel.ca is not None)
gost_ca.panel.tabs.select(3)
capture(gost_ca, 'pr6_15_generation_gost')
results['gost_diagnostics'] = gost_rng.diagnostic_lines(256)
results['pr6_sample'] = {'cert': a.my_cert.to_text(), 'registration': a.registration_log,
                        'ca_creation': gui.get_text(ca1.panel.creation), 'packet': a.packet}
results['sources'] = {str(p.relative_to(BASE)): hashlib.sha256(p.read_bytes()).hexdigest()
                      for folder in ('ПР5','ПР6') for p in (BASE/folder).glob('*.py')}
(OUT/'session.json').write_text(json.dumps(results, ensure_ascii=False, indent=2))
print('COMPLETE', len(results['screens']), flush=True)
root.destroy()
