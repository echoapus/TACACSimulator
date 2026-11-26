#!/usr/bin/env python3
"""Small TACACS+ AAA server and local administration portal (Python 3.11+)."""
import argparse
from contextlib import contextmanager
import hashlib
import hmac
import html
import ipaddress
import json
import logging
import os
import re
import secrets
import socketserver
import sqlite3
import struct
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

HEADER = struct.Struct('!BBBBII')


def password_hash(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=16384, r=8, p=1).hex()
    return salt + ':' + digest


def password_ok(password, stored):
    return hmac.compare_digest(password_hash(password, stored.split(':')[0]), stored)


def crypt(body, secret, version, sequence, session):
    seed = struct.pack('!I', session) + secret + bytes([version, sequence])
    pad, previous = b'', b''
    while len(pad) < len(body):
        previous = hashlib.md5(seed + previous).digest()  # Required by TACACS+ wire format.
        pad += previous
    return bytes(a ^ b for a, b in zip(body, pad))


def fields(body, offset, lengths):
    if offset + sum(lengths) != len(body):
        raise ValueError('Invalid packet lengths')
    result = []
    for length in lengths:
        result.append(body[offset:offset + length])
        offset += length
    return result


class Store:
    def __init__(self, path):
        self.path = path
        with self.connect() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY, password TEXT NOT NULL,
                    privilege INTEGER NOT NULL, enabled INTEGER NOT NULL,
                    commands TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS devices (
                    address TEXT PRIMARY KEY, secret TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS accounting (
                    id INTEGER PRIMARY KEY, time TEXT DEFAULT CURRENT_TIMESTAMP,
                    client TEXT NOT NULL, username TEXT NOT NULL, flags INTEGER NOT NULL,
                    arguments TEXT NOT NULL);
            ''')
        self.dummy = password_hash(secrets.token_hex(16))

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def save_device(self, address, secret):
        address = str(ipaddress.IPv4Address(address))
        if not 16 <= len(secret) <= 255 or not secret.isascii() or any(ord(c) < 33 or ord(c) > 126 for c in secret):
            raise ValueError('Shared secrets must contain 16–255 printable ASCII characters without spaces')
        with self.connect() as db:
            db.execute('INSERT INTO devices VALUES (?,?) ON CONFLICT(address) DO UPDATE SET secret=excluded.secret',
                       (address, secret))

    def device_secret(self, address):
        with self.connect() as db:
            row = db.execute('SELECT secret FROM devices WHERE address=?', (address,)).fetchone()
        return row['secret'].encode() if row else None

    def user(self, username):
        with self.connect() as db:
            return db.execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()

    def authenticate(self, username, password):
        user = self.user(username)
        valid = password_ok(password, user['password'] if user else self.dummy)
        return bool(user and user['enabled'] and valid)

    def save(self, username, password, privilege, enabled, commands):
        if not re.fullmatch(r'[A-Za-z0-9_.@-]{1,64}', username):
            raise ValueError('Username must use 1–64 ASCII letters, digits, or _.@-')
        if not 0 <= privilege <= 15:
            raise ValueError('Privilege must be between 0 and 15')
        old = self.user(username)
        if password and not 12 <= len(password) <= 255:
            raise ValueError('Passwords must contain 12–255 characters')
        if not old and not password:
            raise ValueError('A password is required for a new user')
        command_list = [line.strip() for line in commands.splitlines() if line.strip()]
        if any(len(line) > 1024 or not line.isascii() or any(ord(c) < 32 for c in line)
               for line in command_list):
            raise ValueError('Commands must be printable ASCII, at most 1024 characters each')
        with self.connect() as db:
            db.execute('INSERT OR REPLACE INTO users VALUES (?,?,?,?,?)',
                       (username, password_hash(password) if password else old['password'],
                        privilege, int(enabled), '\n'.join(command_list)))


class BoundedThreads(socketserver.ThreadingMixIn):
    daemon_threads = True
    # Bound slow connections and concurrent password hashing.
    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()


class TACServer(BoundedThreads, socketserver.TCPServer):
    allow_reuse_address = True

    def __init__(self, address, store):
        self.store = store
        self.slots = threading.BoundedSemaphore(32)
        super().__init__(address, TACHandler)


class TACHandler(socketserver.BaseRequestHandler):
    def read(self, length):
        data = b''
        while len(data) < length:
            part = self.request.recv(length - len(data))
            if not part:
                raise EOFError
            data += part
        return data

    def receive(self, expected):
        version, kind, sequence, flags, session, length = HEADER.unpack(self.read(12))
        if (version not in (0xc0, 0xc1) or kind not in (1, 2, 3)
                or sequence != expected or flags & ~4 or length > 65535):
            raise ValueError('Invalid header or unobfuscated packet')
        if expected != 1 and (version, kind, session) != (self.version, self.kind, self.session):
            raise ValueError('Session mismatch')
        self.version, self.kind, self.sequence, self.session = version, kind, sequence, session
        return crypt(self.read(length), self.secret, version, sequence, session)

    def reply(self, body):
        seq = self.sequence + 1
        self.request.sendall(HEADER.pack(self.version, self.kind, seq, 0, self.session, len(body))
                             + crypt(body, self.secret, self.version, seq, self.session))

    def auth_reply(self, status, message=b''):
        self.reply(struct.pack('!BBHH', status, int(status == 5), len(message), 0) + message)

    def prompt(self, status, message):
        self.auth_reply(status, message)
        body = self.receive(self.sequence + 2)
        if len(body) < 5:
            raise ValueError('Short continue')
        msglen, datalen, flags = struct.unpack('!HHB', body[:5])
        message, _ = fields(body, 5, [msglen, datalen])
        if flags & 1:
            raise EOFError
        if flags:
            raise ValueError('Invalid continue flags')
        return message.decode('utf-8')

    def authentication(self, body):
        if len(body) < 8:
            raise ValueError('Short authentication')
        action, privilege, method, service = body[:4]
        user, _, _, password = fields(body, 8, body[4:8])
        if (action != 1 or privilege > 15 or service != 1
                or (method, self.version) not in ((1, 0xc0), (2, 0xc1))):
            self.auth_reply(2)
            return
        username = user.decode('utf-8')
        if method == 1:
            if not username:
                username = self.prompt(4, b'Username: ')
            password = self.prompt(5, b'Password: ')
        else:
            password = password.decode('utf-8')
        self.auth_reply(1 if self.server.store.authenticate(username, password) else 2)

    def arguments(self, body, accounting=False):
        offset = int(accounting)
        if self.version != 0xc0 or len(body) < 8 + offset:
            raise ValueError('Short request or wrong version')
        head = body[offset:offset + 8]
        count = head[7]
        if len(body) < 8 + offset + count or head[1] > 15:
            raise ValueError('Invalid request')
        parts = fields(body, 8 + offset + count,
                       list(head[4:7]) + list(body[8 + offset:8 + offset + count]))
        return head, parts[0].decode('utf-8'), [a.decode('utf-8') for a in parts[3:]]

    def authorization(self, body):
        head, username, args = self.arguments(body)
        user = self.server.store.user(username)
        commands = [a[4:] for a in args if a.startswith('cmd=') or a.startswith('cmd*')]
        command = ' '.join(commands + [a[8:] for a in args
                                       if a.startswith('cmd-arg=') or a.startswith('cmd-arg*')]).strip()
        allowed_keys = ('service=', 'service*', 'cmd=', 'cmd*', 'cmd-arg=', 'cmd-arg*',
                        'priv-lvl=', 'priv-lvl*')
        allowed = (user and user['enabled'] and head[0] in (1, 2, 3, 4, 5, 6)
                   and len([a for a in args if a.startswith(('service=', 'service*'))]) == 1
                   and any(a in ('service=shell', 'service*shell') for a in args)
                   and len(args) <= 254 and len(commands) == 1
                   and all(a.startswith(allowed_keys) for a in args)
                   and (not command or command in user['commands'].splitlines()))
        # Return a complete replacement to prevent a client-supplied privilege escalation.
        output = [b'service=shell', f"priv-lvl={user['privilege']}".encode()] if allowed else []
        if allowed:
            output += [a.encode() for a in args if a.startswith(('cmd=', 'cmd*', 'cmd-arg=', 'cmd-arg*'))]
        self.reply(struct.pack('!BBHH', 2 if allowed else 0x10, len(output), 0, 0)
                   + bytes(map(len, output)) + b''.join(output))

    def accounting(self, body):
        _, username, args = self.arguments(body, True)
        if body[0] not in (2, 4, 8, 10):
            raise ValueError('Invalid accounting flags')
        with self.server.store.connect() as db:
            db.execute('INSERT INTO accounting(client,username,flags,arguments) VALUES(?,?,?,?)',
                       (self.client_address[0], username, body[0], json.dumps(args)))
        self.reply(struct.pack('!HHB', 0, 0, 1))

    def handle(self):
        self.request.settimeout(10)
        try:
            self.secret = self.server.store.device_secret(self.client_address[0])
            if self.secret is None:
                return
            body = self.receive(1)
            {1: self.authentication, 2: self.authorization, 3: self.accounting}[self.kind](body)
        except (ValueError, UnicodeError, struct.error):
            logging.warning('Rejected malformed TACACS+ request from %s', self.client_address[0])
            if hasattr(self, 'kind'):
                try:
                    self.reply({1: struct.pack('!BBHH', 7, 0, 0, 0),
                                2: struct.pack('!BBHH', 0x11, 0, 0, 0),
                                3: struct.pack('!HHB', 0, 0, 2)}[self.kind])
                except OSError:
                    pass
        except (OSError, EOFError):
            pass
        except sqlite3.Error:
            logging.exception('Database operation failed')


STYLE = '''
:root{color-scheme:light;--ink:#343e40;--muted:#626a6b;--line:#dcded9;--accent:#526c64;--wash:#eeefeb;--danger:#8a5960}
*{box-sizing:border-box}html{scroll-behavior:smooth;scroll-padding-top:2rem}
body{font:16px/1.55 system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;background:var(--wash);color:var(--ink);margin:0}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
button,input,textarea{font:inherit}button,a,input,textarea,summary{ -webkit-tap-highlight-color:transparent}
:focus-visible{outline:3px solid #657d91;outline-offset:4px}
.skip{position:fixed;top:-5rem;left:1rem;z-index:5;background:#fafbf8;padding:1rem}.skip:focus{top:1rem}
.sidebar{position:fixed;inset:0 auto 0 0;width:244px;background:#495b57;color:#f0f1ec;padding:2rem 1.3rem;display:flex;flex-direction:column}
.brand{display:flex;align-items:center;gap:.8rem;font-size:1.15rem;font-weight:750;letter-spacing:-.04em}
.brand-mark{display:grid;place-items:center;width:40px;height:40px;border:1px solid #97a99e;border-radius:12px;color:#e1e7de;font-size:1.4rem}
.sidebar small{color:#d2dbd2;font-size:.875rem}.nav-label{margin:3rem .8rem .8rem;text-transform:uppercase;letter-spacing:.13em;font-size:.75rem;color:#d2dbd2}
nav{display:grid;gap:.4rem}nav a{display:flex;justify-content:space-between;padding:.8rem;border-radius:8px;color:#edf0e9;font-size:.95rem}
nav a:hover{background:#5c7069;text-decoration:none}nav a:first-child{background:#5c7069;color:white}
.nav-count{color:#e1e7de;font-variant-numeric:tabular-nums}.sidebar-footer{margin-top:auto;padding:.9rem .8rem 0;border-top:1px solid #7c8e84}
main{margin-left:244px;padding:2.5rem clamp(1.25rem,4vw,4.5rem);max-width:1660px}
.topbar,.page-heading,.section-heading,.record-summary,.actions{display:flex;align-items:center;justify-content:space-between;gap:1rem}
.topbar{font-size:.875rem;color:var(--muted);padding-bottom:2rem}.admin{display:flex;align-items:center;gap:.65rem}
.avatar{display:grid;place-items:center;width:34px;height:34px;background:#dfe5df;color:#4c6259;border-radius:50%;font-size:.8rem;font-weight:700}
h1,h2,h3,p{margin-top:0}h1{font-size:clamp(1.9rem,3vw,2.5rem);line-height:1.2;letter-spacing:-.045em;margin-bottom:.65rem;font-weight:700}
h2{font-size:1.12rem;letter-spacing:-.025em;margin-bottom:.2rem}h3{font-size:1rem;margin-bottom:.3rem}
p{margin-bottom:1rem}.eyebrow{text-transform:uppercase;letter-spacing:.12em;color:var(--accent);font-size:.75rem;font-weight:750;margin-bottom:.65rem}
.muted,.hint{color:var(--muted)}.hint{display:block;font-size:.875rem;font-weight:400;line-height:1.5;margin:.4rem 0 0}
.button,button{display:inline-flex;align-items:center;justify-content:center;padding:.65rem 1.05rem;border:1px solid transparent;border-radius:8px;background:var(--accent);color:white;font-size:.9rem;font-weight:650;cursor:pointer;min-height:44px;text-decoration:none;white-space:nowrap}
.button:hover,button:hover{background:#435b53;text-decoration:none}.secondary{background:#fafbf8;color:var(--ink);border-color:var(--line)}.secondary:hover{background:#e8ecec}
.danger{background:#fafbf8;color:var(--danger);border-color:#dbc9ca}.danger:hover{background:#f1e7e7;color:#75474e}
.metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:1rem;margin:2rem 0}
.metric{background:#fafbf8;border:1px solid var(--line);border-radius:12px;padding:1.2rem 1.4rem}
.metric-label{color:var(--muted);font-size:.875rem}.metric strong{display:block;font-size:2rem;line-height:1.3;letter-spacing:-.04em;margin:.5rem 0 .2rem;font-weight:650}
.metric small{font-size:.8rem;color:var(--muted)}.metric.highlight{background:#e2e8df;border-color:#cdd8cb}.metric.highlight strong{color:var(--accent)}
.panel{background:#fafbf8;border:1px solid var(--line);border-radius:12px;margin-bottom:1.5rem;overflow:hidden;scroll-margin-top:1.5rem}
.section-heading{padding:1.4rem 1.5rem;border-bottom:1px solid var(--line);align-items:flex-start}.section-heading p{font-size:.875rem;margin:0;color:var(--muted)}
.badge{display:inline-flex;align-items:center;gap:.35rem;border-radius:6px;padding:.2rem .55rem;font-size:.8rem;line-height:1.5;font-weight:600;background:#e4e9ec;color:#536572;white-space:nowrap}
.badge.enabled{color:#4c6253;background:#e2e9df}.badge.disabled{color:#795e50;background:#eee5db}.badge.level{font-variant-numeric:tabular-nums}
.record{border-bottom:1px solid var(--line)}.record:last-child{border-bottom:0}
.record>summary{list-style:none;cursor:pointer;padding:1.1rem 1.5rem;min-height:76px}.record>summary::-webkit-details-marker{display:none}
.record>summary:hover{background:#f0f2ee}.record[open]>summary{background:#f0f2ee;border-bottom:1px solid var(--line)}
.identity{display:flex;align-items:center;gap:.85rem;min-width:0}.identity .avatar{border-radius:9px;width:40px;height:40px;flex-shrink:0}
.identity strong{display:block;font-size:.95rem;overflow-wrap:anywhere}.identity small{display:block;color:var(--muted);font-size:.8rem}
.record-meta{display:flex;align-items:center;gap:1rem;flex-shrink:0}.edit-hint{font-size:.875rem;color:var(--accent);font-weight:600}.record[open] .edit-hint{color:var(--muted)}
.form-body{padding:1.5rem}.form-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:1.2rem 1.5rem}.wide{grid-column:1/-1}.form-body>.form-grid+.form-grid{margin-top:1.2rem}
label{display:block;font-size:.875rem;font-weight:600;min-width:0}
input:not([type=checkbox]),textarea{display:block;width:100%;border:1px solid #b8c0ba;background:#fafbf8;color:var(--ink);border-radius:7px;padding:.7rem .8rem;margin-top:.45rem;min-height:44px}
input::placeholder,textarea::placeholder{color:#6a7373}textarea{resize:vertical;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:.875rem}
input:focus,textarea:focus{border-color:var(--accent)}.check{display:flex;align-items:center;gap:.65rem;margin-top:1.1rem;font-weight:500}.check input{accent-color:var(--accent);width:20px;height:20px}
.actions{justify-content:flex-start;margin-top:1.3rem}.note{font-size:.875rem;padding:.9rem 1rem;background:#e8ede6;border:1px solid #d0dacd;border-radius:8px;color:#4d6253;margin-top:1.3rem;margin-bottom:0}
.delete-area{margin:0 1.5rem 1.5rem;padding-top:1rem;border-top:1px solid var(--line);font-size:.875rem}.delete-area>summary{cursor:pointer;color:var(--danger);width:fit-content;min-height:32px}.delete-area p{margin:.7rem 0;color:var(--muted)}
.create>summary{padding:1.25rem 1.5rem;cursor:pointer;font-weight:650;color:var(--accent);min-height:64px}.create[open]>summary{border-bottom:1px solid var(--line)}
.empty{padding:2.5rem 1.5rem;text-align:center}.empty p{color:var(--muted);font-size:.9rem;margin-bottom:0}
.scroll{overflow-x:auto}table{width:100%;border-collapse:collapse;text-align:left;font-size:.875rem}caption{padding:.8rem 1.5rem;text-align:left;color:var(--muted);font-size:.8rem}
th{background:#f0f2ee;color:var(--muted);font-weight:600;font-size:.75rem;letter-spacing:.04em;text-transform:uppercase}td,th{padding:.9rem 1.5rem;border-bottom:1px solid var(--line);vertical-align:top}tbody tr:last-child td{border:0}tbody tr:hover{background:#f5f6f2}time{white-space:nowrap;font-variant-numeric:tabular-nums}code{font: .8rem/1.6 ui-monospace,SFMono-Regular,Consolas,monospace;overflow-wrap:anywhere}.event-args{min-width:230px;max-width:430px}
footer{display:flex;justify-content:space-between;gap:1rem;font-size:.8rem;color:var(--muted);padding:.5rem 0 1.5rem}
@media(min-width:1500px){main{margin-right:auto}}
@media(max-width:1100px){.sidebar{width:205px}main{margin-left:205px}.record-meta{gap:.5rem}.metrics{gap:.7rem}.metric{padding:1rem}.edit-hint{display:none}}
@media(max-width:760px){.sidebar{position:static;width:auto;padding:1rem 1.25rem;gap:1rem}.brand{font-size:1rem}.brand-mark{width:32px;height:32px}.sidebar .nav-label,.sidebar-footer,.sidebar small{display:none}nav{display:flex;gap:.4rem;overflow-x:auto}nav a{font-size:.875rem;padding:.6rem .8rem;gap:.8rem}main{margin:0;padding:1.5rem 1rem}.topbar{padding-bottom:1.5rem}.page-heading{align-items:flex-start;flex-wrap:wrap}.metrics{grid-template-columns:repeat(2,minmax(0,1fr));margin:1.5rem 0}.form-grid{grid-template-columns:1fr}.wide{grid-column:auto}.record>summary,.section-heading,.form-body{padding:1.1rem}.record-summary{align-items:flex-start}.record-meta{flex-wrap:wrap;justify-content:flex-end;max-width:125px}.record-meta .level{display:none}.identity{gap:.6rem}.delete-area{margin:0 1.1rem 1.1rem}td,th{padding:.8rem 1rem}footer{flex-direction:column;gap:.3rem}.topbar .breadcrumb{display:none}}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}}
'''


class Portal(BoundedThreads, ThreadingHTTPServer):
    def __init__(self, address, store):
        self.store = store
        self.csrf = secrets.token_urlsafe(32)
        self.slots = threading.BoundedSemaphore(16)
        super().__init__(address, WebHandler)


class WebHandler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(10)

    def log_message(self, fmt, *args):
        logging.info('%s %s', self.client_address[0], fmt % args)

    def send(self, status, body='', headers=()):
        data = body.encode()
        self.send_response(status)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path != '/':
            self.send(404, 'Not found')
            return
        esc = html.escape
        with self.server.store.connect() as db:
            devices = db.execute('SELECT address FROM devices ORDER BY address').fetchall()
            users = db.execute('SELECT username,privilege,enabled,commands FROM users ORDER BY username').fetchall()
            events = db.execute('SELECT * FROM accounting ORDER BY id DESC LIMIT 50').fetchall()
        token = f'<input type="hidden" name="csrf" value="{self.server.csrf}">'
        cards = ''
        for user in users:
            name = esc(user['username'], quote=True)
            command_count = len(user['commands'].splitlines())
            status = 'Enabled' if user['enabled'] else 'Disabled'
            cards += f'''<details class="record"><summary><span class="record-summary">
            <span class="identity"><span class="avatar" aria-hidden="true">{name[:1].upper()}</span><span><strong>{name}</strong><small>{command_count} allowed commands</small></span></span>
            <span class="record-meta"><span class="badge level">Privilege {user['privilege']}</span><span class="badge {status.lower()}">{status}</span><span class="edit-hint">Manage</span></span></span></summary>
            <form class="form-body" method="post" action="/save">{token}<input type="hidden" name="username" value="{name}">
            {self.editor(user)}<div class="actions"><button>Save changes</button></div></form>
            <details class="delete-area"><summary>Delete user</summary><p>Delete <strong>{name}</strong>? This removes their access for future requests. This cannot be undone.</p>
            <form method="post" action="/delete">{token}<input type="hidden" name="username" value="{name}"><button class="danger">Permanently delete {name}</button></form></details></details>'''
        device_cards = ''
        for device in devices:
            address = esc(device['address'], quote=True)
            device_cards += f'''<details class="record"><summary><span class="record-summary">
            <span class="identity"><span class="avatar" aria-hidden="true">IP</span><span><strong>{address}</strong><small>IPv4 network device</small></span></span>
            <span class="record-meta"><span class="badge enabled">Secret configured</span><span class="edit-hint">Manage</span></span></span></summary>
            <form class="form-body" method="post" action="/devices/save">{token}<input type="hidden" name="address" value="{address}">
            <label>New shared secret<input type="password" name="secret" required minlength="16" maxlength="255" autocomplete="new-password"><span class="hint">16–255 printable ASCII characters, without spaces. The existing secret stays hidden.</span></label>
            <p class="note">Update the device to use the same secret. New connections use this change immediately.</p><div class="actions"><button>Update secret</button></div></form>
            <details class="delete-area"><summary>Delete device</summary><p>Remove <strong>{address}</strong>? New connections from this device will be rejected.</p>
            <form method="post" action="/devices/delete">{token}<input type="hidden" name="address" value="{address}"><button class="danger">Permanently delete device</button></form></details></details>'''
        event_names = {2: 'Start', 4: 'Stop', 8: 'Update', 10: 'Start + update'}
        rows = ''.join(f"<tr><td><time>{esc(row['time'])}</time></td><td><code>{esc(row['client'])}</code></td><td>{esc(row['username'])}</td><td><span class='badge'>{event_names.get(row['flags'], str(row['flags']))}</span></td><td class='event-args'><code>{esc(row['arguments'])}</code></td></tr>" for row in events)
        enabled_count = sum(user['enabled'] for user in users)
        self.send(200, f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
        <title>Access overview · TACACS+</title><style>{STYLE}</style></head><body><a class="skip" href="#main">Skip to content</a>
        <aside class="sidebar"><div class="brand"><span class="brand-mark" aria-hidden="true">T+</span>TACACS+</div>
        <div class="nav-label">Workspace</div><nav aria-label="Main navigation"><a href="#overview">Overview</a><a href="#users">Users <span class="nav-count">{len(users)}</span></a><a href="#devices">Devices <span class="nav-count">{len(devices)}</span></a><a href="#accounting">Accounting</a></nav>
        <div class="sidebar-footer"><strong>Access administration</strong><br><small>Authentication · Authorization<br>Accounting</small></div></aside>
        <main id="main"><div class="topbar"><span class="breadcrumb">Workspace / Overview</span><div class="admin"><span class="avatar" aria-hidden="true">AD</span><span>LAN <span class="muted">/ Administration</span></span></div></div>
        <header class="page-heading" id="overview"><div><p class="eyebrow">Access management</p><h1>Your network. Your rules.</h1><p class="muted">Manage who gets in, what they can do, and the devices they use.</p></div><a class="button" href="#new-user">Add user</a></header>
        <div class="metrics" aria-label="Workspace statistics"><div class="metric"><span class="metric-label">Total users</span><strong>{len(users)}</strong><small>Managed identities</small></div>
        <div class="metric highlight"><span class="metric-label">Enabled users</span><strong>{enabled_count}</strong><small>{len(users) - enabled_count} disabled</small></div>
        <div class="metric"><span class="metric-label">Network devices</span><strong>{len(devices)}</strong><small>Configured shared secrets</small></div>
        <div class="metric"><span class="metric-label">Recent records</span><strong>{len(events)}</strong><small>Latest 50 accounting records</small></div></div>
        <section class="panel" id="users" aria-labelledby="users-title"><div class="section-heading"><div><h2 id="users-title">Users</h2><p>Control access and command permissions. Select a user to edit.</p></div><span class="badge">{len(users)} total</span></div>
        {cards or '<div class="empty"><h3>Your first user starts here</h3><p>Add a user below, then choose their privilege and allowed commands.</p></div>'}</section>
        <section class="panel" id="new-user" aria-labelledby="new-user-title"><div class="section-heading"><div><h2 id="new-user-title">Add user</h2><p>Create an identity for network device access.</p></div></div>
        <form class="form-body" method="post" action="/save">{token}<div class="form-grid"><label class="wide">Username<input name="username" required maxlength="64" pattern="[A-Za-z0-9_.@-]+" autocomplete="off" placeholder="e.g. alex.chen"><span class="hint">Up to 64 characters: letters, numbers, or _.@-</span></label></div>{self.editor()}<div class="actions"><button>Create user</button><span class="hint">Access settings can be updated anytime.</span></div></form></section>
        <section class="panel" id="devices" aria-labelledby="devices-title"><div class="section-heading"><div><h2 id="devices-title">Device shared secrets</h2><p>Trusted network devices and their connection credentials.</p></div><span class="badge">{len(devices)} configured</span></div>
        {device_cards or '<div class="empty"><h3>No trusted devices yet</h3><p>Add a device and configure its matching secret to accept connections.</p></div>'}
        <details class="create"><summary>Add a network device</summary><form class="form-body" method="post" action="/devices/save">{token}<div class="form-grid">
        <label>Device source IPv4 address<input name="address" required placeholder="192.0.2.10" autocomplete="off"><span class="hint">Use the address seen by this server.</span></label>
        <label>Shared secret<input type="password" name="secret" required minlength="16" maxlength="255" autocomplete="new-password"><span class="hint">16–255 printable ASCII characters, without spaces.</span></label></div>
        <p class="note">Configure the same secret on the device. Saving an existing IP replaces its secret immediately for new connections.</p><div class="actions"><button>Save device</button></div></form></details></section>
        <section class="panel" id="accounting" aria-labelledby="accounting-title"><div class="section-heading"><div><h2 id="accounting-title">Accounting activity</h2><p>Recent device-reported sessions and commands.</p></div><a class="button secondary" href="/#accounting">Refresh</a></div>
        {('<div class="scroll"><table><caption>Latest 50 records · All timestamps in UTC</caption><thead><tr><th scope="col">Timestamp</th><th scope="col">Device</th><th scope="col">User</th><th scope="col">Event</th><th scope="col">Arguments</th></tr></thead><tbody>' + rows + '</tbody></table></div>') if events else '<div class="empty"><h3>No activity to show</h3><p>Records appear here when a configured device sends accounting events.</p></div>'}</section>
        <footer><span>TACACS+ · Access administration</span><span>Changes apply to new requests immediately.</span></footer></main></body></html>''')

    def editor(self, user=None):
        return f'''<div class="form-grid">
        <label>{'New password' if user else 'Password'}<input type="password" name="password" autocomplete="new-password" maxlength="255" {'required minlength="12"' if not user else ''}><span class="hint">{'Leave blank to keep the current password.' if user else 'Use 12–255 characters.'}</span></label>
        <label>Privilege level<input type="number" name="privilege" min="0" max="15" required value="{user['privilege'] if user else 1}"><span class="hint">0–15. Higher levels may grant broader device access.</span></label>
        <label class="wide">Allowed commands<textarea name="commands" rows="3" placeholder="show version&#10;show interfaces">{html.escape(user['commands']) if user else ''}</textarea><span class="hint">One exact full command per line. An empty list denies all commands; enabled users can still obtain a shell.</span></label></div>
        <label class="check"><input type="checkbox" name="enabled" {'checked' if not user or user['enabled'] else ''}> User enabled</label>'''

    def do_POST(self):
        try:
            length = int(self.headers.get('Content-Length', '0'))
            if not 0 < length <= 16384 or self.headers.get_content_type() != 'application/x-www-form-urlencoded':
                raise ValueError('Invalid form')
            form = parse_qs(self.rfile.read(length).decode('utf-8'), keep_blank_values=True, max_num_fields=10)
            get = lambda key: form.get(key, [''])[0]
            if not hmac.compare_digest(get('csrf'), self.server.csrf):
                self.send(403, 'Invalid form token; reload the portal.')
                return
            if self.path == '/save':
                self.server.store.save(get('username'), get('password'), int(get('privilege')),
                                       get('enabled') == 'on', get('commands'))
            elif self.path == '/devices/save':
                self.server.store.save_device(get('address'), get('secret'))
            elif self.path == '/devices/delete':
                address = str(ipaddress.IPv4Address(get('address')))
                with self.server.store.connect() as db:
                    db.execute('DELETE FROM devices WHERE address=?', (address,))
            elif self.path == '/delete':
                with self.server.store.connect() as db:
                    db.execute('DELETE FROM users WHERE username=?', (get('username'),))
            else:
                self.send(404, 'Not found')
                return
        except (ValueError, UnicodeError) as error:
            self.send(400, html.escape(str(error)) + '<p><a href="/">Return to portal</a></p>')
            return
        except sqlite3.Error:
            logging.exception('Portal database operation failed')
            self.send(500, 'Database operation failed')
            return
        self.send(303, headers=[('Location', '/')])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--database', default='tacacs.sqlite3')
    parser.add_argument('--clients', help='Import a JSON IPv4-to-secret map into SQLite; existing device secrets are preserved')
    parser.add_argument('--tacacs-host', default='127.0.0.1')
    parser.add_argument('--tacacs-port', type=int, default=49)
    parser.add_argument('--web-host', default='127.0.0.1')
    parser.add_argument('--web-port', type=int, default=8080)
    args = parser.parse_args()
    os.umask(0o077)
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
    store = Store(args.database)
    if args.clients:
        try:
            with open(args.clients) as file:
                clients = json.load(file)
            if not isinstance(clients, dict):
                raise ValueError('Clients JSON must be an IPv4-to-secret object')
            # Validate the whole import before changing persistent device configuration.
            for address, secret in clients.items():
                ipaddress.IPv4Address(address)
                if not isinstance(secret, str) or not 16 <= len(secret) <= 255 or any(ord(c) < 33 or ord(c) > 126 for c in secret):
                    raise ValueError('Device secrets must contain 16–255 printable ASCII characters without spaces')
            with store.connect() as db:
                db.executemany('INSERT OR IGNORE INTO devices VALUES (?,?)', clients.items())
        except (OSError, ValueError) as error:
            parser.error(str(error))
    with TACServer((args.tacacs_host, args.tacacs_port), store) as tacacs, Portal((args.web_host, args.web_port), store) as portal:
        threading.Thread(target=tacacs.serve_forever, daemon=True).start()
        logging.info('TACACS+ on %s:%s; portal http://%s:%s', args.tacacs_host, args.tacacs_port, args.web_host, args.web_port)
        try:
            portal.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            tacacs.shutdown()


if __name__ == '__main__':
    main()
