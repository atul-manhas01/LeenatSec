'''Prevention: allow-list guard, firewall backends (dry-run / Windows / Linux), session kill, quarantine.
SECURITY: every address is validated with the ipaddress module and commands run WITHOUT a shell,
so no input can smuggle in extra commands.'''
import ipaddress
import logging
import platform
import shutil
import socket
import struct
import subprocess
import threading
import time
from collections import defaultdict, deque

from . import config, db

log = logging.getLogger('ips.prevention')
RULE_PREFIX = 'IPS-BLOCK-'


def validate_ip(value):
    # return a normalised IP string or raise ValueError
    return str(ipaddress.ip_address(str(value).strip()))


def local_addresses():
    # addresses of this very machine: blocking them could lock you out
    found = {'127.0.0.1', '::1'}
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            found.add(info[4][0])
    except OSError:
        pass
    return found


def protection_reason(ip):
    # why this IP must NEVER be blocked, or None when it is a legal target
    address = ipaddress.ip_address(ip)
    if address.is_loopback or address.is_unspecified or address.is_multicast or address.is_link_local:
        return 'loopback or special-purpose address'
    for entry in config.ALLOWLIST:
        try:
            if '/' in entry:
                if address in ipaddress.ip_network(entry, strict=False):
                    return f'inside allow-listed range {entry}'
            elif address == ipaddress.ip_address(entry):
                return 'allow-listed in IPS_ALLOWLIST'
        except ValueError:
            continue                           # ignore a malformed allow-list entry
    if ip in local_addresses():
        return 'an address of this machine'
    return None


def _run(command, timeout=15):
    # run a command WITHOUT a shell; returns (exit code, combined output)
    log.info('exec: %s', ' '.join(command))
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
    except FileNotFoundError:
        return 127, f'{command[0]} not found'
    except subprocess.TimeoutExpired:
        return 124, 'timed out'
    return done.returncode, ((done.stdout or '') + (done.stderr or '')).strip()


def matching_connections(ip):
    # read-only: TCP connections whose remote end is `ip` (needs psutil; returns [] if unavailable)
    try:
        import psutil
        return [c for c in psutil.net_connections(kind='tcp') if c.raddr and c.raddr.ip == ip]
    except Exception as exc:
        log.warning('cannot list connections: %s', exc)
        return []


def _pretty(commands):
    return ' && '.join(' '.join(c) for c in commands)


class Backend:
    # interface every firewall backend implements
    name = 'base'

    def block_commands(self, ip):
        raise NotImplementedError

    def unblock_commands(self, ip):
        raise NotImplementedError

    def block(self, ip):
        raise NotImplementedError

    def unblock(self, ip):
        raise NotImplementedError

    def kill_sessions(self, ip):
        raise NotImplementedError


class WindowsBackend(Backend):
    name = 'windows'

    def _names(self, ip):
        return f'{RULE_PREFIX}{ip}-IN', f'{RULE_PREFIX}{ip}-OUT'

    def block_commands(self, ip):
        name_in, name_out = self._names(ip)
        base = ['netsh', 'advfirewall', 'firewall', 'add', 'rule']
        return [base + [f'name={name_in}', 'dir=in', 'action=block', f'remoteip={ip}'],
                base + [f'name={name_out}', 'dir=out', 'action=block', f'remoteip={ip}']]

    def unblock_commands(self, ip):
        base = ['netsh', 'advfirewall', 'firewall', 'delete', 'rule']
        return [base + [f'name={n}'] for n in self._names(ip)]

    def block(self, ip):
        for command in self.unblock_commands(ip):      # remove stale copies first so rules never pile up
            _run(command)
        for command in self.block_commands(ip):
            code, output = _run(command)
            if code != 0:
                return False, f'netsh failed (is the terminal running as Administrator?): {output}'
        return True, 'Windows Firewall rules added'

    def unblock(self, ip):
        ok = True
        output = ''
        for command in self.unblock_commands(ip):
            code, output = _run(command)
            ok = ok and code == 0
        return ok, ('Windows Firewall rules removed' if ok else f'nothing to remove or failed: {output}')

    def kill_sessions(self, ip):
        # reset every established TCP session to `ip` with the Windows SetTcpEntry call (needs Administrator)
        import ctypes
        from ctypes import wintypes

        class MIB_TCPROW(ctypes.Structure):
            _fields_ = [('dwState', wintypes.DWORD), ('dwLocalAddr', wintypes.DWORD),
                        ('dwLocalPort', wintypes.DWORD), ('dwRemoteAddr', wintypes.DWORD),
                        ('dwRemotePort', wintypes.DWORD)]

        killed, failed = 0, 0
        for conn in matching_connections(ip):
            if ':' in conn.raddr.ip or ':' in conn.laddr.ip:
                continue                               # this simple API handles IPv4 only
            row = MIB_TCPROW()
            row.dwState = 12                           # MIB_TCP_STATE_DELETE_TCB = reset the connection
            row.dwLocalAddr = struct.unpack('<L', socket.inet_aton(conn.laddr.ip))[0]
            row.dwLocalPort = socket.htons(conn.laddr.port)
            row.dwRemoteAddr = struct.unpack('<L', socket.inet_aton(conn.raddr.ip))[0]
            row.dwRemotePort = socket.htons(conn.raddr.port)
            if ctypes.windll.iphlpapi.SetTcpEntry(ctypes.byref(row)) == 0:
                killed += 1
            else:
                failed += 1
        return True, f'sessions reset: {killed}, failed: {failed}'


class LinuxBackend(Backend):
    name = 'linux'

    def _tool(self, ip):
        return 'ip6tables' if ':' in ip else 'iptables'

    def block_commands(self, ip):
        tool = self._tool(ip)
        return [[tool, '-I', 'INPUT', '1', '-s', ip, '-j', 'DROP'],
                [tool, '-I', 'OUTPUT', '1', '-d', ip, '-j', 'DROP']]

    def unblock_commands(self, ip):
        tool = self._tool(ip)
        return [[tool, '-D', 'INPUT', '-s', ip, '-j', 'DROP'],
                [tool, '-D', 'OUTPUT', '-d', ip, '-j', 'DROP']]

    def block(self, ip):
        tool = self._tool(ip)
        if shutil.which(tool) is None:
            return False, f'{tool} is not installed'
        code, _ = _run([tool, '-C', 'INPUT', '-s', ip, '-j', 'DROP'])     # -C asks: does the rule already exist?
        if code == 0:
            return True, 'rule already present'
        for command in self.block_commands(ip):
            code, output = _run(command)
            if code != 0:
                return False, f'{tool} failed (need root?): {output}'
        return True, f'{tool} rules inserted'

    def unblock(self, ip):
        ok = True
        for command in self.unblock_commands(ip):
            code, _ = _run(command)
            ok = ok and code == 0
        return ok, ('rules removed' if ok else 'no matching rules')

    def kill_sessions(self, ip):
        notes = []
        if shutil.which('ss'):
            code, _ = _run(['ss', '-K', '-tn', 'dst', ip])               # kernel must support socket destroy
            notes.append(f'ss -K exit {code}')
        if shutil.which('conntrack'):
            code, _ = _run(['conntrack', '-D', '-s', ip])                # drop tracked connections
            notes.append(f'conntrack exit {code}')
        return True, (', '.join(notes) if notes else 'neither ss nor conntrack available')


class DryRunBackend(Backend):
    # the SAFE default: prints what it would do and changes nothing
    name = 'dry_run'

    def __init__(self, real):
        self.real = real                          # the backend whose commands we only PRINT

    def block(self, ip):
        return True, 'DRY-RUN, nothing changed. Would run: ' + _pretty(self.real.block_commands(ip))

    def unblock(self, ip):
        return True, 'DRY-RUN, nothing changed. Would run: ' + _pretty(self.real.unblock_commands(ip))

    def kill_sessions(self, ip):
        return True, f'DRY-RUN: would reset {len(matching_connections(ip))} open session(s)'


def make_backend():
    system = platform.system().lower()
    kind = config.BACKEND
    if kind == 'auto':
        kind = 'windows' if system == 'windows' else 'linux'
    real = WindowsBackend() if kind == 'windows' else LinuxBackend()
    wrong_os = (kind == 'windows' and system != 'windows') or (kind == 'linux' and system != 'linux')
    if config.DRY_RUN or wrong_os:                # on a mismatching OS (macOS, Colab as windows...) stay in dry-run
        return DryRunBackend(real)
    return real


class PreventionEngine:
    def __init__(self, backend=None):
        self.backend = backend or make_backend()
        self._hits = defaultdict(deque)
        self._hits_lock = threading.Lock()
        self._block_lock = threading.Lock()
        log.info('prevention backend: %s (IPS_DRY_RUN=%s)', self.backend.name, config.DRY_RUN)

    # ---- switches ----
    @property
    def auto_enabled(self):
        return db.get_setting('auto_prevention', 'on') == 'on'

    def set_auto(self, enabled):
        db.set_setting('auto_prevention', 'on' if enabled else 'off')

    # ---- hit counter: several attack flows from one IP inside a window ----
    def _record_hit(self, ip):
        now = time.monotonic()
        with self._hits_lock:
            queue = self._hits[ip]
            queue.append(now)
            while queue and now - queue[0] > config.HITS_WINDOW_SECONDS:
                queue.popleft()
            if len(self._hits) > 5000:             # forget idle IPs so memory stays small
                idle = [k for k, q in self._hits.items() if not q or now - q[-1] > config.HITS_WINDOW_SECONDS]
                for key in idle:
                    del self._hits[key]
            return len(queue)

    # ---- block / unblock ----
    def block_ip(self, ip, reason, attack_type='manual', ttl=None, source='auto', flow=None):
        ip = validate_ip(ip)
        why = protection_reason(ip)
        if why:
            return {'ok': False, 'action': 'refused', 'detail': f'{ip} is protected ({why})'}
        with self._block_lock:                      # two threads must never block the same IP twice
            if db.is_blocked(ip):
                return {'ok': True, 'action': 'already_blocked', 'detail': f'{ip} is already blocked'}
            ok, detail = self.backend.block(ip)
            if not ok:
                return {'ok': False, 'action': 'failed', 'detail': detail}
            try:
                _, session_detail = self.backend.kill_sessions(ip)
            except Exception as exc:
                session_detail = f'session kill failed: {type(exc).__name__}: {exc}'
            mode = 'dry_run' if self.backend.name == 'dry_run' else 'enforced'
            ttl_seconds = ttl if ttl else config.BLOCK_TTL_SECONDS
            block_id = db.insert_block(ip, f'{source}: {reason}', attack_type, mode, ttl_seconds)
            db.insert_quarantine(ip, flow or {}, 'held' if mode == 'enforced' else 'held-dry-run')
        log.warning('BLOCKED %s (%s, mode=%s, ttl=%ss): %s | %s', ip, attack_type, mode, ttl_seconds,
                    detail, session_detail)
        return {'ok': True, 'action': 'blocked', 'mode': mode, 'block_id': block_id,
                'detail': f'{detail} | {session_detail}'}

    def unblock_ip(self, ip, source='manual'):
        ip = validate_ip(ip)
        ok, detail = self.backend.unblock(ip)
        rows = db.deactivate_blocks(ip)
        log.warning('UNBLOCKED %s (%s): %s', ip, source, detail)
        return {'ok': ok or rows > 0, 'action': 'unblocked', 'rows': rows, 'detail': detail}

    def sweep_expired(self):
        # lift every block whose time-to-live ran out; returns the list of IPs
        lifted = []
        for row in db.expired_blocks():
            self.unblock_ip(row['ip'], source='expiry')
            lifted.append(row['ip'])
        return lifted

    def kill_switch(self):
        # emergency stop: turn auto-prevention OFF and lift every active block right now
        self.set_auto(False)
        lifted = sorted({row['ip'] for row in db.active_blocks()})
        for ip in lifted:
            self.unblock_ip(ip, source='kill-switch')
        log.warning('KILL SWITCH used: auto-prevention OFF, %d block(s) lifted', len(lifted))
        return {'auto_prevention': 'off', 'lifted': lifted}

    # ---- the prevention branch ----
    def prevent(self, event, event_id=None):
        # decide and act. Runs in its own thread, in parallel with the alerts, and never raises.
        try:
            ip = validate_ip(event['src_ip'])
            hits = self._record_hit(ip)
            if not self.auto_enabled:
                return self._finish(event_id, 'observed', 'auto-prevention is OFF')
            if not event.get('block_eligible'):
                return self._finish(event_id, 'observed', 'below the block threshold (alert only)')
            if hits < config.MIN_HITS_TO_BLOCK:
                return self._finish(event_id, 'observed', f'{hits}/{config.MIN_HITS_TO_BLOCK} hits in the window')
            attack = event.get('attack_type', 'unknown')
            score = float(event.get('threat_score', 0.0))
            result = self.block_ip(ip, f'{attack} score {score:.2f}, {hits} hits', attack,
                                   source='auto', flow=event)
            if result['action'] == 'blocked':
                label = 'blocked' if result['mode'] == 'enforced' else 'would_block'
            else:
                label = result['action']
            return self._finish(event_id, label, result['detail'])
        except Exception as exc:
            log.exception('prevention failed')
            return self._finish(event_id, 'error', f'{type(exc).__name__}: {exc}')

    def _finish(self, event_id, action, detail):
        try:
            db.update_event_action(event_id, action)
        except Exception:
            log.exception('could not record the action')
        return {'action': action, 'detail': detail}


if __name__ == '__main__':
    # python -m ips.prevention   ->   block and unblock a harmless documentation address
    config.setup_logging()
    db.init_db()
    engine = PreventionEngine()
    print('backend:', engine.backend.name, '| IPS_DRY_RUN:', config.DRY_RUN)
    test_ip = '203.0.113.99'
    print(engine.block_ip(test_ip, 'self-test', 'selftest', ttl=300, source='manual'))
    print(engine.unblock_ip(test_ip))