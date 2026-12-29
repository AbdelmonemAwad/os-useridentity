#!/usr/local/bin/python3
#-
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-useridentity (https://github.com/AbdelmonemAwad/os-useridentity). These lines bind
# every copy of this file and every work made from it or from any part of it, whole or in excerpt: a
# port, a translation into any human or programming language, a rewording, a restructuring or a
# rewrite, and anything an automated system - a machine-learning model, a code or text generator -
# produces with this file or any part of it as its input. Each such work keeps these lines and the
# BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
# rewording these lines, or presenting such a work without them, infringes the author's copyright.
#
"""User Identity's collector: the service that keeps the map (rc.d/useridentity runs it under
daemon(8), which starts it again when it ends unasked).

    collector.py run

Three sources say who is on which address:

- the domain controllers: syslog-ng hands it each line a domain controller sent as one datagram on
  /var/run/useridentity.sock, "$SOURCEIP $MSG" (syslogng.py). Each line is refused unless its sender
  is a domain controller named in Settings, then read and judged (events.py);
- RADIUS accounting, with Settings' RADIUS accounting on: the records os-freeradius writes of the
  RADIUS clients Settings names, read each second as they are written (sources/radius.py) - a Start
  maps, an Interim-Update renews, a Stop ends;
- the captive portal, with Settings' Captive portal sessions on: its sessions, read every two seconds
  from its own database (sources/portal.py) - a logon maps, the session's end ends.

What they say is applied in their order, a batch at a time, under the map's lock: the map changes
(engine.py) - the latest logon wins an address, whichever source it came from, and the page shows two
sources that clash over one - and the tables that changed are written (tables.py). What was read of
RADIUS's files and of the portal's sessions is taken as read only once the map is saved: when it
cannot be (a full /var), the same records and sessions are read again at the next second, and no Stop
or logout is lost. A user whose groups are not known, or were asked more than 15 minutes ago, is asked
of the directory in a thread of its own (ldap_groups.py), whichever source mapped it, so a directory
slow to answer never holds the sources back; until it answers, the user's addresses are in its user
table, if it has one, and in no group's. With a directory chosen, a RADIUS name of another realm and a
portal session another server let in are refused before they map: their groups would be those of a
user of the same name in the directory.

What it counts goes to /var/db/os-useridentity/sources.json for the page: each sender's last line and
last event - a domain controller, a RADIUS client, a portal's zone - how late its last event came,
what it sent, what mapped, renewed and ended, what was refused and why - counts, never the lines.
groups.json keeps what the directory said of each user, and whether it could be asked; radius.json
what was read of os-freeradius's files and the sessions open. The minute's work - the lifetime's end,
the MAC check, the mappings of a source switched off, every table made again from the map - is
expire.py's, from cron, whether this runs or not.

At its start the socket comes first, so syslog-ng finds it, and what comes on it is kept while there is
something to wait for: the end of the boot, early in which the collector is started (the boot's hook,
rc.syshook.d/early), or a config.xml that can be read. Then the tables are made again from the map and
what was kept is applied. At its end it applies what syslog-ng handed over already. A config.xml that
cannot be read later on changes nothing: the settings it has stay until it can be. It never fails: an
error is said in the system log, under useridentity, and it goes on.
"""

import copy
import errno
import os
import queue
import select
import signal
import socket
import sys
import syslog
import threading
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine                                                            # noqa: E402
import events                                                            # noqa: E402
import host                                                              # noqa: E402
import ldap_groups                                                       # noqa: E402
import outbox                                                            # noqa: E402
import settings                                                          # noqa: E402
import tables                                                            # noqa: E402
from sources import portal, radius                                       # noqa: E402

SOCKET = '/var/run/useridentity.sock'
BOOT = '/var/run/useridentity.boot'     # there while the boot goes on, when started early in it (rc.d/useridentity)
GROUPS = engine.STATE + '/groups.json'
SOURCES = engine.STATE + '/sources.json'
CACHE = 900             # seconds what the directory said of a user is kept
RETRY = 60              # seconds before a directory that failed is asked again
BATCH = 500             # datagrams read at most before they are applied
REFRESH = 60            # seconds between readings of the firewall's own addresses
RADIUS_EVERY = 1        # seconds between readings of os-freeradius's accounting
RCVBUF = (4 << 20, 2 << 20, 1 << 20, 256 << 10)
HOLD = 600              # seconds at most the start waits: for the boot's end, for a config.xml that can be read
HELD = 32 << 20         # bytes of the domain controllers' lines kept in memory meanwhile
LAST = 5                # seconds at most what came before the end is applied in: rc.d waits ten for the end

running = True


def log(message, level=syslog.LOG_NOTICE):
    syslog.syslog(level, message)


def due(at, now, every):
    """Whether what was last done at the time at is to be done again: every seconds have passed since - or
    the clock was set back, and that time may be hours ahead of it."""
    return not 0 <= now - at < every


def listen(path):
    """The socket syslog-ng writes to: made afresh, 0600 - syslog-ng runs as root."""
    try:
        os.unlink(path)
    except OSError:
        pass
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    old = os.umask(0o177)
    try:
        sock.bind(path)
    finally:
        os.umask(old)
    for size in RCVBUF:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, size)
            break
        except OSError:
            continue
    sock.setblocking(False)
    return sock


def leave(sock, path):
    """The socket closed and taken away."""
    sock.close()
    try:
        os.unlink(path)
    except OSError:
        pass


def drain(sock):
    """The datagrams waiting on the socket, BATCH at most."""
    found = []
    while len(found) < BATCH:
        try:
            found.append(sock.recv(65536))
        except BlockingIOError:
            break
        except OSError as error:
            if error.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                break
            raise
    return found


def hold(sock, seconds=HOLD, room=HELD):
    """[(when they came, [datagram])] read while the start waits - see the top - which is while BOOT is there
    or config.xml cannot be read, and never longer than seconds: early in the boot the interfaces have no
    address yet, pf no table and the directory no way to it. Read at once, since little of it can wait in the
    socket, and kept, room bytes of it. When they came is on the clock that only goes forward: the boot may set
    the other."""
    held, began = [], time.monotonic()
    while running and time.monotonic() - began < seconds and (os.path.exists(BOOT) or not settings.read()['read']):
        if not select.select([sock] if room > 0 else [], [], [], 0.5)[0]:
            continue
        found, came = drain(sock), time.monotonic()
        room -= sum(len(datagram) for datagram in found)
        if held and came - held[-1][0] < 1 and len(held[-1][1]) + len(found) <= BATCH:
            held[-1][1].extend(found)
        else:
            held.append((came, found))
    try:
        os.unlink(BOOT)
    except OSError:
        pass
    return held


def rows_key(conf):
    """What the directory's answers depend on: the group rows switched on, and Nested groups."""
    return '|'.join(sorted(row['name'].lower() for row in conf['groups'] if row['enabled'])) + '|nested=%d' % conf['nested']


class Sources:
    """What each sender sent, for the page: counts and times, never a line - by kind: the domain
    controllers (ad, kept as senders, as the first part kept them), the RADIUS clients (radius) and the
    captive portal's zones (portal)."""

    KEYS = {'ad': 'senders', 'radius': 'radius', 'portal': 'portal'}

    def __init__(self, path=None, now=None):
        self.path = path = path or SOURCES
        found = engine.read_json(path, {})
        self.since = now if now is not None else time.time()
        self.kinds = {}
        for kind, key in self.KEYS.items():
            self.kinds[kind] = {}
            for sender, before in (found.get(key) or {}).items():
                if isinstance(before, dict):
                    # the times are kept across a restart, so a silent sender stays seen as silent
                    self.kinds[kind][sender] = self.blank(before)
        self.senders = self.kinds['ad']
        self.open = {'radius': 0, 'portal': 0}
        self.error = {'portal': ''}
        self.dirty = True

    @staticmethod
    def blank(before=None):
        before = before or {}
        return {'last_line': before.get('last_line'), 'last_event': before.get('last_event'),
                'late': before.get('late'), 'hostname': before.get('hostname', ''), 'lines': 0, 'accepted': 0,
                'joined': 0, 'renewed': 0, 'changed': 0, 'ended': 0, 'other': {}, 'refused': {}}

    def get(self, sender, kind='ad'):
        return self.kinds[kind].setdefault(sender, self.blank())

    def line(self, sender, arrival, kind='ad'):
        entry = self.get(sender, kind)
        entry['lines'] += 1
        entry['last_line'] = arrival
        self.dirty = True
        return entry

    def touch(self, sender, arrival, kind, hostname=None):
        """A sender read with nothing new - a portal's zone at each reading: heard, nothing counted."""
        entry = self.get(sender, kind)
        entry['last_line'] = arrival
        if hostname is not None:
            entry['hostname'] = hostname
        self.dirty = True

    def refused(self, sender, reason, kind='ad'):
        refused = self.get(sender, kind)['refused']
        refused[reason] = refused.get(reason, 0) + 1

    def other(self, sender, number, kind='ad'):
        other = self.get(sender, kind)['other']
        other[str(number)] = other.get(str(number), 0) + 1

    def accepted(self, sender, event, arrival):
        entry = self.get(sender, event.get('kind', 'ad'))
        entry['accepted'] += 1
        entry['last_event'] = event['time']
        entry['late'] = round(arrival - event['time'], 1)
        if event.get('hostname'):
            entry['hostname'] = event['hostname']

    def changes(self, sender, changes, kind='ad'):
        entry = self.get(sender, kind)
        for change, _, _ in changes:
            if change in ('joined', 'renewed', 'changed'):
                entry[change] += 1
            elif change == 'left':
                entry['ended'] += 1

    def mark(self):
        """The counts as they stand, to go back to with restore() when what was counted was not applied."""
        return copy.deepcopy((self.kinds, self.open, self.error))

    def restore(self, mark):
        self.kinds, self.open, self.error = copy.deepcopy(mark)
        self.senders = self.kinds['ad']
        self.dirty = True

    def save(self):
        if self.dirty:
            out = {key: self.kinds[kind] for kind, key in self.KEYS.items()}
            out.update(since=self.since, open=self.open, errors=self.error)
            engine.write_json(self.path, out, mode=0o640)
            self.dirty = False


class Asker(threading.Thread):
    """The directory's questions, one user at a time, in a thread of their own."""

    def __init__(self, conf, ldap3=None):
        super().__init__(daemon=True)
        self.asked = queue.Queue()
        self.answers = queue.Queue()
        self.conf = conf
        self.ldap3 = ldap3
        self.directory = None
        self.failed_at = 0.0
        self.waiting = set()
        self.lock = threading.Lock()
        # a byte written after each answer wakes the collector's select at once: with only its socket to
        # wait on, an answer waited for the next line or the end of the second (the first lab, 2026-11-18:
        # logon to let through by a group's table, median 3.02 s, where a user's table needs no answer)
        self.wake_r, self.wake_w = os.pipe()
        os.set_blocking(self.wake_r, False)
        os.set_blocking(self.wake_w, False)

    def wake(self):
        try:
            os.write(self.wake_w, b'.')
        except OSError:
            pass                    # the pipe full is the collector awake already; closed is the end

    def woken(self):
        """What the answers wrote to the pipe, read away."""
        try:
            while os.read(self.wake_r, 512):
                pass
        except OSError:
            pass

    def ask(self, user):
        with self.lock:
            if user in self.waiting:
                return
            self.waiting.add(user)
        self.asked.put(user)

    def update(self, conf):
        """New settings: the next question is asked on a new connection."""
        self.asked.put(('settings', conf))

    def stop(self):
        self.asked.put(None)

    def run(self):
        while True:
            item = self.asked.get()
            if item is None:
                break
            if isinstance(item, tuple):
                self.conf = item[1]
                self.close()
                continue
            try:
                self.answers.put(self.answer(item))
                self.wake()
            finally:
                with self.lock:
                    self.waiting.discard(item)
        self.close()

    def close(self):
        if self.directory is not None:
            self.directory.close()
        self.directory = None

    def answer(self, user):
        """(user, answer, server state) - answer None when the directory could not be asked."""
        conf, now = self.conf, time.time()
        entry = conf.get('server')
        if entry is None:
            reason = 'no LDAP server is chosen in Settings' if not conf.get('ldap_server') else \
                'the server chosen is not an LDAP entry of System: Access: Servers'
            return user, None, {'ok': False, 'error': reason, 'at': now}
        if self.failed_at and not due(self.failed_at, now, RETRY):
            return user, None, None
        for attempt in (1, 2):
            try:
                if self.directory is None:
                    self.directory = ldap_groups.Directory(entry, ldap3=self.ldap3)
                    self.directory.connect()
                found = ldap_groups.lookup(self.directory, user, conf['groups'], conf['nested'])
                self.failed_at = 0.0
                return user, found, {'ok': True, 'error': '', 'at': now, 'chain': self.directory.chain}
            except Exception as error:                                   # noqa: BLE001
                self.close()
                said = ldap_groups.quiet('%s: %s' % (type(error).__name__, error), entry)
                if attempt == 2:
                    self.failed_at = now
                    return user, None, {'ok': False, 'error': said[:300], 'at': now}
        return user, None, None


class Collector:
    def __init__(self, socket_path=None, pf=None, ldap3=None, now=None, addresses=None):
        now = now if now is not None else time.time()
        self.socket_path = socket_path or SOCKET
        self.pf = pf or tables.Pf()
        self.mtime, self.conf, self.present = self.read_config()
        self.unread = 0
        self.addresses = addresses or host.addresses
        self.own, self.broadcast = self.addresses()
        self.own_at = now
        self.context = self.make_context()
        self.sources = Sources(now=now)
        self.groups = engine.read_json(GROUPS, {})
        self.groups_dirty = False
        if not isinstance(self.groups.get('users'), dict):
            self.groups['users'] = {}
        self.ldap_failing = False
        self.written = {}
        # the name this collector signs map.json with: another name there means another wrote it
        self.token = 'collector %d %s' % (os.getpid(), os.urandom(4).hex())
        self.radius = radius.Accounting()
        self.radius_at = 0.0
        if self.conf['read']:
            self.forget_radius()
        # the portal's sessions accepted at the last reading - None until the first: that one also ends
        # what the map holds of the portal and the portal no longer has - and those counted already
        self.portal_seen = None
        self.portal_counted = set()
        self.portal_at = self.portal_full = 0.0
        self.directory = Asker(self.conf, ldap3=ldap3)
        self.directory.start()
        self.sock = None
        if self.conf['read'] and self.groups.get('rows') != rows_key(self.conf):
            self.rows_changed()

    def asking(self):
        """Whether the directory is asked at all: one chosen and a group row on - a user row needs no group,
        and no directory chosen is no failure to alert about."""
        return bool(self.conf.get('server')) and any(row['enabled'] for row in self.conf['groups'])

    def forget_radius(self):
        """RADIUS's sessions forgotten when it is switched off, and those of a client no longer named:
        their records are read no more, and the minute's run takes out what they mapped."""
        named = set(self.conf['radius_clients'])
        if not self.conf['radius']:
            self.radius.forget()
        else:
            self.radius.forget(lambda session: settings.address_key(session['client']) in named)
        self.radius.save(force=True)

    def directory_names(self):
        """(the realms of the directory's users, the System: Access: Servers entry that is the directory)
        when one is chosen, else (None, None): what another directory's RADIUS name or portal session is
        told by."""
        if not self.conf.get('server'):
            return None, None
        return self.conf['realms'], self.conf['ldap_server']

    def rows_changed(self):
        """Settings' group rows or Nested changed: what the directory said of each user is kept - so no
        table goes empty meanwhile, and this and the minute's run, which reads groups.json, never write
        two answers in turn - but marked old and written down at once, and every user in the map asked
        again now, not at its next event."""
        for known in self.groups['users'].values():
            if isinstance(known, dict):
                known['at'] = 0
        self.groups['rows'] = rows_key(self.conf)
        engine.write_json(GROUPS, self.groups, mode=0o640)
        if self.asking():
            for user in sorted({entry['user'] for entry in engine.load()['map'].values()}):
                self.directory.ask(user)

    @staticmethod
    def config_mtime():
        try:
            return os.stat(settings.CONFIG).st_mtime
        except OSError:
            return 0.0

    def read_config(self):
        """(config.xml's time, the settings, the plugin's tables there) as config.xml has them. Its time is the
        one before it was read, so what is saved meanwhile is read at the next look, and None when it was not
        read whole: empty or half written, or saved meanwhile. The tables are read first, as only the settings
        say whether they were read."""
        mtime = self.config_mtime()
        present, conf = tables.present(settings.aliases()), settings.read()
        whole = conf['read'] and self.config_mtime() == mtime
        return mtime if whole else None, conf, present

    def make_context(self):
        return events.Context(dcs=self.conf['dcs'], stale=self.conf['stale'], own=self.own, broadcast=self.broadcast,
                              never_map=self.conf['never_map'], ignore=self.conf['ignore'])

    def open(self, sock=None):
        """The socket syslog-ng writes to: the one given, open already, or one made now."""
        self.sock = sock if sock is not None else listen(self.socket_path)
        return self.sock

    def close(self):
        if self.sock is not None:
            leave(self.sock, self.socket_path)
            self.sock = None
        try:
            self.radius.save(force=True)
        except OSError as error:
            log('radius.json could not be written: %s' % error, syslog.LOG_ERR)
        # the pipe is left open: the directory's thread may still be in a question, and a closed descriptor's
        # number given to another file would take its byte; the process ends here
        self.directory.stop()

    def refresh(self, now):
        """Settings read again when config.xml changed, the firewall's addresses every minute. A source
        switched off is read no more: RADIUS's sessions are forgotten - those of a client no longer named
        too - the portal's read afresh when on again; the minute's run takes the mappings they gave last
        out of the map. A config.xml that cannot be read whole is looked at again at the next pass, and what
        was read before it holds until then: on the defaults no domain controller would be one named and
        every RADIUS session be forgotten."""
        if self.config_mtime() != self.mtime:
            mtime, conf, present = self.read_config()
            if mtime is None:
                self.unread += 1
                if self.unread == 10:
                    log('config.xml changed and cannot be read: the settings read before stay in force', syslog.LOG_WARNING)
            else:
                self.mtime, self.conf, self.present, self.unread = mtime, conf, present, 0
                self.forget_radius()
                if not self.conf['portal']:
                    self.portal_seen = None
                    self.portal_counted = set()
                self.directory.update(self.conf)
                if self.groups.get('rows') != rows_key(self.conf):
                    self.rows_changed()
                self.written = {}
        if due(self.own_at, now, REFRESH):
            own, broadcast = self.addresses()
            if own:
                self.own, self.broadcast = own, broadcast
            self.own_at = now
        self.context = self.make_context()

    def drain(self):
        """The datagrams waiting, BATCH at most."""
        return drain(self.sock)

    def receive(self, datagrams, now):
        """The accepted events of a batch of the domain controllers' lines applied; [change] of the map."""
        ops = []
        for datagram in datagrams:
            sender, message = events.split(datagram)
            self.sources.line(sender, now)
            if sender not in self.context.dcs:
                self.sources.refused(sender, 'not a domain controller')
                continue
            kind, found = events.parse(message)
            if kind == 'other':
                self.sources.other(sender, found)
                continue
            if kind == 'refused':
                self.sources.refused(sender, found)
                continue
            reason = events.judge(found, now, self.context)
            if reason:
                self.sources.refused(sender, reason)
                continue
            self.sources.accepted(sender, found, now)
            ops.append(('see', 'ad', sender, found))
        return self.apply(ops, now)

    def poll(self, now):
        """RADIUS's accounting each second and the portal's sessions every two, while Settings has them
        on, and what they say applied; [change] of the map. What was read is taken as read only once the
        map is saved: when apply() fails, RADIUS goes back to where this reading began, and the portal's
        sessions are weighed against the same ones as before at the next."""
        ops, listed, mark = [], None, None
        radius_due = self.conf['radius'] and due(self.radius_at, now, RADIUS_EVERY)
        portal_due = self.conf['portal'] and due(self.portal_at, now, portal.EVERY)
        if not radius_due and not portal_due:
            return []
        # what the page counts goes back too: the same records and sessions are counted again when read again
        counted = (self.sources.mark(), set(self.portal_counted))
        if radius_due:
            self.radius_at = now
            mark = self.radius.mark()
            ops = self.radius_ops(now)
        if portal_due:
            self.portal_at = now
            listed = self.portal_listed(now)
        try:
            changes = self.apply(ops, now, listed) if ops or listed is not None else []
        except Exception:
            if mark is not None:
                self.radius.restore(mark)
            self.sources.restore(counted[0])
            self.portal_counted = counted[1]
            raise
        if listed is not None:
            self.portal_full = now
        if mark is not None:
            self.radius.save(now)
        return changes

    def radius_ops(self, now):
        """[operation] of the accounting records written since the last reading, counted for the page."""
        lifetime = self.conf['lifetime']
        realms, _ = self.directory_names()
        ops = []
        for item in self.radius.poll(now, lifetime, set(self.conf['radius_clients']), realms):
            verb, client = item[0], item[1]
            if verb == 'line':
                self.sources.line(client, now, 'radius')
            elif verb == 'heard':
                if item[2]['hostname']:
                    self.sources.get(client, 'radius')['hostname'] = item[2]['hostname']
            elif verb == 'refused':
                self.sources.refused(client, item[2], 'radius')
            elif verb == 'other':
                self.sources.other(client, item[2], 'radius')
            elif verb == 'end':
                # with its own time: a mapping renewed after it is not ended by it
                ops.append(('leave', 'radius', client, item[2], item[3], item[4]))
            elif verb in ('event', 'renew'):
                # read late, a record is still the session's own word: stale only once older than the lifetime
                reason = events.judge(item[2], now, self.context, stale=lifetime)
                if reason:
                    self.sources.refused(client, reason, 'radius')
                    continue
                self.sources.accepted(client, item[2], now)
                ops.append(('see', 'radius', client, item[2]) if verb == 'event' else
                           ('renew', 'radius', client, item[2], item[3]))
        self.sources.open['radius'] = len(self.radius.sessions)
        return ops

    def portal_listed(self, now):
        """The portal's sessions that may map, each with the addresses that may, counted once a session
        for the page; None when there is nothing to reconcile - the database could not be read, or it
        says what it said and no session is due to be renewed."""
        found, why = portal.read(self.conf['zones'])
        self.sources.error['portal'] = why
        if found is None:
            return None
        for zone, name in self.conf['zones'].items():
            self.sources.touch(zone, now, 'portal', name)
        _, directory = self.directory_names()
        listed = {}
        for key in sorted(found):
            session = found[key]
            zone, first = session['zone'], key not in self.portal_counted
            if first:
                self.sources.line(zone, now, 'portal')
            reason = portal.refused(session, self.conf['vouchers'], directory)
            if reason:
                if first:
                    self.sources.refused(zone, reason, 'portal')
                continue
            kept = []
            for where in session['addresses']:
                if events.no_client(where):
                    reason = 'not a client address'
                else:
                    # the session is the portal's word for as long as it holds it: never stale
                    reason = events.judge(portal.event(session, where, now), now, self.context, stale=float('inf'))
                if reason:
                    if first:
                        self.sources.refused(zone, reason, 'portal')
                    continue
                kept.append(where)
            if kept:
                if first:
                    self.sources.accepted(zone, portal.event(session, kept[0], min(session['created'] or now, now)), now)
                listed[key] = dict(session, addresses=kept)
        self.portal_counted = set(found)
        self.sources.open['portal'] = len(listed)
        if self.portal_seen is not None and listed == self.portal_seen and not due(self.portal_full, now, portal.RENEW / 2):
            return None
        return listed

    def apply(self, ops, now, listed=None):
        """[change] of the map after the operations, in their order, as one batch under the map's lock:
        ('see', kind, sender, event) - a logon, the latest wins - ('renew', kind, sender, event, since) -
        a RADIUS session's Interim-Update - ('leave', kind, sender, user, address[, when]) and ('note',
        kind, sender, user, address); with listed, the portal's sessions read now, what
        portal.reconcile() makes of them first, taken as the portal's last word once the map is saved.
        The tables that changed are written, and the users seen asked of the directory."""
        if not self.conf['enabled'] or (not ops and listed is None):
            return []
        changes, kinds = [], {}
        lifetime = self.conf['lifetime']
        with engine.locked():
            state = self.load()
            if listed is not None:
                ops = portal.reconcile(state, listed, self.portal_seen, now) + ops
            for op in ops:
                verb, kind, sender = op[:3]
                if verb == 'see':
                    made = engine.see(state, op[3], now, lifetime, sender)
                elif verb == 'renew':
                    made = engine.renew(state, op[3], now, lifetime, sender, op[4])
                elif verb == 'leave':
                    made = engine.leave(state, op[3], op[4], when=op[5] if len(op) > 5 else None)
                else:
                    made = engine.note(state, op[4], op[3], kind, now, lifetime)
                self.sources.changes(sender, made, kind)
                changes.extend(made)
                for change, where, _ in made:
                    if change == 'shared' and where in state['map']:
                        entry = state['map'][where]
                        kinds[where] = sorted({entry.get('kind', 'ad')} | set((entry.get('via') or {}).values()))
            if ops:
                engine.save(state, writer=self.token)
                self.write_tables(state)
        if listed is not None:
            self.portal_seen = listed
        self.after(changes, now, kinds)
        if self.asking():
            for user in sorted({op[3]['user'] for op in ops if op[0] in ('see', 'renew')}):
                known = self.groups['users'].get(user)
                if known is None or due(known.get('at', 0), now, CACHE):
                    self.directory.ask(user)
        return changes

    def answers(self, now):
        """What the directory said since the last batch: kept, and the tables of those users written."""
        got = False
        while True:
            try:
                user, found, server = self.directory.answers.get_nowait()
            except queue.Empty:
                break
            if server is not None:
                self.groups['server'] = dict(server, name=self.conf.get('ldap_server', ''))
                self.groups_dirty = True
                if not server['ok'] and not self.ldap_failing:
                    self.ldap_failing = True
                    outbox.alert('ldap-failing', 'User Identity: the directory cannot be asked',
                                 'The groups of the users mapped are not known: %s' % server['error'],
                                 {'server': self.conf.get('ldap_server', ''), 'error': server['error']}, now=now)
                elif server['ok']:
                    self.ldap_failing = False
            if found is not None:
                self.groups['users'][user] = {'in': found['in'], 'found': found['found'], 'at': now}
                got = True
            elif server is not None and not server['ok']:
                # asked again once RETRY has passed: what was known stays until then
                known = self.groups['users'].get(user)
                if known is not None:
                    known['at'] = now - CACHE + RETRY
        if got or self.groups_dirty:
            engine.write_json(GROUPS, self.groups, mode=0o640)
            self.groups_dirty = False
        if got:
            with engine.locked():
                self.write_tables(self.load())

    def load(self):
        """The map, read under the lock. When the collector did not write it last - the minute's run,
        Forget all, or a collector before this one - the tables may have changed behind it: what it
        wrote to each is forgotten, and each is made whole again at its next write. What the directory
        said of each user is read again from groups.json then too: Forget all empties it there, and the
        minute's run makes the group tables from it - held in memory alone, it kept a user in a group's
        table that the minute's run took out again each minute, the Users tab showing the user in no
        group (the first lab, 2026-11-18). A user it no longer knows is asked again at its next event."""
        state = engine.load()
        if state.get('writer') != self.token:
            self.written = {}
            self.groups = engine.read_json(GROUPS, {})
            if not isinstance(self.groups.get('users'), dict):
                self.groups['users'] = {}
        return state

    def write_tables(self, state):
        """The tables the map asks for, those that changed since the last write; under the lock."""
        want = engine.tables(state, self.groups['users'], self.conf, self.present)
        changed = {name for name, addresses in want.items() if self.written.get(name) != addresses}
        if changed:
            tables.sync(self.pf, want, only=changed)
            self.written.update({name: want[name] for name in changed})
        if self.pf.errors:
            log('tables: ' + '; '.join(self.pf.errors[:3]), syslog.LOG_ERR)
            self.pf.errors.clear()

    def after(self, changes, now, kinds=None):
        """The log's line, the history, and an alert for each address newly shared - its sources named
        when two clash over it (kinds: {address: [kind]})."""
        line = engine.summary(changes, self.conf['log_names'])
        if line:
            log(line)
        engine.record(changes, self.conf['history_days'], now)
        for change, where, users in changes:
            if change != 'shared':
                continue
            facts = {'address': where}
            sources = (kinds or {}).get(where, [])
            text = 'Two users were mapped to %s within the mapping lifetime: the latest holds it.' % where
            if len(sources) > 1:
                facts['sources'] = sources
                text = 'Two sources (%s) mapped %s to two users within the mapping lifetime: the latest holds it.' % (
                    ', '.join(sources), where)
            if self.conf['log_names']:
                facts['users'] = users
                text = '%s were mapped to %s%s within the mapping lifetime: the latest holds it.' % (
                    ', '.join(users), where, ' by %s' % ', '.join(sources) if len(sources) > 1 else '')
            outbox.alert('address-shared', 'User Identity: %s is shared' % where, text, facts, now=now)

    def prune_groups(self, now):
        """What the directory said of users no longer in the map, forgotten once it is older than CACHE:
        only the live map is kept. How many were forgotten."""
        mapped = {entry['user'] for entry in engine.load()['map'].values()}
        users = self.groups['users']
        gone = [user for user, known in users.items() if user not in mapped and due(known.get('at', 0), now, CACHE)]
        for user in gone:
            del users[user]
        if gone:
            engine.write_json(GROUPS, self.groups, mode=0o640)
        return len(gone)

    def start(self, now):
        """At the start: the map's tables written whole."""
        with engine.locked():
            self.write_tables(self.load())
        self.sources.save()

    def take(self, held):
        """What came while the start waited (hold), applied in the order it came, each batch judged at the time it
        came, by the clock as it is now."""
        for came, datagrams in held:
            try:
                self.receive(datagrams, time.time() - (time.monotonic() - came))
            except Exception:                                            # noqa: BLE001
                log('error: ' + traceback.format_exc().strip().splitlines()[-1], syslog.LOG_ERR)

    def finish(self):
        """At the end, what syslog-ng handed over already is applied: no one sends it again."""
        until = time.monotonic() + LAST
        while time.monotonic() < until:
            datagrams = self.drain()
            if not datagrams:
                break
            self.receive(datagrams, time.time())

    def loop(self):
        last_save = last_prune = 0.0
        while running:
            try:
                ready, _, _ = select.select([self.sock, self.directory.wake_r], [], [], 1.0)
            except InterruptedError:
                continue
            now = time.time()
            try:
                if self.directory.wake_r in ready:
                    self.directory.woken()
                self.refresh(now)
                datagrams = self.drain() if self.sock in ready else []
                if datagrams:
                    self.receive(datagrams, now)
                self.poll(now)
                self.answers(now)
                if due(last_save, now, 10):
                    self.sources.save()
                    last_save = now
                if due(last_prune, now, REFRESH):
                    self.prune_groups(now)
                    last_prune = now
            except Exception:                                            # noqa: BLE001
                log('error: ' + traceback.format_exc().strip().splitlines()[-1], syslog.LOG_ERR)
                time.sleep(1)
        try:
            self.finish()
        except Exception:                                                # noqa: BLE001
            log('error: ' + traceback.format_exc().strip().splitlines()[-1], syslog.LOG_ERR)
        self.sources.save()


def stop(signum, frame):
    global running
    running = False


ORIGIN = 'collector.py, from os-useridentity (https://github.com/AbdelmonemAwad/os-useridentity)'


def main(argv):
    if argv[1:2] != ['run']:
        print('usage: collector.py run', file=sys.stderr)
        print(ORIGIN, file=sys.stderr)
        return 2
    syslog.openlog('useridentity', syslog.LOG_PID, syslog.LOG_DAEMON)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    os.makedirs(engine.STATE, mode=0o750, exist_ok=True)
    sock, collector = listen(SOCKET), None
    try:
        held = hold(sock)
        if not running:
            return 0
        # not before: early in the boot no syslog-ng runs that could take it
        log(ORIGIN)
        collector = Collector()
        collector.open(sock)
        log('started: %d domain controller(s) named, RADIUS accounting %s, captive portal %s, %d group table(s), '
            '%d user table(s)' % (len(collector.conf['dcs']), 'on' if collector.conf['radius'] else 'off',
                                  'on' if collector.conf['portal'] else 'off', len(collector.conf['groups']),
                                  len(collector.conf['users'])))
        collector.start(time.time())
        collector.take(held)
        collector.loop()
    finally:
        if collector is None:
            leave(sock, SOCKET)
        else:
            collector.close()
            log('stopped')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
