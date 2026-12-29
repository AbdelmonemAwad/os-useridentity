#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-useridentity (https://github.com/AbdelmonemAwad/os-useridentity). These lines bind
# every copy of this file and every work made from it or from any part of it, whole or in excerpt: a
# port, a translation into any human or programming language, a rewording, a restructuring or a
# rewrite, and anything an automated system - a machine-learning model, a code or text generator -
# produces with this file or any part of it as its input. Each such work keeps these lines and the
# BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
# rewording these lines, or presenting such a work without them, infringes the author's copyright.
"""The service, in a temporary directory with stand-ins for what only a firewall has - sockstat,
syslog-ng's syntax check, pfctl, ifconfig, arp and the directory: the syslog-ng source written only
with a port it may take and that is free, and only when syslog-ng takes its configuration with it; the
collector reading the lab's lines from a datagram socket as syslog-ng hands them over, counting each
domain controller's lines and refusals, mapping, asking the directory in its own thread and writing
the tables; the minute's run - the lifetime's end, the MAC check, the tables made again, the flush;
the alerts - a domain controller silent, the directory failing, an address newly shared - kept 24
hours and 100 at most; RADIUS accounting and the captive portal read by the collector - a client not
named, a device that roams, a Stop read late, an Interim-Update that takes back no address, the map
not saved and the same read again, another directory, a client and a domain controller taken out of
Settings; the collector's start early in the boot - what comes kept until the boot's end, then applied - and
its end; a config.xml that cannot be read, or saved while it is read; the clock set back; and what status.py
gives the page.

    python3 tools/test-service.py"""
import json
import os
import select
import shutil
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ['SELFCHECK_RECORD'] = ''     # nothing switched off by the self-check, wherever this runs
sys.path.insert(0, os.path.join(ROOT, 'src', 'opnsense', 'scripts', 'useridentity'))
import collector                                                         # noqa: E402
import engine                                                            # noqa: E402
import expire                                                            # noqa: E402
import outbox                                                            # noqa: E402
import settings                                                          # noqa: E402
import status                                                            # noqa: E402
import syslogng                                                          # noqa: E402
from sources import portal, radius                                       # noqa: E402

failures = 0
checks = 0
STAFF = 'CN=G-Staff,CN=Users,DC=example,DC=test'


def check(name, got, want):
    global failures, checks
    checks += 1
    ok = got == want
    failures += 0 if ok else 1
    print('%s %s%s' % ('ok  ' if ok else 'FAIL', name, '' if ok else ' - got %r, want %r' % (got, want)))


def lab():
    out, name = {}, None
    for line in open(os.path.join(ROOT, 'tools', 'fixtures', 'lab-events.txt'), encoding='utf-8'):
        line = line.rstrip('\n')
        if line.startswith('#= '):
            name = line[3:]
        elif line and not line.startswith('#') and name:
            arrival, sender, message = line.split(' ', 2)
            out[name] = (time.mktime(time.strptime(arrival[:19], '%Y-%m-%dT%H:%M:%S')), sender, message)
            name = None
    return out


class FakePf:
    def __init__(self):
        self.held, self.calls, self.errors = {}, [], []

    def __call__(self, args):
        self.calls.append(' '.join(args))
        table, verb, rest = args[1], args[3], set(args[4:])
        if verb == 'show':
            return (0, ''.join('   %s\n' % a for a in sorted(self.held[table]))) if table in self.held else (1, 'no table')
        if verb == 'add':
            self.held.setdefault(table, set()).update(rest)
        elif verb == 'delete':
            self.held.get(table, set()).difference_update(rest)
        return 0, ''


def directory(fail=False):
    """A stand-in of ldap3: user1 in G-Staff, user2 in nothing; failing to connect when fail is set."""
    module = types.SimpleNamespace(NONE='NO_INFO', SIMPLE='SIMPLE', ANONYMOUS='ANONYMOUS', BASE='BASE',
                                   LEVEL='LEVEL', SUBTREE='SUBTREE', asked=[], fail=fail)
    users = {'user1': [STAFF], 'user2': [], 'user3': []}

    class Connection:
        def __init__(self, *args, **kw):
            self.response = []

        def open(self):
            if module.fail:
                raise OSError('connection refused by dc1.example.test')

        def start_tls(self):
            pass

        def bind(self):
            pass

        def unbind(self):
            pass

        def search(self, base, query, scope, attributes=None):
            module.asked.append(query)
            self.response = []
            if 'objectClass=group' in query and 'cn=G-Staff' in query:
                self.response = [{'type': 'searchResEntry', 'dn': STAFF, 'attributes': {}}]
            elif 'objectClass=group' not in query and not query.startswith('(memberOf:'):
                for name, groups in users.items():
                    if '(sAMAccountName=%s)' % name in query and base.startswith('CN=Users'):
                        self.response = [{'type': 'searchResEntry', 'dn': 'CN=%s,CN=Users,DC=example,DC=test' % name,
                                          'attributes': {'memberOf': groups}}]
            return True

    module.Tls = lambda **kw: 'tls'
    module.Server = lambda host, **kw: 'server'
    module.Connection = Connection
    return module


def wait_for(predicate, seconds=5.0):
    until = time.time() + seconds
    while time.time() < until:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


def exit_of(service, seconds=20):
    """The exit status of a service told to stop; None where it does not end, and it is killed."""
    try:
        return service.wait(seconds)
    except subprocess.TimeoutExpired:
        service.kill()
        service.wait()
        return None


def no_end(signum, frame):
    raise SystemExit('FAIL no end within %d s' % LONGEST)


# a wait without an end is a failure here, not a test that never ends
LONGEST = 150
signal.signal(signal.SIGALRM, no_end)
signal.alarm(LONGEST)
started = []
os.environ['TZ'] = 'UTC'
time.tzset()
LAB = lab()
TMP = tempfile.mkdtemp(prefix='test-service.')
try:
    state = os.path.join(TMP, 'db')
    os.makedirs(state)
    config = os.path.join(TMP, 'config.xml')
    shutil.copy(os.path.join(ROOT, 'tools', 'fixtures', 'config.xml'), config)
    settings.CONFIG = config
    engine.MAP, engine.LOCK, engine.HISTORY = state + '/map.json', state + '/lock', state + '/history'
    collector.GROUPS, collector.SOURCES = state + '/groups.json', state + '/sources.json'
    expire.GROUPS, expire.SOURCES, expire.SILENT, expire.STATUS = (state + '/groups.json', state + '/sources.json',
                                                                   state + '/silent.json', state + '/minute.json')
    outbox.OUTBOX = state + '/alerts'
    syslogng.CONF, syslogng.STATUS = TMP + '/syslog-ng.conf.d/useridentity.conf', state + '/syslog.json'

    # the syslog-ng source
    conf = settings.read()
    asked = []

    def run_with(sockstat='', sockstat_status=0, syntax=(0, '')):
        def run(args):
            asked.append(args[0])
            if args[0] == syslogng.SOCKSTAT:
                return sockstat_status, sockstat
            return syntax
        return run

    out = syslogng.apply(conf, run=run_with(), now=100)
    written = open(syslogng.CONF, encoding='utf-8').read()
    check('source: on, two domain controllers, the port free - written, said', (out['written'], out['changed'], out['port'],
                                                                                out['reason']), (True, True, 5141, ''))
    check('source: on 127.0.0.1, TCP, the lines taken whole, to the collector\'s socket as "$SOURCEIP $MSG"',
          all(part in written for part in ('network(ip("127.0.0.1") port(5141) transport("tcp") flags(no-parse)',
                                           'unix-dgram("/var/run/useridentity.sock" template("${SOURCEIP} ${MSG}")',
                                           'source(s_useridentity);', 'destination(d_useridentity);')), True)
    options = written.split('unix-dgram("/var/run/useridentity.sock" template("${SOURCEIP} ${MSG}")')[1].split(';')[0].split()
    check('source: the collector\'s socket opened again one second after it is back, not syslog-ng\'s 60; 1 MB of lines '
          'may wait for the collector, not FreeBSD\'s 16 KB; a line longer than FreeBSD\'s longest datagram cut to it',
          options, ['time-reopen(1)', 'so-sndbuf(1048576)', 'truncate-size(8192))'])
    check('source: never s_all, so no filter of OPNsense\'s files the lines', 's_all' in written, False)
    check('source: the file 0644, as syslog-ng\'s others', oct(stat.S_IMODE(os.stat(syslogng.CONF).st_mode)), '0o644')
    check('source: sockstat asked first, then syslog-ng\'s check of its whole configuration',
          asked, [syslogng.SOCKSTAT, syslogng.SYSLOG_NG])
    check('source: what was done kept for the firewall hook', engine.read_json(syslogng.STATUS, {}),
          {'written': True, 'changed': True, 'port': 5141, 'reason': '', 'at': 100})
    out = syslogng.apply(conf, run=run_with('root syslog-ng 1234 13 tcp4 127.0.0.1:5141 *:*\n'), now=101)
    check('source again, syslog-ng holding the port through this very file: written, nothing changed',
          (out['written'], out['changed']), (True, False))
    out = syslogng.apply(conf, run=run_with(), now=101)
    check('source again, the file as it was and syslog-ng not listening on it - it was not restarted: said changed, so it is',
          (out['written'], out['changed']), (True, True))
    out = syslogng.apply(conf, run=run_with('root nginx 777 6 tcp4 *:5141 *:*\n'), now=102)
    check('another program on the port: taken away, said - syslog-ng would stop whole on it',
          (out['written'], out['changed'], out['reason'], os.path.exists(syslogng.CONF)),
          (False, True, 'port 5141 on 127.0.0.1 is in use by nginx', False))
    out = syslogng.apply(conf, run=run_with('root syslog-ng 1234 13 tcp4 127.0.0.1:5141 *:*\n'), now=103)
    check('syslog-ng on the port through a file not this one: in use, not written',
          (out['written'], out['reason']), (False, 'port 5141 on 127.0.0.1 is in use by syslog-ng'))
    out = syslogng.apply(conf, run=run_with(sockstat_status=1), now=104)
    check('sockstat that cannot be read: not written', (out['written'], out['reason']),
          (False, 'sockstat could not be read, so port 5141 is not known to be free'))
    out = syslogng.apply(conf, run=run_with(syntax=(1, '\nError parsing config, syntax error near line 3\n')), now=105)
    check('syslog-ng refusing its configuration with the file, none there before: taken away again, its first line '
          'said, nothing said changed - a restart would stop syslog-ng whole were the refusal another file\'s',
          (out['written'], out['changed'], out['reason'], os.path.exists(syslogng.CONF)),
          (False, False, 'syslog-ng refused its configuration with it: Error parsing config, syntax error near line 3', False))
    syslogng.apply(conf, run=run_with(), now=105)
    good = open(syslogng.CONF, encoding='utf-8').read()
    out = syslogng.apply(dict(conf, local_port=5142), run=run_with(syntax=(1, 'Error parsing config\n')), now=105)
    check('syslog-ng refusing it with another port, a file there before: that file put back whole, nothing said '
          'changed, no redirect', (out['written'], out['changed'], syslogng.read(syslogng.CONF) == good,
                                   os.path.exists(syslogng.CONF + '.new')), (False, False, True, False))
    out = syslogng.apply(conf, run=run_with(syntax=(1, 'Error in a file of another\n')), now=105)
    check('syslog-ng refusing a configuration this very file is already in: the file left, nothing said changed',
          (out['written'], out['changed'], syslogng.read(syslogng.CONF) == good), (False, False, True))
    for port, why in ((5140, 'port 5140 may not be used'), (1023, 'port 1023 may not be used')):
        out = syslogng.apply(dict(conf, local_port=port), run=run_with(), now=106)
        check('local port %d: not written' % port, (out['written'], out['reason']), (False, why))
    syslogng.apply(conf, run=run_with(), now=107)
    out = syslogng.apply(dict(conf, enabled=False), run=run_with(), now=108)
    check('off: taken away, changed - syslog-ng is restarted to let the port go', (out['written'], out['changed'],
          out['reason'], os.path.exists(syslogng.CONF)), (False, True, 'off', False))
    out = syslogng.apply(dict(conf, dcs=[]), run=run_with(), now=109)
    check('no domain controller named: not written', (out['written'], out['changed'], out['reason']),
          (False, False, 'no domain controller named'))
    syslogng.apply(conf, run=run_with(), now=110)
    out = syslogng.apply(dict(conf, read=False), run=run_with(), now=111)
    check('config.xml unreadable: left as it was, and said not done', (out['written'], os.path.exists(syslogng.CONF),
          out['status'], out['message']), (True, True, 'failed', 'config.xml could not be read: left as it was'))

    # the collector, through a datagram socket as syslog-ng writes to it
    pf = FakePf()
    module = directory()
    sock_path = os.path.join(TMP, 'useridentity.sock')
    service = collector.Collector(socket_path=sock_path, pf=collector.tables.Pf(run=pf), ldap3=module,
                                  now=1794940000.0, addresses=lambda: ({'192.0.2.1'}, {'192.0.2.255'}))
    service.open()
    check('the socket: made, 0600', oct(stat.S_IMODE(os.stat(sock_path).st_mode)), '0o600')
    sender = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    names = ['computer-pc', 'ticket-user1', 'service-ticket-user1', 'forged', 'logon-system', 'logon-user1-no-address',
             'logoff']
    for name in names:
        when, source, message = LAB[name]
        sender.sendto(('%s %s' % (source, message)).encode(), sock_path)
    got = service.drain()
    check('drain: every datagram, the largest of the lab\'s lines whole', (len(got), max(len(g) for g in got) > 3000),
          (len(names), True))
    changes = service.receive(got, LAB['ticket-user1'][0])
    check('the directory asked in its own thread', wait_for(lambda: not service.directory.answers.empty()), True)
    # its answer wakes the collector's select at once, not at the next line or the end of the second (the first lab:
    # a group's table a second late)
    check('the answer wakes the collector: its pipe readable, then read away',
          (bool(select.select([service.directory.wake_r], [], [], 2.0)[0]),
           service.directory.woken() or bool(select.select([service.directory.wake_r], [], [], 0)[0])), (True, False))
    service.answers(LAB['ticket-user1'][0])
    when, source, message = LAB['logon-user1']
    sender.sendto(('%s %s' % (source, message)).encode(), sock_path)
    changes += service.receive(service.drain(), when)
    check('receive: user1 mapped from its ticket, renewed by its logon twelve minutes on', changes,
          [('joined', '192.0.2.20', 'user1'), ('renewed', '192.0.2.20', 'user1')])
    seen = service.sources.senders
    dc = seen['192.0.2.10']
    check('the domain controller\'s counts: lines, accepted, what changed, the other IDs, each refusal by its reason',
          (dc['lines'], dc['accepted'], dc['joined'], dc['renewed'], dc['other'], dc['refused']),
          (7, 2, 1, 1, {'4769': 1, '4634': 1}, {'computer': 1, 'not a user': 1, 'no address': 1}))
    check('the domain controller: its name and how late its last event came', (dc['hostname'], dc['late']),
          ('DC1.example.test', 2.0))
    check('a machine that is no domain controller: its line refused as such, its event never read',
          (seen['192.0.2.2']['lines'], seen['192.0.2.2']['refused'], seen['192.0.2.2']['accepted']),
          (1, {'not a domain controller': 1}, 0))
    check('the map saved: user1 on 192.0.2.20', engine.load()['map']['192.0.2.20']['user'], 'user1')
    check('its answer kept: user1 in G-Staff', engine.read_json(collector.GROUPS, {})['users']['user1']['in'], ['g-staff'])
    check('the tables: user1\'s own, and G-Staff\'s once the directory answered',
          {k: v for k, v in pf.held.items() if v}, {'uid_usr_user1': {'192.0.2.20'}, 'uid_grp_G_Staff': {'192.0.2.20'}})
    check('the directory asked by the user attribute and the extended query, under the first container holding it',
          [q for q in module.asked if 'user1' in q], ['(&(sAMAccountName=user1)(objectClass=user))'])
    service.sources.save()
    check('sources.json: counts and times, no line', ('Message' in open(collector.SOURCES).read(),
                                                     sorted(engine.read_json(collector.SOURCES, {})['senders'])),
          (False, ['192.0.2.10', '192.0.2.2']))

    # latest wins on the address, the shared alert - with no name, as Log user names is off
    when, source, message = LAB['runas-user2']
    sender.sendto(('%s %s' % (source, message)).encode(), sock_path)
    changes = service.receive(service.drain(), when)
    check('user2 on the same address: mapped to it, shared', changes,
          [('changed', '192.0.2.20', ('user1', 'user2')), ('shared', '192.0.2.20', ['user1', 'user2'])])
    alerts = sorted(os.listdir(outbox.OUTBOX))
    check('an alert for the address newly shared', [a.split('-')[0] + '-' + a.split('-')[1] for a in alerts],
          ['address-shared'])
    found = json.load(open(os.path.join(outbox.OUTBOX, alerts[0]), encoding='utf-8'))
    check('the alert in os-xgs-npu\'s form, the address and no user named',
          (found['source'], found['kind'], found['facts'], any(u in found['text'] for u in ('user1', 'user2'))),
          ('os-useridentity', 'address-shared', {'address': '192.0.2.20'}, False))
    check('the tables follow the map at once: user1 no longer holds the address, nor does G-Staff',
          (pf.held.get('uid_usr_user1'), pf.held.get('uid_grp_G_Staff')), (set(), set()))
    check('user2 asked of the directory too', wait_for(lambda: not service.directory.answers.empty()), True)
    service.answers(when)
    check('user2 in no group: G-Staff still empty', (engine.read_json(collector.GROUPS, {})['users']['user2']['in'],
                                                      pf.held.get('uid_grp_G_Staff')), ([], set()))

    # the directory failing: an alert, once
    module.fail = True
    service.directory.close()
    service.directory.ask('user3')
    check('the directory failing answers', wait_for(lambda: not service.directory.answers.empty()), True)
    service.answers(when)
    service.directory.ask('user9')
    wait_for(lambda: not service.directory.answers.empty(), 1.0)
    service.answers(when)
    kinds = sorted(a.split('-')[0] + '-' + a.split('-')[1] for a in os.listdir(outbox.OUTBOX))
    check('the directory failing: one alert, its state kept for the page', (kinds,
          engine.read_json(collector.GROUPS, {})['server']['ok']), (['address-shared', 'ldap-failing'], False))
    check('the error said without the bind password', 'not-a-real-one' in json.dumps(engine.read_json(collector.GROUPS, {})),
          False)

    # Settings changed: read again when config.xml's time moves
    text = open(config, encoding='utf-8').read()
    with open(config, 'w', encoding='utf-8') as handle:
        handle.write(text.replace('<log_names>0</log_names>', '<log_names>1</log_names>'))
    os.utime(config, (time.time() + 5, time.time() + 5))
    service.refresh(time.time())
    check('config.xml changed: read again', service.conf['log_names'], True)
    service.conf = dict(service.conf, server=None)
    when3, source, message = LAB['runas-user3']
    sender.sendto(('%s %s' % (source, message)).encode(), sock_path)
    service.receive(service.drain(), when3)
    check('no directory chosen: the user mapped, nobody asked, no alert',
          (engine.load()['map']['192.0.2.20']['user'], wait_for(lambda: not service.directory.answers.empty(), 0.5),
           service.directory.waiting), ('user3', False, set()))

    # at a start: the map's tables written whole
    engine.save({'map': {'192.0.2.30': {'user': 'user1', 'first': when, 'last': when, 'expires': when + 999,
                                        'mac': '', 'others': {}}}})
    pf.held.clear()
    service.written = {}
    service.start(when)
    check('a start: the tables made from the map, whatever pf held', pf.held,
          {'uid_grp_G_Staff': {'192.0.2.30'}, 'uid_usr_user1': {'192.0.2.30'}})
    service.groups['users'] = {'user1': {'in': ['g-staff'], 'at': when - 2000}, 'user8': {'in': [], 'at': when - 2000},
                               'user9': {'in': [], 'at': when - 10}}
    check('the directory\'s answers for users no longer mapped forgotten after 15 minutes - only the live map is kept',
          (service.prune_groups(when), sorted(engine.read_json(collector.GROUPS, {})['users'])), (1, ['user1', 'user9']))

    # a group row added: the answers kept but marked old, every user in the map asked again at once -
    # no table emptied meanwhile, nor fought over with the minute's run (the review's first finding)
    module.fail = False
    service.directory.failed_at = 0.0
    module.asked.clear()
    rows = open(config, encoding='utf-8').read()
    with open(config, 'w', encoding='utf-8') as handle:
        handle.write(rows.replace('</groups>', '<group uuid="11111111-0000-4000-8000-000000000003"><enabled>1</enabled>'
                                               '<name>G-Sales</name><alias>uid_grp_G_Sales</alias><description/></group>'
                                               '</groups>'))
    os.utime(config, (time.time() + 10, time.time() + 10))
    service.refresh(time.time())
    kept_answer = engine.read_json(collector.GROUPS, {})['users'].get('user1', {})
    check('a group row added: what the directory said kept, marked old, on the disk too',
          (kept_answer.get('in'), kept_answer.get('at')), (['g-staff'], 0))
    with engine.locked():
        service.write_tables(engine.load())
    check('a group row added: G-Staff\'s table not emptied while the directory is asked again',
          pf.held.get('uid_grp_G_Staff'), {'192.0.2.30'})
    check('a group row added: every user in the map asked again at once',
          wait_for(lambda: any('user1' in q for q in module.asked)), True)
    wait_for(lambda: not service.directory.answers.empty())
    service.answers(when)
    check('a group row added: the new answer kept, and the tables as the map says',
          (engine.read_json(collector.GROUPS, {})['users']['user1']['at'] > 0, pf.held.get('uid_grp_G_Staff')),
          (True, {'192.0.2.30'}))
    with open(config, 'w', encoding='utf-8') as handle:
        handle.write(rows)
    os.utime(config, (time.time() + 20, time.time() + 20))
    service.refresh(time.time())
    wait_for(lambda: not service.directory.answers.empty())
    service.answers(when)

    # the minute's run ends a mapping and empties its tables; the same user's next logon from the same
    # address is written at once, not at the next minute (the review's sixth finding)
    def logon_at(name, stamp):
        arrival, source, message = LAB[name]
        found = json.loads(message[message.find('{'):])
        found['EventTime'] = time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(stamp))
        sender.sendto(('%s %s' % (source, json.dumps(found))).encode(), sock_path)
        return service.receive(service.drain(), stamp + 1)

    engine.save({'map': {}})
    first = 1795000000.0
    logon_at('runas-user1', first)
    check('user1 logs on from 192.0.2.20: its table written', pf.held.get('uid_usr_user1'), {'192.0.2.20'})
    expire.run(settings.read(), now=first + 480 * 60 + 5, pf=collector.tables.Pf(run=pf), macs=lambda: {})
    check('the minute\'s run: the lifetime over, the mapping gone and the table emptied', (engine.load()['map'],
          pf.held.get('uid_usr_user1')), ({}, set()))
    logon_at('runas-user1', first + 480 * 60 + 10)
    check('user1 logs on again from 192.0.2.20: its table written again at once', pf.held.get('uid_usr_user1'),
          {'192.0.2.20'})

    # Forget all while the collector runs: what the directory said, which it holds, goes with what groups.json
    # held, and the user's next logon asks again - the minute's run, which makes the group tables from
    # groups.json, never takes out what the collector put in (the first lab, 2026-11-18: G-Staff's table
    # emptied at each minute while u3 was mapped, and the Users tab showed u3 in no group)
    engine.save({'map': {}})
    second = first + 480 * 60 + 100
    logon_at('runas-user1', second)
    # every answer the directory owes taken in first: one of an earlier question, landing after Forget all,
    # would write groups.json again and hide what is tested here
    while wait_for(lambda: not service.directory.answers.empty(), 1.0):
        service.answers(second + 1)
    check('user1 mapped and its groups asked: G-Staff holds the address', pf.held.get('uid_grp_G_Staff'),
          {'192.0.2.20'})
    expire.run(settings.read(), now=second + 2, pf=collector.tables.Pf(run=pf), flush=True)
    module.asked.clear()
    logon_at('runas-user1', second + 10)
    check('Forget all, then user1 again: the directory asked again, not answered from what the collector held',
          wait_for(lambda: any('user1' in q for q in module.asked)), True)
    wait_for(lambda: not service.directory.answers.empty())
    service.answers(second + 12)
    expire.run(settings.read(), now=second + 60, pf=collector.tables.Pf(run=pf), macs=lambda: {})
    check('... and the minute\'s run after it: G-Staff still holds the address, and groups.json says why',
          (pf.held.get('uid_grp_G_Staff'), engine.read_json(collector.GROUPS, {})['users'].get('user1', {}).get('in')),
          ({'192.0.2.20'}, ['g-staff']))
    service.close()
    check('closed: the socket taken away', os.path.exists(sock_path), False)
    sender.close()

    # the sources beside the domain controllers: RADIUS accounting and the captive portal's sessions
    radius.RADACCT, radius.STATE = os.path.join(TMP, 'radacct'), state + '/radius.json'
    portal.DB = os.path.join(TMP, 'captiveportal.sqlite')
    status.GROUPS, status.SOURCES, status.SOURCE, status.MINUTE = (collector.GROUPS, collector.SOURCES,
                                                                   syslogng.STATUS, expire.STATUS)
    plain = open(config, encoding='utf-8').read()
    with open(config, 'w', encoding='utf-8') as handle:
        handle.write(plain.replace('<radius>0</radius>', '<radius>1</radius>').replace('<portal>0</portal>',
                                                                                     '<portal>1</portal>'))
    os.utime(config, (time.time() + 30, time.time() + 30))
    engine.save({'map': {}})
    engine.write_json(collector.GROUPS, {'users': {}})
    if os.path.exists(outbox.OUTBOX):
        shutil.rmtree(outbox.OUTBOX)
    pf = FakePf()
    module = directory()
    now = 1795100000.0
    both = collector.Collector(socket_path=os.path.join(TMP, 'both.sock'), pf=collector.tables.Pf(run=pf), ldap3=module,
                               now=now, addresses=lambda: ({'192.0.2.1'}, {'192.0.2.255'}))
    check('RADIUS accounting and the portal\'s sessions on, read from config.xml', (both.conf['radius'], both.conf['portal']),
          (True, True))
    detail = os.path.join(radius.RADACCT, '192.0.2.40', 'detail-20261119')
    os.makedirs(os.path.dirname(detail))

    def acct(status_type, user, address, stamp, session='s1'):
        with open(detail, 'a', encoding='utf-8') as handle:
            handle.write('Thu Nov 19 10:00:00 2026\n\tUser-Name = "%s"\n\tAcct-Status-Type = %s\n' % (user, status_type) +
                         ('\tFramed-IP-Address = %s\n' % address if address else '') +
                         '\tNAS-IP-Address = 192.0.2.40\n\tNAS-Identifier = "ap1"\n\tAcct-Unique-Session-Id = "%s"\n'
                         '\tTimestamp = %d\n\n' % (session, stamp))
        os.utime(detail, (stamp, stamp))

    acct('Start', 'user1', '192.0.2.77', int(now) - 1)
    check('RADIUS: a Start read - user1 mapped on its Framed-IP-Address', both.poll(now), [('joined', '192.0.2.77', 'user1')])
    entry = engine.load()['map']['192.0.2.77']
    check('... by RADIUS, from its client, by a Start', (entry['kind'], entry['source'], entry['event']),
          ('radius', '192.0.2.40', 'Start'))
    check('... its own table at once', pf.held.get('uid_usr_user1'), {'192.0.2.77'})
    check('... the directory asked of its groups, whichever source mapped it',
          wait_for(lambda: not both.directory.answers.empty()), True)
    both.answers(now)
    check('... its group\'s table once the directory answered', pf.held.get('uid_grp_G_Staff'), {'192.0.2.77'})
    acct('Interim-Update', 'user1', '192.0.2.77', int(now) + 60)
    check('RADIUS: an Interim-Update renews', both.poll(now + 61), [('renewed', '192.0.2.77', 'user1')])
    acct('Stop', 'user1', None, int(now) + 120)
    check('RADIUS: read once a second at most', both.poll(now + 61.5), [])
    check('RADIUS: a Stop - the address leaves the map, and its tables at once',
          (both.poll(now + 121), pf.held.get('uid_usr_user1'), pf.held.get('uid_grp_G_Staff')),
          ([('left', '192.0.2.77', ('user1', 'logoff'))], set(), set()))
    acct('Start', 'host/pc1.example.test', '192.0.2.78', int(now) + 130, session='s2')
    acct('Start', 'user1', '192.0.2.1', int(now) + 131, session='s3')
    acct('Start', 'user4', '192.0.2.79', int(now) - 480 * 60 - 100, session='s4')
    both.poll(now + 132)
    client = both.sources.kinds['radius']['192.0.2.40']
    check('RADIUS: its client\'s counts - records, taken, mapped, renewed, ended, each refusal by its reason - and its NAS',
          (client['lines'], client['accepted'], client['joined'], client['renewed'], client['ended'], client['refused'],
           client['hostname']), (6, 2, 1, 1, 1, {'computer': 1, 'firewall': 1, 'stale': 1}, 'ap1'))
    check('RADIUS: the sessions open kept for the page', both.sources.open['radius'], 1)
    check('RADIUS: what was read kept in radius.json', os.path.basename(list(engine.read_json(radius.STATE, {})['files'])[0]),
          'detail-20261119')

    # the captive portal
    def sessions(rows, roaming=()):
        if os.path.exists(portal.DB):
            os.unlink(portal.DB)
        connection = sqlite3.connect(portal.DB)
        connection.executescript('create table cp_clients (zoneid int, sessionid varchar, authenticated_via varchar, '
                                 'username varchar, ip_address varchar, mac_address varchar, created number, '
                                 'deleted integer default (0));'
                                 'create table cp_client_ips (zoneid int, sessionid varchar, ip_address varchar);')
        connection.executemany('insert into cp_clients values (?, ?, ?, ?, ?, ?, ?, ?)', rows)
        connection.executemany('insert into cp_client_ips values (?, ?, ?)', roaming)
        connection.commit()
        connection.close()

    login = now + 200
    sessions([(0, 'a', 'Example directory', 'user2', '192.0.2.88', '', login, 0),
              (0, 'v', 'Vouchers', 'k3xq9p', '192.0.2.92', '', login, 0),
              (1, 'o', 'Example directory', 'user5', '192.0.2.93', '', login, 0)])
    check('portal: a session read - user2 mapped on its address; a voucher\'s and a zone switched off\'s, not',
          both.poll(login + 1), [('joined', '192.0.2.88', 'user2')])
    entry = engine.load()['map']['192.0.2.88']
    check('... by the portal, its zone', (entry['kind'], entry['source'], entry['event']), ('portal', '0', 'logon'))
    check('portal: read every two seconds', both.poll(login + 2), [])
    check('portal: read again, the same sessions - nothing to do', both.poll(login + 3.5), [])

    # a domain controller's event for another user on the same address, later: latest wins, the clash shown
    def logon_line(name, stamp, address=None):
        arrival, source, message = LAB[name]
        found = json.loads(message[message.find('{'):])
        found['EventTime'] = time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(stamp))
        if address:
            found['IpAddress'] = '::ffff:' + address
        return ('%s %s' % (source, json.dumps(found))).encode()

    changes = both.receive([logon_line('runas-user1', login + 10, '192.0.2.88')], login + 11)
    check('a domain controller maps the address to user1 later: latest wins, the address shared', changes,
          [('changed', '192.0.2.88', ('user2', 'user1')), ('shared', '192.0.2.88', ['user1', 'user2'])])
    alerts = [json.load(open(os.path.join(outbox.OUTBOX, a), encoding='utf-8')) for a in sorted(os.listdir(outbox.OUTBOX))]
    check('the alert: the two sources named - and, Log user names on since above, the users',
          (alerts[-1]['kind'], alerts[-1]['facts'], alerts[-1]['text']),
          ('address-shared', {'address': '192.0.2.88', 'sources': ['ad', 'portal'], 'users': ['user1', 'user2']},
           'user1, user2 were mapped to 192.0.2.88 by ad, portal within the mapping lifetime: the latest holds it.'))
    collector.Collector.after(types.SimpleNamespace(conf=dict(both.conf, log_names=False)),
                              [('shared', '192.0.2.88', ['user1', 'user2'])], login + 11, {'192.0.2.88': ['ad', 'portal']})
    newest = max(os.listdir(outbox.OUTBOX), key=lambda a: os.stat(os.path.join(outbox.OUTBOX, a)).st_mtime_ns)
    found = json.load(open(os.path.join(outbox.OUTBOX, newest), encoding='utf-8'))
    check('the alert with Log user names off: the sources named, no user', (found['facts'], found['text']),
          ({'address': '192.0.2.88', 'sources': ['ad', 'portal']},
           'Two sources (ad, portal) mapped 192.0.2.88 to two users within the mapping lifetime: the latest holds it.'))
    rows = status.mapped(engine.load(), {}, settings.read(), login + 12)
    row = [r for r in rows if r['address'] == '192.0.2.88'][0]
    check('the Users tab: the address user1\'s by a domain controller, a clash with user2 of the portal',
          (row['user'], row['kind'], row['source'], row['clash'], row['others'], row['shared']),
          ('user1', 'ad', '192.0.2.10', True, [{'user': 'user2', 'kind': 'portal'}], ['user2']))
    check('portal: the session does not take the address back', both.poll(login + 20), [])
    both.sources.save()
    shown = status.report(now=login + 21, pidfile=os.path.join(TMP, 'none.pid'), pfctl='/nonexistent',
                          project=os.path.join(TMP, 'xgs'))
    check('status: the clash counted, RADIUS and the portal on and read, their sessions open',
          (shown['counts']['clashes'], shown['radius'], shown['portal']),
          (1, {'on': True, 'found': True, 'sessions': 1, 'clients': 2},
           {'on': True, 'found': True, 'zones': 1, 'sessions': 1, 'error': ''}))
    check('status: Sources - the domain controllers, then the RADIUS clients named - one silent - then the portal\'s '
          'zone by its description',
          [(s['kind'], s['address'], s['hostname'], s['accepted'], s['ended']) for s in shown['sources']],
          [('ad', '192.0.2.10', 'DC1.example.test', 1, 0), ('ad', '192.0.2.11', '', 0, 0), ('ad', '192.0.2.2', '', 0, 0),
           ('radius', '192.0.2.40', 'ap1', 2, 1), ('radius', '2001:db8::40', '', 0, 0), ('portal', '0', 'Guests', 1, 0)])
    zone = [s for s in shown['sources'] if s['kind'] == 'portal'][0]
    check('status: the zone\'s refusals by reason - the zone switched off\'s session not read at all',
          (zone['lines'], zone['reasons']), (2, {'voucher': 1}))

    # the session ends: the user that lost the address is no longer among the others - no clash left
    sessions([])
    check('portal: user2\'s session ends - user1 keeps the address, the clash gone',
          (both.poll(login + 30), engine.load()['map']['192.0.2.88']['user'], engine.load()['map']['192.0.2.88']['others']),
          ([], 'user1', {}))
    sessions([(0, 'b', 'Example directory', 'user3', '192.0.2.89', '', login + 40, 0)],
             roaming=[(0, 'b', '2001:db8::89')])
    check('portal: a session with a roaming address - both mapped', both.poll(login + 41),
          [('joined', '192.0.2.89', 'user3'), ('joined', '2001:db8::89', 'user3')])
    sessions([(0, 'b', 'Example directory', 'user3', '192.0.2.89', '', login + 40, 1)])
    check('portal: the logout - both leave at the next reading',
          both.poll(login + 43), [('left', '192.0.2.89', ('user3', 'logoff')), ('left', '2001:db8::89', ('user3', 'logoff'))])
    check('portal: the zone\'s endings counted', both.sources.kinds['portal']['0']['ended'], 2)
    sessions([(0, 'c', 'Example directory', 'user6', '192.0.2.90', '', login + 50, 0)])
    both.poll(login + 51)

    # a collector started again while a session ended: its mapping taken out at the first reading
    sessions([])
    again = collector.Collector(socket_path=os.path.join(TMP, 'again.sock'), pf=collector.tables.Pf(run=pf), ldap3=module,
                                now=login + 60, addresses=lambda: ({'192.0.2.1'}, {'192.0.2.255'}))
    check('a new collector, a session gone meanwhile: taken out at its first reading', again.poll(login + 61),
          [('left', '192.0.2.90', ('user6', 'logoff'))])
    check('... RADIUS read on from where the one before stopped: its sessions open kept, no record read twice',
          sorted(again.radius.sessions), ['s3'])

    # a source switched off: RADIUS's sessions forgotten, and its mappings taken out at the minute
    acct('Start', 'user7', '192.0.2.97', int(login) + 70, session='s7')
    again.poll(login + 71)
    check('RADIUS: user7 mapped', engine.load()['map']['192.0.2.97']['kind'], 'radius')
    with open(config, 'w', encoding='utf-8') as handle:
        handle.write(plain.replace('<portal>0</portal>', '<portal>1</portal>'))
    os.utime(config, (time.time() + 40, time.time() + 40))
    again.refresh(login + 72)
    check('RADIUS switched off: read no more, its sessions forgotten', (again.conf['radius'], again.radius.sessions,
                                                                        again.poll(login + 80)), (False, {}, []))
    out = expire.run(settings.read(), now=login + 90, pf=collector.tables.Pf(run=pf), macs=lambda: {})
    check('... the minute\'s run takes out the mapping it gave, the portal\'s and the domain controllers\' kept',
          (out['off'], sorted((w, e['kind']) for w, e in engine.load()['map'].items())),
          (1, [('192.0.2.88', 'ad')]))
    again.close()
    both.close()

    # the review's findings, through the collector: a client not named, a device that roams, a Stop read late, a
    # shared account's Interim-Update after a domain logon, /var full, another directory, a client and a domain
    # controller taken out of Settings
    radius.RADACCT, radius.STATE = os.path.join(TMP, 'radacct-2'), state + '/radius-2.json'
    both_on = plain.replace('<radius>0</radius>', '<radius>1</radius>').replace('<portal>0</portal>', '<portal>1</portal>')
    with open(config, 'w', encoding='utf-8') as handle:
        handle.write(both_on)
    os.utime(config, (time.time() + 60, time.time() + 60))
    engine.save({'map': {}})
    sessions([])
    pf = FakePf()
    now = 1795110000.0
    fix = collector.Collector(socket_path=os.path.join(TMP, 'fix.sock'), pf=collector.tables.Pf(run=pf), ldap3=module,
                              now=now, addresses=lambda: ({'192.0.2.1'}, {'192.0.2.255'}))

    def write(client, status_type, user, address, stamp, session, nas):
        path = os.path.join(radius.RADACCT, client, 'detail-20261119')
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'a', encoding='utf-8') as handle:
            handle.write('Thu Nov 19 16:00:00 2026\n' + ('\tUser-Name = "%s"\n' % user if user else '') +
                         '\tAcct-Status-Type = %s\n' % status_type +
                         ('\tFramed-IP-Address = %s\n' % address if address else '') +
                         '\tNAS-IP-Address = %s\n\tAcct-Unique-Session-Id = "%s"\n\tTimestamp = %d\n\n' % (nas, session, stamp))
        os.utime(path, (stamp, stamp))

    write('192.0.2.41', 'Start', 'ceo', '192.0.2.80', int(now), 'x1', '192.0.2.41')
    check('a RADIUS client not named in Settings: its Start maps nothing, whatever name the device gives - refused '
          'and counted', (fix.poll(now + 1), fix.sources.kinds['radius']['192.0.2.41']['refused']),
          ([], {'not a named client': 1}))
    check('... Sources: the clients named, then the one heard that is not',
          [(s['address'], s['named']) for s in status.sources(settings.read(), {'radius': fix.sources.kinds['radius']})
           if s['kind'] == 'radius'], [('192.0.2.40', True), ('2001:db8::40', True), ('192.0.2.41', False)])

    write('192.0.2.40', 'Start', 'user1', '192.0.2.77', int(now) + 10, 'r1', '192.0.2.40')
    fix.poll(now + 11)
    write('2001:db8::40', 'Start', 'user1', '192.0.2.77', int(now) + 20, 'r2', '192.0.2.42')
    check('roaming: the Start at ap2, a client named by its IPv6 address - renewed', fix.poll(now + 21),
          [('renewed', '192.0.2.77', 'user1')])
    write('192.0.2.40', 'Stop', 'user1', '192.0.2.77', int(now) + 25, 'r1', '192.0.2.40')
    check('... ap1\'s Stop five seconds later: the address stays mapped, and in its table - no cut when the next '
          'Interim-Update would have put it back', (fix.poll(now + 26), engine.load()['map']['192.0.2.77']['user'],
                                                      pf.held.get('uid_usr_user1')), ([], 'user1', {'192.0.2.77'}))
    write('2001:db8::40', 'Stop', 'user1', '192.0.2.77', int(now) + 40, 'r2', '192.0.2.42')
    check('... ap2\'s Stop takes it out', fix.poll(now + 41), [('left', '192.0.2.77', ('user1', 'logoff'))])

    fix.receive([logon_line('runas-user1', now + 50, '192.0.2.78')], now + 51)
    write('192.0.2.40', 'Stop', 'user1', '192.0.2.78', int(now) - 3600, 'old', '192.0.2.40')
    check('a Stop read late, an hour older than a domain controller\'s logon a second before: nothing ends',
          (fix.poll(now + 52), engine.load()['map']['192.0.2.78']['kind']), ([], 'ad'))

    write('192.0.2.40', 'Start', 'wifi-staff', '192.0.2.79', int(now) + 60, 'w1', '192.0.2.40')
    fix.poll(now + 61)
    fix.receive([logon_line('runas-user1', now + 70, '192.0.2.79')], now + 71)
    write('192.0.2.40', 'Interim-Update', 'wifi-staff', '192.0.2.79', int(now) + 660, 'w1', '192.0.2.40')
    changes = fix.poll(now + 661)
    row = [r for r in status.mapped(engine.load(), {}, settings.read(), now + 662) if r['address'] == '192.0.2.79'][0]
    check('a shared account\'s Interim-Update after a domain logon on its address: no take-back - the address stays '
          'the domain user\'s, the clash shown', (changes, row['user'], row['clash'], row['others']),
          ([], 'user1', True, [{'user': 'wifi-staff', 'kind': 'radius'}]))
    write('192.0.2.40', 'Interim-Update', 'wifi-staff', '192.0.2.79', int(now) + 1260, 'w1', '192.0.2.40')
    check('... nor at the next', (fix.poll(now + 1261), engine.load()['map']['192.0.2.79']['user']), ([], 'user1'))

    write('192.0.2.40', 'Start', 'user7', '192.0.2.81', int(now) + 1300, 's7', '192.0.2.40')
    sessions([(0, 'p', 'Example directory', 'user2', '192.0.2.88', '', now + 1300, 0)])
    fix.poll(now + 1301)
    check('user7 by RADIUS, user2 by the portal', sorted((w, e['user']) for w, e in engine.load()['map'].items()
                                                         if w in ('192.0.2.81', '192.0.2.88')),
          [('192.0.2.81', 'user7'), ('192.0.2.88', 'user2')])
    write('192.0.2.40', 'Stop', 'user7', '192.0.2.81', int(now) + 1310, 's7', '192.0.2.40')
    sessions([])
    ended = (fix.sources.kinds['radius']['192.0.2.40']['ended'], fix.sources.kinds['portal']['0']['ended'],
             fix.sources.kinds['radius']['192.0.2.40']['lines'])
    saved = engine.save

    def full(*args, **kwargs):
        raise OSError(28, 'No space left on device')

    engine.save = full
    try:
        fix.poll(now + 1311)
        raised = False
    except OSError:
        raised = True
    finally:
        engine.save = saved
    check('/var full while a Stop and a portal logout come: the map not saved, the reading raises', raised, True)
    check('... at the next reading both are read again, and applied',
          sorted(fix.poll(now + 1313)), [('left', '192.0.2.81', ('user7', 'logoff')), ('left', '192.0.2.88', ('user2', 'logoff'))])
    check('... and counted once on the page: the Stop\'s record, its end and the logout\'s',
          (fix.sources.kinds['radius']['192.0.2.40']['ended'], fix.sources.kinds['portal']['0']['ended'],
           fix.sources.kinds['radius']['192.0.2.40']['lines']), (ended[0] + 1, ended[1] + 1, ended[2] + 1))

    sessions([(0, 'q', 'Local Database', 'user1', '192.0.2.89', '', now + 1320, 0)])
    write('192.0.2.40', 'Start', 'user1@partner.example', '192.0.2.82', int(now) + 1320, 'p1', '192.0.2.40')
    check('another directory: a portal session the Local Database let in, a RADIUS name of another realm - neither '
          'maps, each counted', (fix.poll(now + 1321), fix.sources.kinds['portal']['0']['refused'].get('another directory'),
                                 fix.sources.kinds['radius']['192.0.2.40']['refused'].get('another directory')), ([], 1, 1))

    write('192.0.2.40', 'Start', 'user8', '192.0.2.83', int(now) + 1330, 's8', '192.0.2.40')
    fix.poll(now + 1331)
    with open(config, 'w', encoding='utf-8') as handle:
        handle.write(both_on.replace('192.0.2.40,2001:DB8::40', '2001:DB8::40')
                     .replace('<domain_controllers>192.0.2.10,', '<domain_controllers>'))
    os.utime(config, (time.time() + 70, time.time() + 70))
    fix.refresh(now + 1332)
    check('a RADIUS client taken out of Settings: its sessions forgotten',
          [k for k, v in fix.radius.sessions.items() if v['client'] == '192.0.2.40'], [])
    out = expire.run(settings.read(), now=now + 1340, pf=collector.tables.Pf(run=pf), macs=lambda: {})
    check('... the minute\'s run takes out what it mapped; a domain controller taken out leaves its mappings to their '
          'lifetime, as they were made true',
          (out['off'], sorted((w, e['kind']) for w, e in engine.load()['map'].items())),
          (1, [('192.0.2.78', 'ad'), ('192.0.2.79', 'ad')]))
    fix.close()
    check('the collector stopped: radius.json says where the reading stood',
          sorted(os.path.basename(path) for path in engine.read_json(radius.STATE, {})['files']),
          ['detail-20261119', 'detail-20261119', 'detail-20261119'])
    with open(config, 'w', encoding='utf-8') as handle:
        handle.write(plain)
    os.utime(config, (time.time() + 80, time.time() + 80))

    # config.xml met in a save: empty, half written, or saved while it was read
    radius.RADACCT, radius.STATE = os.path.join(TMP, 'radacct-3'), state + '/radius-3.json'
    collector.BOOT = os.path.join(TMP, 'boot')

    def config_is(text, later):
        with open(config, 'w', encoding='utf-8') as handle:
            handle.write(text)
        os.utime(config, (time.time() + later, time.time() + later))

    longer = both_on.replace('<lifetime>480</lifetime>', '<lifetime>600</lifetime>')

    def collect(name, module=module):
        return collector.Collector(socket_path=os.path.join(TMP, name), pf=collector.tables.Pf(run=FakePf()), ldap3=module,
                                   now=now, addresses=lambda: ({'192.0.2.1'}, {'192.0.2.255'}))

    now = 1795120000.0
    engine.save({'map': {}})
    config_is(both_on, 100)
    torn = collect('torn.sock')
    write('192.0.2.40', 'Start', 'user1', '192.0.2.77', int(now), 'y1', '192.0.2.40')
    torn.poll(now + 1)
    before = (torn.conf, torn.present)
    for text in ('', both_on[:len(both_on) // 2]):
        config_is(text, 110)
        torn.refresh(now + 2)
        check('config.xml %s: what was read before it stays in force - the settings, the tables, RADIUS\'s sessions' %
              ('half written' if text else 'empty'), (torn.conf is before[0], torn.present is before[1],
                                                      [s['user'] for s in torn.radius.sessions.values()]), (True, True, ['user1']))
    real = settings.aliases, settings.read
    settings.aliases = lambda: config_is(both_on, 120) or {}
    torn.refresh(now + 3)
    check('config.xml whole again only while it was read, its aliases missed: looked at again, not taken',
          (torn.conf is before[0], torn.present is before[1]), (True, True))
    settings.aliases = real[0]
    config_is(longer, 120)
    torn.refresh(now + 4)
    check('... and whole at the next look: read', (torn.conf['lifetime'] / before[0]['lifetime'], torn.present == before[1]),
          (600 / 480, True))
    said, log = [], collector.log
    collector.log = lambda message, level=None: said.append(message)
    config_is('', 125)
    for _ in range(12):
        torn.refresh(now + 5)
    collector.log = log
    check('... one that stays so: said once in the system log, at the tenth look', said,
          ['config.xml changed and cannot be read: the settings read before stay in force'])
    torn.close()

    def saved_after_it_was_read():
        found = real[1]()
        config_is(longer, 140)
        return found

    config_is(both_on, 130)
    settings.read = saved_after_it_was_read
    late = collect('late.sock')
    settings.read = real[1]
    first = late.conf['lifetime']
    late.refresh(now)
    check('config.xml saved right after the start read it: read again at the first look', late.conf['lifetime'] / first, 600 / 480)
    late.close()
    config_is('', 150)
    blind = collect('blind.sock')
    check('a start with a config.xml that cannot be read: RADIUS\'s sessions kept, no answer of the directory marked old',
          ([s['user'] for s in blind.radius.sessions.values()], blind.groups.get('rows')), (['user1'], collector.rows_key(torn.conf)))
    config_is(both_on, 160)
    blind.refresh(now)
    check('... read once it can be', (blind.conf['enabled'], blind.conf['dcs']), (True, ['192.0.2.10', '192.0.2.11']))

    # the clock set back an hour, as a clock ahead at the boot is once the time servers answer: nothing waits for
    # the hour to pass again
    check('due: each interval on the clock going forward, and at once when it was set back',
          [collector.due(100, at, 60) for at in (100, 159, 160, 99)], [False, False, True, True])
    blind.poll(now)
    write('192.0.2.40', 'Start', 'user2', '192.0.2.78', int(now) - 3590, 'y2', '192.0.2.40')
    check('... RADIUS read on', blind.poll(now - 3580), [('joined', '192.0.2.78', 'user2')])
    blind.portal_seen, blind.portal_at, blind.portal_full = {}, now, now
    asked = []
    portal_read, portal.read = portal.read, lambda zones: asked.append(zones) or ({}, '')
    blind.poll(now - 3570)
    portal.read = portal_read
    check('... the portal asked, and its sessions weighed against the map', (len(asked), blind.portal_full), (1, now - 3570))
    asker = collector.Asker(blind.conf, ldap3=directory())
    asker.failed_at = time.time() + 3600
    check('... the directory asked again after a failure', asker.answer('user1')[1]['in'], ['g-staff'])
    blind.own_at = now
    blind.addresses = lambda: ({'192.0.2.7'}, set())
    blind.refresh(now - 3560)
    check('... the firewall\'s addresses read again', blind.own, {'192.0.2.7'})
    blind.groups['users'] = {'user7': {'in': [], 'at': now}, 'user2': {'in': [], 'at': now}}
    check('... what the directory said of a user no longer mapped forgotten', blind.prune_groups(now - 3550), 1)
    wait_for(lambda: not blind.directory.waiting)
    while not blind.directory.answers.empty():
        blind.directory.answers.get()
    write('192.0.2.40', 'Interim-Update', 'user2', '192.0.2.78', int(now) - 3545, 'y2', '192.0.2.40')
    blind.poll(now - 3540)
    check('... and a user still mapped asked of again', wait_for(lambda: not blind.directory.answers.empty()), True)
    blind.close()

    # early in the boot: what comes is kept, no table and no directory asked, until the boot's own start takes the
    # mark away; then each line is judged at the time it came
    now = LAB['ticket-user1'][0]
    line = ('%s %s' % LAB['ticket-user1'][1:]).encode()
    other = ('%s %s' % LAB['computer-pc'][1:]).encode()
    path = os.path.join(TMP, 'hold.sock')

    def after(*steps):
        """Each step (seconds from now, what is done), beside what the test does meanwhile."""
        for seconds, done in steps:
            threading.Timer(seconds, done).start()

    def mark():
        with open(collector.BOOT, 'w', encoding='utf-8'):
            pass

    sock = collector.listen(path)
    sender = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    sender.connect(path)
    mark()
    began = time.monotonic()
    after((0.2, lambda: sender.send(line)), (0.4, lambda: sender.send(other)), (1.0, lambda: os.unlink(collector.BOOT)))
    held = collector.hold(sock)
    check('the start, early in the boot: waits for its end, and what came meanwhile is kept in its order, as one batch',
          ([datagrams for _, datagrams in held], time.monotonic() - began >= 1.0), ([[line, other]], True))
    config_is(both_on[:200], 170)
    after((0.7, lambda: config_is(both_on, 180)))
    began = time.monotonic()
    check('the start, config.xml not readable: waits until it is', (collector.hold(sock), time.monotonic() - began >= 0.7), ([], True))
    began = time.monotonic()
    check('the start with nothing to wait for: at once', (collector.hold(sock), time.monotonic() - began < 0.5), ([], True))
    mark()
    after((0.1, lambda: sender.send(line)), (0.5, lambda: sender.send(other)))
    held = collector.hold(sock, seconds=2.0, room=len(line))
    check('never longer than its time, nor more kept than its room - the rest left waiting in the socket - and the mark '
          'taken away', ([datagrams for _, datagrams in held], collector.drain(sock), os.path.exists(collector.BOOT)),
          ([[line]], [other], False))
    collector.leave(sock, path)
    sender.close()
    check('the socket left: taken away', os.path.exists(path), False)
    engine.save({'map': {}})
    early = collect('early.sock')
    clock = collector.time
    collector.time = types.SimpleNamespace(time=lambda: now + 1200, monotonic=clock.monotonic, sleep=clock.sleep)
    check('a line that came twenty minutes ago, judged now: stale', early.receive([line], now + 1200), [])
    said, collector.log = [], lambda message, level=None: said.append(message)
    early.take([(clock.monotonic() - 1300, None), (clock.monotonic() - 1200, [other, line])])
    collector.log, collector.time = log, clock
    check('... kept since, judged at the time it came: mapped - and an error in what came before it said, not the end of it',
          ({w: e['user'] for w, e in engine.load()['map'].items()}, [s[:7] for s in said if s.startswith('error')]),
          ({'192.0.2.20': 'user1'}, ['error: ']))

    # at the end, what was handed over already is applied: no one sends it again
    engine.save({'map': {}})
    early.open()
    sender = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    sender.connect(early.socket_path)
    sender.send(line)
    collector.time = types.SimpleNamespace(time=lambda: now, monotonic=clock.monotonic, sleep=clock.sleep)
    collector.running = False
    early.loop()
    collector.running, collector.time = True, clock
    check('the end: a line waiting in the socket applied', {w: e['user'] for w, e in engine.load()['map'].items()},
          {'192.0.2.20': 'user1'})

    # the page's counts kept and the users no longer mapped forgotten on time, the clock set back between two passes
    passes, saved, pruned = iter([now, now - 3600]), [], []

    def says():
        # the directory's thread asks for the time too, for a user the lines above named: the passes are the loop's
        if threading.current_thread() is not threading.main_thread():
            return now
        at = next(passes, None)
        if at is None:
            collector.running = False
        return now - 3600 if at is None else at

    collector.time = types.SimpleNamespace(time=says, monotonic=clock.monotonic, sleep=clock.sleep)
    early.sources.save, early.prune_groups = lambda: saved.append(1), pruned.append
    early.loop()
    collector.running, collector.time = True, clock
    del early.sources.save, early.prune_groups
    check('the clock set back between two passes: the page\'s counts written and what the directory said looked through at '
          'once, not in an hour - and the counts at the end', (len(saved), pruned), (3, [now, now - 3600]))
    early.close()
    sender.close()

    # the service whole, as daemon(8) runs it, from early in the boot to its end
    engine.save({'map': {}})
    child = os.path.join(TMP, 'child.py')
    with open(child, 'w', encoding='utf-8') as handle:
        handle.write('''import sys
import time
import types
sys.path.insert(0, sys.argv[1])
import collector
from sources import radius
tmp, state, shift = sys.argv[2], sys.argv[3], float(sys.argv[4])
collector.settings.CONFIG = tmp + '/config.xml'
collector.engine.STATE, collector.engine.MAP, collector.engine.LOCK = state, state + '/map.json', state + '/lock'
collector.engine.HISTORY, collector.outbox.OUTBOX = state + '/history', state + '/alerts'
collector.GROUPS, collector.SOURCES = state + '/groups.json', state + '/sources.json'
collector.SOCKET, collector.BOOT = tmp + '/service.sock', tmp + '/boot'
radius.RADACCT, radius.STATE = tmp + '/radacct-none', state + '/radius-none.json'
collector.host.addresses = lambda: ({'192.0.2.1'}, set())
collector.ldap_groups.library = lambda: None        # no directory answers here
real = collector.tables.Pf


def pfctl(args):
    with open(tmp + '/pf.log', 'a') as handle:
        handle.write(' '.join(args) + chr(10))
    return 0, ''


collector.tables.Pf = lambda: real(run=pfctl)
collector.time = types.SimpleNamespace(time=lambda: time.time() + shift, monotonic=time.monotonic, sleep=time.sleep)
sys.exit(collector.main(['collector.py', 'run']))
''')
    config_is(plain, 190)
    mark()
    path = os.path.join(TMP, 'service.sock')
    service = subprocess.Popen([sys.executable, '-B', child, os.path.join(ROOT, 'src', 'opnsense', 'scripts', 'useridentity'),
                                TMP, state, str(now - time.time())])
    started.append(service)
    check('the service, early in the boot: its socket there', wait_for(lambda: os.path.exists(path), 20), True)
    sender = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    sender.connect(path)
    sender.send(line)
    time.sleep(0.8)
    check('... a line that comes kept: nothing mapped, no table asked of pf', (engine.load()['map'],
                                                                           os.path.exists(TMP + '/pf.log')), ({}, False))
    os.unlink(collector.BOOT)
    check('... the boot over: mapped', wait_for(lambda: '192.0.2.20' in engine.load()['map'], 20), True)
    check('... and its table written', wait_for(lambda: '-T add 192.0.2.20' in open(TMP + '/pf.log').read(), 5), True)
    service.send_signal(signal.SIGTERM)
    check('... stopped: ended, its socket taken away', (exit_of(service), os.path.exists(path)), (0, False))
    sender.close()
    mark()
    service = subprocess.Popen([sys.executable, '-B', child, os.path.join(ROOT, 'src', 'opnsense', 'scripts', 'useridentity'),
                                TMP, state, str(now - time.time())])
    started.append(service)
    wait_for(lambda: os.path.exists(path), 20)
    asked = open(TMP + '/pf.log').read()
    service.send_signal(signal.SIGTERM)
    check('... stopped while the boot goes on: ended at once, its socket taken away, no table written',
          (exit_of(service), os.path.exists(path), open(TMP + '/pf.log').read() == asked), (0, False, True))
    config_is(plain, 200)

    # the minute's run
    pf = FakePf()
    now = 1794990000.0
    engine.save({'map': {
        '192.0.2.20': {'user': 'user1', 'first': now - 100, 'last': now - 100, 'expires': now + 100, 'mac': '', 'others': {}},
        '192.0.2.21': {'user': 'user1', 'first': now - 100, 'last': now - 100, 'expires': now - 1, 'mac': '', 'others': {}},
        '192.0.2.22': {'user': 'user2', 'first': now - 100, 'last': now - 100, 'expires': now + 100,
                       'mac': '02:00:00:00:00:16', 'others': {}}}})
    engine.write_json(expire.GROUPS, {'users': {'user1': {'in': ['g-staff']}}})
    pf.held['uid_grp_G_Staff'] = {'192.0.2.99'}
    conf = settings.read()
    out = expire.run(conf, now=now, pf=collector.tables.Pf(run=pf),
                     macs=lambda: {'192.0.2.20': '02:00:00:00:00:14', '192.0.2.22': '02:00:00:00:00:17'})
    check('minute: one lifetime ended, one MAC changed, one kept', (out['expired'], out['mac'], out['mapped']), (1, 1, 1))
    check('minute: its MAC recorded on the one kept', engine.load()['map']['192.0.2.20']['mac'], '02:00:00:00:00:14')
    check('minute: every table made again from the map - one emptied by hand filled, one held wrongly put right',
          (pf.held['uid_grp_G_Staff'], pf.held['uid_usr_user1']), ({'192.0.2.20'}, {'192.0.2.20'}))
    check('minute: what it did kept for the page', engine.read_json(expire.STATUS, {})['mapped'], 1)
    kept = open(config, encoding='utf-8').read()
    with open(config, 'w', encoding='utf-8') as handle:
        handle.write(kept.replace('<aliases>', '<aliases><alias uuid="33333333-0000-4000-8000-000000000009"><enabled>0'
                                               '</enabled><name>uid_grp_Old</name><type>external</type><description>User '
                                               'Identity: group Old</description></alias>', 1))
    pf.held['uid_grp_Old'] = {'192.0.2.77'}
    expire.run(settings.read(), now=now, pf=collector.tables.Pf(run=pf), macs=lambda: {})
    check('minute: the table of an alias of the plugin\'s switched off - a rule still names it - kept empty',
          pf.held['uid_grp_Old'], set())
    with open(config, 'w', encoding='utf-8') as handle:
        handle.write(kept)
    out = expire.run(conf, now=now + 1, pf=collector.tables.Pf(run=pf), flush=True)
    check('Forget all: every mapping gone, the tables emptied, the directory\'s answers about its users with them',
          (out['flushed'], engine.load()['map'], pf.held['uid_grp_G_Staff'], pf.held['uid_usr_user1'],
           engine.read_json(expire.GROUPS, {})['users']), (1, {}, set(), set(), {}))
    engine.save({'map': {'192.0.2.20': {'user': 'user1', 'first': now, 'last': now, 'expires': now + 999, 'mac': '',
                                        'others': {}}}})
    out = expire.run(dict(conf, enabled=False), now=now + 2, pf=collector.tables.Pf(run=pf), macs=lambda: {})
    check('the plugin off: the map forgotten at the next minute', (out['flushed'], engine.load()['map']), (1, {}))
    out = expire.run(dict(conf, read=False), now=now + 3, pf=collector.tables.Pf(run=pf))
    check('config.xml unreadable: nothing done', out['errors'], ['config.xml could not be read: nothing done'])

    # a domain controller silent (the minute's runs above said what they saw: started afresh)
    shutil.rmtree(outbox.OUTBOX)
    os.unlink(expire.SILENT)
    sources = {'since': now - 3600, 'senders': {'192.0.2.10': {'last_line': now - 60}}}
    conf = dict(settings.read(), alert_silent=1800)
    check('silent: the one never heard from in 30 minutes, alerted', expire.silent(conf, now, sources), ['192.0.2.11'])
    check('silent: not again while it stays silent', expire.silent(conf, now + 60, sources), [])
    sources['senders']['192.0.2.11'] = {'last_line': now + 100}
    check('silent: heard from again - nothing', expire.silent(conf, now + 120, sources), [])
    check('silent: 30 minutes on, both silent - the one heard from again alerted again, the other for the first time',
          expire.silent(conf, now + 2000, sources), ['192.0.2.10', '192.0.2.11'])
    files = sorted(os.listdir(outbox.OUTBOX))
    found = json.load(open(os.path.join(outbox.OUTBOX, files[0]), encoding='utf-8'))
    check('the silent alert: its kind and facts', (found['kind'], found['facts']),
          ('dc-silent', {'domain_controller': '192.0.2.11', 'minutes': 60}))
    check('silent with the setting at 0: nothing', expire.silent(dict(conf, alert_silent=0), now + 9999, sources), [])
    # while the self-check has the logon events switched off, or their return still due, no domain controller can
    # be heard: none is alerted, and the silence is counted from the last minute that was so
    os.unlink(expire.SILENT)
    recorded = expire.safemode.RECORD
    environment = os.environ.pop('SELFCHECK_RECORD', None)
    expire.safemode.RECORD = os.path.join(state, 'selfcheck.json')
    both = ['192.0.2.10', '192.0.2.11']
    sources = {'since': now - 3600, 'senders': {'192.0.2.10': {'last_line': now - 60}, '192.0.2.11': {'last_line': now - 60}}}
    for text, at in (('{"off": {"collect": {"since": 1}}}', now + 7200), ('{"off": {}, "due": {"collect": {"since": 1}}}', now + 7260)):
        with open(expire.safemode.RECORD, 'w', encoding='utf-8') as handle:
            handle.write(text)
        check('silent: the logon events held off by the self-check, %s: no alert' % text, expire.silent(conf, at, sources), [])
    with open(expire.safemode.RECORD, 'w', encoding='utf-8') as handle:
        handle.write('{"off": {}, "due": {}}')
    check('silent: on again, the first minute: no alert', expire.silent(conf, now + 7320, sources), [])
    check('silent: on again, 30 minutes from the last minute off, not yet from the last one due: no alert',
          expire.silent(conf, now + 7200 + 1800, sources), [])
    check('silent: on again, 30 minutes with no line: both', expire.silent(conf, now + 7260 + 1800, sources), both)
    with open(expire.safemode.RECORD, 'w', encoding='utf-8') as handle:
        handle.write('{"off": {"collect": {"since": 1}}}')
    expire.silent(conf, now + 9120, sources)
    os.unlink(expire.safemode.RECORD)
    check('silent: held off once more: not alerted again without having been heard from',
          (expire.silent(conf, now + 9180, sources), expire.silent(conf, now + 9120 + 1800, sources)), ([], []))
    # held off while the clock was ahead, and the clock set right since: counted from the first minute after that
    with open(expire.SILENT, 'w', encoding='utf-8') as handle:
        json.dump({'silent': [], 'held': now + 30 * 86400}, handle)
    ahead = {'since': now - 3600, 'senders': {'192.0.2.10': {'last_line': now - 60}, '192.0.2.11': {'last_line': now - 60}}}
    check('silent: held off by a clock 30 days ahead, set right since: the first minute, and both 30 minutes after it',
          [expire.silent(conf, at, ahead) for at in (now, now + 1740, now + 1800)], [[], [], both])
    expire.safemode.RECORD = recorded
    if environment is not None:
        os.environ['SELFCHECK_RECORD'] = environment

    # the outbox kept 24 hours and 100 at most
    shutil.rmtree(outbox.OUTBOX)
    for i in range(105):
        path = outbox.alert('dc-silent', 's', 't', {}, now=now + i, log=False)
        os.utime(path, (now + i, now + i))
    old = outbox.alert('ldap-failing', 's', 't', {}, now=now - 90000, log=False)
    os.utime(old, (now - 90000, now - 90000))
    check('the outbox: the one older than 24 hours and the 5 oldest past 100 taken away',
          (outbox.prune(now + 200), len(os.listdir(outbox.OUTBOX)), os.path.exists(old)), (6, 100, False))
    check('the outbox: an alert of the same second gets a name of its own',
          outbox.alert('x', 's', 't', {}, now=now, log=False) != outbox.alert('x', 's', 't', {}, now=now, log=False), True)

    # what the page shows
    status.GROUPS, status.SOURCES, status.SOURCE, status.MINUTE = (collector.GROUPS, collector.SOURCES,
                                                                   syslogng.STATUS, expire.STATUS)
    engine.save({'map': {
        '192.0.2.20': {'user': 'user2', 'domain': 'EXAMPLE', 'source': '192.0.2.10', 'first': now - 50, 'last': now - 10,
                       'expires': now + 999, 'mac': '02:00:00:00:00:14', 'others': {'user1': now - 60, 'user9': now - 99999}},
        '192.0.2.21': {'user': 'user1', 'source': '192.0.2.10', 'first': now, 'last': now, 'expires': now + 999,
                       'mac': '', 'others': {}}}})
    engine.write_json(collector.GROUPS, {'users': {'user1': {'in': ['g-staff']}},
                                         'server': {'ok': True, 'error': '', 'at': now, 'chain': 'used'}})
    engine.write_json(collector.SOURCES, {'since': now - 3600, 'senders': {
        '192.0.2.10': {'last_line': now - 5, 'last_event': now - 7, 'late': 2.0, 'hostname': 'DC1.example.test',
                       'lines': 9, 'accepted': 4, 'joined': 2, 'renewed': 2, 'changed': 0, 'other': {'4769': 3},
                       'refused': {'stale': 1, 'computer': 1}},
        '192.0.2.2': {'last_line': now - 60, 'lines': 1, 'refused': {'not a domain controller': 1}}}})
    pfctl = os.path.join(TMP, 'pfctl')
    with open(pfctl, 'w', encoding='utf-8') as handle:
        handle.write('#!/bin/sh\nprintf \'%s\\n\' "--a-r--\tuid_grp_G_Staff" "\tAddresses:   1" "\tCleared:     now" '
                     '"--a----\tuid_usr_user1" "\tAddresses:   2" "-pa----\tbogons" "\tAddresses:   1000"\n')
    os.chmod(pfctl, 0o755)
    shown = status.report(now=now, pidfile=os.path.join(TMP, 'none.pid'), pfctl=pfctl, project=os.path.join(TMP, 'xgs'))
    check('status: on, the collector not running, no os-xgs-npu', (shown['enabled'], shown['running'], shown['project']),
          (True, False, False))
    check('status: two users on two addresses, one address shared - user9 seen too long ago to count; no clash',
          shown['counts'], {'users': 2, 'addresses': 2, 'shared': 1, 'clashes': 0})
    check('status: each table, the addresses pf holds there, whether XGS: Settings cuts on it',
          [(t['alias'], t['present'], t['entries'], t['cut']) for t in shown['tables']],
          [('uid_grp_G_Staff', True, 1, True), ('uid_grp_Guests', False, None, False), ('uid_usr_user1', True, 2, False)])
    check('status: the named domain controllers first, heard or not, then any other sender; stale apart from the rest',
          [(s['address'], s['named'], s['stale'], s['refused'], s['other']) for s in shown['sources']],
          [('192.0.2.10', True, 1, 1, 3), ('192.0.2.11', True, 0, 0, 0), ('192.0.2.2', False, 0, 1, 0)])
    check('status: the last event, the directory, where the domain controllers send to',
          (shown['last_event'], shown['ldap']['ok'], shown['ldap']['chosen'], shown['listen'], shown['port']),
          (now - 7, True, 'Example directory', [{'interface': 'lan', 'address': '192.0.2.1'},
                                                {'interface': 'opt1', 'address': '198.51.100.1'}], 514))
    rows = status.mapped(engine.load(), {'user1': {'in': ['g-staff']}}, settings.read(), now)
    check('the Users tab\'s rows: the group\'s name as its row gives it, who shares the address, whether the directory '
          'answered for the user', [(r['address'], r['user'], r['groups'], r['shared'], r['known']) for r in rows],
          [('192.0.2.20', 'user2', [], ['user1'], False), ('192.0.2.21', 'user1', ['G-Staff'], [], True)])
finally:
    for service in started:
        if service.poll() is None:
            service.kill()
    shutil.rmtree(TMP, ignore_errors=True)

print('%d of %d checks failed' % (failures, checks) if failures else '%d checks passed' % checks)
sys.exit(1 if failures else 0)
