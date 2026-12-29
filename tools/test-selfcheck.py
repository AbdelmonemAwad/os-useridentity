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
"""User Identity's own self-check (src/opnsense/scripts/useridentity/selfcheck.py) and what its safe mode
switches off, with stand-ins and no OPNsense; the common part is tools/test-selfcheck-core.py's.

  - the redirects as opnsense/core 26.7's own ForwardRule wrote them (tools/fixtures/selfcheck-nat-26.7.txt)
    pass judge_rules(), with the outbound NAT line of "Automatic source NAT for Reflection" beside one too; one on
    no interface, from any address or to another host fails;
  - syslog-syntax: syslog-ng taking its configuration, refusing it, and the source not there; what it refuses
    without the source too is another file's: syslog-others warns of it, and the collection goes on; a syslog-ng that
    does not end, is ended or not started, and no room for the copy it is asked of, are no answer;
  - syslog-include: syslog-ng.conf including the folder, absolutely or relatively, and not;
  - in use while on with a domain controller; switch() applies the source, restarts syslog-ng where in use or it
    changed, and reloads the filter; residue();
  - config.xml read whole while a save of it is under way; one that cannot be read as the collection comes back on
    leaves the switch to be done again, and the next look writes the source;
  - syslogng.py apply takes the source away while the collection is off;
  - with PHP: the hook registers no redirect while it is off, and keeps what it caught.

    python3 tools/test-selfcheck.py
"""
import errno
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ['SELFCHECK_RECORD'] = ''     # nothing switched off by the self-check, wherever this runs
sys.path.insert(0, os.path.join(ROOT, 'src', 'opnsense', 'scripts', 'useridentity'))
import selfcheck                                                         # noqa: E402
import selfcheck_core as core                                            # noqa: E402
import settings                                                          # noqa: E402
import syslogng                                                          # noqa: E402

FAILED = []
WORK = tempfile.mkdtemp(prefix='useridentity-selfcheck-')


def ok(cond, what):
    print('%s %s' % ('ok  ' if cond else 'FAIL', what))
    if not cond:
        FAILED.append(what)


with open(os.path.join(ROOT, 'tools', 'fixtures', 'selfcheck-nat-26.7.txt'), encoding='utf-8') as handle:
    NAT = [line.rstrip('\n') for line in handle if 'User Identity: ' in line]
ok(len(NAT) == 2 and selfcheck.judge_rules([], {'nat': NAT}) == [], 'the redirects as core 26.7 writes them pass')
for what, line in (('on no interface', NAT[0].replace('rdr pass on igb1 ', 'rdr pass ')),
                   ('from any address', NAT[0].replace('from {192.0.2.53}', 'from {any}')),
                   ('to another host', NAT[0].replace('-> 127.0.0.1', '-> 192.0.2.99')),
                   ('without pass', NAT[0].replace('rdr pass', 'rdr'))):
    ok(selfcheck.judge_rules([], {'nat': [line]}) != [], 'a redirect %s fails' % what)
# as ForwardRule.php's rdr_nat writes it where system/enablenatreflectionhelper is set
HELPER = 'nat on igb1 inet proto tcp from (igb1:network) to {127.0.0.1} port {5141} -> (igb1) port 1024:65535 # User Identity: x'
ok(selfcheck.judge_rules([], {'nat': [NAT[0], HELPER]}) == [], 'the outbound NAT line OPNsense adds for reflection is no redirect')
ok(selfcheck.judge_rules([], {'nat': [NAT[0].replace('rdr pass', 'rdr'), HELPER]}) != [], '... and hides none written otherwise')

# ------------------------------------------------------------------------------- syslog-ng
syslogng.CONF = os.path.join(WORK, 'syslog-ng.conf.d', 'useridentity.conf')
syslogng.MAIN = os.path.join(WORK, 'syslog-ng.conf')
asked, bad = [], []


def reads(args):
    """In syslog-ng's place: the file named and what it includes, refused where one of them holds a word of `bad`."""
    path = args[2].split('=', 1)[1]
    with open(path) as handle:
        text = handle.read()
    asked.append(args + [text])
    for name in [path] + [f for g in re.findall('@include "([^"]+)"', text) for f in sorted(glob.glob(os.path.join(WORK, g)))]:
        with open(name) as handle:
            words = [word for word in bad if word in handle.read()]
        if words:
            return 1, '\nError parsing source, %s in %s\n' % (words[0], os.path.basename(name))
    return 0, ''


real_ask, real_read = selfcheck.ask, settings.read
selfcheck.ask = reads
conf = {'read': True, 'enabled': True, 'dcs': ['192.0.2.53'], 'port': 514, 'local_port': 5141}
settings.read = lambda path=None: dict(conf)
ok('could not be asked' in selfcheck.syslog_syntax() and asked == [], 'no syslog-ng.conf at all fails, syslog-ng not asked')
open(syslogng.MAIN, 'w').write('@version: 4.8\n@include "%s/*.conf"\n' % os.path.dirname(syslogng.CONF))
for enabled in (True, False):
    conf['enabled'] = enabled
    ok(selfcheck.syslog_syntax() == '' and asked[-1][1] == '--syntax-only' and asked[-1][3].startswith('@version: 4.8\n@include ')
       and asked[-1][3].endswith(syslogng.content(conf)),
       'no source there, the collection %s: syslog-ng asked of its configuration with the source after it'
       % ('in use' if enabled else 'not in use'))
    copy = asked[-1][2].split('=', 1)[1]
    ok(copy != syslogng.MAIN and not os.path.exists(copy), 'in a file of its own, which is gone after it')
bad[:] = ['s_useridentity']
ok('Error parsing source' in selfcheck.syslog_syntax(), 'syslog-ng refusing it fails: switched off, the part stays off')
bad.clear()
conf['enabled'] = True
os.makedirs(os.path.dirname(syslogng.CONF))
open(syslogng.CONF, 'w').write('source s_useridentity { };\n')
ok(selfcheck.syslog_syntax() == '' and asked[-1][1:3] == ['--syntax-only', '--cfgfile=' + syslogng.MAIN],
   'syslog-ng takes its whole configuration with the source: passes')
bad[:] = ['s_useridentity']
ok('Error parsing source, s_useridentity in useridentity.conf' in selfcheck.syslog_syntax() and selfcheck.syslog_others() == '',
   'syslog-ng refusing it fails, with its first line: %s' % selfcheck.syslog_syntax())
other = os.path.join(os.path.dirname(syslogng.CONF), 'other.conf')
open(other, 'w').write('destination d_other { broken };\n')
whole = open(syslogng.MAIN).read()
for main_text in (whole, '@version: 4.8\n@include "syslog-ng.conf.d/*.conf"\n'):
    open(syslogng.MAIN, 'w').write(main_text)
    for words, there in ((['broken'], True), (['broken', 's_useridentity'], True), (['broken'], False)):
        bad[:] = words
        if not there:
            os.rename(syslogng.CONF, syslogng.CONF + '.away')
        ok(selfcheck.syslog_syntax() == '' and 'broken in other.conf' in selfcheck.syslog_others(),
           'refused without the source too, %s, the source there %s: no fault of the collection, and said (%s)'
           % (' and '.join(words), there, selfcheck.syslog_others()))
        if not there:
            os.rename(syslogng.CONF + '.away', syslogng.CONF)
    copy = next(a[2].split('=', 1)[1] for a in reversed(asked) if a[2].endswith('/syslog-ng.conf') and syslogng.MAIN not in a[2])
    ok(not os.path.exists(os.path.dirname(copy)) and sorted(os.listdir(os.path.dirname(syslogng.CONF))) == ['other.conf', 'useridentity.conf'],
       'asked with links in a folder of its own, gone after it; syslog-ng\'s own folder as it was')


def syntax_result():
    return core.results_of('syslog-syntax', 'collect', selfcheck.syslog_syntax)


def raising(error):
    def stand_in(*_args, **_kw):
        raise error
    return stand_in


real, syslogng.without = syslogng.without, raising(OSError('not to be read'))
ok('Error parsing source' in selfcheck.syslog_syntax(), 'not to be told whose fault it is: the collection\'s, or syslog-ng may not start again')
full = OSError(errno.ENOSPC, 'No space left on device')
syslogng.without = raising(full)
got = [syntax_result()]
syslogng.without = real
# no source there: the copy it is asked of cannot be made
os.rename(syslogng.CONF, syslogng.CONF + '.away')
real, syslogng.tempfile.NamedTemporaryFile = syslogng.tempfile.NamedTemporaryFile, raising(full)
got.append(syntax_result())
syslogng.tempfile.NamedTemporaryFile = real
os.rename(syslogng.CONF + '.away', syslogng.CONF)
ok([(r['ok'], 'No space left' in r['reason']) for r in got] == [(None, True)] * 2,
   'no room for the copy syslog-ng is asked of: no answer, the part stays as it is (%s)' % got[0]['reason'])
# syslog-ng itself, asked through the kit
real_run, selfcheck.ask = core.run, real_ask


def ended(status, stderr=''):
    return lambda argv, timeout=60, **kw: subprocess.CompletedProcess(argv, status, '', stderr)


for what, stand_in, want in (
        ('does not end', raising(subprocess.TimeoutExpired('syslog-ng', 60)), 'did not end'),
        ('is ended', ended(-9), 'signal 9'),
        ('misses a library', ended(1, 'ld-elf.so.1: Shared object "libivykis.so.0" not found, required by "syslog-ng"'), 'libivykis'),
        ('has no memory to start', raising(OSError(errno.ENOMEM, 'Cannot allocate memory')), 'Cannot allocate')):
    core.run = stand_in
    result = syntax_result()
    ok(result['ok'] is None and want in result['reason'], 'a syslog-ng that %s: no answer (%s)' % (what, result['reason']))
core.run = ended(1, 'Error parsing source\n')
result = syntax_result()
ok(result['ok'] is True, 'one that refuses the rest too, as it refuses the whole: another file\'s fault still')
core.run = lambda argv, timeout=60, **kw: ended(int(argv[2].endswith(syslogng.MAIN)), 'Error parsing source\n')(argv)
result = syntax_result()
ok(result['ok'] is False and 'Error parsing source' in result['reason'], 'one that refuses the source alone fails (%s)' % result['reason'])
core.run = raising(FileNotFoundError(errno.ENOENT, 'No such file or directory', syslogng.SYSLOG_NG))
result = syntax_result()
ok(result['ok'] is False and 'could not be asked' in result['reason'], 'none there at all fails (%s)' % result['reason'])
core.run, selfcheck.ask = real_run, reads
conf['dcs'] = []
del asked[:]
ok(selfcheck.syslog_others() == '' and asked == [], 'not in use: another file\'s fault not looked for')
conf['dcs'] = ['192.0.2.53']
os.remove(other)
bad.clear()

for text, want in (('@include "%s/*.conf"\n' % os.path.dirname(syslogng.CONF), ''),
                   ('@include "syslog-ng.conf.d/*.conf"\n', ''),
                   ('@version: 4.8\n', 'no longer includes')):
    open(syslogng.MAIN, 'w').write(text)
    got = selfcheck.syslog_include()
    ok(got == '' if not want else want in got, 'syslog-ng.conf %s: %s' % (text.strip(), got or 'passes'))
ok(selfcheck.in_use() == {'collect': True}, 'in use while on with a domain controller')
conf['dcs'] = []
ok(selfcheck.in_use() == {'collect': False} and selfcheck.syslog_include() == '', 'not without one, and the include not looked at')

ran = []
answer = {'changed': True, 'written': False}
configd = {'syslog': 'OK', 'filter': 'OK'}
core.TRY_AGAIN = 0
APPLY = [core.PYTHON, os.path.join(selfcheck.HERE, 'syslogng.py'), 'apply']
RESTART = [core.CONFIGCTL, '-w', str(core.CONFIGD_WAIT), 'syslog', 'restart']
RELOAD = [core.CONFIGCTL, '-w', str(core.CONFIGD_WAIT), 'filter', 'reload', 'skip_alias']


def runs(argv, timeout=60, **kw):
    ran.append(argv)
    return subprocess.CompletedProcess(argv, 0, configd[argv[3]] if argv[0] == core.CONFIGCTL else json.dumps(answer), '')


core.run = runs
selfcheck.switch('collect', True)
ok(ran == [APPLY, RESTART, RELOAD], 'switch(): the source applied, syslog-ng restarted, the filter reloaded')
ran.clear()
answer['changed'] = False
selfcheck.switch('collect', False)
ok(ran == [APPLY, RELOAD], 'syslog-ng not restarted where nothing changed and nothing is collected')
conf['dcs'] = ['192.0.2.53']
answer.update(reason='port 5141 on 127.0.0.1 is in use by nc', held_by=['nc'])
ran.clear()
try:
    selfcheck.switch('collect', False)
    ok(False, 'back on, a port another program holds is an error')
except RuntimeError as error:
    ok('in use by nc' in str(error) and ran == [APPLY, RELOAD],
       'back on, a port another program holds is an error with its reason, syslog-ng not restarted for it')
answer.update(reason='port 5141 on 127.0.0.1 is in use by syslog-ng', held_by=['syslog-ng'])
ran.clear()
try:
    selfcheck.switch('collect', False)
    ok(False, 'back on, a source not written is an error')
except RuntimeError as error:
    ok('in use by syslog-ng' in str(error) and ran == [APPLY, RESTART, RELOAD] * 2,
       'back on, a source not written is an error with its reason, after a second try behind the restart')
ran.clear()
core.run = lambda argv, timeout=60, **kw: (answer.update(written=True, changed=True) if argv == APPLY and len(ran) > 1 else None) \
    or runs(argv)
selfcheck.switch('collect', False)
ok(ran == [APPLY, RESTART, RELOAD] * 2, 'the restart freed its port: written by the second try, no error')
core.run = runs
answer.update(changed=False, written=True)
ran.clear()
selfcheck.switch('collect', False)
ok(ran == [APPLY, RESTART, RELOAD], 'in use it is, whether the source changed now or at an earlier look')
configd['syslog'] = 'Error (1)'
ran.clear()
try:
    selfcheck.switch('collect', True)
    ok(False, 'a restart of syslog-ng that failed is an error')
except RuntimeError as error:
    ok('syslog restart: Error (1)' in str(error) and ran == [APPLY] + [RESTART] * core.TRIES + [RELOAD],
       'a restart of syslog-ng that failed is an error, after the filter was reloaded all the same')
conf['dcs'] = []
core.rules_debug_has = lambda marker, path=None: False
ok(selfcheck.residue('collect'), 'the source still there is a residue')
os.remove(syslogng.CONF)
ok(not selfcheck.residue('collect'), 'gone, and no redirect: none')

# ------------------------------------------------------------------- config.xml while it is saved
settings.CONFIG = os.path.join(WORK, 'config.xml')
WHOLE = ('<opnsense><OPNsense><UserIdentity><general><enabled>1</enabled><domain_controllers>192.0.2.53</domain_controllers>'
         '</general></UserIdentity></OPNsense></opnsense>')
# as OPNsense's Config::save() writes it: the lock taken, the file emptied, and written a while later
SAVE = ('import fcntl, sys, time\n'
        'handle = open(sys.argv[1], "r+")\n'
        'fcntl.flock(handle, fcntl.LOCK_EX)\n'
        'if sys.argv[3] == "save": handle.truncate(0)\n'
        'print("held", flush=True)\n'
        'time.sleep(float(sys.argv[4]))\n'
        'if sys.argv[3] == "save": handle.write(sys.argv[2])\n'
        'handle.close()\n')


def saving(what, seconds):
    held = subprocess.Popen([sys.executable, '-c', SAVE, settings.CONFIG, WHOLE, what, str(seconds)], stdout=subprocess.PIPE, text=True)
    held.stdout.readline()
    return held


for read in (real_read, settings.aliases, settings.interface_addresses):
    open(settings.CONFIG, 'w').write(WHOLE.replace('<OPNsense>', '<interfaces><lan><ipaddr>192.0.2.1</ipaddr></lan></interfaces><OPNsense>'
                                                   '<Firewall><Alias><aliases><alias><name>uid_a</name></alias></aliases></Alias></Firewall>'))
    WHOLE = open(settings.CONFIG).read() if 'uid_a' not in WHOLE else WHOLE
    held = saving('save', 0.6)
    empty = os.path.getsize(settings.CONFIG)
    got = read()
    held.wait()
    ok(empty == 0 and bool(got.get('read', got)), '%s() while OPNsense saves config.xml: waits for it, and reads it whole' % read.__name__)
real_wait, settings.WAIT = settings.WAIT, 0.3
held = saving('hold', 5)
began = time.monotonic()
got = real_read()
ok(got['read'] and got['dcs'] == ['192.0.2.53'] and 0.2 < time.monotonic() - began < 4, 'its lock held for longer than that: read all the same, after the wait')
held.kill()
held.wait()

# the collection back on while config.xml cannot be read: the switch is not done, and the next look does it
settings.read = real_read
os.makedirs(os.path.dirname(syslogng.CONF), exist_ok=True)
applied = []


def applies(argv, timeout=60, **kw):
    if argv != APPLY:
        return subprocess.CompletedProcess(argv, 0, 'OK', '')
    applied.append(syslogng.apply(status_path=os.path.join(WORK, 'syslog.json'),
                                  run=lambda args: (0, '')))
    return subprocess.CompletedProcess(argv, 0, json.dumps(applied[-1]), '')


core.run = applies
open(settings.CONFIG, 'w').close()
try:
    selfcheck.switch('collect', False)
    ok(False, 'config.xml not read as the collection comes back on is an error')
except RuntimeError as error:
    ok('config.xml could not be read' in str(error) and not os.path.exists(syslogng.CONF) and len(applied) == core.TRIES,
       'config.xml not read as the collection comes back on: asked again, then an error, so the switch stays due (%s)' % error)
open(settings.CONFIG, 'w').write(WHOLE)
selfcheck.switch('collect', False)
ok(os.path.exists(syslogng.CONF) and applied[-1]['written'], '... and the next look writes the source')
os.remove(syslogng.CONF)
# read by syslogng.py and not by the look after it: not taken for a collection that is not in use
answer.update(written=False, changed=False, reason='port 5141 on 127.0.0.1 is in use by nc', held_by=['nc'])
core.run, settings.read = runs, lambda path=None: {'read': False, 'enabled': False, 'dcs': []}
configd['syslog'] = 'OK'
try:
    selfcheck.switch('collect', False)
    ok(False, 'settings not read after the source was not written is an error')
except RuntimeError as error:
    ok('in use by nc' in str(error), 'a source not written, and the settings not read after it: an error, never taken for not in use')
settings.WAIT = real_wait

# --------------------------------------------------------------------------- syslogng.py, off
record = os.path.join(WORK, 'selfcheck.json')
with open(record, 'w') as h:
    json.dump({'off': {'collect': {'since': 1}}}, h)
os.environ['SELFCHECK_RECORD'] = record
open(syslogng.CONF, 'w').write('source s_useridentity { };\n')
got = syslogng.apply(conf={'read': True, 'enabled': True, 'dcs': ['192.0.2.53'], 'local_port': 15514},
                     status_path=os.path.join(WORK, 'syslog.json'))
ok(not os.path.exists(syslogng.CONF) and got['reason'] == 'switched off by the self-check' and got['changed'],
   'syslogng.py takes its source away while the collection is off, and says it changed')
os.environ['SELFCHECK_RECORD'] = ''

# ------------------------------------------------------------------------- PHP: the hook in safe mode
PHP = shutil.which('php')
if PHP is None:
    ok(True, 'no php here: the hook is not run')
else:
    source = os.path.join(WORK, 'source.json')
    json.dump({'written': True, 'port': 15514}, open(source, 'w'))
    harness = os.path.join(WORK, 'hook.php')
    with open(harness, 'w') as h:
        h.write(r'''<?php
namespace OPNsense\UserIdentity { class Ports { public static function served($s) { return [22, 53, 443]; } } }
namespace {
define('USERIDENTITY_SELFCHECK_RECORD', $argv[2]);
define('USERIDENTITY_SOURCE', $argv[3]);
$used = ($argv[4] ?? '') !== 'unused';
$config = ['OPNsense' => ['UserIdentity' => ['general' => $used ? ['enabled' => '1', 'port' => '514',
  'domain_controllers' => '192.0.2.53', 'interfaces' => 'lan'] : ['enabled' => '0']]], 'interfaces' => ['lan' => ['enable' => '1', 'if' => 'igb1']], 'system' => []];
require $argv[1];
$fw = new class { public $n = 0; public $refuse = false; public $last = null;
  public function registerForwardRule($p, $c) { if ($this->refuse) { throw new \Exception('refused'); } $this->n++;
    $this->last = $c['from'] . ' ' . $c['local-port']; } };
$fw->refuse = ($argv[4] ?? '') === 'refuse';
useridentity_firewall($fw);
echo json_encode([$fw->n, $GLOBALS['useridentity_selfcheck_error'] ?? null, $fw->last]);
}
''')
    hook = os.path.join(ROOT, 'src', 'etc', 'inc', 'plugins.inc.d', 'useridentity.inc')

    def hook_run(rec, *extra):
        out = subprocess.run([PHP, harness, hook, rec, source] + list(extra), capture_output=True, text=True)
        try:
            return json.loads(out.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            return out.stdout + out.stderr

    none = os.path.join(WORK, 'no-record.json')
    ok(hook_run(record) == [0, None, None], 'the hook registers no redirect while the collection is off')
    ok(hook_run('') == [1, None, '192.0.2.53 15514'], 'with the record not read it registers the redirect')
    ok(hook_run('', 'refuse') == [0, 'refused', None], 'what it catches it keeps for the dry run')
    json.dump({'written': False, 'port': 15514, 'reason': 'switched off by the self-check'}, open(source, 'w'))
    ok(hook_run('') == [1, None, '192.0.2.53 15514'], 'the dry run looks at the redirect with the source taken away too')
    ok(hook_run(none) == [0, None, None], 'pf\'s own run registers none to a source that is not there')
    os.remove(source)
    ok(hook_run('', 'unused') == [1, None, '192.0.2.1 5141'],
       'the collection never used: the dry run looks at one from a documentation address')
    ok(hook_run(none, 'unused') == [0, None, None], 'pf\'s own run registers none')

shutil.rmtree(WORK, ignore_errors=True)
print('%d failed' % len(FAILED) if FAILED else 'all passed')
sys.exit(1 if FAILED else 0)
