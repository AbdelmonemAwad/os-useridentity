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
"""The receiving end: OPNsense's own syslog-ng, with a source of the plugin's on
127.0.0.1 that the domain controllers' lines reach through the pf redirect the firewall hook registers
- os-xgs-npu's way for the coprocessor's log - and from it to the collector's socket. A file of
syslog-ng's include directory, /usr/local/etc/syslog-ng.conf.d/useridentity.conf, which OPNsense's
syslog-ng.conf includes.

One source that cannot bind stops syslog-ng whole, and every log of OPNsense's with it (os-xgs-npu,
xgs.inc). So the file is written only when the port is one a source may take - 1024 to 65535, not
5140, os-xgs-npu's - with no other program listening on it (sockstat); else it is taken away, and the
page says why. And it stays only when syslog-ng reads its whole configuration with it (syslog-ng
--syntax-only): when syslog-ng does not, the file that was there before is put back - none, when there
was none - and syslog-ng is not restarted, since the refusal may be another file's and a restart would
then stop it whole; no redirect is registered until a check passes. Off, or with no domain controller
named, it is taken away too. The source is a source of its
own, never s_all, so none of OPNsense's filters files the lines: no event is written to a log.

What was done is kept in /var/db/os-useridentity/syslog.json, which the firewall hook reads: the
redirect is registered only while the source is there, so no line goes to a port another program holds.

    syslogng.py apply    write or take away the file; JSON: written, changed, port, reason. The caller
                         restarts syslog-ng when changed (configctl syslog restart).
    syslogng.py status   what syslog.json says
"""

import json
import os
import re
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine                                                            # noqa: E402
import safemode                                                          # noqa: E402
import settings                                                          # noqa: E402

CONF = '/usr/local/etc/syslog-ng.conf.d/useridentity.conf'
MAIN = '/usr/local/etc/syslog-ng.conf'
STATUS = engine.STATE + '/syslog.json'
SOCKET = '/var/run/useridentity.sock'
SYSLOG_NG = '/usr/local/sbin/syslog-ng'
SOCKSTAT = '/usr/bin/sockstat'
TAKEN = (5140,)

TEMPLATE = '''# os-useridentity: the domain controllers' logon events (scripts/useridentity/syslogng.py writes
# this file, and takes it away when the plugin is off). pf redirects port %(port)d of the chosen
# interfaces, from the named domain controllers alone, to this source; each line goes to the
# collector as "$SOURCEIP $MSG", and to no log file. The collector's socket is opened again one
# second after the collector is back, not after syslog-ng's 60. What the collector has not read yet
# waits in this end's send buffer: 1 MB of it, some 800 lines, for FreeBSD's own 16 KB hold a dozen,
# and syslog-ng drops what finds no room. A line is cut at 8192 bytes, the longest datagram FreeBSD
# takes: a longer one would be sent again and again, with every line after it waiting.
source s_useridentity {
    network(ip("127.0.0.1") port(%(local)d) transport("tcp") flags(no-parse) log-msg-size(65536)
            max-connections(64));
};

destination d_useridentity {
    unix-dgram("%(socket)s" template("${SOURCEIP} ${MSG}") time-reopen(1)
               so-sndbuf(1048576) truncate-size(8192));
};

log {
    source(s_useridentity);
    destination(d_useridentity);
};
'''


def content(conf):
    return TEMPLATE % {'port': conf['port'], 'local': conf['local_port'], 'socket': SOCKET}


def listeners(port, run=None):
    """[(command, local address)] of the TCP listeners on the port, from sockstat; None when it cannot
    be read."""
    run = run or _run
    status, out = run([SOCKSTAT, '-46', '-l', '-q', '-P', 'tcp', '-p', str(port)])
    if status != 0:
        return None
    found = []
    for line in out.splitlines():
        words = line.split()
        if len(words) >= 6 and words[5].rsplit(':', 1)[-1] == str(port):
            found.append((words[1], words[5]))
    return found


def _run(args):
    try:
        done = subprocess.run(args, capture_output=True, text=True, errors='replace', timeout=60)
    except (OSError, subprocess.SubprocessError) as error:
        return 1, str(error)
    return done.returncode, (done.stdout or '') + (done.stderr or '')


def read(path):
    try:
        with open(path, encoding='utf-8') as handle:
            return handle.read()
    except OSError:
        return None


def remove(path):
    try:
        os.unlink(path)
        return True
    except OSError:
        return False


def apply(conf=None, path=None, status_path=None, run=None, now=None):
    """Write or take away the source - see the top - and say what was done."""
    conf = conf if conf is not None else settings.read()
    path, status_path = path or CONF, status_path or STATUS
    run = run or _run
    now = int(now if now is not None else time.time())
    before = read(path)
    port = conf['local_port']
    out = {'written': False, 'changed': False, 'port': port, 'reason': '', 'at': now}

    def away(reason):
        out['reason'] = reason
        out['changed'] = remove(path) or out['changed']
        return out

    if not conf['read']:
        # nothing done: whoever asked asks again, as the self-check does that switches the collection off or on
        out['reason'] = 'config.xml could not be read: left as it was'
        out.update(status='failed', message=out['reason'])
        out['written'] = before is not None
        return finish(out, status_path)
    if not conf['enabled']:
        return finish(away('off'), status_path)
    if safemode.off('collect'):
        # the self-check (selfcheck.py) switched the collection off: the source taken away until a check passes
        return finish(away('switched off by the self-check'), status_path)
    if not conf['dcs']:
        return finish(away('no domain controller named'), status_path)
    if not 1024 <= port <= 65535 or port in TAKEN:
        return finish(away('port %d may not be used' % port), status_path)
    held = listeners(port, run)
    if held is None:
        return finish(away('sockstat could not be read, so port %d is not known to be free' % port), status_path)
    ours = before is not None and 'port(%d)' % port in before
    others = sorted({command for command, _ in held if not (command == 'syslog-ng' and ours)})
    if others:
        out['held_by'] = others
        return finish(away('port %d on 127.0.0.1 is in use by %s' % (port, ', '.join(others))), status_path)
    want = content(conf)
    # the file as it was, and syslog-ng not listening on it: it was not restarted since, and is to be
    out['changed'] = before == want and not held
    if before != want:
        try:
            put(path, want)
        except OSError as error:
            remove(path + '.new')
            return finish(away('not written: %s' % error), status_path)
        out['changed'] = True
    status, said = run([SYSLOG_NG, '--syntax-only', '--cfgfile=' + MAIN])
    if status != 0:
        # The refusal may be another file's, and a restart would then stop syslog-ng whole, with every
        # log: so what was there before is put back - no file, when there was none - and nothing is said
        # changed, so syslog-ng is not restarted; the redirect waits for a check that passes.
        first = next((line.strip() for line in said.splitlines() if line.strip()), 'no reason given')
        out['reason'] = 'syslog-ng refused its configuration with it: %s' % first[:200]
        out['changed'] = False
        if before is None:
            remove(path)
        elif before != want:
            try:
                put(path, before)
            except OSError:
                remove(path + '.new')
                remove(path)
        return finish(out, status_path)
    out['written'] = True
    return finish(out, status_path)


def trial(conf, run=None):
    """(status, what it said) of syslog-ng reading its whole configuration with the source in it, for the
    self-check, while the source is not there: switched off, or not applied. syslog-ng.conf with the source after
    it, in a file of its own that only syslog-ng --syntax-only reads and that is taken away again. OSError where that
    cannot be made."""
    with open(MAIN, 'rb') as handle:
        main_text = handle.read()
    with tempfile.NamedTemporaryFile(prefix='useridentity.', suffix='.conf') as handle:
        handle.write(main_text + b'\n' + content(conf).encode())
        handle.flush()
        return (run or _run)([SYSLOG_NG, '--syntax-only', '--cfgfile=' + handle.name])


def included():
    """The start of the line of syslog-ng.conf that includes the folder the source is written in: absolute, or
    relative to syslog-ng.conf's own folder, as syslog-ng takes either."""
    folder = os.path.dirname(CONF)
    return re.compile(r'^(\s*@include\s+")(?:%s|%s)/' % (re.escape(folder), re.escape(os.path.basename(folder))), re.M)


def without(run=None):
    """(status, what it said) of syslog-ng reading its whole configuration but for the plugin's source, for the
    self-check: what it refuses so too is not the source's fault. Where the source is there, a copy of syslog-ng.conf
    that includes links to the folder's other files, in a folder that is taken away again. OSError where that cannot
    be made."""
    run = run or _run
    if not os.path.exists(CONF):
        return run([SYSLOG_NG, '--syntax-only', '--cfgfile=' + MAIN])
    folder, ours = os.path.split(CONF)
    with open(MAIN, encoding='utf-8', errors='surrogateescape') as handle:
        main_text = handle.read()
    with tempfile.TemporaryDirectory(prefix='useridentity.') as there:
        others = os.path.join(there, 'conf.d')
        os.mkdir(others)
        for name in os.listdir(folder):
            if name != ours:
                os.symlink(os.path.join(folder, name), os.path.join(others, name))
        copy = os.path.join(there, 'syslog-ng.conf')
        with open(copy, 'w', encoding='utf-8', errors='surrogateescape') as handle:
            handle.write(included().sub(lambda found: found.group(1) + others + '/', main_text))
        return run([SYSLOG_NG, '--syntax-only', '--cfgfile=' + copy])


def put(path, text):
    """The file written beside it and put in place in one step, 0644 as syslog-ng's others; raises OSError."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + '.new', 'w', encoding='utf-8') as handle:
        handle.write(text)
    os.chmod(path + '.new', 0o644)
    os.replace(path + '.new', path)


def finish(out, status_path):
    try:
        engine.write_json(status_path, out, mode=0o644)
    except OSError:
        pass
    return out


def main(argv):
    if argv[1:2] == ['apply']:
        print(json.dumps(apply()))
        return 0
    if argv[1:2] == ['status']:
        print(json.dumps(engine.read_json(STATUS, {})))
        return 0
    print('usage: syslogng.py apply|status', file=sys.stderr)
    print('syslogng.py, from os-useridentity (https://github.com/AbdelmonemAwad/os-useridentity)', file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
