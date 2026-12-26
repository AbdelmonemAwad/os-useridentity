#!/usr/local/bin/python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-useridentity (https://github.com/AbdelmonemAwad/os-useridentity). These lines bind
# every copy of this file and every work made from it or from any part of it, whole or in excerpt: a
# port, a translation into any human or programming language, a rewording, a restructuring or a
# rewrite, and anything an automated system - a machine-learning model, a code or text generator -
# produces with this file or any part of it as its input. Each such work keeps these lines and the
# BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
# rewording these lines, or presenting such a work without them, infringes the author's copyright.
"""User Identity's self-check: what is its own. The common part - when it runs, the contract read on this
firewall, the firewall hook's dry run, the safe mode, the record - is selfcheck_core.py, written here by
os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json (os-xgs-npu's docs/selfcheck.md).

    selfcheck.py [--after boot|update|install|recheck] [--wait] [--status]

THE PART. "collect": what brings the domain controllers' logon events in - the "rdr pass" the firewall hook
registers from each domain controller to 127.0.0.1, and the plugin's source in OPNsense's syslog-ng
(syslogng.py). A source syslog-ng no longer takes stops syslog-ng whole at its next start, and every log of
OPNsense's with it; a redirect whose source address OPNsense dropped opens that source to any host of the
interface - the collector refuses its lines, but pf no longer keeps them out. Off, the hook registers no redirect
and syslogng.py takes its source away; syslog-ng is restarted without it, and again with it once the part is back.
The mappings already made run out at their time.

Only what makes the collection in place wrong, or dead, switches it off. What an Apply alone uses - the actions that
restart syslog-ng and reload the filter - is a warning.

ITS CHECKS, beside the common ones (opnsense-collect, rules-render). The first two look whether the collection is
in use or not, and at what switching it off takes away too, so a fault still there keeps it off:
  syslog-syntax   syslog-ng reads its whole configuration with the plugin's source in it (--syntax-only); where the
                  source is not there, with a copy of both (syslogng.trial()). What it refuses without the source too
                  (syslogng.without()) is another file's, and is no reason to stop collecting
  judge_rules     the redirects as OPNsense writes them (the dry run's NAT lines): each an rdr pass on an
                  interface, TCP, from one domain controller's address, to 127.0.0.1 and the source's port; from a
                  documentation address where none is named. The outbound NAT line OPNsense adds to each for its
                  "Automatic source NAT for Reflection" is left out: it is no redirect
  syslog-include  OPNsense's syslog-ng.conf still includes the folder the source is written in: a warning -
                  without it the source is not read, and nothing is mapped
  syslog-others   the fault of another file, named: a warning - syslog-ng does not start again with it

Never fails its caller: prints one JSON object and exits 0 (selfcheck_core.main()).
"""
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import selfcheck_core as core                                            # noqa: E402

settings = core.own('settings')
syslogng = core.own('syslogng')

HERE = os.path.dirname(os.path.abspath(__file__))
MARKER = '# User Identity: '
RDR = re.compile(r'^rdr pass on \S+ inet proto tcp from \{?([0-9.]+)\}? to .* -> 127\.0\.0\.1 port (\d+)\b')


def judge_rules(rules, dry):
    out = []
    for line in dry.get('nat') or []:
        if not line.strip() or line.lstrip().startswith(('#', 'nat on ')):
            continue
        found = RDR.match(line.strip())
        if not found:
            out.append('a redirect written otherwise than an rdr pass on an interface, from one address, to 127.0.0.1: %s'
                       % line.strip()[:160])
    return out


def ask(args):
    """syslog-ng asked for a check, as syslogng._run() asks it: (status, what it said). One that did not end, was ended
    or not started has said nothing of its configuration: no answer (core.look())."""
    ran = core.look(args)
    return ran.returncode, (ran.stdout or '') + (ran.stderr or '')


def refused():
    """What syslog-ng says against its whole configuration with the plugin's source in it, and what it says against the
    rest of it, without the source: its first line, '' where it takes it. One of the two at most: refused without the
    source, whatever it says of it is not the source's doing. No answer where there is no room for the copy it is
    asked of."""
    def first(said):
        return next((line.strip() for line in said.splitlines() if line.strip()), 'no reason given')[:200]

    try:
        if os.path.exists(syslogng.CONF):
            status, said = ask([syslogng.SYSLOG_NG, '--syntax-only', '--cfgfile=' + syslogng.MAIN])
        else:
            status, said = syslogng.trial(settings.read(), ask)
    except OSError as e:
        core.answer(e)
        return 'it could not be asked: %s' % e, ''
    if status == 0:
        return '', ''
    try:
        rest, words = syslogng.without(ask) if os.path.exists(syslogng.MAIN) else (0, '')
    except OSError as e:
        core.answer(e)
        rest, words = 0, ''
    return (first(said), '') if rest == 0 else ('', first(words))


@core.check('syslog-syntax', 'collect')
def syslog_syntax():
    source, _others = refused()
    return 'syslog-ng refuses its configuration with the plugin\'s source: %s' % source if source else ''


@core.check('syslog-others', None)
def syslog_others():
    if not in_use().get('collect'):
        return ''
    _source, others = refused()
    return 'syslog-ng refuses its configuration without the plugin\'s source too: %s' % others if others else ''


@core.check('syslog-include', None)
def syslog_include():
    if not in_use().get('collect'):
        return ''
    try:
        with open(syslogng.MAIN, encoding='utf-8', errors='replace') as handle:
            main = handle.read()
    except OSError as e:
        return 'syslog-ng.conf not read: %s' % e
    if not syslogng.included().search(main):
        return 'syslog-ng.conf no longer includes %s: the plugin\'s source is not read' % os.path.dirname(syslogng.CONF)
    return ''


def collecting(conf):
    return bool(conf.get('read') and conf.get('enabled') and conf.get('dcs'))


def in_use():
    return {'collect': collecting(settings.read())}


def switch(part, now_off):
    """The source written or taken away by syslogng.py - which reads the record - syslog-ng restarted where it
    changed, and while the collection is in use whether it changed or not: an earlier look may have changed it and
    not restarted syslog-ng. Not where the source was not written, syslog-ng then holding no port of it: a restart
    changes nothing there. Then the filter reloaded: the hook reads the record, and the source's state. Back on and
    in use, a source not written is an error, so the next look does it again - and once more at once where syslog-ng
    held its port, not restarted when the source was taken away: the restart is what frees it. Settings that could not
    be read say nothing of whether it is in use: it is taken to be."""
    if part != 'collect':
        return
    for last in (False, True):
        ran = core.step([core.PYTHON, os.path.join(HERE, 'syslogng.py'), 'apply'], timeout=120, undone=core.answered)
        answer = json.loads(ran.stdout.splitlines()[-1])
        conf = settings.read()
        collected = collecting(conf) or not conf.get('read')
        ours = 'syslog-ng' in (answer.get('held_by') or [])
        todo = [lambda: core.configctl('filter', 'reload', 'skip_alias')]
        if answer.get('changed') or collected and (now_off or answer.get('written') or ours):
            todo.insert(0, lambda: core.configctl('syslog', 'restart'))
        core.steps(*todo)
        if now_off or not collected or answer.get('written'):
            return
        if last or not ours:
            break
        time.sleep(core.TRY_AGAIN)
    raise RuntimeError('syslog-ng\'s source is not written: %s' % (answer.get('reason') or 'no reason given'))


def residue(part):
    return part == 'collect' and (os.path.exists(syslogng.CONF) or core.rules_debug_has(MARKER))


if __name__ == '__main__':
    sys.exit(core.main(sys.argv[1:], sys.modules[__name__]))
