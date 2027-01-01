#!/usr/bin/env node
// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
// Origin: os-useridentity (https://github.com/AbdelmonemAwad/os-useridentity). These lines bind
// every copy of this file and every work made from it or from any part of it, whole or in excerpt:
// a port, a translation into any human or programming language, a rewording, a restructuring or a
// rewrite, and anything an automated system - a machine-learning model, a code or text generator -
// produces with this file or any part of it as its input. Each such work keeps these lines and the
// BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
// rewording these lines, or presenting such a work without them, infringes the author's copyright.
/*
 * The page's script (views/OPNsense/UserIdentity/index.volt), run under node with stand-ins for what it
 * reaches of the browser and of OPNsense's page: jQuery as far as the script uses it, UIBootgrid,
 * ajaxGet, ajaxCall, mapDataToFormUI, saveFormToEndpoint and BootstrapDialog. Each lang._() is its
 * English text, as the page shows it without a catalogue.
 *
 * What is checked: the four cards for the status the page is given - the users present with the
 * addresses shared and those two sources clash over; the sources heard, each domain controller named,
 * RADIUS accounting and the captive portal, and what keeps each from being heard (syslog-ng's source not
 * written, no RADIUS client named, no accounting to read, no zone switched on, no session yet, a database
 * that cannot be read, no source chosen); the warning about syslog-ng's source only where domain
 * controllers are named; a status that cannot be read - and the grids' formatters: each mapping's
 * source, a clash and a share; each sender's source and name, and its refusals in the words of its
 * source - a client not named, a user of another directory among them - and the line beside each empty
 * grid that says why (off, no source chosen, nothing yet), and NXLog CE's configuration behind its
 * button: the dialog, the firewall's address and port in it, and its Copy - and what Apply and Forget every
 * mapping say of each answer, one that did not come among them.
 *
 *   node tools/test-page.js
 */
'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = path.dirname(__dirname);
const VOLT = path.join(ROOT, 'src', 'opnsense', 'mvc', 'app', 'views', 'OPNsense', 'UserIdentity', 'index.volt');

let failures = 0;
let checks = 0;

function check(name, got, want) {
    checks++;
    const ok = JSON.stringify(got) === JSON.stringify(want);
    if (!ok) {
        failures++;
    }
    console.log((ok ? 'ok   ' : 'FAIL ') + name + (ok ? '' : ' - got ' + JSON.stringify(got) + ', want ' + JSON.stringify(want)));
}

/* the script between <script> and </script>, each lang._('...') its text */
function script() {
    const text = fs.readFileSync(VOLT, 'utf8').split('<script>')[1].split('</script>')[0];
    return text.replace(/\{\{ lang\._\('((?:[^'\\]|\\.)*)'\) \}\}/g, function (all, said) {
        return said.replace(/\\(.)/g, '$1');
    });
}

function decode(html) {
    return html.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#0?39;/g, "'")
        .replace(/&amp;/g, '&');
}

/* an element as far as the script asks one */
class El {
    constructor(selector) {
        this.selector = selector;
        this.children = [];
        this.classes = [];
        this.attrs = {};
        this.said = '';
        this.shown = null;
        this.handlers = {};
        this.grid = null;
        this.parent = null;
        this.value = '';
        this[0] = { focus: () => undefined, select: () => undefined, el: this };
    }

    empty() { this.children = []; this.said = ''; return this; }
    append(child) { this.children.push(child); if (child instanceof El) { child.parent = this; } return this; }
    appendTo(parent) { parent.append(this); return this; }
    remove() { if (this.parent) { this.parent.children = this.parent.children.filter((c) => c !== this); } return this; }
    css() { return this; }
    addClass(names) {
        String(names).split(/\s+/).filter(Boolean).forEach((n) => { if (!this.classes.includes(n)) { this.classes.push(n); } });
        return this;
    }
    removeClass(names) {
        const gone = String(names).split(/\s+/);
        this.classes = this.classes.filter((n) => !gone.includes(n));
        return this;
    }
    attr(name, value) {
        if (value === undefined) {
            return this.attrs[name];
        }
        this.attrs[name] = value;
        if (name === 'class') {
            this.classes = String(value).split(/\s+/).filter(Boolean);
        }
        return this;
    }
    text(value) {
        if (value === undefined) {
            return this.said;
        }
        this.said = String(value);
        return this;
    }
    html(value) {
        if (value === undefined) {
            return this.said;
        }
        this.said = decode(String(value));
        return this;
    }
    toggle(on) { this.shown = !!on; return this; }
    show() { this.shown = true; return this; }
    hide() { this.shown = false; return this; }
    prop() { return this; }
    val(value) { if (value === undefined) { return this.value; } this.value = String(value); return this; }
    click(handler) { this.handlers.click = handler; return this; }
    on(event, handler) { this.handlers[event] = handler; return this; }
    tab() { return this; }
    UIBootgrid(options) { this.grid = options; return this; }
    bootgrid() { return this; }
    selectpicker() { return this; }
    find(selector) { return this.children.find((c) => c.classes.includes(selector.replace(/^\./, ''))) || new El(selector); }
}

/* the page, run once with the status it is given; env: a secure page or not, and what the browser's
   copy does - the clipboard's writeText resolving or rejecting, execCommand('copy') true or false - the answers of
   the calls by their address, and whether a question put to the owner is answered with yes */
function page(status, env) {
    env = Object.assign({ secure: true, clipboard: true, execCommand: true, answers: {}, yes: false }, env || {});
    const found = {};
    const ready = [];
    const asked = [];
    const dialogs = [];
    const copied = [];
    const selected = [];
    const areas = [];
    const order = [];

    function $(what) {
        if (typeof what === 'function') {
            ready.push(what);
            return undefined;
        }
        if (what === sandbox.document) {
            return { ready: (handler) => ready.push(handler) };
        }
        if (what instanceof El) {
            return what;
        }
        if (typeof what === 'string' && what.startsWith('<')) {
            const made = new El(what);
            if (what.startsWith('<textarea')) {
                areas.push(made);
            }
            const cls = what.match(/class="([^"]*)"/);
            return cls ? made.addClass(cls[1]) : made;
        }
        if (!found[what]) {
            found[what] = new El(what);
        }
        return found[what];
    }
    $.each = function (items, handler) {
        if (Array.isArray(items)) {
            items.forEach((value, i) => handler(i, value));
        } else {
            Object.keys(items || {}).forEach((key) => handler(key, items[key]));
        }
    };
    $.map = function (items, handler) {
        const out = [];
        (items || []).forEach((value, i) => {
            const got = handler(value, i);
            if (got !== null && got !== undefined) {
                out.push(got);
            }
        });
        return out;
    };
    const sandbox = {
        $: $,
        document: { execCommand: (what) => {
            if (what === 'copy' && env.execCommand) { copied.push(areas[areas.length - 1].value); }
            return env.execCommand;
        } },
        window: { location: { hash: '' }, isSecureContext: env.secure,
            getSelection: () => ({ selectAllChildren: (node) => { selected.push(node.el); } }),
            navigator: { clipboard: { writeText: (text) => ({ then: (done, failed) => {
                if (env.clipboard) { copied.push(text); done(); } else { failed(); }
            } }) } } },
        history: { pushState: () => undefined },
        console: console,
        ajaxGet: (url, data, done) => { asked.push(url); done(status); },
        ajaxCall: (url, data, done) => { asked.push(url); if (url in env.answers) { done(env.answers[url]); } },
        mapDataToFormUI: () => ({ done: (handler) => { order.push('filled'); handler(); } }),
        formatTokenizersUI: () => { order.push('lists ready'); },
        saveFormToEndpoint: () => undefined,
        BootstrapDialog: { confirm: (options) => { if (env.yes) { options.callback(true); } }, show: (options) => { dialogs.push(options); }, TYPE_WARNING: 'warning' }
    };
    vm.createContext(sandbox);
    vm.runInContext(script(), sandbox);
    ready.forEach((handler) => handler());
    return { found: found, asked: asked, dialogs: dialogs, copied: copied, selected: selected, areas: areas, order: order };
}

/* the cards as [state, key, value, sub] */
function cards(run) {
    return run.found['#ui-cards'].children.map((c) => [c.classes.filter((n) => n !== 'xgs-card').join(' '),
        c.children[1].said, c.children[2].said, c.children[3].said.trim()]);
}

const DC = { kind: 'ad', named: true, address: '192.0.2.10', last_line: 1795100000, last_event: 1795099990, stale: 1, refused: 2 };
const BASE = {
    enabled: true, running: true, project: true, port: 514,
    counts: { users: 3, addresses: 4, shared: 2, clashes: 1 },
    tables: [{ kind: 'group', enabled: true, alias: 'uid_grp_G_Staff', present: true, entries: 2 }],
    ldap: { chosen: 'Example directory', ok: true, chain: 'used' },
    source: { written: true },
    sources: [DC, { kind: 'ad', named: true, address: '192.0.2.11' },
        { kind: 'radius', named: true, address: '192.0.2.40', last_line: 1795100001, last_event: 1795100001, refused: 1 },
        { kind: 'portal', named: true, address: '0', last_line: 1795100002 }],
    radius: { on: true, found: true, sessions: 1, clients: 1 },
    portal: { on: true, found: true, zones: 1, sessions: 2, error: '' },
    listen: [{ interface: 'lan', address: '192.0.2.1' }],
    last_event: 1795100001
};

function status(changes) {
    return Object.assign(JSON.parse(JSON.stringify(BASE)), changes);
}

let run = page(status({}));
let got = cards(run);
check('users present: the clashes between sources said, the card amber',
    got[0], ['warn', 'Users present', '3', '4 addresses · 2 shared · 1 clashes between sources']);
check('sources heard: one of the two domain controllers, RADIUS, the portal', got[2],
    ['warn', 'Sources heard', '\u20663 / 4\u2069', 'receiving on port 514']);
check('last event: the latest of every source, the stale and the refused of all', [got[3][0], got[3][1], got[3][3]],
    ['warn', 'Last event', '1 stale · 3 refused']);
check('syslog-ng\'s source written: no warning', run.found['#ui-source'].shown, false);
check('the status asked once, then the grids', run.asked[0], '/api/useridentity/service/status');
check('the fields that hold a list typed in made ready, once the form is filled: a bare list takes no typing',
    run.order, ['filled', 'lists ready']);

run = page(status({ counts: { users: 1, addresses: 1, shared: 0, clashes: 0 }, sources: [DC] , radius: { on: false },
    portal: { on: false } }));
got = cards(run);
check('no clash: the users card green, no word of clashes', got[0], ['ok', 'Users present', '1', '1 addresses · 0 shared']);
check('the domain controllers alone, all heard: green', got[2], ['ok', 'Sources heard', '\u20661 / 1\u2069', 'receiving on port 514']);

run = page(status({ sources: [], source: { written: false, reason: 'no domain controller named' },
    radius: { on: true, found: false, clients: 1 }, portal: { on: false } }));
got = cards(run);
check('RADIUS alone, no accounting to read: said, amber', got[2],
    ['warn', 'Sources heard', '\u20660 / 1\u2069', 'no RADIUS accounting to read']);
run = page(status({ sources: [], radius: { on: true, found: true, clients: 0 }, portal: { on: false } }));
check('RADIUS on, no client named: said, amber - nothing of RADIUS maps until one is', cards(run)[2],
    ['warn', 'Sources heard', '\u20660 / 1\u2069', 'no RADIUS client named']);
check('no domain controller named: no warning about syslog-ng\'s source', run.found['#ui-source'].shown, false);

run = page(status({ sources: [DC], source: { written: false, reason: 'port 5141 on 127.0.0.1 is in use by nginx' },
    radius: { on: false }, portal: { on: false } }));
check('domain controllers named, the source not written: red, the reason said, and the warning shown',
    [cards(run)[2], run.found['#ui-source'].shown],
    [['bad', 'Sources heard', '\u20661 / 1\u2069', 'not receiving: port 5141 on 127.0.0.1 is in use by nginx'], true]);

run = page(status({ sources: [], radius: { on: false }, portal: { on: true, found: true, zones: 0 } }));
check('the portal on, no zone switched on: said', cards(run)[2],
    ['warn', 'Sources heard', '\u20660 / 1\u2069', 'no captive portal zone switched on']);
run = page(status({ sources: [], radius: { on: false }, portal: { on: true, found: false, zones: 1 } }));
check('the portal on, no session yet: said', cards(run)[2], ['warn', 'Sources heard', '\u20660 / 1\u2069', 'no captive portal session yet']);
run = page(status({ sources: [], radius: { on: false }, portal: { on: true, found: true, zones: 1, error: 'database is locked' } }));
check('the portal\'s database that cannot be read: said, with why', cards(run)[2],
    ['warn', 'Sources heard', '\u20660 / 1\u2069', 'the portal\'s sessions cannot be read: database is locked']);
run = page(status({ sources: [], radius: { on: false }, portal: { on: false } }));
check('on, and no source chosen: said', cards(run)[2], ['warn', 'Sources heard', '\u20660 / 0\u2069', 'no source chosen']);
run = page(status({ enabled: false }));
check('off: the sources card grey, the users card says so', [cards(run)[0].slice(0, 3), cards(run)[2][0], run.found['#ui-off'].shown],
    [['', 'Users present', 'off'], '', true]);
run = page({ error: 'status could not be read' });
check('a status that cannot be read: one red card', cards(run), [['bad', 'User Identity', 'Status could not be read.', '']]);

// the Users tab
run = page(status({}));
const map = run.found['#grid-map'].grid.options.formatters;
check('Users: each mapping\'s source - a domain controller, a RADIUS client, a portal\'s zone by its description or its id',
    [map.source({ id: 'source' }, { kind: 'ad', source: '192.0.2.10' }),
        map.source({ id: 'source' }, { kind: 'radius', source: '192.0.2.40' }),
        map.source({ id: 'source' }, { kind: 'portal', source: '0', source_name: 'Guests' }),
        map.source({ id: 'source' }, { kind: 'portal', source: '2', source_name: '' })],
    ['Active Directory · <code>192.0.2.10</code>', 'RADIUS · <code>192.0.2.40</code>', 'Captive Portal · Guests',
        'Captive Portal · Zone 2']);
check('Users: a clash - each other user with its source; a share; neither',
    [map.shared({ id: 'shared' }, { clash: true, shared: 'user2, user9',
        others: [{ user: 'user2', kind: 'portal' }, { user: 'user9', kind: 'ad' }] }),
    map.shared({ id: 'shared' }, { clash: false, shared: 'user1', others: [{ user: 'user1', kind: 'ad' }] }),
    map.shared({ id: 'shared' }, { clash: false, shared: '', others: [] })],
    ['<span class="text-danger">clash with user2 (Captive Portal), user9 (Active Directory)</span>',
        '<span class="text-warning">shared with user1</span>', '-']);

/* a button pressed, and what the line beside it says of the call's answer: [its class, its text], null where it
   says nothing. A call that failed hands over the request itself, as opnsense.js does */
function pressed(button, url, line, answer) {
    const done = page(status({}), { answers: { [url]: answer }, yes: true });
    done.found[button].handlers.click.call(done.found[button]);
    return done.found[line].shown ? [done.found[line].attr('class') || '', done.found[line].text()] : null;
}
check('Forget every mapping: done - nothing said; nothing done, a table pf did not empty, no answer, a call that failed: said',
    [{ flushed: 3, errors: [] }, { errors: ['config.xml could not be read: nothing done'] },
        { flushed: 3, errors: ['uid_usr_user1: not written'] }, { error: 'what the answer says' }, { status: 500 }, undefined]
        .map((answer) => pressed('#flushAct', '/api/useridentity/service/flush', '#ui-flush-result', answer)),
    [null, ['', 'config.xml could not be read: nothing done'], ['', 'uid_usr_user1: not written'],
        ['', 'what the answer says'], ['', 'No answer could be read.'], ['', 'No answer could be read.']]);
check('Apply: nothing to change, what changed; a refusal, a step not done, a call that failed: said as errors',
    [{ status: 'ok', changes: [], notes: [] }, { status: 'ok', changes: ['uid_grp_G_Staff: added'], notes: ['a note'] },
        { status: 'failed', errors: ['refused'] }, { status: 'failed', changes: ['uid_grp_G_Staff: added'], enabled: true,
            source: { written: true }, errors: ['Filter reload did not finish. Error (1)'] }, { status: 500 }]
        .map((answer) => pressed('#applyGroupsAct', '/api/useridentity/service/reconfigure', '#ui-groups-result', answer)),
    [['text-muted', 'Nothing to change in aliases.'], ['text-muted', 'uid_grp_G_Staff: added · a note'],
        ['alert alert-danger', 'refused'],
        ['alert alert-danger', 'uid_grp_G_Staff: added · Filter reload did not finish. Error (1)'],
        ['alert alert-danger', 'No answer could be read.']]);

// the Sources tab
const sources = run.found['#grid-sources'].grid.options.formatters;
check('Sources: each sender\'s source', ['ad', 'radius', 'portal'].map((k) => sources.kind({}, { kind: k })),
    ['Active Directory', 'RADIUS', 'Captive Portal']);
check('Sources: a domain controller, one not named, a RADIUS client, a portal\'s zone',
    [sources.sender({}, { kind: 'ad', address: '192.0.2.10', named: true }),
        sources.sender({}, { kind: 'ad', address: '192.0.2.2', named: false }),
        sources.sender({}, { kind: 'radius', address: '192.0.2.40', named: true }),
        sources.sender({}, { kind: 'portal', address: '0', named: true })],
    ['<span dir="ltr">192.0.2.10</span>', '<span dir="ltr">192.0.2.2</span> <span class="text-warning">not named</span>',
        '<span dir="ltr">192.0.2.40</span>', 'Zone 0']);
check('Sources: the refusals in the words of their source - nobody is no domain user beside the domain controllers',
    [sources.reasons({}, { kind: 'ad', reasons: [{ reason: 'not a user', count: 2 }, { reason: 'computer', count: 1 }] }),
        sources.reasons({}, { kind: 'radius', reasons: [{ reason: 'not a user', count: 1 },
            { reason: 'mac authentication', count: 3 }, { reason: 'something new', count: 1 }] }),
        sources.reasons({}, { kind: 'portal', reasons: [{ reason: 'voucher', count: 1 }] }),
        sources.reasons({}, { kind: 'portal', reasons: [] })],
    ['not a domain user 2 · computer account 1', 'names no user 1 · MAC authentication 3 · something new 1', 'a voucher 1', '-']);
check('Sources: a client not named, and a user of another directory - from RADIUS and from the portal',
    [sources.reasons({}, { kind: 'radius', reasons: [{ reason: 'not a named client', count: 4 },
        { reason: 'another directory', count: 1 }] }),
        sources.reasons({}, { kind: 'portal', reasons: [{ reason: 'another directory', count: 2 }] })],
    ['not a RADIUS client named 4 · a user of another directory 1', 'a user of another directory 2']);

/* the rules with a gateway: each one's state in OPNsense's terms, the tables it names, its gateway, and
   whether a connection in hardware keeps the gateway of its rule */
const gw = run.found['#grid-gateways'].grid;
check('Rules with a gateway: their own search', gw.search, '/api/useridentity/service/search_gateways');
const gwf = gw.options.formatters;
check('Rules with a gateway: in force, and a table on the wrong side said beside it',
    gwf.gwState({}, { state: 'in_force', problems: ['side'] }),
    '<span class="text-success">in force</span><br/><span class="text-warning">the table holds devices and is the ' +
    'destination: there it matches connections to them, not from them</span>');
check('Rules with a gateway: a state or a problem not known - as pf not read, and left out',
    gwf.gwState({}, { state: 'new', problems: ['new'] }), '<span class="text-muted">pf\'s rules could not be read</span>');
check('Rules with a gateway: each state its words',
    ['no_route', 'not_loaded', 'off', 'not_pass', 'family', 'table_off', 'older'].map((s) =>
        gwf.gwState({}, { state: s, problems: [] }).split(/<[^>]*>/).join('')),
    ['loaded without its gateway: its connections take the main route',
        'not in pf: not applied yet, or its gateway is down and Firewall: Settings: Advanced skips the rules of a gateway down',
        'switched off', 'a block or reject rule: OPNsense sends nothing by a gateway on it',
        'a gateway of the other family: OPNsense loads the rule switched off', 'the table it names is switched off',
        'an older rule, not checked against pf: the migration page moves it to Firewall: Rules']);
check('Rules with a gateway: a gateway switched off',
    gwf.gwState({}, { state: 'no_route', problems: ['gateway_off'] }).split('<br/>')[1],
    '<span class="text-warning">its gateway is switched off in System: Gateways</span>');
check('Rules with a gateway: IPv4 and IPv6 in one rule, in force by the family of its gateway alone',
    gwf.gwState({}, { state: 'in_force', problems: ['one_family'] }).split('<br/>'),
    ['<span class="text-success">in force</span>', '<span class="text-warning">IPv4 and IPv6 in one rule: only the family of its gateway goes by the gateway; OPNsense loads the other half switched off, and that family goes on to the rules below</span>']);
check('Rules with a gateway: shadowed - said, the earlier rule linked after it, named Rule when it has no description, '
    + 'and nothing to link, no link',
    [gwf.gwState({}, { state: 'in_force', problems: ['shadowed'],
        shadowed_by: { href: '/ui/firewall/filter#d', description: 'Default allow LAN to any' } }).split('<br/>')[1],
    gwf.gwState({}, { state: 'in_force', problems: ['shadowed'], shadowed_by: { href: '/ui/firewall/filter#d', description: '' } })
        .split('<br/>')[1].replace(/^.*\(/, '('),
    gwf.gwState({}, { state: 'in_force', problems: ['shadowed'], shadowed_by: null }).split('<br/>')[1]],
    ['<span class="text-warning">an earlier rule passes these connections first, so they go its way and not by this gateway: ' +
        'move this rule above it (<a href="/ui/firewall/filter#d">Default allow LAN to any</a>)</span>',
    '(<a href="/ui/firewall/filter#d">Rule</a>)</span>',
    '<span class="text-warning">an earlier rule passes these connections first, so they go its way and not by this gateway: ' +
        'move this rule above it</span>']);
check('Rules with a gateway: the tables, inverted and switched off',
    gwf.gwTables({}, { tables: [{ name: 'uid_grp_A', inverted: true, enabled: true }, { name: 'uid_usr_b', enabled: false }] }),
    '<code>!uid_grp_A</code> <code>uid_usr_b</code> <span class="text-muted">switched off</span>');
check('Rules with a gateway: the rule linked to its own page, named Rule when it has no description',
    [gwf.gwRule({}, { href: '/ui/firewall/filter#x', description: 'Staff by WAN2' }),
        gwf.gwRule({}, { href: '/ui/firewall/migration', description: '' })],
    ['<a href="/ui/firewall/filter#x">Staff by WAN2</a>', '<a href="/ui/firewall/migration">Rule</a>']);
check('Rules with a gateway: a group said',
    [gwf.gwGateway({}, { gateway: 'WAN2_GW', gateway_kind: '' }), gwf.gwGateway({}, { gateway: 'MULTI', gateway_kind: 'group' })],
    ['WAN2_GW', 'MULTI <span class="text-muted">Group</span>']);
check('Rules with a gateway: the connections, none read', [gwf.gwNumber({ id: 'states' }, { states: 1234 }),
    gwf.gwNumber({ id: 'states' }, { states: null })], [(1234).toLocaleString(), '-']);
check('no os-xgs-npu driver: no hardware line', run.found['#ui-gw-hw'].shown, false);
run = page(status({ hardware: { driver: 'octep', follows: true, rt: 5, kept: 0 } }));
check('a driver that keeps the gateway of a rule in hardware: said, with its counts',
    [run.found['#ui-gw-hw'].shown, run.found['#ui-gw-hw'].said, run.found['#ui-gw-hw'].classes.includes('text-warning')],
    [true, 'In hardware a connection keeps the gateway of its rule: 5 connections made with the next hop of a rule (route-to or reply-to, any rule) since the driver was loaded · 0 times one was left to the host',
        false]);
check('the gateways asked', run.asked.includes('/api/useridentity/service/gateways'), true);
run = page(status({ hardware: { driver: 'npuep', follows: false } }));
check('a driver that does not: warned', [run.found['#ui-gw-hw'].shown, run.found['#ui-gw-hw'].classes.includes('text-warning'),
    run.found['#ui-gw-hw'].said], [true, true,
    'The driver loaded takes a connection in hardware by the main route, whatever the gateway of its rule: these rules need an os-xgs-npu whose driver keeps the gateway of a rule in hardware (#1184).']);

/* an empty grid says why: off, or no source chosen, before what each grid lacks */
function empties(run) {
    return ['#ui-map-empty', '#ui-sources-empty'].map((id) =>
        run.found[id] && run.found[id].shown ? run.found[id].said : null);
}
run = page(status({ tables: BASE.tables.concat([{ kind: 'user', enabled: true, alias: 'uid_usr_user1', present: true, entries: 1 }]) }));
check('rows everywhere: no empty line', empties(run), [null, null]);
run = page(status({ enabled: false, counts: {}, sources: [], tables: [] }));
check('off: the map and the sources say so', empties(run),
    ['User Identity is off: turn it on in Settings.', 'User Identity is off: turn it on in Settings.']);
run = page(status({ counts: {}, sources: [], radius: { on: false }, portal: { on: false } }));
check('on, no source chosen: said where the map and the sources are empty', empties(run).slice(0, 2),
    ['No source is chosen: name the domain controllers, or turn on RADIUS accounting or the captive portal, in Settings.',
        'No source is chosen: name the domain controllers, or turn on RADIUS accounting or the captive portal, in Settings.']);
run = page(status({ counts: { users: 0, addresses: 0 }, sources: [], radius: { on: true, found: false, clients: 1 },
    portal: { on: false } }));
check('on, a source chosen, nothing yet: each grid its own line', empties(run).slice(0, 2),
    ['No address is mapped yet: an address is mapped when a source next sees its user log on.',
        'Nothing heard yet: no source has sent anything since the collector started.']);

/* the grids the status call does not decide - the tables the page edits, the rules with a gateway - from
   each grid's own answer, every time it loads: none at all said; none a search finds, rows, or a call that
   failed, not; and gone after a first row is added, back after the last is deleted */
function by_grid(grid, line) {
    const options = run.found[grid].grid.options;
    const shown = [];
    [['', { rows: [], total: 0 }], ['staff', { rows: [], total: 0 }], ['', { rows: [{ uuid: 'a' }], total: 1 }],
        ['', { rows: [], total: 0 }], ['', { error: 'failed' }]].forEach((step) => {
        options.requestHandler({ searchPhrase: step[0] });
        options.responseHandler(step[1]);
        shown.push(run.found[line].shown ? run.found[line].said : null);
    });
    return shown;
}
check('the status call no longer decides the tables\' lines', page(status({ tables: [] })).found['#ui-users-empty'], undefined);
check('A table for a user: from the grid itself - none, a search, a row added, the last deleted, a failed call',
    by_grid('#grid-users', '#ui-users-empty'),
    ['No table for a user yet: add one with the + button, then Apply.', null, null,
        'No table for a user yet: add one with the + button, then Apply.', null]);
check('A table for a group: the same', by_grid('#grid-groups', '#ui-groups-empty'),
    ['No table for a group yet: add one with the + button, then Apply.', null, null,
        'No table for a group yet: add one with the + button, then Apply.', null]);
check('Rules with a gateway: the same', by_grid('#grid-gateways', '#ui-gateways-empty'),
    ['No rule of Firewall: Rules sends one of these tables by a gateway yet.', null, null,
        'No rule of Firewall: Rules sends one of these tables by a gateway yet.', null]);

/* NXLog CE's configuration: behind its button, in a dialog, with the firewall's address and port, and copied */
run = page(status({ port: 5514 }));
check('NXLog CE: no dialog until the button', run.dialogs.length, 0);
run.found['#nxlogAct'].handlers.click();
const dialog = run.dialogs[0];
const pre = dialog.message.children.find((c) => c.classes.includes('ui-nxlog'));
check('NXLog CE: the dialog, its title, its two buttons', [dialog.title, dialog.buttons.map((b) => b.label)],
    ['NXLog CE on each domain controller', ['Copy', 'Close']]);
check('NXLog CE: the configuration to the first interface\'s address and the port',
    [pre.said.includes('    Host    192.0.2.1'), pre.said.includes('    Port    5514'), pre.said.includes('DateFormat')],
    [true, true, false]);
/* Copy pressed: the button's icon, the warning under the configuration, and what was selected */
function copy(env) {
    const r = page(status({ port: 5514 }), env);
    r.found['#nxlogAct'].handlers.click();
    const d = r.dialogs[0];
    const icon = new El('<span class="fa fa-clipboard">').addClass('fa fa-clipboard');
    const button = new El('<button>').append(icon);
    const before = r.areas.length;
    d.buttons[0].action({ getButton: (id) => (id === d.buttons[0].id ? button : new El('none')) });
    const body = d.message;
    const failed = body.children.find((c) => c.classes.includes('text-warning'));
    const conf = body.children.find((c) => c.classes.includes('ui-nxlog'));
    return { copied: r.copied.map((t) => t === conf.said), check: icon.classes.includes('fa-check'), failed: failed.shown,
        selected: r.selected.map((n) => n === conf), areas: r.areas.slice(before).map((a) => [a.parent === body, body.children.includes(a)]) };
}
check('NXLog CE: no warning until Copy fails',
    dialog.message.children.find((c) => c.classes.includes('text-warning')).shown, false);
check('NXLog CE: Copy on a secure page - on the clipboard, a check mark', copy({}),
    { copied: [true], check: true, failed: false, selected: [], areas: [] });
check('NXLog CE: Copy the browser refuses - no check mark, the configuration selected, Ctrl+C said',
    copy({ clipboard: false }), { copied: [], check: false, failed: true, selected: [true], areas: [] });
check('NXLog CE: Copy over plain HTTP - a textarea inside the dialog, copied, taken out again',
    copy({ secure: false }), { copied: [true], check: true, failed: false, selected: [], areas: [[true, false]] });
check('NXLog CE: Copy over plain HTTP that copies nothing - no check mark, selected, said',
    copy({ secure: false, execCommand: false }),
    { copied: [], check: false, failed: true, selected: [true], areas: [[true, false]] });

console.log(failures ? failures + ' of ' + checks + ' checks failed' : checks + ' checks passed');
process.exit(failures ? 1 : 0);
