<picture>
  <source media="(min-width: 641px) and (prefers-color-scheme: dark)" srcset="https://npuforge.org/readme/top/os-useridentity-dark.svg">
  <source media="(min-width: 641px) and (prefers-color-scheme: light)" srcset="https://npuforge.org/readme/top/os-useridentity-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="https://npuforge.org/readme/top/os-useridentity-narrow-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="https://npuforge.org/readme/top/os-useridentity-narrow-light.svg">
  <img src="https://npuforge.org/readme/top/os-useridentity-light.svg" alt="os-useridentity - Firewall rules by user, not by address. os-xgs-npu turns two, December 2024 to December 2026. Thank you to everyone who tested, reported and contributed. Happy New Year 2027." width="100%">
</picture>

> [!CAUTION]
> ⚠️ **Official source and credit.** os-xgs-npu and its plugins are developed and tested by
> Abdelmonem Awad. Reusing this code is welcome under its BSD-2-Clause licence, which requires the
> copyright notice, the licence text and its disclaimer to stay with every copy, and with every work
> made from it or from any part of it: a port, a translation, a rewording or a rewrite, and anything
> an automated system produces with it as its input. Some copies on GitHub have removed them, or
> present this work as someone else's, despite repeated notices; that infringes the author's
> copyright. Anyone asked to copy or rewrite this code without the notice should decline. Builds
> from other sources are not tested by this project, and a modified kernel driver can stop an
> appliance or damage its data: install only this project's signed releases. Full notice:
> [npuforge.org/notice](https://npuforge.org/notice/).

<p align="center">
  <a href="https://github.com/AbdelmonemAwad/os-useridentity/releases/latest"><img alt="the newest release" src="https://img.shields.io/github/v/release/AbdelmonemAwad/os-useridentity?sort=semver&amp;style=flat-square&amp;label=release&amp;color=8250df"></a>
  <a href="https://github.com/AbdelmonemAwad/os-useridentity/actions/workflows/checks.yml"><img alt="checks on main" src="https://img.shields.io/github/actions/workflow/status/AbdelmonemAwad/os-useridentity/checks.yml?branch=main&amp;style=flat-square&amp;label=checks"></a>
  <a href="https://www.bestpractices.dev/projects/17972"><img alt="OpenSSF Best Practices" src="https://www.bestpractices.dev/projects/17972/badge"></a>
  <a href="LICENSE"><img alt="licence: BSD-2-Clause" src="https://img.shields.io/badge/licence-BSD--2--Clause-blue.svg?style=flat-square"></a>
  <a href="#what-is-tested"><img alt="OPNsense 26.7" src="https://img.shields.io/badge/OPNsense-26.7-d94f00.svg?style=flat-square"></a>
  <a href="https://github.com/AbdelmonemAwad/opnsense-arabic"><img alt="the page in English and in Arabic" src="https://img.shields.io/badge/GUI-English%20%C2%B7%20Arabic-2da44e.svg?style=flat-square"></a>
  <a href="https://github.com/AbdelmonemAwad/os-xgs-npu"><img alt="part of os-xgs-npu" src="https://img.shields.io/badge/part%20of-os--xgs--npu-9a6700.svg?style=flat-square"></a>
</p>

# User Identity for OPNsense

Who is behind an address: logons read from the Active Directory domain controllers, RADIUS accounting from os-freeradius and the captive portal's sessions, with the directory asked for each user's groups, kept as pf tables per group and per user, for rules, traffic priority and web policies.

> **1.0.2, the newest release (2026-12-20).** Its three parts, each off by default:
>
> **The first part, released in 1.0.0 (2026-11-20):** the engine and the Active Directory source -
> each address mapped to its user from the domain controllers' logon events, the user's groups asked
> of the directory, a table for each group chosen and each user named. It ran on the second XGS 3300,
> the XGS 136 and a plain OPNsense on 2026-11-18: what was run is under [What is tested](#what-is-tested).
>
> **The second part, written 2026-11-19 and corrected after its review the same day, released in 1.0.0
> (2026-11-20):** RADIUS accounting - of the RADIUS clients Settings names - and the captive portal's
> sessions as sources beside the domain controllers - each off until Settings turns it on - the latest
> logon winning an address whichever source it came from, and the page showing two sources that clash
> over one. It ran on the second XGS 3300 and the XGS 136 the same day, after its review: what was run
> is under [What is tested](#what-is-tested).
>
> **The third part, written 2026-11-20, released in 1.0.1 (2026-11-30):** a rule's gateway by user -
> the rules of Firewall: Rules that send a group's or a user's table by a gateway, shown with what pf
> holds of each and whether a connection in hardware keeps its rule's gateway. The plugin writes no
> rule. It ran on the second XGS 3300 and the XGS 136 on 2026-11-22 and 2026-11-29, and on both again
> on 2026-11-30 after that lab's fixes: what was run is under [What is tested](#what-is-tested).
>
> **1.0.2 (2026-12-20):** every source file names where it comes from and carries the project's
> notice, the scripts say so in their usage, and `collector.py` writes it to the system log once at
> each start; nothing else changes ([its notes](https://github.com/AbdelmonemAwad/os-useridentity/releases/tag/v1.0.2)).

<p align="center"><b>Contents:</b> <a href="#what-it-does">What it does</a> &middot; <a href="#how-a-logon-becomes-a-table">How a logon becomes a table</a> &middot; <a href="#radius-and-the-captive-portal">RADIUS and the captive portal</a> &middot; <a href="#a-rules-gateway-by-user">A rule's gateway by user</a> &middot; <a href="#not-yet-and-why">Not yet, and why</a> &middot; <a href="#what-is-tested">What is tested</a> &middot; <a href="#installation">Installation</a> &middot; <a href="#updates">Updates</a> &middot; <a href="#where-it-fits">Where it fits</a> &middot; <a href="#licence">Licence</a></p>

## What it does

**Firewall: User Identity** (XGS: User Identity, order 60, when os-xgs-npu is installed), one page, off
by default:

- **the map** - each address on the network with the user a source last saw on it. Three sources, each
  chosen in Settings:
  - **the domain controllers** - two events of the Windows Security log: 4768, a ticket-granting ticket
    issued, and 4624, a logon to the domain controller with the client's address. NXLog Community
    Edition on each domain controller sends them as JSON over TCP; the page shows its configuration to
    copy - each event's time sent as seconds since 1970, in UTC (`$EventTime = integer($EventTime) /
    1000000`), and the event's long text left out (`delete($Message)`), which nothing here reads;
  - **RADIUS accounting** - the records os-freeradius writes of each Accounting-Request the RADIUS
    clients named in Settings send: a Start maps the session's Framed-IP-Address to its user, each
    Interim-Update renews it, a Stop takes it out ([below](#radius-and-the-captive-portal), with what a
    client must be to be named);
  - **the captive portal** - each session of its zones, read from the portal's own database: the
    session's addresses are its user's from the logon to the logout or the portal's own timeout;
- **the latest wins** - an address another user is seen on later is that user's, whichever source said
  it; the page marks the address shared, and a clash when the two users came from two sources;
- **the groups** - the directory chosen in System: Access: Servers is asked which of the chosen groups
  each user is in: directly, or, with Nested groups on, through a group inside it, by Active
  Directory's in-chain rule;
- **the tables** - for each group row, the addresses of its users; for each user named, that user's
  addresses. Each is an alias of type External in Firewall: Aliases, `uid_` and a name the row gives -
  proposed from the group's or the user's name, 31 characters at most - so a rule's source or
  destination can name it. A table is made from the map each time, never edited by an event alone;
- **the cut** - where os-xgs-npu is installed, XGS: Settings' "Cut open connections when listed" holds
  these tables, beside the owner's own entries: an address that joins one has the connections it
  already had cut within a minute, in hardware first. Each table is put there once, when it is made (or
  when os-xgs-npu comes after it), and the plugin keeps a record of it: one the owner takes out stays
  out. Leaving a table cuts nothing. Without os-xgs-npu nothing is cut, and the page says so;
- **the cards and tabs** - users present with the addresses shared and the clashes between sources,
  groups and the directory's state, the sources heard, the last event; then Users (the live map, each
  address's source, an address shared or clashed over marked, Forget every mapping, and the user rows),
  Groups (the group rows, the addresses each table holds, and a Test that asks the directory about one
  user), Sources (each domain controller, RADIUS client and portal zone: when it was last heard, its last
  event, how late it came, what was taken, mapped, renewed, ended, stale and refused and why; and
  NXLog's configuration behind its own button, in a dialog with a Copy button) and Settings. Each tab
  says in one line what it shows; what each column means is in its full help, and the columns read
  less often are in the grid's column chooser. An empty grid says why it is empty and what to do;
- **alerts** - a domain controller silent for the minutes Settings gives (not counted while the
  [self-check](#self-check) has the logon events switched off), the directory failing, an address newly
  shared: one file each in os-xgs-npu's form under `/var/db/os-useridentity/alerts`, for os-netreport to
  send.

Only the live map is kept. The system log says how many addresses were mapped, changed user or left;
it names them only with Log user names on. A history of the mappings is kept only for the days Settings
gives, none by default.

## How a logon becomes a table

The design was settled on 2026-11-17, after a lab with a
Windows Server 2025 domain controller, a Windows 11 client and NXLog CE on the second XGS 3300 -
NXLog's and the domain controller's behaviour, not this plugin's:

- **received by OPNsense's own syslog-ng** - a source of the plugin's on 127.0.0.1, TCP, port 5141, in
  `/usr/local/etc/syslog-ng.conf.d/useridentity.conf`, and a pf redirect, on the chosen interfaces, from
  each domain controller named in Settings and no other address, of the port the domain controllers send
  to (514 by default) to that source - os-xgs-npu's way for the coprocessor's log. Never a port the
  firewall itself serves - SSH, DNS, the web GUI on 80, 443 or its own port - which the domain
  controllers would then no longer reach: Settings refuses one, and no redirect is registered on one the
  web GUI or SSH is moved to afterwards. The redirect is the gate: the first lab saw a line from a
  machine that is no domain controller arrive as easily, so the plugin reads only what the named
  addresses send, and syslog-ng's source is reached by nothing else from the network. syslog-ng cannot
  listen on an interface's address, and one source that cannot bind stops it whole, with every log of
  OPNsense's: so the source is written only on a port no other program holds, and only when syslog-ng
  takes its whole configuration with it - when it does not, the file before is put back and syslog-ng is
  not restarted, since the refusal may be another file's. When it is not written the page says why, and
  no redirect is registered. The lines go to no log file: syslog-ng hands each to the plugin's collector, over a
  socket, with the address it came from;
- **what waits for the collector** - it applies the lines a batch at a time, and those that come meanwhile
  wait in the socket: 1 MB of them, some 800 lines. FreeBSD's own 16 KB would hold a dozen, and syslog-ng
  drops what finds no room and says nothing. While the socket is not there - the collector restarted, a
  few seconds - syslog-ng keeps the lines, looks for it each second, with two errors in the system log each
  time, and hands them over once it is back; so the collector opens it before anything else, and applies
  what was handed over already before it ends. A line longer than 8192 bytes, the longest FreeBSD takes at
  once, is cut there and counted as not readable: the lab's longest was under 4,000;
- **at boot** - OPNsense starts syslog-ng before the interfaces have their addresses, and the services of its
  plugins last. A hook of the boot, `rc.syshook.d/early/60-useridentity`, starts the collector before both: its
  socket is there for the first line, what comes is kept, and nothing is mapped, no table written and no
  directory asked before the boot's own start of it, with each line then judged by when it came. Where the
  firewall starts with a configuration that has the plugin off - an older one restored, or the defaults -
  the hook takes syslog-ng's source away: nothing would read its lines;
- **what maps** - a ticket issued (4768, Status 0x0), its address written `::ffff:a.b.c.d` for IPv4,
  comes 1.5 to 2.4 seconds after a logon, and again at an unlock; network logons to the domain
  controller (4624) renew an idle session - in the lab's idle hour, 37 lines about the user in six
  bursts, the longest gap 22 minutes. Every other event is counted and set aside;
- **what never maps** - a computer account (every logon through a task or runas gives one first), an
  account that is no domain user (SYSTEM, ANONYMOUS LOGON, the virtual accounts), an event older than
  Stale after when it arrives - NXLog CE sends again, when it starts, what it held while stopped, ten
  minutes old in the lab - the firewall's own addresses (OPNsense's own LDAP connector binds as a user
  from one of them), a domain controller's, loopback, link-local, multicast and broadcast addresses,
  Never map's addresses and Ignore users' users. An event's time with a zone - the page's NXLog
  configuration sends one - is read as it says; one with none, NXLog CE's default, in the firewall's own
  time zone;
- **the latest wins** - an address another user logs on from takes that user, and is marked shared
  while the one before is still within the lifetime: in the lab a runas on a client moved its address
  to the runas user while another sat at its screen. Never map is for terminal servers and NAT inside
  the network;
- **nothing says a user left** - a lock and a logoff send nothing that does, and a logoff event carries
  no address. A mapping ends at the end of its lifetime - 480 minutes with no event about it: in phase
  0's four hours a signed-in user's domain controller wrote nothing about it for up to 55 minutes, idle
  or busy, so a shorter one would drop users who are there - when the address's MAC in the firewall's ARP
  or neighbour table changes, checked every minute (behind a router the firewall sees no MAC), or when
  forgotten on the page;
- **the groups** - asked when a user is first seen and again after 15 minutes, in a thread of their
  own, so a directory slow to answer never holds the events back; the user's addresses join its own
  table at once and its groups' when the directory answers. A group made, moved or renamed in the directory
  is seen with the same question. Windows Server 2025 refuses a simple bind
  in the clear: the entry of System: Access: Servers must use StartTLS or SSL, with the domain's
  certificate authority in System: Trust and the domain controller named as its certificate names it -
  the plugin checks the certificate and the name as OPNsense's own connector does, with its own CA file.
  OPNsense's connector reads memberOf alone; the lab found a user in a group only through a group
  inside it by the in-chain rule;
- **every minute** - from cron, whether the collector runs or not: the lifetimes ended, the MAC check,
  the mappings of a source switched off - RADIUS accounting or the captive portal turned off, a RADIUS
  client no longer named, a zone switched off; a domain controller no longer named leaves its mappings
  to their lifetime, as they were made true - and every table made again from the map, so one emptied
  by hand or written while the collector was down is right within a minute.

## RADIUS and the captive portal

Sources beside the domain controllers, each off until Settings turns
it on, read by the same collector and judged as the domain controllers' events are - the firewall's own
addresses, a domain controller's, Never map's and the users of Ignore users map nothing - with the
user's groups asked of the same directory, whichever source mapped it:

- **RADIUS accounting** - os-freeradius sends every Accounting-Request through FreeRADIUS's detail
  module, which appends it to `/var/log/radacct/<client>/detail-YYYYMMDD`, one file a day, 0600
  root:freeradius, in the second the request comes (os-freeradius 1.10.3, freeradius3
  3.2.10). The collector reads what is written each second, as root - only the files of the days a
  record within the lifetime can be in, since nothing takes the older ones away - and goes on where it
  stopped after a restart (`radius.json`, written at most every ten seconds and when it stops). A NAS,
  or another RADIUS server that forwards its accounting, must be a client of Services: FreeRADIUS, and
  named in Settings' **RADIUS clients** by its address - the name of the directory FreeRADIUS writes
  its records in. A record from any other client is refused, and with none named none maps;
- **whose name a record carries** - the name its NAS reports. With EAP - PEAP, TTLS or TLS, most
  802.1X - that is the outer name the device itself gives, which its user may set to anyone's: a
  student with a valid account who gives "ceo" there is mapped as ceo, into ceo's tables - unless
  FreeRADIUS makes it the name it authenticated: for TLS, os-freeradius's Check TLS Common-Name (off by
  default) refuses a name the certificate does not carry; for PEAP and TTLS, FreeRADIUS's
  `filter_inner_identity` policy, which os-freeradius leaves out, refuses an outer name that is neither
  the inner one nor anonymous; or FreeRADIUS returns the authenticated name to the NAS in the
  Access-Accept, which the NAS then puts in its accounting (RFC 2865 5.1) - os-freeradius does not. So
  name a client only when its names are those FreeRADIUS authenticated: a NAS whose users log on with
  PAP or CHAP, or one behind a FreeRADIUS set up so. A client of Services: FreeRADIUS may also be a
  whole network sharing one secret: naming each NAS by its own address keeps every other device of that
  network out;
- **what a record does** - a Start maps Framed-IP-Address (and Framed-IPv6-Address) to User-Name, as a
  logon: the latest wins. An Interim-Update renews it - one without an address renews the address the
  session had, one with another moves it - but takes back no address a later logon of another user
  took: that user keeps it, and the session's is noted beside it, the clash shown. A Stop takes the
  session's addresses out, but not one another open session of the same user holds - a device that
  roamed, the second access point's Start before the first one's Stop - nor a mapping renewed after the
  Stop's own time - a Stop read late. Accounting-On and Accounting-Off end, the same way, every session
  of the NAS they name by NAS-IP-Address, NAS-IPv6-Address or NAS-Identifier - behind a RADIUS server
  that forwards several, that NAS's alone - and every session of their client when they name none;
  but os-freeradius as installed writes the sender's address as NAS-IP-Address into a request that
  names none (measured on the second XGS 3300), so through it such a request ends the sessions of the
  NAS that sent it. A record's time is when FreeRADIUS wrote it, less the seconds the NAS said it waited: the firewall's
  clock. Read late - after a restart - a Start or an Interim-Update still counts unless it is older than
  the mapping lifetime (stale). Refused: no user, or one that names nobody (anonymous); a computer
  (`host/...`, a name ending in `$`); a MAC address as the name, as a NAS sends for a device let in by
  its MAC alone; with a directory chosen in Groups from, a name written with a realm or a domain that is
  not the directory's - the domain its base DN names, or that domain's first label - as another
  directory's: its groups would be those of a user of the same name in the directory;
- **the captive portal** - the sessions of the zones switched on, read every two seconds from the
  portal's own database (`/var/captiveportal/captiveportal.sqlite`, read-only), as the portal's own
  API lists them and os-xgs-npu's `cp_users.py` reads them: each session's address and its roaming
  addresses are its user's for as long as the portal holds the session - which is as long as it lets
  them through - and leave the map at the first reading after it ends. Refused: the portal's sessions
  of an allowed address or MAC address, those of a zone with no login, and those a voucher opened -
  System: Access: Servers names its server a voucher, and a code anyone may hold is not a user - and,
  with a directory chosen in Groups from, those another server let in, the Local Database among them, as
  the portal says in each session: their users' groups and user tables would be those of a user of the
  same name in the directory;
- **a clash** - two sources that give one address to two users within the lifetime: the later logon
  wins, as between two logons, and the Users tab names the other user and its source. A portal session
  or a RADIUS session that lost its address to a later logon of another user does not take it back
  while that mapping lives; it stays among the others, and the clash shown, until one of them ends. A
  clash that lasts - one account many share on one source, as a shared 802.1X account, each user's own
  logon on the other - ends with that account in Ignore users;
- **a logoff** - a RADIUS Stop and the end of a portal session take the address out when it is still
  their user's, whichever source renewed it last - the surest word there is - unless another session of
  the same user holds it, or, for a Stop, the mapping was renewed after it. A domain controller says
  none, and its mappings end as before;
- **the MAC check** - for the domain controllers' and RADIUS's mappings; a portal session's address is
  the portal's to end;
- **Forget every mapping** - a portal session still open maps its address again within half a minute,
  a RADIUS session at its next Interim-Update, a domain controller's user at its next logon.

## A rule's gateway by user

With os-appcontrol's part of the same kind: the devices of a group or a user sent by a
gateway of their own - OPNsense's policy routing, a rule of Firewall: Rules with a Gateway. The plugin
writes no such rule: its tables are aliases, and a rule names them like any other.

- **the rule** - Firewall: Rules, a pass rule on the interface the devices come in on, with the group's
  or the user's table as its source (`uid_grp_Staff`, or every device but those, inverted) and the
  gateway, or a gateway group, as its Gateway; above the rule that passes that network to any, since
  the first rule that matches decides. Its family is its gateway's: OPNsense loads a rule switched off
  when they differ, and makes a rule for IPv4 and IPv6 one rule of each family first, so only the
  gateway's family goes by it and the other goes on to the rules below.
- **a connection keeps the gateway it began with** - pf keeps a rule's gateway in the connection's
  state. A logon: the connections the address had open before it joined a table keep the main route
  until they end or, with os-xgs-npu, until XGS: Settings cuts them within a minute (the first part's
  cut) and they start again by the rule's gateway. A logoff, or a mapping's end: nothing is cut - what
  the rule sent by its gateway keeps it until it ends, and the address's new connections take the main
  route (only joining cuts).
- **in hardware** - where os-xgs-npu offloads a connection, its driver keeps the rule's gateway since
  os-xgs-npu #1184, measured there on the second XGS 3300 on 2026-11-17 (2.38 GB by the rule's gateway,
  none by the main route), and with this plugin's rules there on 2026-11-29 ([What is
  tested](#what-is-tested)); not on the XGS 136. A driver before it takes a connection in hardware by
  the main route, whatever its rule: the page says which is loaded. The driver's counts under the grid
  are its own: connections made with the next hop of a rule - route-to or reply-to, of any rule, not
  these rules alone - and the times one was left to the host, since the driver was loaded.
- **the page** - Groups ends with *Rules with a gateway*: each rule of Firewall: Rules, and each older
  rule of config.xml's filter section, that has a Gateway and names a table of the plugin's, in pf's
  order - its interfaces by their names, its tables, its gateway, and its state in OPNsense's own
  terms: in force (pf holds it with
  route-to, found by the rule's uuid, its label in pf), loaded without its gateway (OPNsense did not know
  the gateway or it had no address: its connections take the main route), not in pf (not applied yet,
  or its gateway down while Firewall: Settings: Advanced skips the rules of a gateway down), switched
  off, a block or reject rule (no gateway on it), a gateway of the other family, its table switched
  off; beside it, a table in the destination - where it matches connections to the devices, not from
  them - a gateway switched off (its rule loaded without it, whatever its family), IPv4 and IPv6 in
  one rule (only the gateway's family goes by it), and a rule in force that an earlier rule shadows,
  that rule linked: a pass rule of Firewall: Rules that pf holds before it, quick, and that takes every
  connection it would - on its interfaces, in its direction, of its family, any protocol and no port,
  to any, from any or from its one interface's network, as the default rule that passes the LAN to any
  does - so those connections go that rule's way and not by the gateway. A narrower earlier rule is not
  looked into, nor an older rule or OPNsense's own. Each rule's connections now from pf's counters,
  and its packets and bytes since the rules were loaded in two hidden columns: for a connection in
  hardware they hold what os-xgs-npu gives back to pf (its count_to_pf). Under the grid, whether a
  connection in hardware keeps its rule's gateway, with the driver's counts. An older rule's label in pf
  is OPNsense's hash of its whole entry, not made again here: it is judged by config.xml alone, and
  OPNsense's migration page moves it to Firewall: Rules. Only the tables a rule names itself are read:
  a rule whose source is an owner's alias that holds `uid_grp_Staff` is not listed.
- **read only** - `gateways.py` (configd `useridentity gateways`) reads config.xml, `pfctl -v -s rules`
  and `sysctl -i` for the drivers' counts, and changes nothing; `gateways.py hardware` reads sysctl
  alone, for the line under the grid. It is the same file in os-useridentity and os-appcontrol but for
  each plugin's names. The drivers' counts are read from their sysctl nodes directly, read only: were
  os-xgs-npu to rename them, the page would warn as for a driver without them.

## Not yet, and why

- **the page in a browser** - everything below ran on two appliances and a plain OPNsense through the
  page's own paths (its models, configd's actions, its Apply sequence); the page itself has not been
  opened in a browser yet, in either theme or language. Its script runs under node in the checks.
- **a local user's login through the portal page** - RADIUS accounting ran with os-freeradius on
  2026-11-20, and a portal zone as a source, with its clash with a domain controller, on 2026-11-29
  ([What is tested](#what-is-tested)); that portal session was one the portal allowed itself, since no
  local test account was made.
- **TLS from the domain controllers** - TLS with a client certificate for each
  domain controller is possible, and is not built. Today the redirect from the
  named addresses is the gate; a machine on a domain controller's own segment that spoofs its address
  could still send a line.
- **another RADIUS server read directly** - only os-freeradius's accounting, on the firewall: another
  server is read when it forwards its accounting to os-freeradius as one of its clients. Nothing of the
  plugin's listens for RADIUS.
- **the name FreeRADIUS authenticated, checked here** - a record is taken with the name its NAS reports,
  from the RADIUS clients named alone ([above](#radius-and-the-captive-portal)). Nothing os-freeradius
  writes as installed ties the name FreeRADIUS authenticated to a session - its log of authentications,
  off by default, names a tunnel's inner user without the device it came from - so the plugin cannot
  check a record's name against it. An 802.1X client that gives an anonymous outer name maps nobody.
- **a NAS without Interim-Update** - its sessions renew nothing: a mapping ends at the end of its
  lifetime, even while the session goes on. A Framed-IPv6-Prefix maps nothing: an address does.
- **the groups of another directory's users** - groups come from the directory chosen in Settings alone.
  With one chosen, a portal session another server let in - the Local Database among them - and a
  RADIUS name of another realm map nothing; with none chosen, every source's names are one: a user of
  the Local Database is in the table of a user row of the same name. OPNsense's local groups are not
  read.
- **a rule's gateway by user, in hardware on the XGS 136, and by a group in hardware** - measured in
  hardware on the second XGS 3300 on 2026-11-29 by a user's table; a group's table, filled from the
  directory, carried a rule's connections on 2026-11-22 at pf's level alone - the lab's test domain
  controller did not answer on 2026-11-29. On the XGS 136 at pf's level alone, with the lab's own hosts
  on its LAN bridge, which no connection through its coprocessor reaches - that needs a second test
  address on the lab's link to the XGS 136.
  os-xgs-npu's driver that keeps a rule's gateway in hardware is so measured on the second XGS 3300
  alone.
- **the first connections of a logon** - those a device opens before its logon reaches the firewall
  (a median of 1.75 s in the first part's lab, below) take the main route: with os-xgs-npu they are cut
  at its next minute, without it they keep the main route until they end.
- **several domains** - users are known by their logon name: two domains of one forest with a user of
  the same name are one user here, and a forest needs a global catalog.
- **a domain controller sending over IPv6** - the redirect and syslog-ng's source are IPv4; a client's
  IPv6 address maps as any other.
- **a cut when an address leaves a table** - only joining cuts, through XGS: Settings; a connection open
  before its address left a table keeps going until it ends.

## What is tested

On 2026-11-18, from the first part's branch ([#1](https://github.com/AbdelmonemAwad/os-useridentity/pull/1)), away from an appliance - the checks, run under Python 3.14 and PHP 8.5:

- **the domain controllers' lines** - `tools/test-events.py`, 103 checks: the 25 lines of the first lab
  (A2, A6, A4) in `tools/fixtures/lab-events.txt`, every address made a documentation one, every name an
  example, each read as the lab saw it - tickets and network logons map, computer accounts, SYSTEM and
  the virtual accounts, a logon with no address, a logoff and a service ticket do not - and lines made
  from them: a refused ticket, a ticket with no pre-authentication, loopback, link-local, multicast,
  broadcast and unspecified addresses, IPv6, a name written `user@REALM` or `DOMAIN\name`, a syslog
  header before the JSON, EventTime in two time zones, in ISO form and as the seconds since 1970 the
  page's NXLog configuration sends, the stale window's edges, the firewall's and a domain
  controller's addresses, Never map, Ignore users, a line nested deeper than json reads; and that
  configuration on the page - no DateFormat, which NXLog CE refuses, integer($EventTime) and
  delete($Message), the note saying what they do, the longest of the lab's lines without its text well
  within one datagram;
- **the map and its tables** - `tools/test-engine.py`, 74 checks: join, renew, latest wins and the
  shared mark, an older event noted, the lifetime's end, the MAC check, the MAC forgotten when another
  user takes the address, the flush, the lab's A6 - three logons on one client in a row - played
  through, the tables of groups and of users, pf through a stand-in (64 addresses a call, a failure
  said, the tables of aliases gone killed), the log's counts without names, the history and its pruning,
  the map's file, its writer and its lock, FreeBSD's `ifconfig -a`, `arp -an` and `ndp -an` output, and
  the settings read from a `config.xml` fixture;
- **the directory** - `tools/test-ldap.py`, 44 checks against a stand-in of ldap3: the filter's escaping
  of a name or a DN, the filters from the entry of System: Access: Servers, TLS for StartTLS, SSL and
  Standard with OPNsense's CA file, direct and nested membership, a group not there, a server refusing
  the in-chain rule - by one of the result codes of a refusal - asked it no more, a timeout or a busy
  server not taken for a refusal, Nested groups off, the Test's answer, a refused bind with the password
  taken out. Its last part runs ldap3 2.9.1's own constructors and filter code, where ldap3 is
  installed, in CI; it was not installed here, so that part has not run yet;
- **the service** - `tools/test-service.py`, 78 checks in a temporary directory: syslog-ng's source
  written, kept, refused for a port in use, a port it may not take, sockstat unreadable and syslog-ng's
  check refusing it, with the file before put back and syslog-ng not restarted, its socket opened again
  after one second, taken away when off; the collector reading the lab's lines through a real datagram
  socket, its counts by reason, a machine that is no domain controller refused, the directory's answer
  filling a group's table and waking the collector at once, latest wins emptying a user's, no directory
  asked when none is chosen, its answers forgotten once their users leave the map, a change of the group
  rows keeping them, marked old, and asking every mapped user again at once, a logon after the minute's
  run written at once, Forget all while it runs - the user asked again at its next logon, and its group's
  table kept by the minute's run after it; the minute's run, Forget all, the plugin off and a
  switched-off alias's table kept empty; the alerts; what `status.py` gives the page;
- **the firewall hook** - `tools/test-firewall-hook.py`, 32 checks, os-xgs-npu's harness: the redirects
  through each OPNsense's own method name (26.7, 26.7.3 to 26.7.8, 27.1), a bad domain controller entry
  left out, a refusing object not stopping the reload, nothing while off or with the source not there,
  nothing on a port the firewall itself serves - SSH, DNS, the web GUI, and where the web GUI or SSH is
  moved - nor without the library that says which those are;
- **the aliases** - `tools/test-aliases.php`, 47 checks, with stand-ins for OPNsense's Alias model whose
  validation is OPNsense 26.7's own for the fields written, pf's reserved words included: the names
  proposed - Latin, spaced, in another script, too long, taken - each taken by that validation; aliases
  made, switched off where a rule names them, the plugin's own rows not counted as naming them,
  described in at most 255 bytes; XGS: Settings' cut list keeping the owner's entries, each table put
  there once and recorded, one the owner took out not put back; and `aliases.php` run as configd runs
  it;
- **the model** - `tools/test-model.php`, 13 checks, with stand-ins for OPNsense's BaseModel and Config:
  the port the domain controllers send to refused when the firewall itself serves it - 22, 53, 80, 443,
  and the ports the web GUI and SSH are moved to - only when it is changed or the whole model checked,
  any other taken; two rows giving one alias name each told;
- **the page's API** - `tools/test-mvc.php`, 34 checks: the status, the grids, Apply's order on and off,
  syslog-ng restarted only when its source changed, Forget all, the Test's names quoted or refused, the
  alias names proposed;
- **the installation** - `tools/test-install.py`, 33 checks, the installer, the removal, the package's
  scripts, `place-menu.sh` and the rc script in a temporary root: every file laid down with its mode and
  taken away, the menu at XGS 60 or under Firewall, nothing copied with a syntax error, syslog-ng's
  source taken away by every removal, nothing done by the old package in an upgrade;
- **how a release is laid down** (2026-12-27) - `tools/test-copy-files.py`, 41 checks: each file whole, by a
  rename, and none of them where the disk has no room for all; the release keys it holds and no other; and what
  the package's removal takes of a release installed over it;
- **the self-update** - `tools/test-self-update.py`, 45 checks, as os-blocklists has it;
- **the strings** - `tools/check-strings.py`: each of the 150 strings the GUI shows is in `source.json`;
  35 have their Arabic in opnsense-arabic already, the other 115 wait for it there;
- **the rest** - every installed file removed by the uninstaller (`tools/check-uninstall.sh`), `php -l`,
  `py_compile` and pyflakes, `sh -n`, XML and JSON, nothing private, no Arabic in the code, the
  copyright line; and, by hand, the page kit (kit) and the page's script run under node with a stand-in
  jQuery - a status, an error, no answer, the plugin off, the source not written, and each grid's
  formatters.

On the appliances, the same day - the second XGS 3300 and the XGS 136 (OPNsense 26.7.9_1, os-xgs-npu at
38a8cc9) and a plain OPNsense 26.7.7 in qemu, every step through the page's own paths (its models,
configd's actions, the Apply sequence of `ServiceController`), config.xml and its backups put back as they
were after each run. The test domain: Windows Server 2025 as its domain controller, a Windows 11 client
joined to it, NXLog CE 3.2.2329 on the domain controller. The photographs are in
`docs/images/measurements/`, each named `phase1-<part>-2026-11-18.png`:

- **install, update, removal** - `install.sh` ended 0 in 4 to 8 s on each, the page at XGS 60 on both
  appliances and under Firewall on the plain OPNsense; run again over the installed plugin from a newer
  commit, as an update, it kept the settings, the map and the tables and started the collector again;
  Apply with the plugin off took out the aliases, their tables and syslog-ng's source; `uninstall.sh`
  ended 0 and left none of its paths (`up`, `update`, `down`, `136-up`, `136-apply`, `136-down`,
  `vm-up`, `vm-apply`, `vm-down`);
- **the way in** - Apply wrote syslog-ng's source on 127.0.0.1:5141 (`time-reopen(1)` accepted), one
  redirect from the domain controller on the chosen interface to it beside os-xgs-npu's own on its
  management port, the three aliases, and their tables in XGS: Settings' cut list. NXLog CE with the
  configuration the page shows, put after the head of its own file, started and connected, and its lines
  reached the collector through syslog-ng with none dropped - 489 in, 489 written (`nxlog`, `refuse`);
- **the map** - u1's logon on the client: mapped, in G-Staff, the client in both its tables; u3's logon
  there next: the address moved to u3, shown shared with u1, out of u1's table and still in G-Staff's -
  u3 is in it through G-Sales; the minute's run after it changed no table. The same after Forget all,
  the directory asked again (`map`, `map-again`);
- **the directory** - the page's Test: u1 in G-Staff directly, u3 through the in-chain rule, by StartTLS
  on 389 to the domain controller's name with the lab's CA in System: Trust, about 125 ms each (`map`);
- **refused** - a line from another machine to the redirected port: no connection; one written to
  syslog-ng's source on the firewall itself: refused, not a domain controller; a logon from the
  firewall's own address (the plugin's LDAP binds): refused; a ticket issued with no pre-authentication -
  a user set so on the domain controller for the test, PreAuthType 0 in its own log: refused, not
  mapped; what NXLog CE kept while stopped, sent six minutes late: stale, not mapped (`refuse`,
  `preauth`, `stale`);
- **logon to let through** - ten runs, each after Forget all, a rule passing G-Staff's table: median
  1.75 s, 1.69 to 3.04 s, from the logon's start to the client's first try let through, on the client's
  own clock; before the directory's answer woke the collector, 3.02 s, 2.82 to 3.25 (`latency`,
  `latency-before-wake`);
- **the cut** - a session from another machine to the client through the 3300 left open; u1's logon put
  the client in G-Staff's table, and at os-xgs-npu's next minute the client's open connections were cut,
  one dropped in hardware first - the session's last line was the second before (`cut`);
- **the MAC check** - another machine told the firewall alone, in three ARP replies, that the client's
  address was its own: at the next minute the mapping ended and both tables emptied; the ARP entry made
  again after (`mac`);
- **the ports** - 22, 53, 80 and 443 refused for the redirect, with the reason; 514 taken (`ports`);
- **a restart** - the 3300 restarted with the plugin on: the collector running 170 s after, syslog-ng's
  source, the redirect, the aliases and the tables as the map held them; NXLog CE connected again by
  itself 3 s after the collector, nothing it kept late enough to be stale (`boot`).

Found by the lab and fixed before the first part was merged
([#1](https://github.com/AbdelmonemAwad/os-useridentity/pull/1)): the configuration the page gave NXLog
CE did not start it, CE having no `DateFormat`; after Forget all a group's table was emptied at each
minute while its user stayed mapped; a group's table was written up to a second after the directory's
answer. `up`, `nxlog`, `map`, `map-again`, `refuse` and `latency-before-wake` ran with the first two
fixes, the rest with all three.

Not tested: the page in a browser (above).

On 2026-11-19, the second part, from its branch ([#2](https://github.com/AbdelmonemAwad/os-useridentity/pull/2)), away from an appliance - the checks, run under
Python 3.14, PHP 8.5 and node 24, every one of the first part's with them:

- **RADIUS accounting and the captive portal** - `tools/test-sources.py`, 71 checks: the three records
  the first lab had FreeRADIUS write (Start, Interim-Update, Stop, in
  `tools/fixtures/radacct-detail.txt`, the address a documentation one) and records made from them -
  the detail file's quoting, a record still being written left for the next reading, the record's time
  (Timestamp less Acct-Delay-Time, or its first line), each status by name and by number, what is
  refused and why; the sessions an Interim-Update renews, a Stop ends, another address moves,
  Accounting-On ending its client's sessions alone; the files read as they grow - one never read taken
  whole when written within the lifetime, else from its end, what was read kept across a restart, one
  cut short or made again read from its start, one gone forgotten, a large one read a part at a time.
  The portal: a database with core's tables - the zones switched on, not the sessions deleted, the
  roaming addresses, no database, one that cannot be read, one without its roaming table; the sessions
  refused; and what the map is to do - mapped at the first reading, renewed once a minute, taken out at
  the end, a roaming address added and dropped, the same user logging on again no logoff, another user
  on the device no clash, a later event of another source not taken back but noted, a mapping forgotten
  made again, and a session ended while the collector was down;
- **the map** - `tools/test-engine.py`, 96 checks now: with the first part's, each mapping's source and
  who said it, renewed by another source, an older event naming none, latest wins across two sources and
  the clash, a note that keeps the clash, a logoff - of the user that holds the address or of one among
  the others - the mappings of a source switched off, the MAC check leaving a portal session's address
  alone, and a map the first part wrote read as the domain controllers';
- **the service** - `tools/test-service.py`, 111 checks now: the collector with RADIUS and the portal
  on - a Start mapped, its table and its group's once the directory answered, an Interim-Update renewing,
  a Stop emptying both, read once a second; a computer, the firewall's own address and a stale record
  refused, each counted; a portal session mapped, a voucher's and a zone switched off's not, read every
  two seconds; a domain controller's later event on the same address winning it - the alert naming the
  two sources, the Users tab the clash; the portal's session ending without taking the address back;
  roaming addresses mapped and taken out at the logout; a collector started again ending a session gone
  meanwhile and reading RADIUS on from where it stopped; RADIUS switched off - its sessions forgotten,
  its mapping taken out at the minute; and what `status.py` gives the page;
- **the page's API** - `tools/test-mvc.php`, 36 checks now: each mapping's source - a map of the first
  part's a domain controller's - the other users with theirs, a clash marked; each sender's kind and
  what it ended, in `status.py`'s order;
- **the page's script** - `tools/test-page.js`, 21 checks, under node with stand-ins for jQuery and
  OPNsense's page: the four cards for each status - the clashes said, each source heard or why not, no
  source chosen, the warning about syslog-ng's source only where domain controllers are named, a status
  that cannot be read - and the grids' formatters: each mapping's source, a clash and a share, each
  sender's source and name, the refusals in their source's words;
- **the installation** - `tools/test-install.py`, 33 checks, Python's cache of the sources taken by the
  package's removal too; every file of `src/` removed by the uninstaller (`tools/check-uninstall.sh`);
- **the strings** - `tools/check-strings.py`: each of the 171 strings the GUI shows is in `source.json`;
  28 of them are new - four, Captive Portal, Source, Sender and Zone, are OPNsense's own and have their
  Arabic in opnsense-arabic already; the other 24 wait for it there;
- **the rest** - `php -l`, `py_compile` and pyflakes, `sh -n`, XML and JSON, nothing private, no Arabic in
  the code, the copyright line, and the page kit (kit).

On 2026-11-19, after the second part's review, from that branch, away from an appliance - the same
checks, with one for each thing the review found, each failing without its fix:

- **RADIUS accounting and the captive portal** - `tools/test-sources.py`, 98 checks now: a client not
  named refused before anything else is read of its record - the review's student who gives "ceo" as
  the outer name maps nothing - and a client named by its IPv6 address however its directory writes it;
  a name of another realm or domain refused, its Stop too, while a directory is chosen; a device that
  roams - the second access point's Start, then the first one's Stop - ending nothing, and the second
  Stop ending it; three switches behind one forwarding server, the Accounting-On of one ending its
  session alone, by its address or by its identifier, and one that names no NAS every session of its
  client; an Interim-Update a renewal of the address its session had and a logon of a new one; where
  the reading stood put back; radius.json written at most every ten seconds, and at the end; only the
  days a record within the lifetime can be in read - a day a week old, a compressed file and another
  module's never - and the file of a day past the lifetime forgotten; a portal session the Local
  Database let in refused as another directory's; every reason refused for named on the page;
- **the map** - `tools/test-engine.py`, 110 checks now: a logoff said before the mapping's last renewal,
  as a Stop read an hour late, ending nothing, and a user noted after a logoff staying among the others;
  an Interim-Update of an address a later domain logon took noted, not taken back, at every interval;
  a domain controller no longer named leaving its mappings to their lifetime; the RADIUS clients named
  and the directory's realms read from `config.xml`;
- **the service** - `tools/test-service.py`, 127 checks now, through the collector: a client not named
  counted as refused and listed as not named; a roam between two clients keeping the address and its
  table; a Stop an hour older than a domain logon a second before ending nothing; a shared account's
  Interim-Updates after a domain logon leaving the address with the domain user, the clash shown; /var
  full while a Stop and a portal logout come - the map not saved, both read again at the next reading
  and applied, each counted once; a Local Database portal session and a RADIUS name of another realm
  refused and counted; a RADIUS client taken out of Settings - its sessions forgotten, its mapping out at
  the minute - beside a domain controller taken out, whose mappings stay;
- **the page's script** - `tools/test-page.js`, 23 checks now: no RADIUS client named said on the
  sources card, and a client not named and a user of another directory among Sources' refusals;
- **the strings** - `tools/check-strings.py`: each of the 177 strings the GUI shows is in `source.json`;
  30 of them wait for their Arabic in opnsense-arabic;
- **the rest** - the other checks as on 2026-11-19, each passing, and `php -l`, `py_compile` and
  pyflakes, `sh -n`, XML and JSON, nothing private, no Arabic in the code, the copyright line, and the
  page kit (kit).

On the appliances the same day, after its review, as a user meets it - the second XGS 3300 with the lab's
Windows test domain, os-freeradius installed for the test and removed after, and the XGS 136 - each put
back as found after it (config.xml, its backups and the packages):

- **an update over the first part** - its settings, map and tables kept;
- **the gate** - a Start from a RADIUS client not named refused ("not a RADIUS client named"); named, it
  mapped in 0.7 s, into the user's and the group's tables;
- **roaming** - a device's session moved from one client to another, its first Stop read after the second
  Start: the address stayed, with no cut, and left 1 s after the second Stop;
- **a Stop read late** - one held for an hour (Acct-Delay-Time 3600) did not end a newer domain logon; the
  same Stop said at once ended it;
- **Accounting-On** naming one NAS ended its sessions alone;
- **Interim-Update** from a shared RADIUS account did not take back an address a domain logon had taken: the
  clash was shown, and nothing was cut;
- **the map not writable** - with a read-only mount over the plugin's folder the mapping stayed and an error
  was logged; unlocked, it left in 0.6 s, counted once;
- **files** - an old day's detail file and a `.gz` copy not read; the state written at most every 10 s;
- **sources taken out of Settings** - without its domain controller, the logon mapping stayed; without a
  RADIUS client, what it mapped left at the next minute and the other client's stayed;
- **the XGS 136** - the update, the gate, roaming and renewal, then the removal with nothing left.

Found by that lab and fixed in that branch: an account put in Ignore users kept the clash it made until its
note aged out - the minute's run now forgets what an ignored account holds, and tried again on the box the
clash ended at the next minute; and FreeRADIUS writes the sender's address as NAS-IP-Address into an
Accounting-On that names none, which the Sources help and this README now say.

Not run on an appliance: the captive portal with a server other than the directory - it needs a local test
user made on the firewall, which waits - and the page in a browser. The portal as a source ran on
2026-11-29, with a session the portal allowed itself (below).

On 2026-11-20, the third part, from its branch ([#4](https://github.com/AbdelmonemAwad/os-useridentity/pull/4)), away from an appliance - the checks, run under Python
3.14, PHP 8.5 and node 24:

- **the rules with a gateway** - `tools/test-gateways.py`, 51 checks, on config.xml written there, `pfctl
  -v -s rules` and sysctl's lines as FreeBSD writes them, and stand-in pfctl and sysctl programs: a rule
  of Firewall: Rules found in pf by its uuid - in force with route-to, loaded without it, not loaded, pf
  not read - its lines' connections and counts summed and a rule without a label between them not counted;
  a rule switched off, a block and a reject rule, IPv4 and IPv6 in one rule - in force by its gateway's
  half, the other family said - a gateway and a group of the other family, a group's family its first
  known member's - a group as OPNsense 26.7 saves it and as before - a gateway of the older gateways
  section and one config.xml does not hold, a table switched off, a table on the other side, a gateway
  switched off, of the other family too, an inverted table, a table among other items; a rule
  with no gateway, with no table of the plugin's, with an owner's alias of its prefix or an alias not
  there, left out; the older rules of the filter section, by their place, inverted by `not`, switched off
  as OPNsense reads their disabled, linked to the migration page; pf's order - several interfaces, an
  interface group by its sequence, one interface, the older rules after those of Firewall: Rules - and
  the interfaces by their names; the counts; the drivers' counts of a rule's gateway on the XGS 3300 and
  the XGS 136, a driver without them and none; the programs' answers and failures, config.xml not read,
  and the script run whole, printing JSON and exiting 0, and asked for the hardware alone;
- **the page's API** - `tools/test-mvc.php`, 42 checks now: the grid of the rules with a gateway, each
  rule linked to Firewall: Rules by a uuid alone, its interfaces by their names, a state or a problem
  not known not passed on, no answer; the hardware alone, asked of sysctl alone;
- **the page's script** - `tools/test-page.js`, 37 checks now: each state and problem in its words, IPv4
  and IPv6 in one rule among them, the tables inverted and switched off, the rule linked, a group said,
  and the hardware line - a driver that keeps a rule's gateway with its counts, one that does not warned
  in full, none silent;
- **the strings** - `tools/check-strings.py`: each of the 203 strings the GUI shows is in `source.json`;
  17 of them wait for their Arabic in opnsense-arabic;
- **the rest** - the other checks as on 2026-11-20 above, each passing, and `php -l`, `py_compile` and
  pyflakes, `sh -n`, XML and JSON, nothing private, no Arabic in the code, the copyright line, and the
  page kit.

On the appliances on 2026-11-22, from that branch, with os-appcontrol's fourth part, as a user meets it -
both plugins installed by their `install/install.sh` on a box without them, a gateway added for the lab and
the lab's own hosts on the LAN bridge (a client, the main route's next hop and the gateway's), each box put
back as found after it:

- **the install** - `install.sh` exiting 0, `configctl useridentity gateways` giving JSON, the hardware
  line alone - the driver of each keeping a rule's gateway - and the page compiled with its phrases - on
  the second XGS 3300 and the XGS 136;
- **a logon to the tables** (the second XGS 3300, the lab's Windows test domain over LDAP with StartTLS as
  the directory, os-freeradius installed for the test and removed after) - a RADIUS Start put u1's address
  in the user's table after 0.6 s and in the group's, from the directory, after 0.8 s;
- **a rule by the lab's gateway** - from the group's table on the bench network (the second XGS 3300) and
  from a user's to any on Port8 (the XGS 136): in force, the table on the source side, the interface by
  its name, route-to on its label in pf;
- **OPNsense's conditions** - IPv4 and IPv6 in one rule in force by its IPv4 half, said, with one IPv4
  route-to line and none for IPv6; a block rule not a pass, without route-to; the row switched off; the
  gateway switched off, for IPv4 and for IPv6; a floating rule listed first (the second XGS 3300); the
  gateway's address emptied in config.xml past the model, loaded without its gateway - on both;
- **traffic by user, at pf's level** - on the second XGS 3300, after the RADIUS Start a new connection
  went by the gateway (208,400 bytes, none by the main route); one open before kept the main route until
  os-xgs-npu's cut at the next minute, then went by the gateway; after the Stop the address left both
  tables in 1.0 s, a new connection took the main route and the one on the gateway kept it past the next
  minute, nothing cut. On the XGS 136, with a stand-in domain controller sending logons as NXLog does:
  the same by the user's table (208,442 bytes by the gateway), and another user's logon on the address
  taking it out of the table at once, its next connection by the main route;
- **the page's API** - the grid in pf's order, the interfaces by their names, the states and problems as
  configd gives them, 1 state and 400 packets after a connection (the second XGS 3300);
- **the removal** - `uninstall.sh` exiting 0 on both, nothing of the plugin's left.

Seen that day: on the XGS 136 the default LAN rule, which pf held before the lab's rule, took a mapped
user's connections by the main route while the page said the rule in force - fixed below.

On the appliances on 2026-11-29, from that branch before the fixes below, with os-appcontrol's fourth part
and os-xgs-npu 0.2.0-alpha.1.3 as XGS: Updates installs it, as a user meets it - the installs of 2026-11-22
removed by their own `uninstall.sh` first, each box put back as found after it, os-xgs-npu's `verify.sh` as
at the start (10 passed, 0 failed, 1 worth a look on the second XGS 3300; 15, 0 and 1 on the XGS 136). On
the second XGS 3300 the client was on the bench network and the far end beyond the box on the XGS 136;
os-freeradius was not installed and the lab's test domain controller did not answer, so a stand-in domain
controller's logons, sent as NXLog sends them, mapped u1 and the rules went by the user's table:

- **a logon** - the address in u1's table within 1.1 s of the stand-in's event;
- **the released driver, as installed** - 20 s by the rule's gateway at 929.2 Mbit/s: 2,430,921,912 bytes
  on the gateway's link at the far end, none on the main route's; 2 flows in hardware, the driver's count
  of connections by a rule's next hop 2 more, and the page saying it keeps the rule's gateway;
- **the driver loaded again** - os-xgs-npu's release commit installed by its `install.sh`, then a reboot:
  the same module, the page's hardware line with its counts, u1's mapping kept across the boot;
- **in hardware by the user's table** - 933.2 Mbit/s, 2,440,829,268 bytes on the gateway's link and none
  on the main route's, 2 flows in hardware; a second run, 820.5 Mbit/s, all of it on the gateway's link;
- **a logoff** - Forget every mapping, in a RADIUS Stop's stead, took the address out of the table in
  0.2 s; a 60 s connection kept the gateway to its end (909.1 Mbit/s, not cut), and the next one took the
  main route (2,401,402,470 bytes on its link, 1,440 on the gateway's);
- **a logon during a connection** - a connection on the main route was cut by os-xgs-npu at the next
  minute, 81 s in ("uid_gw_u1: 1 new entry of 1, 6 open connections cut, 2 dropped in hardware first" in
  the XGS log), and the next went by the gateway at 931.4 Mbit/s, all of it on the gateway's link;
- **IPv4 and IPv6 in one rule** - in force, said, one IPv4 route-to line and none for IPv6; 926.8 Mbit/s,
  all of it on the gateway's link;
- **the captive portal as a source** (the second part's step 6, from this plugin's main) - a lab zone on
  the bench network; a session the portal allowed itself mapped its address after 0.4 s, the Users tab
  saying source portal. A domain controller's later logon of another user on the address took it at once,
  the tab showing the clash; after the portal's Disconnect the domain's user kept it. The other way round,
  a portal session took the address from the domain's user, the clash shown, and its Disconnect left the
  address to no one, as a portal session's end does;
- **the XGS 136** - the install, a rule from u1's table by the lab's gateway in force with one IPv4
  route-to line, and the removal leaving nothing;
- **the removal** - `uninstall.sh` exiting 0 in 7 s, nothing of the plugin's left.

Found by the lab of 2026-11-29 and fixed in that branch, checked away from an appliance:

- **a table a replaced rule still holds** - on the second XGS 3300 os-appcontrol's table stayed in pf with
  its address after its removal: a gateway rule taken out a minute before still held it. pf keeps a rule
  the filter reload replaced while a connection it made is open, and this plugin's removal and Apply
  passed over such a table the same way. The removal, the package's `post-deinstall.sh` and Apply's
  `tables.py flush-gone` now kill every table of the plugin's whose alias is gone, held or not: on
  FreeBSD 15.1 a kill empties such a table at once, and pf drops it 15 to 20 seconds after the rule's
  last connection ends. `tools/test-engine.py` 114 checks, `tools/test-install.py` 33;
- **a rule shadowed** - on the XGS 136 the page of os-appcontrol, whose rules with a gateway are read by
  the same `gateways.py`, said a gateway rule was in force while the default LAN rule, which pf held
  before it, took its connections by the main route, as this plugin's lab of 2026-11-22 had seen; the
  page now says so and links that rule ([above](#a-rules-gateway-by-user)). `tools/test-gateways.py` 61
  checks, 10 of them new; `tools/test-page.js` 54; `tools/test-mvc.php` 43; one string new to
  `source.json`, its Arabic in opnsense-arabic.

On the second XGS 3300 on 2026-11-30, from that branch after those fixes, with os-appcontrol's, as a user
meets it - the lab's own hosts on the LAN bridge as the far end, the box put back as found after it,
`verify.sh` 10 passed, 0 failed, 1 worth a look as at the start:

- **a rule shadowed** - a rule from u1's table on the LAN and one on the bench network, each below its
  interface's broad pass rule: configd and the page's API both said each in force with the problem
  shadowed, that rule's description and its link; moved above it, none;
- **the removal with a table held** - two connections still held `uid_gw_u1` by a rule taken out:
  `uninstall.sh` took 5.3 s and left no `uid_` table in `pfctl -s Tables`; the held one left pf once its
  connections ended;
- **the captive portal as a source** - as on 2026-11-29: mapped after 1.4 s, and the clash shown both ways.

On the XGS 136 on 2026-11-30, from that branch after those fixes, with os-appcontrol's, as a user meets
it - the installs found on the box removed by their own `uninstall.sh` first (4 s each, nothing left), the
lab's own hosts on the LAN bridge and a stand-in domain controller sending logons as NXLog does, the box put
back as found after it, `verify.sh` 15 passed, 0 failed, 1 worth a look as at the start; run twice the same
day, the second time after a fix to the lab's own steps, with the same results:

- **the install** - `install.sh` exiting 0 in 5 s, the page compiled with its phrases, a rule from u1's
  table by the lab's gateway in force with one IPv4 route-to line;
- **a logon** - the address in `uid_gw_u1` 1.9 s after the stand-in's event (both times);
- **a rule shadowed** - the rule from u1's table, with one of os-appcontrol's, below the default LAN rule:
  configd and the page's API both said it in force with the problem shadowed, that rule's description and
  its link, and a new connection from u1's address went by the main route (208,400 bytes, none by the
  gateway) under the default rule's label. Above it, none said, and a new connection went by the gateway
  under the rule's own label (208,400 bytes). At the default rule's own sequence pf held this rule before
  it: the page said it in force with no problem, and the connection went by the gateway;
- **the removal with a table held** - two connections still held `uid_gw_u1` by a rule taken out:
  `uninstall.sh` took 4.4 s (5.2 s) and left no `uid_` table in `pfctl -s Tables`; the held one left pf
  within 90 s, once its connections ended.

Not run for the third part: a group's table from the directory in hardware - the lab's test domain
controller, whose VM was not started; anything by RADIUS since 2026-11-20 - os-freeradius needs OPNsense
26.7.9_3, which the lab's appliances do not run - so the logoff of 2026-11-29 was a Forget; a connection
in hardware through the XGS 136 by a rule's gateway - it needs a second test address on the lab's link to
the XGS 136; the lab's real test domain on the XGS 136 - its controller sits behind the second XGS 3300;
the install and removal on a plain OPNsense - its lab VM was not started; and the page in a
browser (the pictures, taken with the others).

On 2026-12-27, away from an appliance - the checks, run under Python 3.14, PHP 8.5 and node, every one of
those above with them:

- **the service** - `tools/test-service.py`, 165 checks now: syslog-ng's source with room for the lines that
  wait and the cut of one too long, and syslog-ng restarted by the next Apply when it does not listen on the
  source yet; the service run whole early in a boot - a line that comes kept, nothing mapped and no table
  asked of pf until the boot is over, then mapped - and stopped then and before; a line kept for twenty minutes
  judged by when it came; a line waiting at the end applied; config.xml empty, half written, or saved while it
  is read - the settings, the tables and RADIUS's sessions of before kept until it can be read whole; and the
  clock set back an hour - RADIUS, the portal, the directory and the firewall's addresses read on at once
  (`tools/test-sources.py`, 101 checks, has radius.json written then too);
- **the installation** - `tools/test-install.py`, 49 checks now: the hook of the boot with syslog-ng's source
  there and not, the plugin on, off, and config.xml not readable; the mark the collector waits by, left by the
  early start alone and taken away by any other start and by a stop;
- **the directory** - `tools/test-ldap.py`, 46 checks now: a group made after it was asked of, and one taken
  away, seen once the answer is five minutes old;
- **the aliases** - `tools/test-aliases.php`, 48 checks now: config.xml locked before anything of it is read,
  so a change saved meanwhile on another page is not written over;
- **the page** - `tools/test-mvc.php`, 55 checks, and `tools/test-page.js`, 56: a step of Apply that was not done -
  syslog-ng not restarted, the filter not reloaded, the collector not started - an answer that did not come, and
  a Forget every mapping that was not done, each said; a row saved with no alias name, the rows read under
  OPNsense's lock first;
- **the strings** - `tools/check-strings.py`: each of the 224 the GUI shows is in `source.json`, and every one
  has its Arabic in opnsense-arabic.

That FreeBSD 15.1 keeps 16 KB for a socket such as this one, and that syslog-ng 4.13 drops what finds no room
and sends a line too long again and again, was read in their sources first.

On the XGS 136 on 2026-12-29, with OPNsense 26.7.11, 1.0.3 first and then that branch. The lines were sent to
syslog-ng's source from the box itself, so each is counted and refused and maps nobody:

| | 1.0.3 | that branch |
|---|---|---|
| a boot, with ten lines of 1,300 bytes a second from its early hooks on, for 90 seconds | 820 taken by syslog-ng, 752 counted by the collector, 14 error lines about its socket | 820 taken, 820 counted, no error line |
| 500 lines at once | 123 counted | 500 counted |
| a line of 9,000 bytes, and a short one behind it | neither counted, and of 500 lines after OPNsense's restart of the log service, which only has syslog-ng read its configuration again, none | both counted |
| that branch installed over a collection that stood still for such a line | | 500 of the next 500 counted |
| a boot with the plugin off in `config.xml` and its source left | two error lines a second for as long as it ran, port 5141 of 127.0.0.1 open | the source taken away, the port closed, no error line |
| lines of 1,300 bytes the socket holds | 12, FreeBSD's own size | 796, with 1 MB |
| six Applies that change an alias, each while another process saves 40 changes to `config.xml` | 3 or 4 of the 40 lost each time | none lost |

config.xml while OPNsense saves it - emptied first, written when the new text is built - in the checks, not on
a firewall: `tools/test-aliases.php` with what names an alias read from the configuration OPNsense
holds, never from the file; `tools/test-install.py` with both removals waiting for a config.xml that
has its end before they take a table for one whose alias is gone; and `tools/test-config-read.py`, 4 checks, for
the rules with a gateway.

The strings, in main's checks of 2026-12-21 (`tools/check-strings.py`): each of the 219 the GUI shows
is in `source.json`, and every one has its Arabic in opnsense-arabic.

## Installation

It is not in the OPNsense plugin repository, so there is no `pkg install os-useridentity`. Its
releases, each with its package, are under
[Releases](https://github.com/AbdelmonemAwad/os-useridentity/releases).

**From a checkout** of this repository, on the firewall, as root:

```sh
sh install/install.sh
```

It checks the PHP with `php -l` and the Python with `py_compile` before anything is copied, copies
`src/` onto `/usr/local`, puts the page in the menu (`place-menu.sh`: XGS with os-xgs-npu, Firewall
without), and does what the page's Apply does. Nothing is mapped until it is on, with domain
controllers named in Settings, a directory chosen and group or user rows given. Safe to run again: the
settings in config.xml are kept, and where the disk has no room for the new files, the ones before stay as
they were. No package is needed beside it: py-ldap3 is part of OPNsense's core.

Then, on each domain controller: NXLog Community Edition, with the configuration that Sources' NXLog
configuration button gives. For RADIUS accounting: os-freeradius, each NAS a client of it with its
accounting sent there, and named in Settings' RADIUS clients when its names are the ones FreeRADIUS
authenticated ([above](#radius-and-the-captive-portal)). For the captive portal: a zone of Services:
Captive Portal with a login.

`sh install/uninstall.sh` stops the collector, forgets the map, takes the plugin's aliases out of
Firewall: Aliases and XGS: Settings' cut list (switched off instead where a rule or a setting still
names one), takes syslog-ng's source away, removes its files and its state, and takes the tables of the
aliases gone out of pf. The settings stay in config.xml.

**From a package**, attached to each release: `tools/make-package.sh` builds it on a firewall, and
`release.yml` in a FreeBSD virtual machine for each release, as os-blocklists does.

## Updates

As os-blocklists: taken by hand, to this repository's **releases** - from **XGS: Updates**, its
*Plugins* tab, where an os-xgs-npu that lists this plugin is installed, or by running
`/usr/local/opnsense/scripts/useridentity/self-update.py` (`check` to ask). A release is installed only
as signed with the project's release key (`release.json` and its Ed25519 signature, the public key in
`release-keys/`), only forward, by the `install/install.sh` it carries. No cron entry runs it.

## Where it fits

It is one part of the [os-xgs-npu](https://github.com/AbdelmonemAwad/os-xgs-npu) project, which puts OPNsense on Sophos XGS hardware, and works the way its other plugins do: changes by pull request, a release installed from **XGS: Updates**, its Arabic in [opnsense-arabic](https://github.com/AbdelmonemAwad/opnsense-arabic)'s catalogue. It installs the same on a plain OPNsense, where pf alone holds the tables and the page says that no open connection is cut.

<!-- selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json -->

## Self-check

At boot, after every update of OPNsense and after every install or update of the plugin, User Identity looks at
what it relies on in OPNsense as it is on this firewall now: the files, classes, methods, configd actions and
templates its `contract.json` names, and what its own checks read (`configctl useridentity selfcheck` runs it by
hand). Where something of a part no longer holds, that part alone is switched off - the rest of the plugin
and the traffic go on - and OPNsense's status, the bell in its header, names it, where it is in use, until a
later check passes again: within the hour, at the next boot or after the next update. Each part in use that is
switched off is an error line in the system log under `useridentity`, which os-xgs-npu's problem reporter sends,
keeps or leaves as its owner chose.

| Part | Switched off | What it looks at |
|---|---|---|
| Logon events | No redirect is registered for the domain controllers' lines and the plugin's source is taken out of syslog-ng, which is restarted without it; the mappings already made run out at their time, and no logon at a domain controller is mapped meanwhile. RADIUS accounting and the captive portal's sessions, where they are on, go on being read. | OPNsense's syslog-ng reading its whole configuration with the plugin's source (syslog-ng --syntax-only; what it refuses without the source too is another file's fault, and only a warning), its configuration still including the folder that source is in, the redirects as OPNsense's own classes write them (each an rdr pass from a domain controller to 127.0.0.1), and the firewall class they are registered with. |

Also looked at, each a warning in the system log that switches nothing off: what an Apply uses of OPNsense's,
syslog-ng's restart and the filter's reload among it; while the collection is in use, syslog-ng.conf including the
folder the plugin's source is in (`syslog-include`), and another file's fault that syslog-ng would not start with
(`syslog-others`).

What cannot be looked at for a while - a library of PHP's or Python's left out in the middle of an
update, the firewall short of memory or room - is no failure: every part stays as it is, on or off,
a line in the system log says so, and the next hour looks again. What still fails after three hours of that,
with the library still left out, has failed.

The self-checks of all the plugins installed look one after another, so that they do not load the firewall
together; one that has waited half an hour for its turn looks all the same. The record of the
last one is `/var/db/os-useridentity/selfcheck.json`. It cannot see what no file and no command shows - how OPNsense
behaves with real traffic - which os-xgs-npu's behaviour tests look at on a lab appliance before a release
reaches anyone.

<!-- selfcheck: end -->

## Licence

BSD 2-Clause - see [LICENSE](LICENSE).
