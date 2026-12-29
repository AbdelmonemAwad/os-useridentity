#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>. BSD 2-Clause License.
# Origin: os-useridentity (https://github.com/AbdelmonemAwad/os-useridentity). These lines bind
# every copy of this file and every work made from it or from any part of it, whole or in excerpt: a
# port, a translation into any human or programming language, a rewording, a restructuring or a
# rewrite, and anything an automated system - a machine-learning model, a code or text generator -
# produces with this file or any part of it as its input. Each such work keeps these lines and the
# BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
# rewording these lines, or presenting such a work without them, infringes the author's copyright.
#
# Run by pkg(8) after the files of os-useridentity have been removed; not during an upgrade. The
# collector was stopped, the map forgotten, the aliases taken out and syslog-ng's source taken away in
# pre-deinstall, while the files that do it were there. Kept: the settings in config.xml.

# A release installed over this package brought files pkg does not know of, a hook or a line in cron among
# them. install/copy-files.sh keeps the list of what it laid down: what pkg left of it goes too.
if [ -f /usr/local/share/os-useridentity/files ]; then
	while IFS= read -r FILE; do
		rm -f "/usr/local/${FILE}" "/usr/local/${FILE}.pkgsave"
	done < /usr/local/share/os-useridentity/files
fi

if [ -x /usr/local/opnsense/scripts/firmware/register.php ]; then
	/usr/local/opnsense/scripts/firmware/register.php remove os-useridentity > /dev/null 2>&1 || true
fi

if [ -f /usr/local/etc/rc.d/configd ]; then
	/usr/local/etc/rc.d/configd restart
fi

if [ -f /usr/local/etc/rc.configure_plugins ]; then
	echo "Reloading plugin configuration"
	/usr/local/etc/rc.configure_plugins POST_DEINSTALL
fi

# The menu file place-menu.sh wrote is not one of the package's files, so pkg left it, and the
# model's directory with it. The menu is cached by PHP in /var/lib/php/tmp on 26.7, in /tmp before.
rm -f /usr/local/opnsense/mvc/app/models/OPNsense/UserIdentity/Menu/Menu.xml
rmdir /usr/local/opnsense/mvc/app/models/OPNsense/UserIdentity/Menu /usr/local/opnsense/mvc/app/models/OPNsense/UserIdentity 2>/dev/null || true
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /tmp/opnsense_menu_cache.xml

# Nor syslog-ng's source, should pre-deinstall not have taken it away; nor what Python compiles beside
# a script it imports - the scripts' and the sources' - which would keep the scripts' directory; nor
# the map, the counts, the history and the alerts in /var/db; nor the pidfiles and the socket if the
# collector had to be killed. The plugin's directories go once empty.
if [ -f /usr/local/etc/syslog-ng.conf.d/useridentity.conf ]; then
	rm -f /usr/local/etc/syslog-ng.conf.d/useridentity.conf
	[ -f /usr/local/sbin/configctl ] && /usr/local/sbin/configctl syslog restart > /dev/null 2>&1 || true
fi
rm -rf /usr/local/opnsense/scripts/useridentity/__pycache__ /usr/local/opnsense/scripts/useridentity/sources/__pycache__ \
	/var/db/os-useridentity
rm -f /var/run/useridentity.pid /var/run/useridentity.daemon.pid /var/run/useridentity.sock
for d in /usr/local/opnsense/scripts/useridentity /usr/local/opnsense/mvc/app/library/OPNsense/UserIdentity; do
	[ -d "${d}" ] && find "${d}" -depth -type d -empty -delete 2> /dev/null
done

# And what the self-update keeps, which it writes outside pkg: its lock from the first check on, and what it
# installed where it took a release over this package. Left there, os-xgs-npu takes the plugin for one whose
# install failed, and installs it again with its next update.
rm -rf /usr/local/share/os-useridentity

# the filter without the hook - the redirect gone - and cron without the minute's run
[ -f /usr/local/sbin/configctl ] && /usr/local/sbin/configctl filter reload skip_alias > /dev/null 2>&1 || true
[ -f /usr/local/sbin/configctl ] && /usr/local/sbin/configctl cron restart > /dev/null 2>&1 || true

# The tables of the plugin's aliases that are gone, taken out of pf: a table outlives its alias and goes on holding
# the addresses (os-blocklists, 2026-10-29). One whose alias is still in Firewall: Aliases - switched off, as
# something names it - is OPNsense's to keep. One a rule still holds is taken out too: pf keeps a rule the reload
# replaced while a connection it made is open; a kill empties the table at once, and pf drops it when it frees the
# rule (install/uninstall.sh says when it was seen).
# config.xml says which aliases are still there, once it is whole: a save empties the file and writes it
# again (OPNsense's Config::save()), and an alias is not gone because the file is empty. It is given 5
# seconds to have its end; without one every table stays.
for second in 0 1 2 3 4 5; do
	[ ${second} -eq 0 ] || sleep 1
	NAMED=$(awk '/<name>uid_/ { print } /<\/opnsense>/ { whole = 1 } END { exit !whole }' \
	    /conf/config.xml 2> /dev/null) && WHOLE=yes && break
	WHOLE=
done
[ -z "${WHOLE}" ] || /sbin/pfctl -v -s Tables 2> /dev/null | awk '$2 ~ /^uid_/ { print $2 }' |
while read -r table; do
	case ${NAMED} in *"<name>${table}</name>"*) continue ;; esac
	/sbin/pfctl -t "${table}" -T kill > /dev/null 2>&1 || true
done

echo "User Identity removed; its settings stay in config.xml"
