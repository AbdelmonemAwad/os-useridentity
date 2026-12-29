#!/bin/sh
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
# behaviour: an rdr pass of TCP from one address to the firewall's own on a port, to 127.0.0.1 and another
#            port, brings that address's connection to a listener on 127.0.0.1 - which sees it come from
#            that address - and no other address's
# relies:    src/etc/inc/plugins.inc.d/useridentity.inc, useridentity_firewall(): the domain controllers'
#            lines brought to syslog-ng's source on 127.0.0.1 by such a redirect, the redirect the only gate,
#            and the source address the collector's way of telling which controller sent a logon
# needs:     a kernel with VIMAGE, pf, if_epair loaded or loadable, jail, jexec, nc, sockstat
# restore:   takes away the three jails and the two epair pairs the test made, and unloads if_epair when the
#            test loaded it; the appliance's own pf rules, interfaces and config.xml are not touched
#
# Three vnet jails: two hosts - one the "domain controller" the redirect names, one not - each on an epair
# link of its own to a firewall jail with a pf of its own: the redirect, and a block of everything else
# coming in. A listener on the firewall's 127.0.0.1 takes the redirected port. The named host's connection
# to the firewall's port must reach the listener, which must see the named host's address as its peer;
# the other host's must not.
# Sent by os-xgs-npu's tools/behaviour/run.py, STEP set to state, test and restore.

PORT=514
LOCAL=15514
DC=192.0.2.53
OTHER=198.51.100.54
FW_DC=192.0.2.1
FW_OTHER=198.51.100.1
JD=bt_uid_dc
JO=bt_uid_o
JF=bt_uid_fw
W=/tmp/os-useridentity-behaviour-${BEHAVIOUR:-pf-rdr-to-localhost}

broken() {
	echo "could not measure: $*"
	exit 3
}

differs() {
	echo "differs: $*"
	exit 1
}

# the peers of the listener's connections, as sockstat -c shows them in the firewall jail
peers() {
	jexec ${JF} sockstat -4 -c -p ${LOCAL} 2> /dev/null | awk -v l="127.0.0.1:${LOCAL}" '$6 == l { sub(/:[0-9]+$/, "", $7); print $7 }'
}

# The jobs the test step leaves running - the listener, and the controller's connection - stopped and waited
# for however the step ends: timeout(1) on the box waits for every process the step started, and
# run.py --local for every one that holds its output, so a job left running would hold the step to
# --timeout.
stop_jobs() {
	for j in ${JD} ${JF}; do
		jls -j "${j}" jid > /dev/null 2>&1 || continue
		jexec "${j}" pkill -9 -x nc > /dev/null 2>&1
		jexec "${j}" pkill -9 -x sleep > /dev/null 2>&1
	done
	wait
}

case ${STEP:-} in
state)
	for j in ${JD} ${JO} ${JF}; do
		if jls -j "${j}" jid > /dev/null 2>&1; then
			echo "a jail ${j} is there already: a run before this one was not put back"
			exit 3
		fi
	done
	[ -s "${W}/epairs" ] && { echo "${W}/epairs is there already: a run before this one was not put back"; exit 3; }
	lacks=""
	[ "$(sysctl -n kern.features.vimage 2> /dev/null)" = 1 ] || lacks="${lacks} VIMAGE"
	kldstat -q -m pf || lacks="${lacks} pf"
	for c in jail jexec jls nc pfctl sockstat; do
		command -v "${c}" > /dev/null || lacks="${lacks} ${c}"
	done
	if kldstat -q -m if_epair; then
		epair=loaded
	elif [ -f /boot/kernel/if_epair.ko ]; then
		epair=loadable
	else
		lacks="${lacks} if_epair"
	fi
	if [ -n "${lacks}" ]; then
		echo "this appliance lacks:${lacks}"
		exit 2
	fi
	{ mkdir -p "${W}" && echo "${epair}" > "${W}/if_epair"; } || exit 3
	echo "kept: if_epair ${epair} before the test"
	;;
test)
	[ -f "${W}/if_epair" ] || broken "state kept nothing in ${W}"
	if [ "$(cat "${W}/if_epair")" = loadable ]; then
		kldload if_epair || broken "kldload if_epair"
	fi
	: > "${W}/epairs"
	for _ in 1 2; do
		e=$(ifconfig epair create) || broken "ifconfig epair create"
		echo "${e%a}" >> "${W}/epairs"
	done
	{ read -r L1; read -r L2; } < "${W}/epairs"
	for j in ${JD} ${JO} ${JF}; do
		jail -c name="${j}" host.hostname="${j}" path=/ vnet=new persist > /dev/null || broken "jail -c ${j}"
	done
	{ ifconfig "${L1}a" vnet ${JD} && ifconfig "${L1}b" vnet ${JF} &&
	    ifconfig "${L2}a" vnet ${JO} && ifconfig "${L2}b" vnet ${JF}; } || broken "giving the jails their links"
	jexec ${JD} ifconfig "${L1}a" inet ${DC}/24 up || broken "the controller's address"
	jexec ${JO} ifconfig "${L2}a" inet ${OTHER}/24 up || broken "the other host's address"
	{ jexec ${JF} ifconfig lo0 inet 127.0.0.1/8 up &&
	    jexec ${JF} ifconfig "${L1}b" inet ${FW_DC}/24 up &&
	    jexec ${JF} ifconfig "${L2}b" inet ${FW_OTHER}/24 up; } || broken "the firewall's addresses"
	# as useridentity.inc registers it: rdr pass on each chosen interface, from the controller alone
	printf 'set skip on lo0\nrdr pass on %sb inet proto tcp from %s to %s port %s -> 127.0.0.1 port %s\nrdr pass on %sb inet proto tcp from %s to %s port %s -> 127.0.0.1 port %s\nblock in all\npass out all\n' \
	    "${L1}" ${DC} ${FW_DC} ${PORT} ${LOCAL} "${L2}" ${DC} ${FW_OTHER} ${PORT} ${LOCAL} |
	    jexec ${JF} pfctl -q -f - || broken "the firewall's pf rules"
	jexec ${JF} pfctl -q -e || broken "the firewall's pf"

	# neither job holds this step's input or output; stop_jobs() ends both, whatever way the step ends
	trap stop_jobs EXIT
	jexec ${JF} nc -k -l 127.0.0.1 ${LOCAL} < /dev/null > /dev/null 2>&1 &
	i=0
	until jexec ${JF} sockstat -4 -l -p ${LOCAL} 2> /dev/null | grep -q "127.0.0.1:${LOCAL}"; do
		i=$((i + 1))
		[ ${i} -le 25 ] || broken "the listener did not listen"
		sleep 0.2
	done
	jexec ${JD} sh -c "sleep 6 | nc ${FW_DC} ${PORT}" < /dev/null > /dev/null 2>&1 &
	i=0
	until [ -n "$(peers)" ]; do
		i=$((i + 1))
		[ ${i} -le 25 ] || differs "the controller's connection to ${FW_DC}:${PORT} did not reach 127.0.0.1:${LOCAL}"
		sleep 0.2
	done
	seen=$(peers | sort -u | tr '\n' ' ')
	[ "${seen}" = "${DC} " ] || differs "the listener saw its peer as ${seen}, not the controller ${DC}"
	if jexec ${JO} nc -z -w 3 ${FW_OTHER} ${PORT} > /dev/null 2>&1; then
		differs "the other host's connection to ${FW_OTHER}:${PORT} was let in"
	fi
	again=$(peers | sort -u | tr '\n' ' ')
	[ "${again}" = "${DC} " ] || differs "the listener saw ${again} after the other host tried"
	echo "the controller's connection reached 127.0.0.1:${LOCAL} as ${DC}; the other host's did not"
	;;
restore)
	left=""
	pairs=$(cat "${W}/epairs" 2> /dev/null)
	for p in ${pairs}; do
		for e in "${p}a" "${p}b"; do
			ifconfig "${e}" > /dev/null 2>&1 && continue
			for j in ${JD} ${JO} ${JF}; do
				ifconfig "${e}" -vnet "${j}" > /dev/null 2>&1 && break
			done
		done
	done
	for j in ${JF} ${JO} ${JD}; do
		jls -j "${j}" jid > /dev/null 2>&1 || continue
		jail -r "${j}" > /dev/null 2>&1 || left="${left} jail ${j}"
	done
	for p in ${pairs}; do
		ifconfig "${p}a" > /dev/null 2>&1 || continue
		ifconfig "${p}a" destroy || left="${left} ${p}"
	done
	if [ "$(cat "${W}/if_epair" 2> /dev/null)" = loadable ] && kldstat -q -m if_epair; then
		if ifconfig -l | tr ' ' '\n' | grep -q '^epair'; then
			left="${left} if_epair (an epair not the test's is there)"
		else
			kldunload if_epair || left="${left} if_epair"
		fi
	fi
	if [ -n "${left}" ]; then
		echo "not put back:${left}"
		exit 1
	fi
	rm -rf "${W}"
	echo "put back: no jail, no epair and no directory of the test's left"
	;;
*)
	echo "STEP must be state, test or restore"
	exit 64
	;;
esac
