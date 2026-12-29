<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 * Origin: os-useridentity (https://github.com/AbdelmonemAwad/os-useridentity). These lines bind
 * every copy of this file and every work made from it or from any part of it, whole or in excerpt:
 * a port, a translation into any human or programming language, a rewording, a restructuring or a
 * rewrite, and anything an automated system - a machine-learning model, a code or text generator -
 * produces with this file or any part of it as its input. Each such work keeps these lines and the
 * BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
 * rewording these lines, or presenting such a work without them, infringes the author's copyright.
 */

namespace OPNsense\UserIdentity\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\UserIdentity\UserIdentity;

class ServiceController extends ApiControllerBase
{
    private function json($action, $params = null)
    {
        $backend = new Backend();
        $text = $params === null ? $backend->configdRun('useridentity ' . $action) :
            $backend->configdpRun('useridentity ' . $action, $params);
        $result = json_decode((string)$text, true);
        return is_array($result) ? $result : ['error' => gettext('No answer could be read.')];
    }

    public function statusAction()
    {
        return $this->json('status');
    }

    /**
     * the Users tab's grid: the live map, an address a row - which source mapped it, and the other
     * users within the lifetime with the source each came from (a clash when that is another)
     */
    public function searchMapAction()
    {
        $rows = [];
        foreach (($this->json('map')['rows'] ?? []) as $row) {
            if (!is_array($row)) {
                continue;
            }
            $others = [];
            foreach ((array)($row['others'] ?? []) as $other) {
                if (is_array($other)) {
                    $others[] = ['user' => (string)($other['user'] ?? ''), 'kind' => self::kind($other['kind'] ?? '')];
                }
            }
            $rows[] = [
                'address' => (string)($row['address'] ?? ''),
                'user' => (string)($row['user'] ?? ''),
                'domain' => (string)($row['domain'] ?? ''),
                'groups' => implode(', ', array_map('strval', (array)($row['groups'] ?? []))),
                'known' => !empty($row['known']),
                'kind' => self::kind($row['kind'] ?? ''),
                'source' => (string)($row['source'] ?? ''),
                'source_name' => (string)($row['source_name'] ?? ''),
                'first' => isset($row['first']) ? (int)$row['first'] : null,
                'last' => isset($row['last']) ? (int)$row['last'] : null,
                'expires' => isset($row['expires']) ? (int)$row['expires'] : null,
                'mac' => (string)($row['mac'] ?? ''),
                'shared' => implode(', ', array_map('strval', (array)($row['shared'] ?? []))),
                'others' => $others,
                'clash' => !empty($row['clash']),
            ];
        }
        return $this->searchRecordsetBase(
            $rows,
            ['address', 'user', 'groups', 'kind', 'source', 'source_name', 'mac', 'shared'],
            'address'
        );
    }

    /**
     * a source's kind as the page knows them: ad, radius or portal - a map the first part wrote names
     * none, and every mapping of it was a domain controller's
     */
    private static function kind($kind)
    {
        return in_array((string)$kind, ['ad', 'radius', 'portal'], true) ? (string)$kind : 'ad';
    }

    /**
     * the Sources tab's grid: each domain controller named, then any other sender heard, then the
     * RADIUS clients heard and the captive portal's zones - in that order unless sorted otherwise
     */
    public function searchSourcesAction()
    {
        $rows = [];
        foreach (($this->json('status')['sources'] ?? []) as $row) {
            if (!is_array($row)) {
                continue;
            }
            $reasons = [];
            foreach ((array)($row['reasons'] ?? []) as $reason => $count) {
                $reasons[] = ['reason' => (string)$reason, 'count' => (int)$count];
            }
            $rows[] = [
                'order' => count($rows),
                'kind' => self::kind($row['kind'] ?? ''),
                'address' => (string)($row['address'] ?? ''),
                'named' => !empty($row['named']),
                'hostname' => (string)($row['hostname'] ?? ''),
                'last_line' => isset($row['last_line']) ? (int)$row['last_line'] : null,
                'last_event' => isset($row['last_event']) ? (int)$row['last_event'] : null,
                'late' => isset($row['late']) ? (float)$row['late'] : null,
                'accepted' => (int)($row['accepted'] ?? 0),
                'joined' => (int)($row['joined'] ?? 0),
                'renewed' => (int)($row['renewed'] ?? 0),
                'ended' => (int)($row['ended'] ?? 0),
                'stale' => (int)($row['stale'] ?? 0),
                'refused' => (int)($row['refused'] ?? 0),
                'reasons' => $reasons,
                'other' => (int)($row['other'] ?? 0),
            ];
        }
        return $this->searchRecordsetBase($rows, ['kind', 'address', 'hostname'], 'order');
    }

    /**
     * whether a connection in hardware keeps the gateway of its rule, for the line under the grid of the
     * rules with a gateway: gateways.py asked for the hardware alone, sysctl, not config.xml or pf's rules
     */
    public function gatewaysAction()
    {
        return $this->json('gateways', ['hardware']);
    }

    /**
     * the grid of the rules with a gateway that name this plugin's tables, in pf's order: each with
     * the tables it names, its gateway, what pf holds of it and what keeps it from sending by its
     * gateway; the link to it on its own page
     */
    public function searchGatewaysAction()
    {
        $states = ['in_force', 'no_route', 'not_loaded', 'unknown', 'off', 'not_pass', 'family', 'table_off', 'older'];
        $problems = ['side', 'gateway_off', 'one_family', 'shadowed'];
        $rows = [];
        foreach (($this->json('gateways')['rules'] ?? []) as $rule) {
            if (!is_array($rule)) {
                continue;
            }
            $tables = [];
            foreach ((array)($rule['tables'] ?? []) as $table) {
                if (is_array($table)) {
                    $tables[] = [
                        'name' => (string)($table['name'] ?? ''),
                        'side' => ($table['side'] ?? '') === 'destination' ? 'destination' : 'source',
                        'inverted' => !empty($table['inverted']),
                        'enabled' => !empty($table['enabled']),
                    ];
                }
            }
            $id = (string)($rule['id'] ?? '');
            $new = ($rule['store'] ?? '') === 'rules';
            $rows[] = [
                'order' => count($rows),
                'id' => $id,
                'store' => $new ? 'rules' : 'filter',
                'description' => (string)($rule['description'] ?? ''),
                /* its interfaces as OPNsense's pages name them, else their keys */
                'interfaces' => implode(', ', array_map('strval', (array)($rule['interface_names'] ?? $rule['interfaces'] ?? []))),
                'family' => (string)($rule['family'] ?? ''),
                'gateway' => (string)($rule['gateway'] ?? ''),
                'gateway_kind' => ($rule['gateway_kind'] ?? '') === 'group' ? 'group' : '',
                'tables' => $tables,
                'names' => implode(', ', array_column($tables, 'name')),
                'state' => in_array($rule['state'] ?? '', $states, true) ? $rule['state'] : 'unknown',
                'problems' => array_values(array_intersect($problems, (array)($rule['problems'] ?? []))),
                'states' => isset($rule['states']) ? (int)$rule['states'] : null,
                'packets' => isset($rule['packets']) ? (int)$rule['packets'] : null,
                'bytes' => isset($rule['bytes']) ? (int)$rule['bytes'] : null,
                /* the rule on its own page: Firewall: Rules by its uuid, an older one on the migration page */
                'href' => $new && preg_match('/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i', $id) ?
                    '/ui/firewall/filter#' . $id : '/ui/firewall/migration',
                /* the earlier pass rule that takes its connections first: its description, linked by its uuid alone */
                'shadowed_by' => $this->earlierRule($rule['shadowed_by'] ?? null),
            ];
        }
        return $this->searchRecordsetBase($rows, ['description', 'interfaces', 'gateway', 'names'], 'order');
    }

    /**
     * the earlier rule gateways.py says takes a rule's connections first, for the grid: its description and its
     * link - Firewall: Rules by a uuid alone - or null when there is none or it is not one of Firewall: Rules
     */
    private function earlierRule($earlier)
    {
        $id = is_array($earlier) ? (string)($earlier['id'] ?? '') : '';
        if (!preg_match('/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i', $id)) {
            return null;
        }
        return ['description' => (string)($earlier['description'] ?? ''), 'href' => '/ui/firewall/filter#' . $id];
    }

    /**
     * The settings saved put into the firewall, in this order: off, the collector stopped and every
     * mapping forgotten first, the tables emptied while their aliases are there; the aliases
     * (aliases.php, and the cut list where os-xgs-npu is installed); syslog-ng's source (syslogng.py),
     * syslog-ng restarted only when it changed; the filter reloaded, so the redirect and the tables are
     * pf's; the tables of aliases gone taken out of pf; then, on, the collector started again. When the
     * aliases could not be written nothing more is done - a plugin turned off is stopped all the same:
     * off means it maps nothing. A step that was not done is said among the errors, and those after it are
     * done all the same.
     */
    public function reconfigureAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $backend = new Backend();
        $on = $this->enabled();
        if (!$on) {
            $backend->configdRun('useridentity stop');
            $backend->configdRun('useridentity flush');
        }
        $result = json_decode((string)$backend->configdRun('useridentity apply'), true);
        if (!is_array($result) || ($result['status'] ?? '') !== 'ok') {
            $result = is_array($result) ? $result : ['status' => 'failed', 'errors' => [gettext('No answer could be read.')]];
            $result['enabled'] = $on;
            return $result;
        }
        $undone = [];
        $restart = gettext('Could not restart service `%s\'');
        $source = json_decode((string)$backend->configdRun('useridentity source'), true);
        if (!is_array($source)) {
            $undone[] = 'syslog-ng: ' . gettext('No answer could be read.');
        } elseif (!empty($source['changed'])) {
            $undone[] = $this->undone('syslog restart', sprintf($restart, 'syslog-ng'));
        }
        $result['source'] = is_array($source) ? $source : null;
        $undone[] = $this->undone('filter reload skip_alias', gettext('Filter reload did not finish.'));
        $result['gone_tables'] = json_decode((string)$backend->configdRun('useridentity gone'), true);
        if ($on) {
            $undone[] = $this->undone('useridentity restart', sprintf($restart, 'useridentity'));
        }
        $undone = array_values(array_filter($undone));
        if (!empty($undone)) {
            $result['status'] = 'failed';
            $result['errors'] = array_merge((array)($result['errors'] ?? []), $undone);
        }
        $result['enabled'] = $on;
        return $result;
    }

    /**
     * one step of Apply done by configd: null when it answers "OK", else what to say - the message, with
     * what it answered: "Error" and its program's status, or nothing where configd gave no answer
     */
    private function undone($action, $message)
    {
        $said = trim((string)(new Backend())->configdRun($action));
        return strpos($said, 'OK') === 0 ? null : trim($message . ' ' . $said);
    }

    /**
     * Forget every mapping now: the map emptied and the tables with it
     */
    public function flushAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        return $this->json('flush');
    }

    /**
     * Ask the directory about one user, as the collector would: Groups' Test
     */
    public function ldaptestAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $user = trim((string)$this->request->getPost('user', null, ''));
        if (!preg_match('/^[\p{L}\p{N} ._@$-]{1,64}$/u', $user)) {
            return ['status' => 'failed', 'error' => gettext('A user\'s logon name, as the domain writes it.')];
        }
        return $this->json('ldaptest', [$user]);
    }

    /**
     * whether User Identity is on in the settings just saved
     */
    private function enabled()
    {
        return (string)(new UserIdentity())->general->enabled === '1';
    }
}
