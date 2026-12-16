<?php
/**
 * Location deprecation: the notice, the scope proposals, and the scope writer.
 *
 * PHP version 7.4+
 *
 * @category ScopeMigration
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\Location\Util;

/**
 * Location is deprecated in FOG 1.8 (#2892 phase 4): network scopes do its
 * job by address. This class holds what that needs.
 *
 * - supports() / enabled(): the gate. Phases 1 to 3 of #2892 are 1.8 code,
 *   so on 1.6 and 1.7 the notice and the helper would say something false.
 * - notice(): the callout on the list and edit pages.
 * - propose(): a pure function. Locations, hosts and scopes in, one proposed
 *   site scope per (location, network) out.
 * - create(): the writer. It checks the same permission core checks to
 *   create a scope, then stores each chosen row the way core does.
 *
 * Nothing here changes a host or a location. A located host keeps Location's
 * precedence until the administrator removes it from the location.
 *
 * @category ScopeMigration
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class ScopeMigration
{
    /**
     * The first FOG version with network scopes that carry site nodes.
     *
     * @var string
     */
    const MIN_VERSION = '1.8.0-alpha';
    /**
     * The most rows one request may carry. Core stops at 256 scopes anyway
     * (NetworkScopes::MAX_SCOPES); this bounds the work before it gets there.
     *
     * @var int
     */
    const MAX_ROWS = 256;
    /**
     * The scope-name limit when core's constant is not at hand.
     *
     * @var int
     */
    const NAME_MAX = 64;
    /**
     * Whether a FOG version has the network scopes this helper writes.
     *
     * @param string $version   the FOG version
     * @param bool   $hasScopes whether core has the NetworkScopes class
     *
     * @return bool
     */
    public static function supports($version, $hasScopes)
    {
        return $hasScopes
            && version_compare((string)$version, self::MIN_VERSION, '>=');
    }
    /**
     * Whether this server has network scopes: FOG 1.8 or later.
     *
     * @return bool
     */
    public static function enabled()
    {
        return self::supports(
            defined('FOG_VERSION') ? FOG_VERSION : '0',
            class_exists('\FOG\Net\NetworkScopes')
        );
    }
    /**
     * The deprecation callout for the Location list and edit pages.
     *
     * @param bool   $canMigrate whether the user may create scopes
     * @param string $url        the address of the helper page
     * @param string $version    the FOG version
     * @param bool   $hasScopes  whether core has the NetworkScopes class
     *
     * @return string the HTML, empty when this server has no scopes
     */
    public static function notice($canMigrate, $url, $version, $hasScopes)
    {
        if (!self::supports($version, $hasScopes)) {
            return '';
        }
        $e = function ($text) {
            return \Initiator::e($text);
        };
        $html = '<div class="alert alert-warning" id="location-deprecated">';
        $html .= '<p><strong>';
        $html .= $e(
            _(
                'Location is deprecated in FOG 1.8. Network scopes now do its '
                . 'job by address:'
            )
        );
        $html .= '</strong></p><ul>';
        $html .= '<li>' . $e(_('Multicast runs from the site node.')) . '</li>';
        $html .= '<li>' . $e(
            _('Boot files come from site nodes. Use the scope checkbox.')
        ) . '</li>';
        $html .= '<li>' . $e(_('Snapins come from site nodes.')) . '</li>';
        $html .= '</ul><p>';
        $html .= $e(_('You set all of them on Network > DHCP Scopes.'));
        $html .= '</p><p>';
        $html .= $e(
            _(
                'Location still does one thing scopes cannot: it pins a host '
                . 'to a site that is not its address. Keep a host in a '
                . 'location only for that. A location\'s host wins over the '
                . 'scope.'
            )
        );
        $html .= '</p><p>';
        if ($canMigrate) {
            $html .= '<a class="btn btn-primary me-2" href="'
                . $e($url) . '">'
                . $e(_('Propose scopes from locations')) . '</a>';
        }
        $html .= '<a href="https://docs.fogproject.org/management/web/location"'
            . ' target="_blank" rel="noopener">'
            . $e(_('Read the documentation')) . '</a>';
        $html .= '</p></div>';
        return $html;
    }
    /**
     * The site nodes a location gives a proposed scope.
     *
     * The location's own Storage Node when it is a node that exists. Else
     * the enabled nodes of its Storage Group: that is what Location does
     * with a group and no node. Else none, and the scope then uses the
     * storage nodes inside its network.
     *
     * @param array $location     id, storagenodeID, nodeIDs (the enabled
     *                            nodes of its group)
     * @param array $validNodeIDs the ids of every storage node that exists
     *
     * @return array the node ids, ascending
     */
    public static function nodesFor(array $location, array $validNodeIDs)
    {
        $own = (int)($location['storagenodeID'] ?? 0);
        if ($own > 0 && in_array($own, $validNodeIDs, true)) {
            return [$own];
        }
        $ids = [];
        foreach ((array)($location['nodeIDs'] ?? []) as $id) {
            $id = (int)$id;
            if ($id > 0 && in_array($id, $validNodeIDs, true)) {
                $ids[$id] = $id;
            }
        }
        sort($ids);
        return array_values($ids);
    }
    /**
     * The network a host address falls in: its /24 (IPv4) or /64 (IPv6).
     *
     * @param string $ip the address a host last checked in from
     *
     * @return array|null family, network, prefix, or null for no address
     */
    public static function networkOf($ip)
    {
        $ip = trim((string)$ip);
        if (false === filter_var($ip, FILTER_VALIDATE_IP)) {
            return null;
        }
        $packed = inet_pton($ip);
        if (4 === strlen($packed)) {
            if ("\0\0\0\0" === $packed) {
                return null;
            }
            return [
                'family' => 'v4',
                'network' => inet_ntop(substr($packed, 0, 3) . "\0"),
                'prefix' => 24
            ];
        }
        if (str_repeat("\0", 16) === $packed) {
            return null;
        }
        return [
            'family' => 'v6',
            'network' => inet_ntop(substr($packed, 0, 8) . str_repeat("\0", 8)),
            'prefix' => 64
        ];
    }
    /**
     * "<location> <network>/<prefix>", the location part cut to fit.
     *
     * @param string $location the location name
     * @param string $network  the network
     * @param int    $prefix   the prefix
     * @param int    $max      the name limit
     *
     * @return string
     */
    public static function scopeName($location, $network, $prefix, $max)
    {
        $suffix = ' ' . $network . '/' . $prefix;
        $room = max(0, $max - strlen($suffix));
        // Characters, not bytes: validateSite() counts characters.
        preg_match('/^.{0,' . $room . '}/us', (string)$location, $m);
        return rtrim($m[0] ?? '') . $suffix;
    }
    /**
     * The existing scope or earlier proposal a network overlaps.
     *
     * @param string $family  v4 or v6
     * @param string $network the network
     * @param int    $prefix  the prefix
     * @param array  $others  scopes: name, family, network, prefix
     *
     * @return string the name, empty when none is found
     */
    protected static function overlapName($family, $network, $prefix, array $others)
    {
        foreach ($others as $o) {
            if ((string)($o['family'] ?? 'v4') !== $family) {
                continue;
            }
            if ('v6' === $family) {
                if (inet_pton((string)$o['network']) === inet_pton($network)) {
                    return (string)$o['name'];
                }
                continue;
            }
            $a = ip2long($network);
            $b = ip2long((string)$o['network']);
            if (false === $a || false === $b) {
                continue;
            }
            $aEnd = $a + (1 << (32 - $prefix)) - 1;
            $bEnd = $b + (1 << (32 - (int)$o['prefix'])) - 1;
            if ($a <= $bEnd && $b <= $aEnd) {
                return (string)$o['name'];
            }
        }
        return '';
    }
    /**
     * One proposed site scope per (location, network).
     *
     * Hosts group by the network of the address they last checked in from. A
     * host with no valid address is counted for its location and proposes
     * nothing. Each row is checked with NetworkScopes::validateSite() against
     * the existing scopes and the valid rows before it, so two locations on
     * one network cannot both be proposed.
     *
     * @param array $locations    id, name, storagenodeID, nodeIDs
     * @param array $hosts        locationID, ip
     * @param array $scopes       the existing scopes: name, family, network,
     *                            prefix
     * @param array $validNodeIDs the ids of every storage node that exists
     *
     * @return array 'rows' => each: key, locationID, location, family,
     *               network, prefix, name, hosts, nodeIDs, error (a
     *               validateSite code, '' when valid), conflict (the name of
     *               the scope it overlaps, else ''). 'noAddress' => location
     *               id => count of hosts with no address.
     */
    public static function propose(
        array $locations,
        array $hosts,
        array $scopes,
        array $validNodeIDs
    ) {
        $byID = [];
        foreach ($locations as $l) {
            $byID[(int)$l['id']] = $l;
        }
        $groups = [];
        $noAddress = [];
        foreach ($hosts as $h) {
            $lid = (int)$h['locationID'];
            if (!isset($byID[$lid])) {
                continue;
            }
            $net = self::networkOf($h['ip'] ?? '');
            if (null === $net) {
                $noAddress[$lid] = ($noAddress[$lid] ?? 0) + 1;
                continue;
            }
            $key = $lid . '|' . $net['family'] . '|' . $net['network'];
            if (!isset($groups[$key])) {
                $groups[$key] = $net + ['locationID' => $lid, 'hosts' => 0];
            }
            $groups[$key]['hosts']++;
        }
        $rows = array_values($groups);
        usort(
            $rows,
            function ($a, $b) use ($byID) {
                $c = strnatcasecmp(
                    (string)$byID[$a['locationID']]['name'],
                    (string)$byID[$b['locationID']]['name']
                );
                if (0 !== $c) {
                    return $c;
                }
                if ($a['locationID'] !== $b['locationID']) {
                    return $a['locationID'] <=> $b['locationID'];
                }
                return strcmp($a['family'], $b['family'])
                    ?: strcmp(inet_pton($a['network']), inet_pton($b['network']));
            }
        );
        $others = $scopes;
        $out = [];
        foreach ($rows as $r) {
            $loc = $byID[$r['locationID']];
            $name = self::scopeName(
                (string)$loc['name'],
                $r['network'],
                $r['prefix'],
                \FOG\Net\NetworkScopes::NAME_MAX
            );
            $check = \FOG\Net\NetworkScopes::validateSite(
                [
                    'name' => $name,
                    'network' => $r['network'],
                    'prefix' => (string)$r['prefix'],
                    'family' => $r['family']
                ],
                $others
            );
            $error = '';
            $conflict = '';
            if ([] !== $check['errors']) {
                $error = (string)reset($check['errors']);
                if ('overlaps' === $error) {
                    $conflict = self::overlapName(
                        $r['family'],
                        $r['network'],
                        $r['prefix'],
                        $others
                    );
                } elseif ('duplicate' === $error) {
                    $conflict = $name;
                }
            } else {
                $others[] = [
                    'name' => $name,
                    'family' => $r['family'],
                    'network' => $r['network'],
                    'prefix' => $r['prefix']
                ];
            }
            $out[] = [
                'key' => $r['locationID'] . '|' . $r['network'] . '/'
                    . $r['prefix'],
                'locationID' => $r['locationID'],
                'location' => (string)$loc['name'],
                'family' => $r['family'],
                'network' => $r['network'],
                'prefix' => $r['prefix'],
                'name' => $name,
                'hosts' => $r['hosts'],
                'nodeIDs' => self::nodesFor($loc, $validNodeIDs),
                'error' => $error,
                'conflict' => $conflict
            ];
        }
        return ['rows' => $out, 'noAddress' => $noAddress];
    }
    /**
     * Reads what propose() needs from FOG.
     *
     * @return array locations, hosts, scopes, nodeIDs, nodeNames
     */
    public static function load()
    {
        $nodes = [];
        $names = [];
        $groupNodes = [];
        foreach (\FOG\Router\Route::getList('storagenode') as $n) {
            $id = (int)$n->id;
            $nodes[] = $id;
            $names[$id] = (string)$n->name;
            if ((int)($n->isEnabled ?? 0) > 0) {
                $groupNodes[(int)$n->storagegroupID][] = $id;
            }
        }
        $locations = [];
        foreach (\FOG\Router\Route::getList('location') as $l) {
            $locations[] = [
                'id' => (int)$l->id,
                'name' => (string)$l->name,
                'storagenodeID' => (int)($l->storagenodeID ?? 0),
                'nodeIDs' => $groupNodes[(int)($l->storagegroupID ?? 0)] ?? []
            ];
        }
        $assoc = [];
        foreach (\FOG\Router\Route::getList('locationassociation') as $a) {
            $assoc[(int)$a->hostID][] = (int)$a->locationID;
        }
        $ips = [];
        foreach (array_chunk(array_keys($assoc), 500) as $chunk) {
            foreach (\FOG\Router\Route::getList('host', ['id' => $chunk]) as $h) {
                $ips[(int)$h->id] = (string)($h->ip ?? '');
            }
        }
        $hosts = [];
        foreach ($assoc as $hostID => $locationIDs) {
            foreach ($locationIDs as $lid) {
                $hosts[] = [
                    'locationID' => $lid,
                    'ip' => $ips[$hostID] ?? ''
                ];
            }
        }
        return [
            'locations' => $locations,
            'hosts' => $hosts,
            'scopes' => (new \FOG\Managers\NetworkScopeManager())->all(),
            'nodeIDs' => $nodes,
            'nodeNames' => $names
        ];
    }
    /**
     * A sentence for a validateSite() error code.
     *
     * @param string $code the code
     *
     * @return string
     */
    public static function errorText($code)
    {
        switch ($code) {
            case 'missing':
                return _('This value is required.');
            case 'too_long':
                return _('This value is too long.');
            case 'duplicate':
                return _('A scope with this name already exists.');
            case 'notnetwork':
                return _('This is not the network address for this prefix.');
            case 'overlaps':
                return _('This network overlaps another scope.');
            case 'too_many':
                return _('The server holds the most scopes it allows.');
            case 'prefix64':
                return _('An IPv6 scope must be a /64.');
            case 'notglobal':
                return _('An IPv6 scope needs a global or unique local address.');
        }
        return _('This value is not valid.');
    }
    /**
     * Creates the chosen scopes.
     *
     * The write gate is the one core uses to create a scope:
     * settings.edit. The site nodes of a row come from the server's own
     * proposal for that location, never from the request: the request only
     * says which location, and the name, network and prefix to store. Each
     * row is validated against the existing scopes and the ones this call
     * created before it. A site-only scope is stored disabled, as core does,
     * and audited with the row core writes for a new scope.
     *
     * @param array      $posted the rows: locationID, name, network, prefix,
     *                           family
     * @param int        $userId the acting user's id
     * @param array|null $data   load()'s answer; only a test passes it
     *
     * @return array 'code' => the HTTP status, 'body' => the JSON payload
     */
    public static function create(array $posted, $userId, $data = null)
    {
        $title = _('Location');
        if (\FOG\Auth\Authorization::refuses('settings.edit')) {
            return [
                'code' => 403,
                'body' => [
                    'error' => _('You do not have permission to change '
                        . 'scopes.'),
                    'title' => $title
                ]
            ];
        }
        if (!self::enabled()) {
            return [
                'code' => 422,
                'body' => [
                    'error' => _('This version of FOG has no network scopes.'),
                    'title' => $title
                ]
            ];
        }
        $data = $data ?? self::load();
        $byID = [];
        foreach ($data['locations'] as $l) {
            $byID[(int)$l['id']] = $l;
        }
        $manager = new \FOG\Managers\NetworkScopeManager();
        $others = $data['scopes'];
        $results = [];
        $created = 0;
        foreach (array_slice($posted, 0, self::MAX_ROWS) as $row) {
            $row = is_array($row) ? $row : [];
            $text = function ($key) use ($row) {
                return isset($row[$key]) && is_string($row[$key])
                    ? $row[$key]
                    : '';
            };
            $lid = (int)$text('locationID');
            $result = ['locationID' => $lid, 'id' => 0, 'error' => ''];
            if (!isset($byID[$lid])) {
                $result['error'] = _('This location does not exist.');
                $results[] = $result;
                continue;
            }
            $check = \FOG\Net\NetworkScopes::validateSite(
                [
                    'name' => $text('name'),
                    'network' => $text('network'),
                    'prefix' => $text('prefix'),
                    'family' => $text('family')
                ],
                $others
            );
            if ([] !== $check['errors']) {
                $result['error'] = self::errorText(
                    (string)reset($check['errors'])
                );
                $results[] = $result;
                continue;
            }
            $values = $check['values'] + [
                'storageNodeIDs' => self::nodesFor(
                    $byID[$lid],
                    $data['nodeIDs']
                ),
                'enabled' => false
            ];
            try {
                $id = $manager->add($values, (int)$userId);
            } catch (\Throwable $ex) {
                // Two saves at once: the unique key refuses the second.
                $field = \FOG\Managers\NetworkScopeManager::duplicateField($ex);
                if ('' === $field) {
                    throw $ex;
                }
                $result['error'] = self::errorText(
                    'name' === $field ? 'duplicate' : 'overlaps'
                );
                $results[] = $result;
                continue;
            }
            \FOG\Audit\Audit::record(
                \FOG\Net\NetworkAuditRows::setting(
                    'netscope.added',
                    $id,
                    'dhcp scope',
                    $values['name'] . ' ' . $values['network'] . '/'
                    . $values['prefix'] . ' boot files off'
                )
            );
            $others[] = [
                'name' => $values['name'],
                'family' => $values['family'],
                'network' => $values['network'],
                'prefix' => $values['prefix']
            ];
            $result['id'] = (int)$id;
            $results[] = $result;
            $created++;
        }
        if (0 === $created) {
            return [
                'code' => 422,
                'body' => [
                    'error' => _('Nothing was saved. Fix the rows marked.'),
                    'results' => $results,
                    'title' => $title
                ]
            ];
        }
        return [
            'code' => 200,
            'body' => [
                'msg' => sprintf(
                    _('%d scope(s) created. They are disabled.'),
                    $created
                ),
                'results' => $results,
                'title' => $title
            ]
        ];
    }
}
