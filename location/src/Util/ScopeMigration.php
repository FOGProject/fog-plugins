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
 * Location is retired in FOG 1.8 (#2892 phase 4, #2962): network scopes do
 * its job by address. This class holds what that needs.
 *
 * - supports() / enabled(): the gate. Phases 1 to 3 of #2892 are 1.8 code,
 *   so on 1.6 and 1.7 the notice and the helper would say something false.
 * - notice(): the callout on the list and edit pages.
 * - propose(): a pure function. Locations, hosts and scopes in, one proposed
 *   site scope per (location, network) out.
 * - create(): the writer. It checks the same permission core checks to
 *   create a scope, then stores each chosen row the way core does.
 *
 * A located host keeps Location's precedence over every scope, so create()
 * also takes the location's hosts whose address is in a scope it stored out
 * of the location, unless the row opts out (moveHosts = '0'). Then it pins
 * the location's other hosts to the site of one of those scopes and takes
 * them out too (#2962), so Location can be uninstalled with no loss. A host
 * in the network of an opted-out row keeps its location.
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
            _('Location is retired in FOG 1.8. Network scopes now do its job by address:')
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
            _('A host in a location ignores every scope, so a scope does nothing for it until you take it out of the location. The helper moves each host to its new scope, or pins it to its site when no new scope covers it.')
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
     * The hosts of one location whose last address is inside a network.
     *
     * @param array  $hosts    load()'s hosts: locationID, hostID, ip
     * @param int    $lid      the location
     * @param string $family   v4 or v6
     * @param string $network  the network address
     * @param int    $prefix   the prefix length
     *
     * @return int[] host ids, ascending
     */
    public static function coveredHosts(
        array $hosts,
        $lid,
        $family,
        $network,
        $prefix
    ) {
        $net = @inet_pton((string)$network);
        $bytes = 'v6' === $family ? 16 : 4;
        if (false === $net || strlen($net) !== $bytes
            || $prefix < 0 || $prefix > $bytes * 8
        ) {
            return [];
        }
        // The mask, byte by byte: full bytes, one partial byte, then zero.
        $mask = str_repeat("\xff", intdiv($prefix, 8));
        if ($prefix % 8) {
            $mask .= chr((0xff << (8 - $prefix % 8)) & 0xff);
        }
        $mask = str_pad($mask, $bytes, "\0");
        $ids = [];
        foreach ($hosts as $h) {
            if ((int)$h['locationID'] !== (int)$lid) {
                continue;
            }
            $ip = trim((string)($h['ip'] ?? ''));
            $packed = false === filter_var($ip, FILTER_VALIDATE_IP)
                ? false
                : inet_pton($ip);
            if (false === $packed || strlen($packed) !== $bytes) {
                continue;
            }
            if (($packed & $mask) === ($net & $mask)) {
                $ids[] = (int)$h['hostID'];
            }
        }
        $ids = array_values(array_unique($ids));
        sort($ids);
        return $ids;
    }
    /**
     * The hosts of one location that a pin pass pins (#2962).
     *
     * Every host of the location, whatever its address, except the hosts a
     * move row of this request already handled (moved, or failed to move)
     * and the hosts in the network of a row stored with moveHosts = '0'.
     *
     * @param array $hosts   load()'s hosts: locationID, hostID, ip
     * @param int   $lid     the location
     * @param int[] $handled the hosts its move rows covered
     * @param array $keep    its opted-out rows: family, network, prefix
     *
     * @return int[] host ids, ascending
     */
    public static function leftBehind(
        array $hosts,
        $lid,
        array $handled,
        array $keep
    ) {
        $skip = array_fill_keys(array_map('intval', $handled), true);
        foreach ($keep as $k) {
            $covered = self::coveredHosts(
                $hosts,
                $lid,
                $k['family'],
                $k['network'],
                (int)$k['prefix']
            );
            foreach ($covered as $id) {
                $skip[$id] = true;
            }
        }
        $ids = [];
        foreach ($hosts as $h) {
            $id = (int)$h['hostID'];
            if ((int)$h['locationID'] === (int)$lid && !isset($skip[$id])) {
                $ids[$id] = $id;
            }
        }
        sort($ids);
        return array_values($ids);
    }
    /**
     * Takes hosts out of a location, by the same model path the location's
     * Hosts tab uses (Location::removeHost(), then save()).
     *
     * A failed delete inside core's Route::deletemass() does not come back
     * here: core answers the request with the error and ends it. The scopes
     * and pins written before it stay, and the hosts stay in the location,
     * so Location still decides for them.
     *
     * @param int   $lid the location
     * @param int[] $ids the hosts
     *
     * @return bool false when the location is gone or the write throws
     */
    public static function removeHosts($lid, array $ids)
    {
        try {
            $Location = new \FOG\Plugins\Location\Items\Location((int)$lid);
            if (!$Location->isValid()) {
                return false;
            }
            $Location->removeHost($ids)->save();
        } catch (\Throwable $ex) {
            // Counted as not moved or not pinned; the log keeps the cause.
            error_log('FOG location: removing hosts failed: ' . $ex->getMessage());
            return false;
        }
        return true;
    }
    /**
     * Pins hosts to a site scope (#2962).
     *
     * Writes the pin column alone, not a full Host save(), so a concurrent
     * edit of another field of the host is not overwritten. A pin the host
     * already has is replaced: the location wins over it today, so the
     * location's scope is the site the host really uses.
     *
     * @param int   $sid the scope id
     * @param int[] $ids the hosts
     *
     * @return bool whether the write succeeded
     */
    public static function pinHosts($sid, array $ids)
    {
        try {
            // update() returns false on a failed write, and logs it.
            return true === (new \FOG\Managers\HostManager())->update(
                ['id' => array_values($ids)],
                '',
                ['siteScopeID' => (int)$sid]
            );
        } catch (\Throwable $ex) {
            error_log('FOG location: pinning hosts failed: ' . $ex->getMessage());
            return false;
        }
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
     * Whether this core can store a Storage Group as a scope's site source.
     *
     * A core without NetworkScopes::storageGroup() ignores the
     * storageGroupID key, so the helper then copies nodes as before.
     *
     * @return bool
     */
    public static function groupSource()
    {
        return method_exists('\FOG\Net\NetworkScopes', 'storageGroup');
    }
    /**
     * The site source a location gives a proposed scope.
     *
     * One source per scope. The location's own valid node wins. Else, with a
     * group source, its valid Storage Group (kept as a group: its nodes
     * are read at boot). Else the nodes copy of nodesFor().
     *
     * @param array $location      id, storagenodeID, storagegroupID, nodeIDs
     * @param array $validNodeIDs  the ids of every storage node that exists
     * @param array $validGroupIDs the ids of every storage group that exists
     * @param bool  $groupSource   groupSource()'s answer
     *
     * @return array [node ids, group id or null]
     */
    public static function sourceFor(
        array $location,
        array $validNodeIDs,
        array $validGroupIDs,
        $groupSource
    ) {
        $own = (int)($location['storagenodeID'] ?? 0);
        if ($own > 0 && in_array($own, $validNodeIDs, true)) {
            return [[$own], null];
        }
        $gid = (int)($location['storagegroupID'] ?? 0);
        if ($groupSource && $gid > 0 && in_array($gid, $validGroupIDs, true)) {
            return [[], $gid];
        }
        return [self::nodesFor($location, $validNodeIDs), null];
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
     * @param array $validGroupIDs the ids of every storage group that exists
     * @param bool  $groupSource  groupSource()'s answer
     *
     * @return array 'rows' => each: key, locationID, location, family,
     *               network, prefix, name, hosts, nodeIDs, storageGroupID
     *               (null unless the site source is a group), error (a
     *               validateSite code, '' when valid), conflict (the name of
     *               the scope it overlaps, else ''). 'noAddress' => location
     *               id => count of hosts with no address.
     */
    public static function propose(
        array $locations,
        array $hosts,
        array $scopes,
        array $validNodeIDs,
        array $validGroupIDs = [],
        $groupSource = false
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
            $source = self::sourceFor(
                $loc,
                $validNodeIDs,
                $validGroupIDs,
                $groupSource
            );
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
                'nodeIDs' => $source[0],
                'storageGroupID' => $source[1],
                'bootFiles' => !empty($loc['tftp']),
                'error' => $error,
                'conflict' => $conflict
            ];
        }
        return ['rows' => $out, 'noAddress' => $noAddress];
    }
    /**
     * Reads what propose() needs from FOG.
     *
     * @return array locations, hosts, scopes, nodeIDs, nodeNames, groupIDs,
     *               groupNames, groupSource
     */
    public static function load()
    {
        $groups = [];
        foreach (\FOG\Router\Route::getList('storagegroup') as $g) {
            $groups[(int)$g->id] = (string)$g->name;
        }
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
                'storagegroupID' => (int)($l->storagegroupID ?? 0),
                'nodeIDs' => $groupNodes[(int)($l->storagegroupID ?? 0)] ?? [],
                // Kernels/Inits from location: the scope's equivalent is
                // "Serve boot files from site nodes" (#2892 phase 2).
                'tftp' => (int)($l->tftp ?? 0) > 0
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
            // A host Route::getList() did not return is scoped away from
            // this user. It is not "no address": leave it out entirely.
            if (!isset($ips[$hostID])) {
                continue;
            }
            foreach ($locationIDs as $lid) {
                $hosts[] = [
                    'locationID' => $lid,
                    'hostID' => (int)$hostID,
                    'ip' => $ips[$hostID]
                ];
            }
        }
        return [
            'locations' => $locations,
            'hosts' => $hosts,
            'scopes' => (new \FOG\Managers\NetworkScopeManager())->all(),
            'nodeIDs' => $nodes,
            'nodeNames' => $names,
            'groupIDs' => array_keys($groups),
            'groupNames' => $groups,
            'groupSource' => self::groupSource()
        ];
    }
    /**
     * A sentence for a validateSite() error code. Mirrors core's private
     * NetworkManagement::_netScopeError() (and the default of its
     * _netSettingsError()) for the codes validateSite() returns, word for
     * word, so the helper and the DHCP Scopes page say the same thing.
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
            case 'invalid':
                return _('This value is not valid.');
            case 'too_long':
                return _('This value is too long.');
            case 'duplicate':
                return _('A scope with this name already exists.');
            case 'notnetwork':
                return _('This is not the network address for this prefix.');
            case 'overlaps':
                return _('This network overlaps another scope.');
            case 'too_many':
                return _('The most scopes are already defined.');
            case 'prefix64':
                return _('An IPv6 scope must be a /64.');
            case 'notglobal':
                return _('An IPv6 scope needs a global address (2000::/3) or a unique local address (fc00::/7). The unspecified, link-local, and multicast networks are not allowed.');
        }
        return _('This value is not valid.');
    }
    /**
     * The text of a proposed row's status: Ready, or why it is refused.
     *
     * @param array $row a propose() row: error, conflict
     *
     * @return string
     */
    public static function statusText(array $row)
    {
        if ('' === (string)$row['error']) {
            return _('Ready');
        }
        if ('overlaps' === $row['error'] && '' !== (string)$row['conflict']) {
            // A shared network: the other scope keeps it, and no host of
            // this location moves to it. A move row of this location that
            // is stored can still pin those hosts to the location's own
            // scope (#2962), so this does not say they stay.
            return sprintf(
                _('This network overlaps the scope %s. No host of this location moves to that scope.'),
                $row['conflict']
            );
        }
        return self::errorText((string)$row['error']);
    }
    /**
     * Whether this machine is an enabled master storage node. Mirrors core's
     * private NetworkManagement::_netIsMasterNode(): this machine's interface
     * addresses against the resolved ip of each enabled master node.
     *
     * @return bool
     */
    public static function isMasterNode()
    {
        $own = [];
        foreach ((new \FOG\Net\NetworkServices())->interfaces() as $if) {
            foreach (array_merge($if['ipv4'], $if['ipv6']) as $cidr) {
                $own[] = \FOG\Base\FOGBase::canonicalIP(
                    explode('/', $cidr, 2)[0]
                );
            }
        }
        $ids = \FOG\Router\Route::getIds(
            'storagenode',
            ['isMaster' => 1, 'isEnabled' => 1]
        );
        foreach ($ids as $id) {
            $ip = \FOG\Router\Route::getIds('storagenode', ['id' => $id], 'ip');
            $ip = \FOG\Base\FOGBase::canonicalIP(
                \FOG\Base\FOGBase::resolveHostname((string)array_shift($ip))
            );
            if (in_array($ip, $own, true)) {
                return true;
            }
        }
        return false;
    }
    /**
     * Why no scope can be saved on this server: the hard block of core's
     * private NetworkManagement::_scopesDisabled(). The same two reasons, in
     * the same order, with core's texts: no network settings, then not the
     * master node. A server that does not manage DHCP is not blocked: it
     * saves site-only scopes, which is all this helper writes.
     *
     * @param array|null $config   the installer's network settings
     *                             (NetworkServices::config()); null reads
     *                             them. Only a test passes it
     * @param bool|null  $isMaster whether this is the master node; null
     *                             reads it (isMasterNode()). Only a test
     *                             passes it
     *
     * @return string the translated reason, '' when a scope can be saved
     */
    public static function writeBlock($config = null, $isMaster = null)
    {
        $config = $config ?? (new \FOG\Net\NetworkServices())->config();
        if ([] === $config) {
            return _('FOG has no network settings for this server. Re-run the installer.');
        }
        $isMaster = $isMaster ?? self::isMasterNode();
        if (!$isMaster) {
            return _('This is not the master node. Change the network settings on the master node.');
        }
        return '';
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
     * Then one pin pass per location that got a scope from a move row in
     * this request (#2962): its hosts the moves left behind are pinned to
     * the lowest of those scope ids and taken out of the location. Every
     * scope of one location carries the same site source, so the choice
     * does not change where a host boots.
     *
     * @param array      $posted the rows: locationID, name, network, prefix,
     *                           family, moveHosts ('0' keeps the hosts of
     *                           that network in the location; anything else
     *                           moves the covered ones and pins the rest)
     * @param int        $userId the acting user's id
     * @param array|null $data   load()'s answer; only a test passes it
     *                           (plus removeHosts, pinHosts and
     *                           writeBlockArgs seams)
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
        // The same hard block core's scope save has (no network settings,
        // or not the master node); a test passes writeBlockArgs.
        $block = self::writeBlock(...(array)($data['writeBlockArgs'] ?? []));
        if ('' !== $block) {
            return [
                'code' => 422,
                'body' => ['error' => $block, 'title' => $title]
            ];
        }
        $data = $data ?? self::load();
        $byID = [];
        foreach ($data['locations'] as $l) {
            $byID[(int)$l['id']] = $l;
        }
        $manager = new \FOG\Managers\NetworkScopeManager();
        $remove = $data['removeHosts'] ?? [self::class, 'removeHosts'];
        $others = $data['scopes'];
        $results = [];
        $created = 0;
        // For the pin pass, by location: the scope ids stored from move
        // rows, the opted-out rows stored, and the hosts the move rows
        // covered (moved, or failed to move).
        $pinTo = [];
        $keep = [];
        $handled = [];
        $notMoved = 0;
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
            $source = self::sourceFor(
                $byID[$lid],
                $data['nodeIDs'],
                (array)($data['groupIDs'] ?? []),
                !empty($data['groupSource'])
            );
            $values = $check['values'] + [
                'storageNodeIDs' => $source[0],
                // One source per scope: the group id is set only when
                // storageNodeIDs is empty. Server data, never the request.
                'storageGroupID' => $source[1],
                // From the server's location row, never the request.
                'bootFiles' => !empty($byID[$lid]['tftp']),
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
                    . $values['prefix'] . ' boot files '
                    . ($values['bootFiles'] ? 'on' : 'off')
                    . ' site group ' . ($values['storageGroupID'] ?? 'none')
                )
            );
            $others[] = [
                'name' => $values['name'],
                'family' => $values['family'],
                'network' => $values['network'],
                'prefix' => $values['prefix']
            ];
            $result['id'] = (int)$id;
            // A host in a location ignores every scope (Location wins), so
            // the new scope changes nothing until its hosts leave the
            // location. Move the hosts of THIS location whose address is in
            // the scope just stored, unless the row opts out. The pin pass
            // below handles the location's other hosts.
            $result['moved'] = 0;
            if ('0' === $text('moveHosts')) {
                $keep[$lid][] = $values;
            } else {
                $pinTo[$lid][] = (int)$id;
                $ids = self::coveredHosts(
                    $data['hosts'],
                    $lid,
                    $values['family'],
                    $values['network'],
                    (int)$values['prefix']
                );
                if ([] !== $ids) {
                    $handled[$lid] = array_merge($handled[$lid] ?? [], $ids);
                    if (true === $remove($lid, $ids)) {
                        $result['moved'] = count($ids);
                    } else {
                        // Still in the location: not moved, and not pinned.
                        $notMoved += count($ids);
                    }
                }
            }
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
        // The pin pass (#2962). The hosts the moves left behind, any address
        // or none, keep their site through a pin to the lowest scope id of
        // their location's move rows, then leave the location. A host is
        // pinned only when both writes succeed. A failed pin skips the
        // removal, so the host stays linked. A failed removal leaves the
        // host with both, and Location still wins, as before.
        $pin = $data['pinHosts'] ?? [self::class, 'pinHosts'];
        $pinned = 0;
        $notPinned = 0;
        ksort($pinTo);
        foreach ($pinTo as $lid => $sids) {
            $ids = self::leftBehind(
                $data['hosts'],
                $lid,
                $handled[$lid] ?? [],
                $keep[$lid] ?? []
            );
            if ([] === $ids) {
                continue;
            }
            if (true !== $pin(min($sids), $ids)) {
                $notPinned += count($ids);
                continue;
            }
            if (true !== $remove($lid, $ids)) {
                $notPinned += count($ids);
                continue;
            }
            $pinned += count($ids);
        }
        $msg = sprintf(
            _('%1$d scope(s) created. They are disabled. %2$d host(s) were taken out of their location, so the scope now decides for them. %3$d host(s) outside the new scopes were pinned to their site.'),
            $created,
            array_sum(array_column($results, 'moved')),
            $pinned
        );
        if ($notMoved + $notPinned > 0) {
            // Only the toast reaches the admin, so a failure is said there.
            // True for both counts: a host whose pin was written but whose
            // removal failed is still in its location too.
            $msg .= ' ' . sprintf(
                _('%d host(s) could not leave their location, so Location still decides for them.'),
                $notMoved + $notPinned
            );
        }
        return [
            'code' => 200,
            'body' => [
                'msg' => $msg,
                'results' => $results,
                'pinned' => $pinned,
                'notPinned' => $notPinned,
                'notMoved' => $notMoved,
                'title' => $title
            ]
        ];
    }
}
