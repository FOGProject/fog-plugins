<?php
/**
 * Changes the elements we need.
 *
 * PHP version 5
 *
 * @category ChangeItems
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @author   Lee Rowlett <nah@nah.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\Location\Hooks;

/**
 * Changes the elements we need.
 *
 * @category ChangeItems
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @author   Lee Rowlett <nah@nah.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
/**
 * Named for its plugin, like every other hook here. That used to be
 * load-bearing: the class name was derived from the filename, and
 * startClassFromFiles() skipped any name already declared. This and the OU
 * plugin's hook were both changeitems.hook.php, so whichever the autoloader's
 * file walk reached first -- readdir order -- was the only one that ever
 * loaded, and the other plugin's registrations silently never happened. It
 * did not even need both plugins installed: registerInstalled() bails when
 * $node is not an installed plugin, so an uninstalled location plugin winning
 * the walk left the OU plugin's AD hook unregistered with nothing to show for
 * it.
 *
 * Two same-named hooks could no longer collide -- each plugin has its own
 * namespace, so each derives its own path (fogproject ADR 0035) -- but the
 * distinct names stay. They are what the log and the hook list show, and
 * "ChangeItems" twice would be unreadable whether or not it still broke.
 */
class LocationChangeItems extends \FOG\Base\Hook
{
    /**
     * The name of this hook.
     *
     * @var string
     */
    public $name = 'LocationChangeItems';
    /**
     * The description of this hook.
     *
     * @var string
     */
    public $description = 'Add Location to Active Tasks';
    /**
     * The active flag.
     *
     * @var bool
     */
    public $active = true;
    /**
     * The node this hook enacts with.
     *
     * @var string
     */
    public $node = 'location';
    /**
     * Initialize object.
     *
     * @return void
     */
    public function __construct()
    {
        parent::__construct();
        $this->registerInstalled([
            ['SNAPIN_NODE', 'storageNodeSetting'],
            ['SNAPIN_GROUP', 'storageGroupSetting'],
            ['BOOT_ITEM_NEW_SETTINGS', 'bootItemSettings'],
            ['BOOT_TASK_NEW_SETTINGS', 'storageNodeSetting'],
            ['BOOT_TASK_NEW_SETTINGS', 'storageGroupSetting'],
            ['HOST_NEW_SETTINGS', 'storageNodeSetting'],
            ['HOST_NEW_SETTINGS', 'storageGroupSetting'],
            ['BOOT_TASK_NEW_SETTINGS', 'storageNodeSetting'],
            ['CHECK_NODE_MASTERS', 'alterMasters'],
            ['CHECK_NODE_MASTER', 'makeMaster'],
        ]);
    }
    /**
     * Sets up storage node.
     *
     * @param mixed $arguments The items to change.
     *
     * @return void
     */
    public function storageNodeSetting($arguments)
    {
        if (!$arguments['Host']->isValid()) {
            return;
        }
        $LocationAssocs = \FOG\Router\Route::getList(
            'locationassociation',
            ['hostID' => $arguments['Host']->get('id')]
        );
        $Task = $arguments['Host']->get('task');
        $TaskType = $arguments['TaskType'] ?? null;
        $method = false;
        foreach ($LocationAssocs as &$LocationAssoc) {
            $Location = new \FOG\Plugins\Location\Items\Location($LocationAssoc->locationID);
            if (!$Location->isValid()) {
                continue;
            }
            if ($Task->isValid()
                && ($Task->isCapture() || $Task->isMulticast())
            ) {
                $method = 'getMasterStorageNode';
            } elseif ($TaskType instanceof \FOG\Items\TaskType
                && $TaskType->isValid()
                && ($TaskType->isCapture() || $TaskType->isMulticast())
            ) {
                $method = 'getMasterStorageNode';
            }
            $StorageGroup = $Location->getStorageGroup();
            if ($StorageGroup->isValid()) {
                if (!isset($arguments['snapin'])
                    || ($arguments['snapin'] === true
                    && self::getSetting('FOG_SNAPIN_LOCATION_SEND_ENABLED') > 0)
                ) {
                    // An empty node means the location's group gave none
                    // (Location::getStorageNode() logged why). Keep the
                    // node FOG already chose, not an empty one.
                    $LocationNode = $Location->getStorageNode();
                    if ($LocationNode->isValid()) {
                        $arguments['StorageNode'] = $LocationNode;
                        $arguments['StorageNode']->{"location_url"} = sprintf(
                            '%s://%s/%s',
                            $Location->get('protocol') ?: self::$httpproto,
                            $arguments['StorageNode']->get('ip'),
                            $arguments['StorageNode']->get('webroot')
                        );
                    }
                }
                if (!$method) {
                    continue;
                }
                // The same for a capture or multicast: a group with no
                // master throws, and that must not stop the boot.
                try {
                    $arguments['StorageNode'] = $Location
                        ->getStorageGroup()
                        ->{$method}();
                } catch (\Exception $e) {
                    \FOG\Plugins\Location\Items\Location::logOnce(
                        sprintf(
                            'location "%s" (id %d): %s',
                            $Location->get('name'),
                            (int)$Location->get('id'),
                            $e->getMessage()
                        )
                    );
                }
            }
            unset($Location);
            unset($LocationAssoc);
        }
    }
    /**
     * Sets up storage group.
     *
     * @param mixed $arguments The items to change.
     *
     * @return void
     */
    public function storageGroupSetting($arguments)
    {
        if (!$arguments['Host']->isValid()) {
            return;
        }
        $LocationAssocs = \FOG\Router\Route::getList(
            'locationassociation',
            ['hostID' => $arguments['Host']->get('id')]
        );
        foreach ($LocationAssocs as &$LocationAssoc) {
            $Location = new \FOG\Plugins\Location\Items\Location($LocationAssoc->locationID);
            $StorageGroup = $Location->getStorageGroup();
            // Inverted since it was written: this skipped the groups it
            // should have answered with and offered up only invalid ones,
            // so every caller fell through to the image's or snapin's own
            // group and a host's location never influenced the group at all.
            // storageNodeSetting() overrode the node regardless, which is
            // why the two could disagree.
            if (!$StorageGroup->isValid()) {
                continue;
            }
            // A group with no nodes cannot serve a task: the core asks it
            // for a node and throws "No nodes available", which stopped the
            // boot with an HTTP 500 (forums 18310). Keep FOG's own group.
            if (count((array)$StorageGroup->get('allnodes')) < 1) {
                \FOG\Plugins\Location\Items\Location::logOnce(
                    sprintf(
                        'location "%s" (id %d) has Storage Group id %d, which '
                        . 'has no storage nodes',
                        $Location->get('name'),
                        (int)$Location->get('id'),
                        (int)$StorageGroup->get('id')
                    )
                );
                continue;
            }
            $arguments['StorageGroup'] = $StorageGroup;
            unset($LocationAssoc);
        }
    }
    /**
     * Sets up boot item information.
     *
     * @param mixed $arguments The items to change.
     *
     * @return void
     */
    public function bootItemSettings($arguments)
    {
        if (!$arguments['Host']->isValid()) {
            return;
        }
        $LocationAssocs = \FOG\Router\Route::getList(
            'locationassociation',
            ['hostID' => $arguments['Host']->get('id')]
        );
        foreach ($LocationAssocs as &$LocationAssoc) {
            $Location = new \FOG\Plugins\Location\Items\Location($LocationAssoc->locationID);
            if (!$Location->get('tftp')) {
                continue;
            }
            $StorageNode = $Location->getStorageNode();
            if (!$StorageNode->isValid()) {
                continue;
            }
            // Keep the scheme of this boot (core's $httpproto). An https boot
            // moves to the node only when core says the node can serve https;
            // otherwise the values stay on the main server, which serves
            // https. Never downgrade an https boot to http. (#2892)
            // Core's isHttpsBoot() also counts a TLS proxy's
            // X-Forwarded-Proto/Forwarded; an older core has only $httpproto.
            $sbf = '\FOG\Net\SiteBootFiles';
            $scheme = (method_exists($sbf, 'isHttpsBoot') && $sbf::isHttpsBoot())
                ? 'https'
                : self::$httpproto;
            if ('https' === $scheme
                && !(method_exists($sbf, 'httpsEligible')
                && $sbf::httpsEligible($StorageNode))
            ) {
                continue;
            }
            $ip = trim((string)$StorageNode->get('ip'));
            $webroot = (string)$StorageNode->get('webroot');
            if (method_exists($sbf, 'nodeBase')) {
                // Core's one URL builder: brackets IPv6 and refuses a web
                // root that could leave service/ipxe.
                $base = $sbf::nodeBase($scheme, $ip, $webroot);
                if (null === $base) {
                    continue;
                }
            } else {
                // The node's own web root; empty means the root of its web server.
                $webroot = trim($webroot, '/');
                $base = sprintf(
                    '%s://%s/%sservice/ipxe/',
                    $scheme,
                    $ip,
                    '' === $webroot ? '' : $webroot . '/'
                );
            }
            if (!isset($memtest)) {
                $memtest = $arguments['memtest'];
            }
            if (!isset($memdisk)) {
                $memdisk = $arguments['memdisk'];
            }
            if (!isset($bzImage)) {
                $bzImage = $arguments['bzImage'];
            }
            if (!isset($initrd)) {
                $initrd = $arguments['initrd'];
            }
            $arguments['webserver'] = $ip;
            $arguments['memdisk'] = $base . $memdisk;
            $arguments['memtest'] = $base . $memtest;
            $arguments['bzImage'] = $base . $bzImage;
            $arguments['imagefile'] = $base . $initrd;
            unset($Location);
            unset($LocationAssoc);
        }
    }
    /**
     * Alters master nodes.
     *
     * @param mixed $arguments The items to change.
     *
     * @return void
     */
    public function alterMasters($arguments)
    {
        if (!$arguments['FOGServiceClass'] instanceof \FOG\Service\MulticastManager) {
            return;
        }
        $storagenodes = \FOG\Router\Route::getIds(
            'location',
            [],
            'storagenodeID'
        );
        $storagenodeIDs = array_unique(
            array_filter(
                self::fastmerge(
                    $storagenodes,
                    $arguments['MasterIDs']
                )
            )
        );
        $StorageNodes = \FOG\Router\Route::getList(
            'storagenode',
            ['id' => $storagenodeIDs]
        );
        $arguments['StorageNodes'] = [];
        foreach ($StorageNodes as $ind => $StorageNode) {
            // getItem(), not indiv(): a node deleted between the list and the
            // fetch used to end the response here rather than be skipped.
            $StorageNode = \FOG\Router\Route::getItem('storagenode', $StorageNode->id);
            if (!$StorageNode || !$StorageNode->online) {
                continue;
            }
            if (!self::isLocalNode($StorageNode)) {
                continue;
            }
            if (!$StorageNode->isMaster) {
                $StorageNode->isMaster = 1;
            }
            $arguments['StorageNodes'][] = $StorageNode;
            unset($StorageNode);
        }
    }
    /**
     * Makes master nodes.
     *
     * @param mixed $arguments The items to change.
     *
     * @return void
     */
    public function makeMaster($arguments)
    {
        // CHECK_NODE_MASTER hands over the class *name*, not an instance.
        // This read `(!$x) != 'MulticastTask'` -- the negation binds to $x, so
        // the comparison is bool-vs-string and always true, and the promotion
        // below has never run once since the hook was written. (dev-branch is
        // broken differently to the same end: it tests `instanceof` against
        // that same string.) With it dead, a location's node stayed a
        // non-master, MulticastTask::getAllMulticastTasks() returned early on
        // it, and only the group master ever ran a udp-sender -- so clients at
        // every other site sat waiting on a stream that could not reach them,
        // which is #815.
        if ('MulticastTask' !== $arguments['FOGServiceClass']) {
            return;
        }
        // Promote only a node this machine actually hosts. checkIfNodeMaster()
        // narrows to local IPs deliberately: a promoted node's image path is
        // read off local disk and its sender is spawned as a local process, so
        // claiming a node that lives on another server would have this daemon
        // stream on that node's behalf and would let
        // _reconcileOrphanedSenders() clear -- or SIGKILL on a pid collision --
        // a sender it does not own.
        if (!self::isLocalNode($arguments['StorageNode'])) {
            return;
        }
        $arguments['StorageNode']->isMaster = 1;
    }
    /**
     * Whether a storage node lives on the machine running this code.
     *
     * The multicast promotion above is only ever safe for a node this server
     * hosts, and both callers need the same test, so it lives here rather
     * than being written out twice.
     *
     * @param object $StorageNode The node to check.
     *
     * @return bool
     */
    protected static function isLocalNode($StorageNode)
    {
        self::getIPAddress();

        return in_array(
            self::resolveHostname($StorageNode->ip),
            (array)self::$ips
        );
    }
}
