<?php
/**
 * Location management page.
 *
 * PHP version 5
 *
 * @category LocationManagement
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @author   Lee Rowlett <nah@nah.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\Location\Pages;

/**
 * Location management page.
 *
 * @category LocationManagement
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @author   Lee Rowlett <nah@nah.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class LocationManagement extends \FOG\Base\FOGPage
{
    /**
     * The node this page operates on.
     *
     * @var string
     */
    public $node = 'location';
    /**
     * Initializes the Location management page.
     *
     * @param string $name Something to lay it out as.
     *
     * @return void
     */
    public function __construct($name = '')
    {
        $this->name = _('Location Management');
        parent::__construct($this->name);
        $this->headerData = [
            _('Location Name'),
            _('Storage Group'),
            _('Storage Node'),
            _('Storage Node Protocol'),
            _('Kernels/Inits from location')
        ];
        $this->attributes = [
            [],
            [],
            [],
            [],
            []
        ];
    }
    /**
     * The deprecation callout, or '' when this server has no network scopes.
     *
     * @return string
     */
    protected function deprecationNotice()
    {
        return \FOG\Plugins\Location\Util\ScopeMigration::notice(
            \FOG\Auth\Authorization::can('settings.edit'),
            '../management/index.php?node=location&sub=migrate',
            defined('FOG_VERSION') ? FOG_VERSION : '0',
            \FOG\Plugins\Location\Util\ScopeMigration::enabled()
        );
    }
    /**
     * The list page, with the deprecation notice above the grid.
     *
     * The grid's own data request (AJAX) must stay pure JSON, so the notice
     * is echoed only for the HTML page.
     *
     * @param mixed ...$args whatever the core list takes
     *
     * @return void
     */
    public function index(...$args)
    {
        if (!self::$ajax && false !== self::$showhtml) {
            echo $this->deprecationNotice();
        }
        return parent::index(...$args);
    }
    /**
     * The conditional rule of the storage group (fogproject#3385).
     *
     * A storage node brings its own group, and the save uses that group. So
     * the field shows, and is required, only while no node is set.
     *
     * A core without FOGPage::fieldWhen() (FOG 1.8) gets '', and its form
     * does not change.
     *
     * @return string
     */
    private static function _storageGroupRule()
    {
        $noNode = ['storagenode' => ['']];
        return method_exists('\FOG\Base\FOGPage', 'fieldWhen')
            ? \FOG\Base\FOGPage::fieldWhen($noNode, $noNode)
            : '';
    }
    /**
     * Builds the create-form fields (shared by add() and addModal()).
     *
     * @return array
     */
    protected function _addFields()
    {
        $location = filter_input(INPUT_POST, 'location');
        $description = filter_input(INPUT_POST, 'description');
        $storagegroup = filter_input(INPUT_POST, 'storagegroup');
        $storagenode = filter_input(INPUT_POST, 'storagenode');
        $storagenodeprotocol = filter_input(INPUT_POST, 'storagenodeprotocol');
        $storagegroupSelector = (new \FOG\Managers\StorageGroupManager())
            ->buildSelectBox($storagegroup, '', 'name', '', false, 'id', '', self::_storageGroupRule());
        $storagenodeSelector = (new \FOG\Managers\StorageNodeManager())
            ->buildSelectBox($storagenode);
        $storagenodeProtocolSelector = (new \FOG\Plugins\Location\Managers\LocationManager())
            ->buildProtocolSelectBox($storagenodeprotocol);

        $labelClass = 'col-sm-3 col-form-label';

        return [
            self::makeLabel(
                $labelClass,
                'location',
                _('Location Name')
            ) => self::makeInput(
                'form-control locationname-input',
                'location',
                _('Location Name'),
                'text',
                'location',
                $location,
                true
            ),
            self::makeLabel(
                $labelClass,
                'description',
                _('Location Description')
            ) => self::makeTextarea(
                'form-control locationdescription-input',
                'description',
                _('Location Description'),
                'description',
                $description
            ),
            self::makeLabel(
                $labelClass,
                'storagegroup',
                _('Storage Group')
            ) => $storagegroupSelector,
            self::makeLabel(
                $labelClass,
                'storagenode',
                _('Storage Node')
            ) => $storagenodeSelector,
            self::makeLabel(
                $labelClass,
                'storagenodeprotocol',
                _('Storage Node Protocol')
            ) => $storagenodeProtocolSelector,
            self::makeLabel(
                $labelClass,
                'bootfrom',
                _('Boot files from')
            ) => self::makeInput(
                '',
                'bootfrom',
                '',
                'checkbox',
                'bootfrom',
                '',
                false,
                false,
                -1,
                -1,
                'checked'
            )
        ];
    }
    /**
     * Creates new item.
     *
     * @return void
     */
    public function add()
    {
        $this->renderAddForm(
            'location',
            _('Create New Location'),
            'LOCATION_ADD_FIELDS',
            'Location'
        );
    }
    /**
     * Creates new item.
     *
     * @return void
     */
    public function addModal()
    {
        $this->renderAddModalForm(
            'location',
            'LOCATION_ADD_FIELDS',
            'Location'
        );
    }
    /**
     * Actually create the location.
     *
     * @return void
     */
    public function addPost()
    {
        $this->handleAddPost(
            'Location',
            'LOCATION_ADD',
            _('Location added!'),
            _('Location Create Success'),
            _('Location Create Fail'),
            function (&$serverFault) {
                $location = trim(
                    filter_input(INPUT_POST, 'location')
                );
                $description = trim(
                    filter_input(INPUT_POST, 'description')
                );
                $storagegroup = trim(
                    filter_input(INPUT_POST, 'storagegroup')
                );
                $storagenode = trim(
                    filter_input(INPUT_POST, 'storagenode')
                );
                $storagenodeprotocol = trim(
                    filter_input(INPUT_POST, 'storagenodeprotocol')
                );
                $bootfrom = (int)isset($_POST['bootfrom']);
                $exists = (new \FOG\Plugins\Location\Managers\LocationManager())
                    ->exists($location);
                if ($exists) {
                    throw new \Exception(
                        _('A location already exists with this name!')
                    );
                }
                if (!$storagegroup && !$storagenode) {
                    throw new \Exception(
                        _('A storage group must be selected.')
                    );
                }
                if ($storagenode) {
                    $storagegroup = (new \FOG\Items\StorageNode($storagenode))
                        ->get('storagegroupID');
                }
                $Location = (new \FOG\Plugins\Location\Items\Location())
                    ->set('name', $location)
                    ->set('storagegroupID', $storagegroup)
                    ->set('storagenodeID', $storagenode)
                    ->set('tftp', $bootfrom)
                    ->set('protocol', $storagenodeprotocol);
                if (!$Location->save()) {
                    $serverFault = true;
                    throw new \Exception(_('Add location failed!'));
                }
                return $Location;
            }
        );
    }
    /**
     * Displays the location general tab.
     *
     * @return void
     */
    public function locationGeneral()
    {
        $location = (
            filter_input(INPUT_POST, 'location') ?:
            $this->obj->get('name')
        );
        $description = (
            filter_input(INPUT_POST, 'description') ?:
            $this->obj->get('description')
        );
        $storagegroup = (
            filter_input(INPUT_POST, 'storagegroup') ?:
            $this->obj->get('storagegroupID')
        );
        $storagenode = (
            filter_input(INPUT_POST, 'storagenode') ?:
            $this->obj->get('storagenodeID')
        );
        $storagenodeprotocol = (
            filter_input(INPUT_POST, 'storagenodeprotocol') ?:
            $this->obj->get('protocol')
        );
        $storagegroupSelector = (new \FOG\Managers\StorageGroupManager())
            ->buildSelectBox($storagegroup, '', 'name', '', false, 'id', '', self::_storageGroupRule());
        $storagenodeSelector = (new \FOG\Managers\StorageNodeManager())
            ->buildSelectBox($storagenode);
        $storagenodeProtocolSelector = (new \FOG\Plugins\Location\Managers\LocationManager())
            ->buildProtocolSelectBox($storagenodeprotocol);
        $bootfrom = (
            isset($_POST['bootfrom']) ?
            'checked' :
            (
                $this->obj->get('tftp') ?
                'checked' :
                ''
            )
        );

        $labelClass = 'col-sm-3 col-form-label';

        $fields = [
            self::makeLabel(
                $labelClass,
                'location',
                _('Location Name')
            ) => self::makeInput(
                'form-control locationname-input',
                'location',
                _('Location Name'),
                'text',
                'location',
                $location,
                true
            ),
            self::makeLabel(
                $labelClass,
                'description',
                _('Location Description')
            ) => self::makeTextarea(
                'form-control locationdescription-input',
                'description',
                _('Location Description'),
                'description',
                $description
            ),
            self::makeLabel(
                $labelClass,
                'storagegroup',
                _('Storage Group')
            ) => $storagegroupSelector,
            self::makeLabel(
                $labelClass,
                'storagenode',
                _('Storage Node')
            ) => $storagenodeSelector,
            self::makeLabel(
                $labelClass,
                'storagenodeprotocol',
                _('Storage Node Protocol')
            ) => $storagenodeProtocolSelector,
            self::makeLabel(
                $labelClass,
                'bootfrom',
                _('Boot files from')
            ) => self::makeInput(
                '',
                'bootfrom',
                '',
                'checkbox',
                'bootfrom',
                '',
                false,
                false,
                -1,
                -1,
                $bootfrom
            )
        ];

        $buttons = self::makeButton(
            'general-send',
            _('Update'),
            'btn btn-primary float-end'
        );
        $buttons .= self::makeButton(
            'general-delete',
            _('Delete'),
            'btn btn-danger float-start'
        );

        self::$HookManager->processEvent(
            'LOCATION_GENERAL_FIELDS',
            [
                'fields' => &$fields,
                'buttons' => &$buttons,
                'Location' => $this->obj
            ]
        );
        $rendered = self::formFields($fields);
        unset($fields);

        echo self::makeFormTag(
            '',
            'location-general-form',
            self::makeTabUpdateURL(
                'location-general',
                $this->obj->get('id')
            ),
            'post',
            'application/x-www-form-urlencoded',
            true
        );
        echo '<div class="card">';
        echo '<div class="card-body">';
        echo $rendered;
        echo '</div>';
        echo '<div class="card-footer">';
        echo $buttons;
        echo $this->deleteModal();
        echo '</div>';
        echo '</div>';
        echo '</form>';
    }
    /**
     * Actually update the general information.
     *
     * @return void
     */
    public function locationGeneralPost()
    {
        self::checkAuthAndCSRF();
        $location = trim(
            filter_input(INPUT_POST, 'location')
        );
        $description = trim(
            filter_input(INPUT_POST, 'description')
        );
        $storagegroup = trim(
            filter_input(INPUT_POST, 'storagegroup')
        );
        $storagenode = trim(
            filter_input(INPUT_POST, 'storagenode')
        );
        $storagenodeprotocol = trim(
            filter_input(INPUT_POST, 'storagenodeprotocol')
        );
        $bootfrom = (int)isset($_POST['bootfrom']);

        $exists = (new \FOG\Plugins\Location\Managers\LocationManager())
            ->exists($location);
        if ($location != $this->obj->get('name')
            && $exists
        ) {
            throw new \Exception(
                _('A location already exists with this name!')
            );
        }
        if (!$storagegroup && !$storagenode) {
            throw new \Exception(
                _('A storage group must be selected.')
            );
        }
        if ($storagenode) {
            $storagegroup = (new \FOG\Items\StorageNode($storagenode))
                ->get('storagegroupID');
        }
        $this->obj
            ->set('name', $location)
            ->set('description', $description)
            ->set('storagegroupID', $storagegroup)
            ->set('storagenodeID', $storagenode)
            ->set('tftp', $bootfrom)
            ->set('protocol', $storagenodeprotocol);
    }
    /**
     * Present the hosts list.
     *
     * @return void
     */
    public function locationHosts()
    {
        $this->renderAssocTab(
            'location-host',
            _('Location Host Associations'),
            _('Host Name'),
            'host'
        );
    }
    /**
     * Update host.
     *
     * @return void
     */
    public function locationHostPost()
    {
        $this->assocPost('addHost', 'removeHost');
    }
    /**
     * Present the location to edit the page.
     *
     * @return void
     */
    public function edit()
    {
        $this->title = sprintf(
            '%s: %s',
            _('Edit'),
            $this->obj->get('name')
        );

        $tabData = [];

        // General
        $tabData[] = [
            'name' => _('General'),
            'id' => 'location-general',
            'generator' => function () {
                $this->locationGeneral();
            }
        ];

        // Hosts
        $tabData[] = [
            'tabs' => [
                'name' => _('Associations'),
                'tabData' => [
                    [
                        'name' => _('Host Association'),
                        'id' => 'location-host',
                        'generator' => function () {
                            $this->locationHosts();
                        }
                    ]
                ]
            ]
        ];

        echo $this->deprecationNotice();
        echo self::tabFields($tabData, $this->obj);
    }
    /**
     * The migration helper: a table of proposed scopes, one per location and
     * network, for the administrator to edit and choose.
     *
     * Reading needs only what the Location list needs. Creating needs
     * settings.edit, so a user without it sees the table and no button.
     *
     * @return void
     */
    public function migrate()
    {
        $this->title = _('Propose scopes from locations');
        if (!\FOG\Plugins\Location\Util\ScopeMigration::enabled()) {
            echo '<div class="alert alert-info">';
            echo \Initiator::e(
                _('This version of FOG has no network scopes.')
            );
            echo '</div>';
            return;
        }
        $canEdit = \FOG\Auth\Authorization::can('settings.edit');
        // Core's own hard block (no network settings, not the master node):
        // the write refuses it, so the page hides the controls and says why.
        $block = $canEdit
            ? \FOG\Plugins\Location\Util\ScopeMigration::writeBlock()
            : '';
        $canCreate = $canEdit && '' === $block;
        $data = \FOG\Plugins\Location\Util\ScopeMigration::load();
        $result = \FOG\Plugins\Location\Util\ScopeMigration::propose(
            $data['locations'],
            $data['hosts'],
            $data['scopes'],
            $data['nodeIDs'],
            $data['groupIDs'],
            $data['groupSource']
        );
        $e = function ($text) {
            return \Initiator::e($text);
        };
        echo '<div class="card">';
        echo '<div class="card-body">';
        echo '<p>';
        echo $e(
            _('Each row is a site scope for the network that the hosts of a location checked in from. You can change the prefix and the name.')
        );
        echo '</p><p>';
        echo $e(
            _('A scope is saved disabled, and it hands out no addresses.')
        );
        echo '</p><p>';
        // Location wins over every scope, so a scope does nothing for a host
        // that stays in its location: say what the Move column does, and
        // the pin of the hosts outside the new scopes (#2962).
        echo $e(
            _('A host in a location ignores every scope. With Move hosts checked, FOG takes the location\'s hosts whose address is in the new scope out of the location, so the scope decides for them. FOG pins the location\'s other hosts to the same site and takes them out too. Clear Move hosts to keep the hosts of that network in the location.')
        );
        echo '</p>';
        if (!$canEdit) {
            echo '<div class="alert alert-info">';
            echo $e(_('You need permission to change settings to create scopes.'));
            echo '</div>';
        } elseif ('' !== $block) {
            echo '<div class="alert alert-info">';
            echo $e($block);
            echo '</div>';
        }
        echo '<table class="table table-sm" id="location-migrate-table"'
            . ' data-url="../management/index.php?node=location&amp;sub=migrate">';
        echo '<thead><tr>';
        foreach ([
            _('Location'),
            _('Network'),
            _('Prefix'),
            _('Scope Name'),
            _('Hosts covered'),
            _('Site nodes'),
            _('Boot files from site nodes'),
            _('Status'),
            _('Move hosts'),
            // Two checkbox columns sit side by side; name this one.
            _('Create')
        ] as $head) {
            echo '<th>' . $e($head) . '</th>';
        }
        echo '</tr></thead><tbody>';
        foreach ($result['rows'] as $row) {
            $nodes = [];
            foreach ($row['nodeIDs'] as $id) {
                $nodes[] = $data['nodeNames'][$id] ?? (string)$id;
            }
            if (null !== $row['storageGroupID']) {
                $gid = (int)$row['storageGroupID'];
                $nodes[] = sprintf(
                    _('Storage group %s (its enabled nodes at boot)'),
                    $data['groupNames'][$gid] ?? (string)$gid
                );
            }
            $status = \FOG\Plugins\Location\Util\ScopeMigration::statusText($row);
            echo '<tr data-location-id="' . (int)$row['locationID'] . '"'
                . ' data-family="' . $e($row['family']) . '"'
                . ' data-base="' . $e($row['network']) . '"'
                . ' data-location="' . $e($row['location']) . '"'
                . ' data-auto-name="' . $e($row['name']) . '">';
            echo '<td>' . $e($row['location']) . '</td>';
            echo '<td class="migrate-network">' . $e($row['network']) . '</td>';
            echo '<td><input type="number" class="form-control form-control-sm'
                . ' migrate-prefix" min="8" max="30" value="'
                . (int)$row['prefix'] . '"'
                . ('v6' === $row['family'] ? ' disabled' : '') . '/></td>';
            echo '<td><input type="text" class="form-control form-control-sm'
                . ' migrate-name" maxlength="64" value="'
                . $e($row['name']) . '"/></td>';
            echo '<td>' . (int)$row['hosts'] . '</td>';
            echo '<td>' . (
                [] === $nodes
                ? $e(
                    _('The scope will use the storage nodes inside its network.')
                )
                : $e(implode(', ', $nodes))
            ) . '</td>';
            // From the location's Kernels/Inits from location.
            echo '<td>' . $e($row['bootFiles'] ? _('Yes') : _('No')) . '</td>';
            echo '<td class="migrate-status">' . $e($status) . '</td>';
            // On by default: without it the new scope does nothing for the
            // hosts of this location (Location wins over a scope).
            echo '<td><input type="checkbox" class="migrate-move" checked'
                . ('' === $row['error'] && $canCreate ? '' : ' disabled')
                . '/></td>';
            echo '<td><input type="checkbox" class="migrate-pick"'
                . ('' === $row['error'] && $canCreate ? '' : ' disabled')
                . '/></td>';
            echo '</tr>';
        }
        echo '</tbody></table>';
        foreach ($result['noAddress'] as $lid => $count) {
            foreach ($data['locations'] as $l) {
                if ((int)$l['id'] === (int)$lid) {
                    // No row of their own, but a stored move row of the
                    // location pins them to its site (#2962).
                    echo '<p class="form-text">' . $e(
                        sprintf(
                            _('%1$s: %2$d host(s) have no address, so no row covers them. A row of this location created with Move hosts checked pins them to its site.'),
                            $l['name'],
                            $count
                        )
                    ) . '</p>';
                }
            }
        }
        echo '</div>';
        if ($canCreate) {
            echo '<div class="card-footer">';
            echo self::makeButton(
                'migrate-send',
                _('Create selected scopes'),
                'btn btn-primary float-end'
            );
            echo '</div>';
        }
        echo '</div>';
    }
    /**
     * Creates the scopes chosen on the helper page.
     *
     * The permission gate and the writes live in ScopeMigration::create(),
     * which checks settings.edit, the permission core checks to create a
     * scope. The page-level gate above it (location.edit for a POST) is the
     * second lock, not a replacement.
     *
     * @return void
     */
    public function migratePost()
    {
        self::checkAuthAndCSRF();
        $posted = filter_input(
            INPUT_POST,
            'rows',
            FILTER_UNSAFE_RAW,
            FILTER_REQUIRE_ARRAY
        );
        $answer = \FOG\Plugins\Location\Util\ScopeMigration::create(
            is_array($posted) ? $posted : [],
            (int)self::$FOGUser->get('id')
        );
        $this->_jsonExit($answer['code'], $answer['body']);
    }
    /**
     * Actually update the location.
     *
     * @return void
     */
    public function editPost()
    {
        $this->handleEditPost(
            'Location',
            'LOCATION_EDIT',
            _('Location updated!'),
            _('Location Update Success'),
            _('Location Update Fail'),
            function (&$serverFault) {
                global $tab;
                switch ($tab) {
                    case 'location-general':
                        $this->locationGeneralPost();
                        break;
                    case 'location-host':
                        $this->locationHostPost();
                }
                if (!$this->obj->save()) {
                    $serverFault = true;
                    throw new \Exception(_('Location update failed!'));
                }
            }
        );
    }
    /**
     * Location -> host list
     *
     * @return void
     */
    public function getHostsList()
    {
        return $this->assocItemsList(
            'host',
            'locationassociation',
            'locationAssoc',
            '`hosts`.`hostID`',
            '`locationAssoc`.`laHostID`',
            '`locationAssoc`.`laLocationID`',
            [
                [
                    'db' => 'locationAssoc',
                    'dt' => 'association',
                    'removeFromQuery' => true
                ]
            ]
        );
    }
    /**
     * Get the storage group of a storage node
     *
     * The answer is the group id only. getData() does not mask, so the whole
     * record holds the password and the key of the node.
     *
     * @return void
     */
    public function getStoragenode()
    {
        $nodeID = filter_input(INPUT_POST, 'nodeID');
        \FOG\Router\Route::indiv('storagenode', $nodeID);
        $node = json_decode(\FOG\Router\Route::getData(), true);
        echo json_encode(['storagegroupID' => $node['storagegroupID'] ?? '']);
        exit;
    }
    /**
     * Get the storage nodes of a storage group
     *
     * The answer is the node ids only, which is all that the form reads.
     *
     * @return void
     */
    public function getStoragegroup()
    {
        $groupID = filter_input(INPUT_POST, 'groupID');
        \FOG\Router\Route::indiv('storagegroup', $groupID);
        $group = json_decode(\FOG\Router\Route::getData(), true);
        echo json_encode(['allnodes' => $group['allnodes'] ?? []]);
        exit;
    }
}
