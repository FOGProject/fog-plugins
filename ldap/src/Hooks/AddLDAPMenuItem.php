<?php
/**
 * Adds the menu item for this plugin
 *
 * PHP version 5
 *
 * @category AddLDAPMenuItem
 * @package  FOGProject
 * @author   Fernando Gietz <nah@nah.com>
 * @author   george1421 <nah@nah.com>
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\LDAP\Hooks;

/**
 * Adds the menu item for this plugin
 *
 * @category AddLDAPMenuItem
 * @package  FOGProject
 * @author   Fernando Gietz <nah@nah.com>
 * @author   george1421 <nah@nah.com>
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class AddLDAPMenuItem extends \FOG\Base\Hook
{
    /**
     * The second node this plugin owns: the directory groups whose
     * associations decide what a signing-in user receives.
     *
     * Refs https://github.com/FOGProject/fogproject/issues/882
     */
    const GROUP_NODE = 'ldapgroup';
    /**
     * The name of this hook.
     *
     * @var string
     */
    public $name = 'AddLDAPMenuItem';
    /**
     * The description of this hook.
     *
     * @var string
     */
    public $description = 'Add menu item for LDAP';
    /**
     * The active flag.
     *
     * @var bool
     */
    public $active = true;
    /**
     * The node to enact on.
     *
     * @var string
     */
    public $node = 'ldap';
    /**
     * Initialize object.
     *
     * @return void
     */
    public function __construct()
    {
        parent::__construct();
        $this->registerInstalled([
            ['MAIN_MENU_DATA', 'menuData'],
            ['SEARCH_PAGES', 'addSearch'],
            ['PAGES_WITH_OBJECTS', 'addPageWithObject'],
            ['PERMISSION_REGISTRY_DATA', 'permData'],
            ['SUB_MENULINK_DATA', 'menuUpdate'],
            ['REPORT_TITLE_DATA', 'reportTitle'],
            ['ACTIONBOX', 'hideAdd'],
        ]);
    }
    /**
     * Takes Add off the server list for a user who cannot add a server.
     *
     * Core draws it for ldap.create, but LDAP::save() also needs full access.
     * This changes what is shown only.
     *
     * @param mixed $arguments The list's buttons.
     *
     * @return void
     */
    public function hideAdd($arguments)
    {
        global $node;
        if ($this->node !== $node || \FOG\Auth\Authorization::can('*')) {
            return;
        }
        $arguments['actionbox'] = preg_replace(
            '#<button id="createnew"[^>]*>[^<]*</button>#',
            '',
            $arguments['actionbox']
        );
    }
    /**
     * Names this plugin's report in the Reports menu.
     *
     * Without this the sidebar shows ucwords() of the FILE name -- "Ldap Report"
     * -- while the page it opens is headed "Export LDAP Servers". Two names for one
     * screen, and the file name is the half nobody chose.
     *
     * Keyed the way the menu and the base64 `f` parameter are: the file
     * name with underscores as spaces, lower case. The report reads the
     * same map back through reportTitle() for its heading, so the two
     * cannot drift apart again.
     *
     * @param mixed $arguments The titles to modify.
     *
     * @return void
     */
    public function reportTitle($arguments)
    {
        $arguments['titles']['ldap report'] = _('Export LDAP Servers');
    }
    /**
     * Add the new items beyond list/create.
     *
     * @param mixed $arguments The items to modify.
     *
     * @return void
     */
    public function menuUpdate($arguments)
    {
        // Directory groups are a node of their own, so they need their own
        // Export entry. FOGPage::export() is inherited and works for any
        // node; the core menu builder only adds Export/Import for the core
        // nodes it names, so without this the page exists and is
        // permission-gated but nothing links to it. Each label is one whole
        // msgid: a translated verb glued to a translated noun cannot be
        // translated in a language that inflects or reorders.
        if ($arguments['node'] == self::GROUP_NODE) {
            $arguments['menu']['list'] = _('List All LDAP Groups');
            $arguments['menu']['add'] = _('Create New LDAP Group');
            $arguments['menu']['export'] = _('Export LDAP Groups');
            return;
        }
        if ($arguments['node'] != $this->node) {
            return;
        }
        $arguments['menu']['list'] = _('List All LDAP Servers');
        $arguments['menu']['add'] = _('Create New LDAP Server');
        $arguments['menu']['globalsettings'] = _('Global Options');
        $arguments['menu']['export'] = _('Export LDAP');
        $arguments['menu']['import'] = _('Import LDAP');
        // Both add servers, and LDAP::save() needs full access for that.
        // Core would keep them for ldap.create. Core's importPost() reads this
        // menu too, so LDAPManagement::importPost() refuses first, with the
        // reason.
        if (!\FOG\Auth\Authorization::can('*')) {
            unset($arguments['menu']['add'], $arguments['menu']['import']);
        }
    }
    /**
     * Sets the menu item into the menu
     *
     * @param mixed $arguments the item to adjust
     *
     * @return void
     */
    public function menuData($arguments)
    {
        $arguments['hook_main'][$this->node]
            = [_('LDAP Servers'), 'fas fa-address-book'];
        // Groups get their own node because granting a role or a user group
        // is an ordinary association, and the shared association tab needs
        // the group itself to be the owning object. See
        // LDAPGroupManagement.
        $arguments['hook_main'][self::GROUP_NODE]
            = [_('LDAP Groups'), 'fas fa-users'];
    }
    /**
     * Adds the plugin page to the search page lists
     *
     * @param mixed $arguments the item to adjust
     *
     * @return void
     */
    public function addSearch($arguments)
    {
        $arguments['searchPages'][] = $this->node;
        $arguments['searchPages'][] = self::GROUP_NODE;
    }
    /**
     * Adds the plugin page to use internalized objects
     *
     * @param mixed $arguments the item to adjust
     *
     * @return void
     */
    public function addPageWithObject($arguments)
    {
        $arguments['PagesWithObjects'][] = $this->node;
        $arguments['PagesWithObjects'][] = self::GROUP_NODE;
    }

    /**
     * Registers this plugin's permission node and actions so its pages
     * are gated by RBAC and shown in the role permission matrix.
     *
     * @param mixed $arguments The permission registry to modify.
     *
     * @return void
     */
    public function permData($arguments)
    {
        $arguments['registry'][$this->node] = [
            'view', 'create', 'edit', 'delete'
        ];
        // Registered separately so a role can be given the ability to
        // manage servers without the ability to change what a directory
        // group grants -- the latter is the one that hands out access.
        $arguments['registry'][self::GROUP_NODE] = [
            'view', 'create', 'edit', 'delete'
        ];
    }
}
