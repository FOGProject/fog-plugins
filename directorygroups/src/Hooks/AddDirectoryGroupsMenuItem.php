<?php
/**
 * Adds the ou menu item.
 *
 * PHP version 5
 *
 * @category AddDirectoryGroupsMenuItem
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @author   Lee Rowlett <nah@nah.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\DirectoryGroups\Hooks;

/**
 * Adds the ou menu item.
 *
 * @category AddDirectoryGroupsMenuItem
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @author   Lee Rowlett <nah@nah.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class AddDirectoryGroupsMenuItem extends \FOG\Base\Hook
{
    /**
     * The domains' own node. It is separate from the groups so a role can
     * be allowed to group hosts without being allowed to read or change a
     * domain's bind account.
     *
     * @var string
     */
    const DOMAIN_NODE = 'directorydomain';
    /**
     * The name of this hook.
     *
     * @var string
     */
    public $name = 'AddDirectoryGroupsMenuItem';
    /**
     * The description of this hook.
     *
     * @var string
     */
    public $description = 'Add menu item for ou';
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
    public $node = 'directorygroups';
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
        ]);
    }
    /**
     * Names this plugin's report in the Reports menu.
     *
     * Without this the sidebar shows ucwords() of the FILE name -- "Ou Report"
     * -- while the page it opens is headed "Export OUs". Two names for one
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
        $arguments['titles']['directorygroups report'] = _('Export OUs');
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
        if ($arguments['node'] == self::DOMAIN_NODE) {
            $arguments['menu']['list'] = _('List All Domains');
            $arguments['menu']['add'] = _('Create New Domain');
            $arguments['menu']['export'] = _('Export Domains');
            return;
        }
        if ($arguments['node'] != $this->node) {
            return;
        }
        $arguments['menu']['list'] = _('List All OUs');
        $arguments['menu']['add'] = _('Create New OU');
        $arguments['menu']['export'] = _('Export OUs');
        $arguments['menu']['import'] = _('Import OUs');
    }
    /**
     * The menu data to change.
     *
     * @param mixed $arguments The arguments to change.
     *
     * @return void
     */
    public function menuData($arguments)
    {
        $arguments['hook_main'][$this->node]
            = [_('Directory Groups'), 'fas fa-folder-tree'];
        $arguments['hook_main'][self::DOMAIN_NODE]
            = [_('Directory Domains'), 'fas fa-sitemap'];
    }
    /**
     * Adds the ou page to search elements.
     *
     * @param mixed $arguments The arguments to change.
     *
     * @return void
     */
    public function addSearch($arguments)
    {
        $arguments['searchPages'][] = $this->node;
        $arguments['searchPages'][] = self::DOMAIN_NODE;
    }
    /**
     * Adds the ou page to objects elements.
     *
     * @param mixed $arguments The arguments to change.
     *
     * @return void
     */
    public function addPageWithObject($arguments)
    {
        $arguments['PagesWithObjects'][] = $this->node;
        $arguments['PagesWithObjects'][] = self::DOMAIN_NODE;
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
        $arguments['registry'][self::DOMAIN_NODE] = [
            'view', 'create', 'edit', 'delete'
        ];
    }
}
