<?php
/**
 * Deletes the LDAP plugin elements en-mass.
 *
 * PHP version 5
 *
 * @category LDAPDeleteMassItems
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\LDAP\Hooks;

use FOG\Plugins\LDAP\Items\LDAPIdentity;
use FOG\Plugins\LDAP\Items\LDAPPastLink;
use FOG\Plugins\LDAP\Items\LDAPUserGrant;

/**
 * Deletes the LDAP plugin elements en-mass.
 *
 * @category LDAPDeleteMassItems
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class LDAPDeleteMassItems extends \FOG\Base\Hook
{
    /**
     * The name of this hook.
     *
     * @var string
     */
    public $name = 'LDAPDeleteMassItems';
    /**
     * The description of this hook.
     *
     * @var string
     */
    public $description = 'Delete En-mass Route altering for LDAP';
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
    public $node = 'ldap';
    /**
     * The accounts whose links core removes next, because it removes the
     * accounts themselves. Those links are not kept as past links. null when
     * core removes no account.
     *
     * @var array|null
     */
    private static $_leaving = null;
    /**
     * Initialize object.
     *
     * @return void
     */
    public function __construct()
    {
        parent::__construct();
        $this->registerInstalled([
            ['DELETEMASS_API', 'deletemassitems'],
        ]);
    }
    /**
     * Prepares to clean up associations
     *
     * Both directions, because the entity classes cannot cover their own.
     *
     * The TARGET being deleted (role, user group, user) was never covered
     * anywhere, so a deleted role left its mapping behind and a deleted
     * user left the record of what the sync had granted them.
     *
     * The SOURCE being deleted (an LDAP group, or a server and with it its
     * groups) IS handled by LDAPGroup::destroy() and LDAP::destroy() -- but
     * only when something actually calls destroy(). Route::delete(), which
     * is the REST single-delete, funnels straight into deletemass() and
     * never constructs the object, so on that path the overrides do not
     * run at all and the mappings were orphaned. Deleting an LDAP group
     * over the API demonstrably left its ldapGroupRoleAssoc rows behind.
     * Every sibling plugin already carries its own case here for exactly
     * this reason (location, site, ou, windowskey); ldap was the only one
     * relying on destroy() alone. The destroy() overrides stay for an older
     * core, where they are what the UI path uses. A core with one delete
     * path (fogproject#3158) sends the UI path here too.
     *
     * A surviving mapping is the one that matters: it is still live, so if
     * its target id is ever reused (database restore, import, migration)
     * every member of that directory group silently receives whatever now
     * holds the id. That is the same reasoning that already makes deleting
     * a server clear its mappings rather than let a server reusing the id
     * inherit them.
     *
     * Refs https://github.com/FOGProject/fogproject/issues/885
     *
     * @param mixed $arguments The items to change.
     *
     * @return void
     */
    public function deletemassitems($arguments)
    {
        switch ($arguments['classname']) {
            case 'ldap':
                // The links first: when one cannot be kept as a past link,
                // nothing is gone yet.
                self::$_leaving = null;
                if (!array_filter((array)$arguments['itemIDs'])) {
                    // FOG 1.8 also gives no ids when it could not read them,
                    // and then deletes the servers and keeps no past link.
                    throw new \Exception(_('FOG found no LDAP server to delete. Load the page again.'), 409);
                }
                if (LDAPIdentity::isInstalled()) {
                    LDAPIdentity::assertAdminRemains('liServerID', (array)$arguments['itemIDs']);
                    LDAPPastLink::ofServers((array)$arguments['itemIDs']);
                    $arguments['removeItems']['ldapidentity'] = [
                        'serverID' => $arguments['itemIDs']
                    ];
                }
                // The server's groups. deletemass() runs each removeItems
                // entry back through itself, so this re-enters as
                // classname 'ldapgroup' below and each group still takes
                // its own mappings with it -- the same one-at-a-time effect
                // LDAP::destroy() gets by looping.
                $arguments['removeItems']['ldapgroup'] = [
                    'serverID' => $arguments['itemIDs']
                ];
                break;
            case 'ldapidentity':
                LDAPIdentity::assertAdminRemains('liID', (array)$arguments['itemIDs']);
                // Core deletes the row of a server after its links, so the
                // domain can still be read.
                $leaving = self::$_leaving;
                self::$_leaving = null;
                LDAPPastLink::keep((array)$arguments['itemIDs'], $leaving);
                break;
            case 'ldapgroup':
                $arguments['removeItems']['ldapgrouproleassociation'] = [
                    'ldapgroupID' => $arguments['itemIDs']
                ];
                $arguments['removeItems']['ldapgroupusergroupassociation'] = [
                    'ldapgroupID' => $arguments['itemIDs']
                ];
                break;
            case 'user':
                $arguments['removeItems']['ldapusergrant'] = [
                    'userID' => $arguments['itemIDs']
                ];
                // The next person with the username must not find a link.
                if (LDAPIdentity::isInstalled()) {
                    LDAPIdentity::assertAdminRemains('liUserID', (array)$arguments['itemIDs']);
                    $arguments['removeItems']['ldapidentity'] = [
                        'userID' => $arguments['itemIDs']
                    ];
                    // Core comes back with those links next.
                    self::$_leaving = (array)$arguments['itemIDs'];
                    LDAPPastLink::ofServers([]);
                }
                if (LDAPPastLink::isInstalled()) {
                    $arguments['removeItems']['ldappastlink'] = [
                        'userID' => $arguments['itemIDs']
                    ];
                }
                break;
            case 'role':
                $arguments['removeItems']['ldapgrouproleassociation'] = [
                    'roleID' => $arguments['itemIDs']
                ];
                $arguments['removeItems']['ldapusergrant'] = [
                    'targetType' => LDAPUserGrant::TARGET_ROLE,
                    'targetID' => $arguments['itemIDs']
                ];
                break;
            case 'usergroup':
                $arguments['removeItems']['ldapgroupusergroupassociation'] = [
                    'usergroupID' => $arguments['itemIDs']
                ];
                $arguments['removeItems']['ldapusergrant'] = [
                    'targetType' => LDAPUserGrant::TARGET_USERGROUP,
                    'targetID' => $arguments['itemIDs']
                ];
                break;
        }
    }
}
