<?php
/**
 * LDAP Authentication plugin
 *
 * PHP version 5
 *
 * @category LDAPGroup
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\LDAP\Items;

use FOG\Plugins\LDAP\Util\LDAPDatabase;

/**
 * A directory group this server is willing to recognise.
 *
 * The group is a first-class row rather than a string on a mapping so that
 * granting it a role or a user group is an ordinary FOG association: the
 * standard association tab enumerates roles (or user groups) and checks the
 * ones this group grants, exactly as Host/Group or Role/User do.
 *
 * The earlier LDAPGroupMap stored one (group name, target) pair per row.
 * That could not use the shared association tab at all -- renderAssocTab()
 * needs an enumerable entity and an owner id, and a free-text group name is
 * neither -- and it made the name a per-mapping string, so granting one
 * directory group both a role and a user group meant typing the name twice
 * with nothing tying the two rows together.
 *
 * Rows are scoped to a server on purpose: a group name only means something
 * relative to the directory it came from.
 *
 * Refs https://github.com/FOGProject/fogproject/issues/882
 *
 * @category LDAPGroup
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class LDAPGroup extends \FOG\Base\FOGController
{
    /**
     * The table name.
     *
     * @var string
     */
    protected $databaseTable = 'LDAPGroups';
    /**
     * The table fields.
     *
     * @var array
     */
    protected $databaseFields = [
        'id' => 'lgID',
        'serverID' => 'lgServerID',
        'name' => 'lgName'
    ];
    /**
     * The required fields.
     *
     * @var array
     */
    protected $databaseFieldsRequired = [
        'serverID',
        'name'
    ];
    /**
     * Additional fields.
     *
     * @var array
     */
    protected $additionalFields = [
        'roles',
        'usergroups',
        'ldapserver'
    ];
    /**
     * Database -> Class field relationships.
     *
     * @var array
     */
    protected $databaseFieldClassRelationships = [
        'LDAP' => [
            'id',
            'serverID',
            'ldapserver'
        ]
    ];
    /**
     * A datatable cell linking to the server a group belongs to.
     *
     * The same group name can legitimately exist on more than one
     * directory, so a bare "mathematicians" is ambiguous wherever groups
     * from several servers are listed together -- which is every list
     * except the per-server summary. Shared by the group list and by the
     * association tabs so the two cannot describe a group differently.
     *
     * @param mixed $serverID the lgServerID value for the row
     *
     * @return string the cell markup
     */
    public static function serverLinkCell($serverID)
    {
        if (!$serverID) {
            return \FOG\Router\Route::EMPTY_CELL;
        }
        $name = (new \FOG\Plugins\LDAP\Items\LDAP($serverID))->get('name');
        // A group outliving its server should still list, not fatal.
        if (!$name) {
            return \FOG\Router\Route::EMPTY_CELL;
        }
        return self::entityLink('ldap', $serverID, $name);
    }
    /**
     * Refuses a mapping that grants more than the caller holds.
     *
     * Every member of the directory group gains the role at the next sign-in,
     * so a mapping is a role assignment and follows the core rule for one.
     * A core without the rule has nothing to ask.
     *
     * @param array $roles  the role ids the mapping grants
     * @param array $groups the user group ids the mapping grants
     *
     * @throws \Exception code 403 when the caller may not assign them
     *
     * @return void
     */
    public static function assertMayGrant(array $roles, array $groups = [])
    {
        if (!method_exists('\FOG\Auth\Authorization', 'assertCanAssignRoles')) {
            return;
        }
        \FOG\Auth\Authorization::assertCanAssignRoles($roles);
        \FOG\Auth\Authorization::assertCanJoinUserGroups($groups);
    }
    /**
     * Refuses a save that grants more than the caller holds.
     *
     * The core bulk edit asks this before its transaction.
     *
     * @throws \Exception code 403 when the caller may not assign the roles,
     *                    and when the database cannot answer
     *
     * @return void
     */
    public function assertAssignable()
    {
        // Asked before the row is written, so a refusal changes nothing.
        if (method_exists($this, 'assocAdded')) {
            self::assertMayGrant(
                $this->assocAdded('LDAPGroupRoleAssociation', 'role', true),
                $this->assocAdded('LDAPGroupUserGroupAssociation', 'usergroup', true)
            );
        }
        // A rename points every role of the group at other people, so it is
        // a new grant of all of them.
        $stored = LDAPDatabase::readRows(
            'SELECT `lgName` AS `name`, `lgServerID` AS `owner` FROM `LDAPGroups` WHERE `lgID` = :id',
            ['id' => (int)$this->get('id')]
        );
        if ($stored
            && ((string)$stored[0]['name'] !== (string)$this->get('name')
            || (int)$stored[0]['owner'] !== (int)$this->get('serverID'))
        ) {
            $grants = [];
            foreach (['roles', 'usergroups'] as $kind) {
                $grants[] = (array)$this->get($kind);
                // Core gives an empty list for a failed read too.
                if (self::$DB->error) {
                    throw new \Exception('database error');
                }
            }
            self::assertMayGrant(...$grants);
        }
    }
    /**
     * Stores the group, syncing both association sets.
     *
     * assocSetter() no-ops on an association that was never loaded or set,
     * so a save path that never touches roles or user groups is safe.
     *
     * @return object
     */
    public function save()
    {
        $this->assertAssignable();
        parent::save();
        return $this
            ->assocSetter('LDAPGroupRoleAssociation', 'role', true)
            ->assocSetter('LDAPGroupUserGroupAssociation', 'usergroup', true)
            ->load();
    }
    /**
     * Grants this group the given roles.
     *
     * @param array $addArray the role ids to add
     *
     * @return object
     */
    public function addRole($addArray)
    {
        return $this->addRemItem(
            'roles',
            (array)$addArray,
            'merge'
        );
    }
    /**
     * Stops this group granting the given roles.
     *
     * @param array $removeArray the role ids to remove
     *
     * @return object
     */
    public function removeRole($removeArray)
    {
        return $this->addRemItem(
            'roles',
            (array)$removeArray,
            'diff'
        );
    }
    /**
     * Grants this group the given user groups.
     *
     * @param array $addArray the user group ids to add
     *
     * @return object
     */
    public function addUserGroup($addArray)
    {
        return $this->addRemItem(
            'usergroups',
            (array)$addArray,
            'merge'
        );
    }
    /**
     * Stops this group granting the given user groups.
     *
     * @param array $removeArray the user group ids to remove
     *
     * @return object
     */
    public function removeUserGroup($removeArray)
    {
        return $this->addRemItem(
            'usergroups',
            (array)$removeArray,
            'diff'
        );
    }
    /**
     * Loads the roles this group grants.
     *
     * @return void
     */
    protected function loadRoles()
    {
        $this->set(
            'roles',
            (array)\FOG\Router\Route::getIds(
                'ldapgrouproleassociation',
                ['ldapgroupID' => $this->get('id')],
                'roleID'
            )
        );
    }
    /**
     * Loads the user groups this group grants.
     *
     * @return void
     */
    protected function loadUsergroups()
    {
        $this->set(
            'usergroups',
            (array)\FOG\Router\Route::getIds(
                'ldapgroupusergroupassociation',
                ['ldapgroupID' => $this->get('id')],
                'usergroupID'
            )
        );
    }
    /**
     * Removes the group and the associations that point at it.
     *
     * Nothing else cleans these up, and an orphaned association row would
     * be inherited by whichever group next reuses this auto-increment id.
     *
     * A core with one delete path (fogproject#3158) deletes the group by
     * id through Route::deletemass(), and LDAPDeleteMassItems removes the
     * associations inside that delete, so Recently Deleted keeps a copy of
     * them. An older core deletes the row directly, so this method keeps
     * doing the cleanup there.
     *
     * @param string $key the key to destroy on
     *
     * @return bool
     */
    public function destroy($key = 'id')
    {
        // key() maps a column name, such as lgID, to 'id', as core does.
        $deferKey = $key ?: 'id';
        if ('id' === $this->key($deferKey)
            && method_exists(\FOG\Base\FOGController::class, 'destroysThroughDeleteMass')
            && \FOG\Base\FOGController::destroysThroughDeleteMass('ldapgroup')
        ) {
            return parent::destroy($key);
        }
        $id = (int)$this->get('id');
        if ($id > 0) {
            \FOG\Router\Route::deletemass(
                'ldapgrouproleassociation',
                ['ldapgroupID' => $id]
            );
            \FOG\Router\Route::deletemass(
                'ldapgroupusergroupassociation',
                ['ldapgroupID' => $id]
            );
        }
        return parent::destroy($key);
    }
}
