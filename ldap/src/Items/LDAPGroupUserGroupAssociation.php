<?php
/**
 * LDAP Authentication plugin
 *
 * PHP version 5
 *
 * @category LDAPGroupUserGroupAssociation
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\LDAP\Items;

/**
 * Association between a directory group and a FOG user group.
 *
 * Mapping to a user group is the preferred path: the user group holds the
 * roles, so policy stays in core RBAC and the directory only says who is in
 * which bucket.
 *
 * Refs https://github.com/FOGProject/fogproject/issues/882
 *
 * @category LDAPGroupUserGroupAssociation
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class LDAPGroupUserGroupAssociation extends \FOG\Base\FOGController
{
    /**
     * The table name.
     *
     * @var string
     */
    protected $databaseTable = 'ldapGroupUserGroupAssoc';
    /**
     * The table fields.
     *
     * @var array
     */
    protected $databaseFields = [
        'id' => 'lgugID',
        'name' => 'lgugName',
        'ldapgroupID' => 'lgugGroupID',
        'usergroupID' => 'lgugUserGroupID'
    ];
    /**
     * The required fields.
     *
     * @var array
     */
    protected $databaseFieldsRequired = [
        'ldapgroupID',
        'usergroupID'
    ];
    /**
     * Refuses a mapping that grants more than the caller holds.
     *
     * The core bulk edit asks this before its transaction. A mapping saved
     * again with the same two ends grants nothing new.
     *
     * @throws \Exception code 403 when the caller may not assign the role
     *
     * @return void
     */
    public function assertAssignable()
    {
        $stored = new self((int)$this->get('id'));
        if ((int)$stored->get('usergroupID') !== (int)$this->get('usergroupID')
            || (int)$stored->get('ldapgroupID') !== (int)$this->get('ldapgroupID')
        ) {
            LDAPGroup::assertMayGrant([], [$this->get('usergroupID')]);
        }
    }
    /**
     * Stores the mapping. The check is here, and in the manager's
     * insertBatch(), because every writer passes one of the two.
     *
     * @throws \Exception code 403 when the caller may not assign the role
     *
     * @return bool|object
     */
    public function save()
    {
        $this->assertAssignable();
        return parent::save();
    }
}
