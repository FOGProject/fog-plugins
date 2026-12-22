<?php
/**
 * LDAP Authentication plugin
 *
 * PHP version 5
 *
 * @category LDAPGroupRoleAssociation
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\LDAP\Items;

/**
 * Association between a directory group and a FOG role.
 *
 * The friendly `ldapgroupID` key matches assocSetter's derivation from the
 * LDAPGroup class name, so LDAPGroup->save() drives this association.
 *
 * Refs https://github.com/FOGProject/fogproject/issues/882
 *
 * @category LDAPGroupRoleAssociation
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class LDAPGroupRoleAssociation extends \FOG\Base\FOGController
{
    /**
     * The table name.
     *
     * @var string
     */
    protected $databaseTable = 'ldapGroupRoleAssoc';
    /**
     * The table fields.
     *
     * @var array
     */
    protected $databaseFields = [
        'id' => 'lgraID',
        'name' => 'lgraName',
        'ldapgroupID' => 'lgraGroupID',
        'roleID' => 'lgraRoleID'
    ];
    /**
     * The required fields.
     *
     * @var array
     */
    protected $databaseFieldsRequired = [
        'ldapgroupID',
        'roleID'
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
        if ((int)$stored->get('roleID') !== (int)$this->get('roleID')
            || (int)$stored->get('ldapgroupID') !== (int)$this->get('ldapgroupID')
        ) {
            LDAPGroup::assertMayGrant([$this->get('roleID')]);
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
