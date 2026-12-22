<?php
/**
 * Which roles an identity provider group grants.
 *
 * PHP version 7.4+
 *
 * @category OIDCGroupRoleAssociation
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\OIDC\Items;

/**
 * Which roles an identity provider group grants.
 *
 * @category OIDCGroupRoleAssociation
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class OIDCGroupRoleAssociation extends \FOG\Base\FOGController
{
    /**
     * The table name.
     *
     * @var string
     */
    protected $databaseTable = 'oidcGroupRoleAssoc';
    /**
     * The table fields.
     *
     * @var array
     */
    protected $databaseFields = [
        'id' => 'ograID',
        // Route::ids() orders by name, so an association table without one
        // has every lookup against it fail. The LDAP plugin needed two
        // repair migrations to learn that.
        'name' => 'ograName',
        'oidcgroupID' => 'ograGroupID',
        'roleID' => 'ograRoleID'
    ];
    /**
     * The required fields.
     *
     * @var array
     */
    protected $databaseFieldsRequired = [
        'oidcgroupID',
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
            || (int)$stored->get('oidcgroupID') !== (int)$this->get('oidcgroupID')
        ) {
            OIDCGroup::assertMayGrant([$this->get('roleID')]);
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
