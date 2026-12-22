<?php
/**
 * LDAP Authentication plugin
 *
 * PHP version 5
 *
 * @category LDAPGroupRoleAssociationManager
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\LDAP\Managers;

/**
 * Manager for the ldapGroupRoleAssoc table.
 *
 * Refs https://github.com/FOGProject/fogproject/issues/882
 *
 * @category LDAPGroupRoleAssociationManager
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class LDAPGroupRoleAssociationManager extends \FOG\Base\FOGManagerController
{
    /**
     * The base table name.
     *
     * @var string
     */
    public $tablename = 'ldapGroupRoleAssoc';
    /**
     * Returns the CREATE TABLE (IF NOT EXISTS) statement for this table.
     *
     * Non-destructive and safe to re-run; used as a step in
     * LDAPManager::schema(), which always replays its list from zero.
     *
     * The unique index makes the association idempotent -- checking an
     * already-checked role cannot create a second row.
     *
     * @return string
     */
    public function createSql()
    {
        return $this->createTableSql(
            $this->tablename,
            true,
            [
                'lgraID',
                'lgraName',
                'lgraGroupID',
                'lgraRoleID'
            ],
            [
                'INTEGER',
                'VARCHAR(60)',
                'INTEGER',
                'INTEGER'
            ],
            [
                false,
                false,
                false,
                false
            ],
            [
                false,
                "''",
                false,
                false
            ],
            [
                [
                    'lgraGroupID',
                    'lgraRoleID'
                ]
            ],
            'InnoDB',
            'utf8',
            'lgraID',
            'lgraID'
        );
    }
    /**
     * Installs the database non-destructively.
     *
     * @return bool
     */
    public function install()
    {
        return self::$DB->query($this->createSql());
    }
    /**
     * Uninstalls plugin.
     *
     * @return void
     */
    public function uninstall()
    {
        return parent::uninstall();
    }
    /**
     * Stores mappings in bulk, with the check LDAPGroupRoleAssociation::save() makes.
     *
     * @param array  $fields the fields to insert into
     * @param array  $values the values to insert
     * @param string $table  optional table override
     *
     * @throws \Exception code 403 when the caller may not assign a role
     *
     * @return array
     */
    public function insertBatch($fields, $values, $table = null)
    {
        $col = array_search('roleID', (array)$fields, true);
        \FOG\Plugins\LDAP\Items\LDAPGroup::assertMayGrant(
            false === $col ? [] : array_column((array)$values, $col)
        );
        return parent::insertBatch($fields, $values, $table);
    }
}
