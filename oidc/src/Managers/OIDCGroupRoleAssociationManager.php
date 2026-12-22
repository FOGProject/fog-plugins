<?php
/**
 * Provider group to role associations (collection manager + schema).
 *
 * PHP version 7.4+
 *
 * @category OIDCGroupRoleAssociationManager
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\OIDC\Managers;

/**
 * Provider group to role associations (collection manager + schema).
 *
 * @category OIDCGroupRoleAssociationManager
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class OIDCGroupRoleAssociationManager extends \FOG\Base\FOGManagerController
{
    /**
     * The table name.
     *
     * @var string
     */
    public $tablename = 'oidcGroupRoleAssoc';
    /**
     * The CREATE TABLE (IF NOT EXISTS) statement for this table.
     *
     * The composite unique index is wanted here, and this is the case where
     * it is right: an association is idempotent by nature, so ticking an
     * already-ticked box must not create a second row. That is the opposite
     * of the provider and identity tables, where a second row for the same
     * key would be a NEW fact and INSERT ... ON DUPLICATE KEY UPDATE would
     * silently overwrite the first.
     *
     * @return string
     */
    public function createSql()
    {
        return $this->createTableSql(
            $this->tablename,
            true,
            [
                'ograID',
                'ograName',
                'ograGroupID',
                'ograRoleID'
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
                    'ograGroupID',
                    'ograRoleID'
                ]
            ],
            'InnoDB',
            'utf8',
            'ograID',
            'ograID'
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
     * Stores mappings in bulk, with the check OIDCGroupRoleAssociation::save() makes.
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
        \FOG\Plugins\OIDC\Items\OIDCGroup::assertMayGrant(
            false === $col ? [] : array_column((array)$values, $col)
        );
        return parent::insertBatch($fields, $values, $table);
    }
}
