<?php
/**
 * Manager for the ldapIdentity table.
 *
 * PHP version 7.4+
 *
 * @category LDAPIdentityManager
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\LDAP\Managers;

/**
 * Manager for the ldapIdentity table.
 *
 * @category LDAPIdentityManager
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class LDAPIdentityManager extends \FOG\Base\FOGManagerController
{
    /**
     * The base table name.
     *
     * @var string
     */
    public $tablename = 'ldapIdentity';
    /**
     * Returns the CREATE TABLE (IF NOT EXISTS) statement for this table.
     *
     * One ID of a server is one account, and one account has one ID per
     * server. The ID is compared byte for byte.
     *
     * @return string
     */
    public function createSql()
    {
        return $this->createTableSql(
            $this->tablename,
            true,
            [
                'liID',
                'liName',
                'liServerID',
                'liExternalID',
                'liUserID',
                'liCreatedTime'
            ],
            [
                'INTEGER',
                'VARCHAR(255)',
                'INTEGER',
                'VARCHAR(64) CHARACTER SET utf8 COLLATE utf8_bin',
                'INTEGER',
                'TIMESTAMP'
            ],
            [
                false,
                false,
                false,
                false,
                false,
                false
            ],
            [
                false,
                "''",
                false,
                false,
                false,
                'CURRENT_TIMESTAMP'
            ],
            [
                ['liServerID', 'liExternalID'],
                ['liServerID', 'liUserID']
            ],
            'InnoDB',
            'utf8',
            'liID',
            'liID'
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
}
