<?php
/**
 * Manager for the ldapPastLink table.
 *
 * PHP version 7.4+
 *
 * @category LDAPPastLinkManager
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\LDAP\Managers;

/**
 * Manager for the ldapPastLink table.
 *
 * @category LDAPPastLinkManager
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class LDAPPastLinkManager extends \FOG\Base\FOGManagerController
{
    /**
     * The base table name.
     *
     * @var string
     */
    public $tablename = 'ldapPastLink';
    /**
     * Returns the CREATE TABLE (IF NOT EXISTS) statement for this table.
     *
     * The types are those of ldapIdentity and of LDAPServers.lsDomain. There
     * is no unique key: an extra row changes nothing, and a refused one
     * would stop the removal of a link.
     *
     * @return string
     */
    public function createSql()
    {
        return $this->createTableSql(
            $this->tablename,
            true,
            [
                'plID',
                'plName',
                'plUserID',
                'plExternalID',
                'plDomain',
                'plCreatedTime'
            ],
            [
                'INTEGER',
                'VARCHAR(255)',
                'INTEGER',
                'VARCHAR(64) CHARACTER SET utf8 COLLATE utf8_bin',
                'VARCHAR(29)',
                'TIMESTAMP'
            ],
            [
                false,
                false,
                false,
                false,
                true,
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
            [],
            'InnoDB',
            'utf8',
            'plID',
            'plID'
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
