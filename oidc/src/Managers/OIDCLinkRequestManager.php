<?php
/**
 * First sign-ins that wait for proof of the FOG account (manager + schema).
 *
 * PHP version 7.4+
 *
 * @category OIDCLinkRequestManager
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\OIDC\Managers;

/**
 * First sign-ins that wait for proof of the FOG account (manager + schema).
 *
 * @category OIDCLinkRequestManager
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class OIDCLinkRequestManager extends \FOG\Base\FOGManagerController
{
    /**
     * The table name.
     *
     * @var string
     */
    public $tablename = 'oidcLinkRequest';
    /**
     * The CREATE TABLE (IF NOT EXISTS) statement for this table.
     *
     * Unique on (provider, subject): one identity asks once, and a repeat
     * updates its row. The subject compares by byte, because two subjects
     * that differ in case are two people.
     *
     * @return string
     */
    public function createSql()
    {
        return $this->createTableSql(
            $this->tablename,
            true,
            [
                'olrID',
                'olrName',
                'olrProviderID',
                'olrSubject',
                'olrUserID',
                'olrCreatedTime'
            ],
            [
                'INTEGER',
                'VARCHAR(255)',
                'INTEGER',
                'VARCHAR(255) CHARACTER SET utf8 COLLATE utf8_bin',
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
                [
                    'olrProviderID',
                    'olrSubject'
                ]
            ],
            'InnoDB',
            'utf8',
            'olrID',
            'olrID'
        );
    }
    /**
     * Installs the database non-destructively.
     *
     * @return bool|string true, or the error. A schema step that returns a
     *                     text is not marked as done, so it runs again.
     */
    public function install()
    {
        $res = \FOG\Items\Schema::applyUpdates([$this->createSql()], 0);
        return null === $res['error'] ? true : (string)$res['error'];
    }
}
