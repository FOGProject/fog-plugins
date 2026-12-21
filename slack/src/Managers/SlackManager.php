<?php
/**
 * Slack manager mass management class
 *
 * PHP version 5
 *
 * @category SlackManager
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\Slack\Managers;

/**
 * Slack manager mass management class
 *
 * @category SlackManager
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class SlackManager extends \FOG\Base\FOGManagerController
{
    /**
     * The base table name.
     *
     * @var string
     */
    public $tablename = 'slack';
    /**
     * Returns the CREATE TABLE (IF NOT EXISTS) statement for this table.
     *
     * Non-destructive and safe to re-run. Used as a step in schema().
     *
     * @return string
     */
    public function createSql()
    {
        return $this->createTableSql(
            $this->tablename,
            true,
            [
                'sID',
                'sToken',
                'sUsername'
            ],
            [
                'INTEGER',
                // Holds a sealed (fogsec1:) value. Core's sweep widens an
                // older install's column; this plugin has no step for it.
                'TEXT',
                'VARCHAR(255)'
            ],
            [
                false,
                false,
                false
            ],
            [
                false,
                false,
                false
            ],
            // sID only: sToken is sealed, so a UNIQUE index on it guards
            // nothing. Core's sweep drops the index of an older install.
            [
                'sID'
            ],
            'InnoDB',
            'utf8',
            'sID',
            'sID'
        );
    }
    /**
     * The plugin's ordered, append-only schema migration list. Append new
     * steps (e.g. "ALTER TABLE `slack` ADD COLUMN ...") to the END.
     *
     * @return array
     */
    public function schema()
    {
        return [
            // 0
            $this->createSql(),
        ];
    }
    /**
     * Installs the database non-destructively (create-if-absent + apply any
     * pending additive steps). Does not drop existing data.
     *
     * @return bool
     */
    public function install()
    {
        $res = \FOG\Items\Schema::applyUpdates($this->schema(), 0);
        return $res['error'] === null;
    }
}
