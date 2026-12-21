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
                // Holds a sealed (fogsec1:) value; see schema() step 1.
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
            // nothing (see schema() step 1).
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
            // 1 - core seals sToken, so the column must hold a fogsec1:
            // value, and a UNIQUE index cannot stay: a sealed value differs
            // on every save, so it would not stop a duplicate token, and an
            // index on TEXT needs a prefix length. Core's sweep after
            // installdb() seals the existing token. Idempotent.
            function () {
                return $this->_widenToText('slack', ['sToken']);
            },
        ];
    }
    /**
     * Widens each named column to TEXT when it is narrower. Keeps its
     * nullability. A column that is missing or already wide is left alone.
     * First drops every UNIQUE index (not the primary key) that covers the
     * column.
     *
     * @param string $table   The table name.
     * @param array  $columns The column names.
     *
     * @return bool|string true, or the database error
     */
    private function _widenToText($table, array $columns)
    {
        foreach ($columns as $column) {
            $indexes = self::$DB->query(
                'SELECT DISTINCT `INDEX_NAME` AS `i` '
                . 'FROM `information_schema`.`STATISTICS` '
                . 'WHERE `TABLE_SCHEMA` = DATABASE() '
                . 'AND `TABLE_NAME` = :table AND `COLUMN_NAME` = :column '
                . "AND `NON_UNIQUE` = 0 AND `INDEX_NAME` <> 'PRIMARY'",
                [],
                [':table' => $table, ':column' => $column]
            )->fetch(\PDO::FETCH_ASSOC, 'fetch_all')->get();
            if (self::$DB->error) {
                return self::$DB->error;
            }
            foreach ((array)$indexes as $index) {
                self::$DB->query(
                    sprintf(
                        'ALTER TABLE `%s` DROP INDEX `%s`',
                        $table,
                        str_replace('`', '``', (string)$index['i'])
                    )
                );
                if (self::$DB->error) {
                    return self::$DB->error;
                }
            }
            $rows = self::$DB->query(
                'SELECT `DATA_TYPE` AS `t`, `IS_NULLABLE` AS `n` '
                . 'FROM `information_schema`.`COLUMNS` '
                . 'WHERE `TABLE_SCHEMA` = DATABASE() '
                . 'AND `TABLE_NAME` = :table AND `COLUMN_NAME` = :column',
                [],
                [':table' => $table, ':column' => $column]
            )->fetch(\PDO::FETCH_ASSOC, 'fetch_all')->get();
            if (self::$DB->error) {
                return self::$DB->error;
            }
            $row = ((array)$rows)[0] ?? null;
            if (!$row
                || !in_array(strtolower((string)$row['t']), ['varchar', 'char', 'tinytext'], true)
            ) {
                continue;
            }
            $notNull = 'NO' === strtoupper((string)$row['n']);
            // The empty default core's createTableSql() gives a NOT NULL
            // TEXT column: '' on MariaDB, ('') on MySQL 8.0.13 and later,
            // none on older MySQL. An older core lacks the helper: no default.
            $default = $notNull
                && method_exists('\FOG\Items\Schema', 'emptyDefaultFor')
                ? \FOG\Items\Schema::emptyDefaultFor('TEXT')
                : null;
            self::$DB->query(
                sprintf(
                    'ALTER TABLE `%s` MODIFY `%s` TEXT %s%s',
                    $table,
                    $column,
                    $notNull ? 'NOT NULL' : 'NULL',
                    null !== $default ? ' DEFAULT ' . $default : ''
                )
            );
            if (self::$DB->error) {
                return self::$DB->error;
            }
        }
        return true;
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
