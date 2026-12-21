<?php
/**
 * Manager class for pushbullet
 *
 * PHP Version 5
 *
 * @category PushbulletManager
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @author   Joe Schmitt <jbob182@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\Pushbullet\Managers;

/**
 * Manager class for pushbullet
 *
 * @category PushbulletManager
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @author   Joe Schmitt <jbob182@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class PushbulletManager extends \FOG\Base\FOGManagerController
{
    /**
     * The base table name.
     *
     * @var string
     */
    public $tablename = 'pushbullet';
    /**
     * Returns the CREATE TABLE (IF NOT EXISTS) statement for this table.
     *
     * Non-destructive and safe to re-run. Used as a step in schema().
     *
     * @return string
     */
    public function createSql()
    {
        $fields = [
            'pID',
            'pToken',
            'pName',
            'pEmail'
        ];
        $types = [
            'INTEGER',
            // Holds a sealed (fogsec1:) value; see schema() step 1.
            'TEXT',
            'VARCHAR(255)',
            'VARCHAR(255)'
        ];
        $notnulls = [
            false,
            false,
            false,
            false
        ];
        $defaults = [
            false,
            false,
            false,
            false
        ];
        // pID only: pToken is sealed, so a UNIQUE index on it guards nothing
        // (see schema() step 1).
        $keys = [
            'pID'
        ];
        return $this->createTableSql(
            $this->tablename,
            true,
            $fields,
            $types,
            $notnulls,
            $defaults,
            $keys,
            'InnoDB',
            'utf8',
            'pID',
            'pID'
        );
    }
    /**
     * The plugin's ordered, append-only schema migration list. Append new
     * steps (e.g. "ALTER TABLE `pushbullet` ADD COLUMN ...") to the END.
     *
     * @return array
     */
    public function schema()
    {
        return [
            // 0
            $this->createSql(),
            // 1 - core seals pToken, so the column must hold a fogsec1:
            // value, and a UNIQUE index cannot stay: a sealed value differs
            // on every save, so it would not stop a duplicate token, and an
            // index on TEXT needs a prefix length. Core's sweep after
            // installdb() seals the existing token. Idempotent.
            function () {
                return $this->_widenToText('pushbullet', ['pToken']);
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
