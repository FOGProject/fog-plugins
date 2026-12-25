<?php
/**
 * Database helpers of the LDAP sign-in.
 *
 * PHP version 7.4+
 *
 * @category LDAPDatabase
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\LDAP\Util;

/**
 * Database helpers of the LDAP sign-in.
 *
 * @category LDAPDatabase
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class LDAPDatabase extends \FOG\Base\FOGBase
{
    /**
     * Whether holdAdminLock() has the lock.
     *
     * @var bool
     */
    private static $_held = false;
    /**
     * Keeps the administrator lock until the request ends.
     *
     * For a check that comes before a write of core: the write runs after
     * the check returned, so there is no place to unlock. FOG 1.6 has no
     * such lock.
     *
     * @throws \Exception code 409 when another request keeps the lock
     * @return void
     */
    public static function holdAdminLock()
    {
        if (self::$_held
            || !method_exists(\FOG\Auth\Authorization::class, 'lockAdminGuard')
        ) {
            return;
        }
        \FOG\Auth\Authorization::lockAdminGuard();
        self::$_held = true;
        register_shutdown_function([\FOG\Auth\Authorization::class, 'unlockAdminGuard']);
    }
    /**
     * Runs the writes in one transaction, under the administrator lock.
     *
     * Core counts the calls, so a lock that the request already has stays.
     * FOG 1.6 has no such lock.
     *
     * @param callable $work the writes
     *
     * @throws \Throwable what the work threw, or code 409 when another request
     *                    keeps the lock
     * @return void
     */
    public static function underAdminLock(callable $work)
    {
        if (!method_exists(\FOG\Auth\Authorization::class, 'lockAdminGuard')) {
            self::inTransaction($work);
            return;
        }
        \FOG\Auth\Authorization::lockAdminGuard();
        try {
            self::inTransaction($work);
        } finally {
            \FOG\Auth\Authorization::unlockAdminGuard();
        }
    }
    /**
     * Runs the work under the administrator lock, or not at all.
     *
     * For a page that anybody can open: it does not wait for the lock, and
     * a busy lock writes no audit row.
     *
     * @param callable $work the work
     *
     * @throws \Exception when another request has the lock
     * @return void
     */
    public static function underFreeAdminLock(callable $work)
    {
        $lock = '(' . \FOG\Auth\Authorization::ADMIN_GUARD_LOCK;
        $rows = self::readRows('SELECT GET_LOCK' . $lock . ', 0) AS `got`', []);
        if ('1' !== (string)($rows[0]['got'] ?? '')) {
            throw new \Exception('another request has the administrator lock');
        }
        try {
            $work();
        } finally {
            self::$DB->query('SELECT RELEASE_LOCK' . $lock . ')');
        }
    }
    /**
     * Runs a read and returns its rows.
     *
     * @param string $sql   the query
     * @param array  $binds the bound values
     *
     * @throws \Exception when the database cannot answer
     * @return array
     */
    public static function readRows($sql, array $binds)
    {
        $rows = self::$DB->query($sql, [], $binds)->fetch('', 'fetch_all')->get();
        // PDODB reports a failed query as false, or as no rows and an error.
        // Each query resets the error.
        if (!is_array($rows) || self::$DB->error) {
            throw new \Exception('database error');
        }
        return $rows;
    }
    /**
     * Whether a table of the plugin exists.
     *
     * @param string $table the name in lower case, from the code
     *
     * @throws \Exception when the database cannot answer
     * @return bool
     */
    public static function hasTable($table)
    {
        $rows = self::readRows(
            'SELECT COUNT(*) AS `n` FROM `information_schema`.`TABLES` '
            . 'WHERE `TABLE_SCHEMA` = DATABASE() '
            . "AND LOWER(`TABLE_NAME`) = '" . $table . "'",
            []
        );
        return (int)($rows[0]['n'] ?? 0) > 0;
    }
    /**
     * Runs the writes in one transaction.
     *
     * @param callable $work the writes
     *
     * @throws \Throwable what the work threw
     * @return void
     */
    public static function inTransaction(callable $work)
    {
        if (method_exists(self::$DB, 'transaction')) {
            self::$DB->transaction($work);
            return;
        }
        // FOG 1.6 has no transaction(). A failed query must throw here, or
        // the COMMIT would keep half of the work.
        $throwing = \FOG\Db\PDODB::$throwOnQueryError;
        \FOG\Db\PDODB::$throwOnQueryError = true;
        try {
            self::$DB->query('START TRANSACTION');
            try {
                $work();
                self::$DB->query('COMMIT');
            } catch (\Throwable $e) {
                self::$DB->query('ROLLBACK');
                throw $e;
            }
        } finally {
            \FOG\Db\PDODB::$throwOnQueryError = $throwing;
        }
    }
}
