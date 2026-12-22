<?php
/**
 * The locks, reads and transactions of this plugin, on every core.
 *
 * PHP version 7.4+
 *
 * @category OIDCDatabase
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\OIDC\Util;

/**
 * The locks, reads and transactions of this plugin, on every core.
 *
 * @category OIDCDatabase
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class OIDCDatabase extends \FOG\Base\FOGBase
{
    /**
     * Whether holdAdminLock() has the lock.
     *
     * @var bool
     */
    private static $_held = false;
    /**
     * Runs the work while no other request can change an administrator.
     *
     * FOG 1.6 has no such lock.
     *
     * @param callable $work the checks and the writes
     *
     * @return void
     */
    public static function underAdminLock(callable $work)
    {
        $locks = method_exists(\FOG\Auth\Authorization::class, 'lockAdminGuard');
        if ($locks) {
            \FOG\Auth\Authorization::lockAdminGuard();
        }
        try {
            $work();
        } finally {
            if ($locks) {
                \FOG\Auth\Authorization::unlockAdminGuard();
            }
        }
    }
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
        // PDODB reports a failed query as false.
        if (!is_array($rows)) {
            throw new \Exception(_('The database could not be read'));
        }
        return $rows;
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
