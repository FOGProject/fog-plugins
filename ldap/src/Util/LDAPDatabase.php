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
            throw new \Exception('database error');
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
