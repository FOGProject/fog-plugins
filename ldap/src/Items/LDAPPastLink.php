<?php
/**
 * A link between a FOG account and a directory entry that was removed.
 *
 * PHP version 7.4+
 *
 * @category LDAPPastLink
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\LDAP\Items;

use FOG\Plugins\LDAP\Util\LDAPDatabase;

/**
 * A link between a FOG account and a directory entry that was removed.
 *
 * An account that lost its link still belongs to one person. Without this
 * row it looks like an account that never had one, and the next person with
 * the name would get it.
 *
 * LDAPDeleteMassItems and LDAPIdentity::removeLink() keep a link here, and
 * LDAPIdentity::link() forgets the past links of an account that has a link
 * again.
 *
 * @category LDAPPastLink
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class LDAPPastLink extends \FOG\Base\FOGController
{
    /**
     * The table of the past links.
     *
     * @var string
     */
    protected $databaseTable = 'ldapPastLink';
    /**
     * The fields and common names.
     *
     * @var array
     */
    protected $databaseFields = [
        'id' => 'plID',
        // The username of the link. Route::ids() orders by name.
        'name' => 'plName',
        'userID' => 'plUserID',
        'externalID' => 'plExternalID',
        // The domain that the server had when the link was removed, or NULL.
        'domain' => 'plDomain',
        'createdTime' => 'plCreatedTime'
    ];
    /**
     * The required fields.
     *
     * @var array
     */
    protected $databaseFieldsRequired = [
        'userID',
        'externalID'
    ];
    /**
     * The name ends in ID, and the value is a text.
     *
     * @var array
     */
    protected $databaseFieldsNotInt = ['externalID'];
    /**
     * Whether the table exists, once it was asked.
     *
     * @var bool|null
     */
    private static $_installed = null;
    /**
     * Whether the table exists. It does not before the update of the plugin.
     *
     * @throws \Exception when the database cannot answer
     * @return bool
     */
    public static function isInstalled()
    {
        if (null === self::$_installed) {
            self::$_installed = LDAPDatabase::hasTable('ldappastlink');
        }
        return self::$_installed;
    }
    /**
     * The servers whose links go next, see ofServers().
     *
     * @var array
     */
    private static $_servers = [];
    /**
     * Says that the links of these servers go next.
     *
     * FOG 1.8 reads the ids of the links and deletes by the server. So the
     * next keep() also goes by the server, for a link that a sign-in makes
     * in between.
     *
     * @param array $ids the servers
     *
     * @return void
     */
    public static function ofServers(array $ids)
    {
        self::$_servers = array_filter(array_map('intval', $ids));
    }
    /**
     * Keeps links that are about to be removed. Call it while the row of
     * their server is still there, because that has the domain.
     *
     * @param array      $linkIds the links
     * @param array|null $leaving accounts that are being removed too. null
     *                            when no account is
     *
     * @throws \Exception when a link cannot be kept. Then nothing may go
     * @return void
     */
    public static function keep(array $linkIds, $leaving = null)
    {
        $linkIds = array_filter(array_map('intval', $linkIds));
        $servers = self::$_servers;
        self::$_servers = [];
        if (!$linkIds && !$servers) {
            if (null === $leaving) {
                // Core also gives no ids when it could not read them.
                throw new \Exception(_('FOG found no link to remove. Load the page again.'), 409);
            }
            return;
        }
        $leaving = array_filter(array_map('intval', (array)$leaving));
        if (!self::isInstalled()) {
            if ($leaving || !$linkIds) {
                // They need no row, and all of these links are theirs. Or
                // the server has no links.
                return;
            }
            throw new \Exception(
                _('FOG cannot remove a link to a directory yet. Update the LDAP plugin on the plugin page, and try again.'),
                409
            );
        }
        self::$DB->query(
            'INSERT INTO `ldapPastLink` (`plName`, `plUserID`, `plExternalID`, `plDomain`) '
            . "SELECT `liName`, `liUserID`, `liExternalID`, NULLIF(LOWER(TRIM(`lsDomain`)), '') "
            . 'FROM `ldapIdentity` LEFT JOIN `LDAPServers` ON `lsID` = `liServerID` '
            // No id is 0.
            . 'WHERE (`liID` IN (' . implode(',', $linkIds ?: [0]) . ')'
            . ' OR `liServerID` IN (' . implode(',', $servers ?: [0]) . '))'
            . ($leaving ? ' AND `liUserID` NOT IN (' . implode(',', $leaving) . ')' : '')
        );
        if (self::$DB->error) {
            throw new \Exception(
                _('FOG could not record who the accounts belong to, so it did not remove their links. Try again.'),
                409
            );
        }
    }
    /**
     * The past links of one account.
     *
     * Before the update of the plugin there are none, because until then no
     * link can be removed.
     *
     * @param int  $userId     the FOG account
     * @param bool $withDomain only those that have a domain. The others count
     *                         only while two or more servers have one
     *
     * @throws \Exception when the database cannot answer
     * @return array rows of id, name, external, domain and createdTime
     */
    public static function forUser($userId, $withDomain = false)
    {
        return !self::isInstalled() ? [] : LDAPDatabase::readRows(
            'SELECT `plID` AS `id`, `plName` AS `name`, `plExternalID` AS `external`, '
            . '`plDomain` AS `domain`, `plCreatedTime` AS `createdTime` '
            . 'FROM `ldapPastLink` WHERE `plUserID` = :user'
            . ($withDomain ? ' AND `plDomain` IS NOT NULL' : '') . ' ORDER BY `plID`',
            ['user' => (int)$userId]
        );
    }
    /**
     * The past links of some accounts, locked. Call it in a transaction.
     *
     * @param array $userIds the FOG accounts
     *
     * @throws \Exception when the database cannot answer
     * @return array rows of id, user, name, external, domain and createdTime
     */
    public static function locked(array $userIds)
    {
        return !$userIds || !self::isInstalled() ? [] : LDAPDatabase::readRows(
            'SELECT `plID` AS `id`, `plUserID` AS `user`, `plName` AS `name`, `plExternalID` AS `external`, '
            . '`plDomain` AS `domain`, `plCreatedTime` AS `createdTime` FROM `ldapPastLink` '
            . 'WHERE `plUserID` IN (' . implode(',', array_map('intval', $userIds)) . ') FOR UPDATE',
            []
        );
    }
    /**
     * Puts a past link back from a saved row. Call it in a transaction, where a
     * failed query throws.
     *
     * @param int   $userId the FOG account
     * @param array $row    name, external, domain, and createdTime when the
     *                      link was removed before
     *
     * @return void
     */
    public static function putBack($userId, array $row)
    {
        self::$DB->query(
            'INSERT INTO `ldapPastLink` (`plName`, `plUserID`, `plExternalID`, `plDomain`, `plCreatedTime`) '
            . 'VALUES (:name, :user, :external, :domain, IFNULL(:created, CURRENT_TIMESTAMP))',
            [],
            [
                'name' => $row['name'],
                'user' => (int)$userId,
                'external' => $row['external'],
                'domain' => $row['domain'],
                'created' => $row['createdTime'] ?? null
            ]
        );
    }
    /**
     * Deletes past links. Call it in a transaction, where a failed query
     * throws.
     *
     * @param array $ids the past links
     *
     * @return void
     */
    public static function drop(array $ids)
    {
        if ($ids) {
            self::$DB->query('DELETE FROM `ldapPastLink` WHERE `plID` IN (' . implode(',', array_map('intval', $ids)) . ')');
        }
    }
    /**
     * The accounts that have a past link.
     *
     * @param bool $withDomain as for forUser()
     *
     * @throws \Exception when the database cannot answer
     * @return array ids
     */
    public static function users($withDomain)
    {
        return array_column(!self::isInstalled() ? [] : LDAPDatabase::readRows(
            'SELECT `plUserID` AS `user` FROM `ldapPastLink`'
            . ($withDomain ? ' WHERE `plDomain` IS NOT NULL' : ''),
            []
        ), 'user');
    }
    /**
     * Removes a past link, on the word of an administrator. Without any, the
     * account is for the next person who signs in with its name.
     *
     * @param \FOG\Items\User $user the FOG account
     * @param int             $id   the past link
     *
     * @throws \Exception with the reason when it is refused
     * @return void
     */
    public static function release($user, $id)
    {
        LDAPIdentity::assertFullAccess();
        $rows = array_column(self::forUser($user->get('id')), null, 'id');
        // The page of one account must not answer for another.
        if (!isset($rows[$id])) {
            throw new \Exception(_('The link no longer exists. Load the page again.'));
        }
        self::$DB->query('DELETE FROM `ldapPastLink` WHERE `plID` = :id', [], ['id' => (int)$id]);
        if (self::$DB->error) {
            throw new \Exception(_('The link could not be removed. Load the page again.'));
        }
        LDAPIdentity::audit(
            'ldap.pastlink.removed',
            $user,
            [
                'domain' => (string)$rows[$id]['domain'],
                'name' => (string)$rows[$id]['name'],
                'id' => (string)$rows[$id]['external']
            ]
        );
    }
    /**
     * The accounts that were linked to an entry of a server with a domain.
     *
     * A past link without a domain never counts: nothing says which directory
     * the ID came from.
     *
     * It does not ask isInstalled(): with two or more domains and no table,
     * the read fails, and that refuses the sign-in.
     *
     * @param string $domain     the domain
     * @param string $externalId the external ID
     *
     * @throws \Exception when the database cannot answer
     * @return array the ids of the accounts
     */
    public static function owners($domain, $externalId)
    {
        return array_map('intval', array_column(
            LDAPDatabase::readRows(
                'SELECT DISTINCT `plUserID` AS `user` FROM `ldapPastLink` '
                . 'WHERE `plDomain` = :domain AND `plExternalID` = :external',
                ['domain' => $domain, 'external' => $externalId]
            ),
            'user'
        ));
    }
    /**
     * Forgets the past links of an account that gets a link. Call it in a
     * transaction, where a failed query throws.
     *
     * @param int $userId the FOG account
     *
     * @return void
     */
    public static function forget($userId)
    {
        if (self::isInstalled()) {
            self::$DB->query(
                'DELETE FROM `ldapPastLink` WHERE `plUserID` = :user',
                [],
                ['user' => (int)$userId]
            );
        }
    }
    /**
     * Refuses a write on FOG 1.6, as LDAPIdentity::save() does.
     *
     * @throws \Exception code 403 on FOG 1.6
     *
     * @return bool|object
     */
    public function save()
    {
        if (!method_exists(\FOG\Auth\Authorization::class, 'assertPermission')) {
            throw new \Exception(_('Only FOG itself records a link that was removed.'), 403);
        }
        return parent::save();
    }
}
