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
 * row it looks like an account that never had one, and with two or more
 * domains the next person with the name would get it.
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
     * Keeps links that are about to be removed. Call it while the row of
     * their server is still there, because that has the domain.
     *
     * @param array $linkIds the links
     * @param array $leaving accounts that are being removed too
     *
     * @throws \Exception when a link cannot be kept. Then nothing may go
     * @return void
     */
    public static function keep(array $linkIds, array $leaving = [])
    {
        $linkIds = array_filter(array_map('intval', $linkIds));
        $leaving = array_filter(array_map('intval', $leaving));
        if (!$linkIds) {
            return;
        }
        if (!self::isInstalled()) {
            if ($leaving) {
                // They need no row, and all of these links are theirs.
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
            . 'WHERE `liID` IN (' . implode(',', $linkIds) . ')'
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
     * Whether an account had a link that was removed.
     *
     * @param int $userId the FOG account
     *
     * @throws \Exception when the database cannot answer
     * @return bool
     */
    public static function has($userId)
    {
        return [] !== LDAPDatabase::readRows(
            'SELECT `plID` FROM `ldapPastLink` WHERE `plUserID` = :user LIMIT 1',
            ['user' => (int)$userId]
        );
    }
    /**
     * The accounts that were linked to an entry of a server with a domain.
     *
     * A past link without a domain never counts: nothing says which directory
     * the ID came from.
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
