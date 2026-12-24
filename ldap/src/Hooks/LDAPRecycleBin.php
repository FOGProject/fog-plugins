<?php
/**
 * Keeps an account for its person through Recently Deleted.
 *
 * PHP version 7.4+
 *
 * @category LDAPRecycleBin
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\LDAP\Hooks;

use FOG\Plugins\LDAP\Items\LDAP;
use FOG\Plugins\LDAP\Items\LDAPIdentity;
use FOG\Plugins\LDAP\Items\LDAPPastLink;
use FOG\Plugins\LDAP\Util\LDAPDatabase;

/**
 * Keeps an account for its person through Recently Deleted.
 *
 * Core copies the links of a user and of a server, and puts them back. It
 * does not know the past links, or that an account can have another owner
 * since the delete.
 *
 * Both events run in the transaction of core, where a failed query throws.
 * FOG 1.8 has no such events.
 *
 * @category LDAPRecycleBin
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class LDAPRecycleBin extends \FOG\Base\Hook
{
    /**
     * The name of this hook.
     *
     * @var string
     */
    public $name = 'LDAPRecycleBin';
    /**
     * The description of this hook.
     *
     * @var string
     */
    public $description = 'Keeps LDAP past links through Recently Deleted';
    /**
     * The active flag.
     *
     * @var bool
     */
    public $active = true;
    /**
     * The node this hook enacts with.
     *
     * @var string
     */
    public $node = 'ldap';
    /**
     * Initialize object.
     *
     * @return void
     */
    public function __construct()
    {
        parent::__construct();
        $this->registerInstalled([
            ['RECYCLEBIN_CAPTURE', 'capture'],
            ['RECYCLEBIN_RESTORE', 'restore'],
        ]);
    }
    /**
     * Saves what a restore needs, before the delete.
     *
     * @param mixed $arguments type, id and extra, which is a reference
     *
     * @throws \Exception when the database cannot answer. Then nothing goes
     * @return void
     */
    public function capture($arguments)
    {
        if (!LDAPIdentity::isInstalled()) {
            return;
        }
        if ('ldap' === $arguments['type']) {
            // Core calls restore() only for an entry that has data, and it
            // can add the link of a deleted user to this entry later.
            $arguments['extra']['ldap'] = ['domain' => LDAP::domains()[(int)$arguments['id']] ?? null];
            return;
        }
        if ('user' !== $arguments['type']) {
            return;
        }
        $links = LDAPIdentity::locked('liUserID', $arguments['id']);
        $domains = $links ? LDAP::domains() : [];
        $saved = array_filter([
            'pasts' => LDAPPastLink::locked([$arguments['id']]),
            'links' => array_map(static function ($link) use ($domains) {
                return $link + ['domain' => $domains[(int)$link['server']] ?? null];
            }, $links)
        ]);
        if (!$saved && self::_isOurs((int)$arguments['id'])) {
            // An administrator can have released the account. Without data,
            // core does not call restore(), and an old link could stay.
            $saved = ['links' => []];
        }
        if ($saved) {
            // Core refuses to restore a user with data of a missing plugin.
            $arguments['extra']['ldap'] = $saved;
        }
    }
    /**
     * Whether this plugin made the account.
     *
     * @param int $userId the FOG account
     *
     * @throws \Exception when the database cannot answer
     * @return bool
     */
    private static function _isOurs($userId)
    {
        return (bool)LDAPDatabase::readRows(
            'SELECT `uId` FROM `users` WHERE `uId` = :id AND `uAuthSource` = :source FOR UPDATE',
            ['id' => $userId, 'source' => LDAPPluginHook::AUTH_SOURCE]
        );
    }
    /**
     * Corrects what core put back.
     *
     * @param mixed $arguments type, id, extra and handled, which is a
     *                         reference
     *
     * @throws \Exception when the restore is refused. Then nothing is written
     * @return void
     */
    public function restore($arguments)
    {
        if (!isset($arguments['extra']['ldap'])) {
            return;
        }
        if ('user' === $arguments['type']) {
            self::_restoreUser((int)$arguments['id'], $arguments['extra']['ldap']);
        } elseif ('ldap' === $arguments['type']) {
            self::_restoreServer((int)$arguments['id']);
        } else {
            return;
        }
        $arguments['handled'][] = 'ldap';
    }
    /**
     * Keeps a restored account for the person who had it.
     *
     * A saved link that core did not put back becomes a past link. A link
     * that the account did not have, and that no past link names, is from
     * before an administrator released the account. It goes again.
     *
     * @param int   $userId the FOG account
     * @param array $saved  what capture() saved
     *
     * @return void
     */
    private static function _restoreUser($userId, array $saved)
    {
        $domains = LDAP::domains(true);
        $owned = array_merge($saved['pasts'] ?? [], $saved['links'] ?? []);
        $go = [];
        $live = [];
        foreach (LDAPIdentity::locked('liUserID', $userId) as $link) {
            $link['domain'] = $domains[(int)$link['server']] ?? null;
            if (self::_find($link, $owned) || !self::_counts($link['domain'], $domains)) {
                $live[] = $link;
            } else {
                $go[] = $link['id'];
            }
        }
        LDAPIdentity::drop($go);
        // Core can have put the past links back too.
        $live = array_merge($live, LDAPPastLink::locked([$userId]));
        foreach ($owned as $row) {
            if (!self::_find($row, $live)) {
                LDAPPastLink::putBack($userId, $row);
            }
        }
    }
    /**
     * Keeps a link of a restored server only for the person who still has
     * the account.
     *
     * The past link of the account says it. Without one an administrator
     * released the account, or somebody else has it now.
     *
     * @param int $serverId the LDAP server
     *
     * @return void
     */
    private static function _restoreServer($serverId)
    {
        // Before the domains are read, so that no other save changes them.
        LDAPDatabase::holdAdminLock();
        $domains = LDAP::domains(true);
        $domain = $domains[$serverId] ?? null;
        $links = LDAPIdentity::locked('liServerID', $serverId);
        $pasts = [];
        foreach (LDAPPastLink::locked(array_column($links, 'user')) as $row) {
            $pasts[(int)$row['user']][] = $row;
        }
        $go = $done = [];
        foreach ($links as $link) {
            $past = self::_find(['server' => null, 'domain' => $domain] + $link, $pasts[(int)$link['user']] ?? []);
            if ($past) {
                $done = array_merge($done, array_column($past, 'id'));
            } elseif (self::_counts($domain, $domains)) {
                $go[] = $link['id'];
            }
        }
        LDAPIdentity::drop($go);
        LDAPPastLink::drop($done);
        LDAPIdentity::assertDomainsLetIn($domains);
    }
    /**
     * Whether a past link of this domain decides who gets an account.
     *
     * @param string|null $domain  the domain, or null for none
     * @param array       $domains the domains, by server
     *
     * @return bool
     */
    private static function _counts($domain, array $domains)
    {
        return null !== $domain || count($domains) > 1;
    }
    /**
     * The rows for the same entry: the same ID, at the same server or in the
     * same domain.
     *
     * @param array $row  a link or a past link
     * @param array $rows the rows to look in
     *
     * @return array
     */
    private static function _find(array $row, array $rows)
    {
        return array_values(array_filter($rows, static function ($each) use ($row) {
            return (string)$each['external'] === (string)$row['external']
                && ($each['domain'] === $row['domain']
                || (isset($each['server'], $row['server']) && (int)$each['server'] === (int)$row['server']));
        }));
    }
}
