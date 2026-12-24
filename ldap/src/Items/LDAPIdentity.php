<?php
/**
 * Links a FOG account to an entry of a directory.
 *
 * PHP version 7.4+
 *
 * @category LDAPIdentity
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\LDAP\Items;

use FOG\Plugins\LDAP\Hooks\LDAPPluginHook;
use FOG\Plugins\LDAP\Util\LDAPDatabase;

/**
 * Links a FOG account to an entry of a directory.
 *
 * A directory can give a username to another person later. The external ID
 * of an entry stays with the entry, so it says who the account belongs to.
 * LDAPPluginHook::provisionFromDirectory() holds the rules, and is the only
 * place that writes a link.
 *
 * @category LDAPIdentity
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class LDAPIdentity extends \FOG\Base\FOGController
{
    /**
     * The link table.
     *
     * @var string
     */
    protected $databaseTable = 'ldapIdentity';
    /**
     * The link table fields and common names.
     *
     * @var array
     */
    protected $databaseFields = [
        'id' => 'liID',
        // The username seen when the link was made. Route::ids() orders by
        // name, so the table needs the column.
        'name' => 'liName',
        'serverID' => 'liServerID',
        'externalID' => 'liExternalID',
        'userID' => 'liUserID',
        'createdTime' => 'liCreatedTime'
    ];
    /**
     * The required fields.
     *
     * @var array
     */
    protected $databaseFieldsRequired = [
        'serverID',
        'externalID',
        'userID'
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
     * The links that go with a server or an account that can be deleted.
     *
     * @var array
     */
    private static $_judged = [];
    /**
     * Whether the table exists.
     *
     * The files of a new release arrive before an administrator runs the
     * update of the plugin on the plugin page. Until then nobody has a link,
     * and that administrator must be able to sign in.
     *
     * @throws \Exception when the database cannot answer
     * @return bool
     */
    public static function isInstalled()
    {
        if (null === self::$_installed) {
            self::$_installed = LDAPDatabase::hasTable('ldapidentity');
        }
        return self::$_installed;
    }
    /**
     * The links of one account, and every link of the given external IDs.
     *
     * @param int   $userId      the FOG account, or 0
     * @param array $externalIds the external IDs
     * @param int   $serverId    with a domain: an ID counts at this server
     *                           only, because another directory can give the
     *                           same one to another person. 0 for each server
     *
     * @throws \Exception when the database cannot answer
     * @return array rows of id, server, external and user. user is 0 when the
     *               account no longer exists
     */
    public static function related($userId, array $externalIds, $serverId = 0)
    {
        if (!self::isInstalled()) {
            return [];
        }
        $binds = ['user' => (int)$userId];
        $in = '';
        foreach (array_values(array_unique($externalIds)) as $i => $id) {
            $binds['e' . $i] = $id;
            $in .= ',:e' . $i;
        }
        $rows = LDAPDatabase::readRows(
            'SELECT `liID` AS `id`, `liServerID` AS `server`, '
            . '`liExternalID` AS `external`, `uId` AS `user` '
            . 'FROM `ldapIdentity` LEFT JOIN `users` ON `uId` = `liUserID` '
            . 'WHERE `liUserID` = :user'
            . ('' === $in ? '' : ' OR `liExternalID` IN (' . substr($in, 1) . ')'),
            $binds
        );
        $links = array_map(
            static function ($row) {
                return [
                    'id' => (int)$row['id'],
                    'server' => (int)$row['server'],
                    'external' => (string)$row['external'],
                    'user' => (int)$row['user']
                ];
            },
            $rows
        );
        return $serverId < 1 ? $links : array_values(array_filter(
            $links,
            static function ($link) use ($userId, $serverId) {
                return $link['server'] === (int)$serverId
                    || ($userId > 0 && $link['user'] === (int)$userId);
            }
        ));
    }
    /**
     * How many LDAP accounts no directory entry owns once two or more servers
     * have a domain: no link, and no past link with a domain.
     *
     * @throws \Exception when the database cannot answer
     * @return int
     */
    public static function withoutLink()
    {
        $rows = !self::isInstalled() ? [] : LDAPDatabase::readRows(
            'SELECT COUNT(*) AS `n` FROM `users` LEFT JOIN `ldapIdentity` ON `liUserID` = `uId` '
            . 'WHERE `uAuthSource` = :source AND `liID` IS NULL'
            . (LDAPPastLink::isInstalled()
                ? ' AND `uId` NOT IN (SELECT `plUserID` FROM `ldapPastLink` WHERE `plDomain` IS NOT NULL)'
                : ''),
            ['source' => LDAPPluginHook::AUTH_SOURCE]
        );
        return (int)($rows[0]['n'] ?? 0);
    }
    /**
     * What two or more domains mean for the accounts of withoutLink().
     *
     * @throws \Exception when the database cannot answer
     * @return string '' when there is none
     */
    public static function withoutLinkText()
    {
        $count = self::withoutLink();
        return $count > 0 ? sprintf(
            /* translators: %d is a number of accounts */
            _('LDAP accounts that are not linked to a directory entry yet: %d. With two or more domains these people must sign in with the domain. FOG refuses them if another LDAP server has, or may have, a person with the same username.'),
            $count
        ) : '';
    }
    /**
     * Whether an LDAP account is linked to no server, or to more than one.
     * With two or more domains its name alone does not say the server.
     *
     * @throws \Exception when the database cannot answer
     * @return bool
     */
    public static function needsDomain()
    {
        if (!self::isInstalled()) {
            return false;
        }
        $links = LDAPDatabase::readRows(
            'SELECT `liServerID` AS `server`, `liUserID` AS `user` FROM `ldapIdentity`',
            []
        );
        $servers = array_count_values(array_column($links, 'user'));
        foreach (self::_ldapAccounts() as $userId) {
            // An account has one link at most for a server.
            if (1 !== ($servers[$userId] ?? 0)) {
                return true;
            }
        }
        return false;
    }
    /**
     * The kind of an external ID: a key of LDAP::ID_ATTRIBUTES.
     *
     * @param string $externalId the external ID
     *
     * @return string '' for no ID
     */
    public static function kindOf($externalId)
    {
        return (string)strstr($externalId, ':', true);
    }
    /**
     * The kinds of the stored external IDs, by server.
     *
     * @throws \Exception when the database cannot answer
     * @return array lists of kinds
     */
    public static function kinds()
    {
        $kinds = [];
        $rows = !self::isInstalled() ? [] : LDAPDatabase::readRows(
            'SELECT DISTINCT `liServerID` AS `server`, '
            . "SUBSTRING_INDEX(`liExternalID`, ':', 1) AS `kind` FROM `ldapIdentity`",
            []
        );
        foreach ($rows as $row) {
            $kinds[(int)$row['server']][] = (string)$row['kind'];
        }
        return $kinds;
    }
    /**
     * Whether two servers gave the same external ID for one account.
     *
     * @param int $one one LDAP server
     * @param int $two the other LDAP server
     *
     * @throws \Exception when the database cannot answer
     * @return bool
     */
    public static function shareEntry($one, $two)
    {
        return (bool)LDAPDatabase::readRows(
            'SELECT `a`.`liID` FROM `ldapIdentity` `a` '
            . 'INNER JOIN `ldapIdentity` `b` ON `b`.`liExternalID` = `a`.`liExternalID` '
            . 'AND `b`.`liUserID` = `a`.`liUserID` '
            . 'WHERE `a`.`liServerID` = :one AND `b`.`liServerID` = :two LIMIT 1',
            ['one' => (int)$one, 'two' => (int)$two]
        );
    }
    /**
     * Stores a link. Call it in a transaction, where a failed query throws.
     *
     * A plain insert: save() would update the row that has the same key.
     *
     * @param int    $serverId   the LDAP server
     * @param string $externalId the external ID
     * @param string $name       the username, for the list
     * @param int    $userId     the FOG account
     *
     * @return void
     */
    public static function link($serverId, $externalId, $name, $userId)
    {
        self::$DB->query(
            'INSERT INTO `ldapIdentity` '
            . '(`liName`, `liServerID`, `liExternalID`, `liUserID`) '
            . 'VALUES (:name, :server, :external, :user)',
            [],
            [
                'name' => $name,
                'server' => (int)$serverId,
                'external' => $externalId,
                'user' => (int)$userId
            ]
        );
        LDAPPastLink::forget($userId);
    }
    /**
     * Refuses a write on FOG 1.6, which has no policy for REST classes.
     *
     * A newer FOG refuses the REST write itself (AddLDAPAPI). A sign-in
     * writes with link().
     *
     * @throws \Exception code 403 on FOG 1.6
     *
     * @return bool|object
     */
    public function save()
    {
        if (!method_exists(\FOG\Auth\Authorization::class, 'assertPermission')) {
            throw new \Exception(_('Only a sign-in links an account to a directory.'), 403);
        }
        return parent::save();
    }
    /**
     * The links of one FOG account, for its page.
     *
     * @param int $userId the FOG account
     *
     * @return array rows of id, serverID, server, address, name, external and
     *               createdTime
     */
    public static function forUser($userId)
    {
        if (!self::isInstalled()) {
            return [];
        }
        return LDAPDatabase::readRows(
            'SELECT `liID` AS `id`, `lsID` AS `serverID`, `lsName` AS `server`, '
            . '`lsAddress` AS `address`, `liName` AS `name`, '
            . '`liExternalID` AS `external`, `liCreatedTime` AS `createdTime` '
            . 'FROM `ldapIdentity` '
            . 'INNER JOIN `LDAPServers` ON `lsID` = `liServerID` '
            . 'WHERE `liUserID` = :user ORDER BY `liID`',
            ['user' => (int)$userId]
        );
    }
    /**
     * The links of one account or one server, locked. Call it in a
     * transaction.
     *
     * @param string $column liUserID or liServerID
     * @param int    $id     the account or the server
     *
     * @throws \Exception when the database cannot answer
     * @return array rows of id, server, user, name and external
     */
    public static function locked($column, $id)
    {
        return LDAPDatabase::readRows(
            'SELECT `liID` AS `id`, `liServerID` AS `server`, `liUserID` AS `user`, `liName` AS `name`, '
            . '`liExternalID` AS `external` FROM `ldapIdentity` WHERE `' . $column . '` = :id FOR UPDATE',
            ['id' => (int)$id]
        );
    }
    /**
     * Deletes links and keeps no past links. Call it in a transaction, where
     * a failed query throws.
     *
     * @param array $ids the links
     *
     * @return void
     */
    public static function drop(array $ids)
    {
        if ($ids) {
            self::$DB->query('DELETE FROM `ldapIdentity` WHERE `liID` IN (' . implode(',', array_map('intval', $ids)) . ')');
        }
    }
    /**
     * Deletes the link, on the word of an administrator.
     *
     * With no link left, the next sign-in with the FOG name makes a new one.
     * That can be nobody: the person can have another username by now. When
     * the server has a domain, only the same entry can, see LDAPPastLink.
     *
     * @throws \Exception with the reason when it is refused
     * @return void
     */
    public function removeLink()
    {
        self::assertFullAccess();
        self::assertAdminRemains('liID', [$this->get('id')]);
        try {
            LDAPDatabase::inTransaction(function () {
                LDAPPastLink::keep([$this->get('id')]);
                self::$DB->query(
                    'DELETE FROM `ldapIdentity` WHERE `liID` = :id',
                    [],
                    ['id' => (int)$this->get('id')]
                );
            });
        } catch (\PDOException $e) {
            throw new \Exception(_('The link could not be removed. Load the page again.'));
        }
        self::audit(
            'ldap.link.removed',
            new \FOG\Items\User((int)$this->get('userID')),
            [
                'server' => (string)(new LDAP((int)$this->get('serverID')))->get('name'),
                'name' => (string)$this->get('name'),
                'id' => (string)$this->get('externalID')
            ]
        );
    }
    /**
     * Refuses to take away what the last administrator needs to sign in.
     *
     * An account without a link can be signed in to by its name only, and the
     * person can have another username by now. When one link of two goes, FOG
     * cannot know that the server of the other one still works. So that
     * account does not count, except when its server is deleted: then the
     * other link is enough, or no server could be deleted.
     *
     * An account that never had a link counts while no server goes. When one
     * goes, FOG cannot know that another server has the person. Without any
     * server no account of LDAP counts.
     *
     * While two or more servers have a domain, a link to a server without one
     * is no way in. So it does not count, before the delete or after it.
     *
     * Call it before the delete. The administrator lock stays until the
     * request ends, so the delete is under it too. An install that has no
     * administrator who can sign in has nothing left to protect. A run with
     * no signed-in user, such as a service, is not judged.
     *
     * @param string $column what the ids are: liID, liServerID or liUserID.
     *                       With liUserID the accounts go too
     * @param array  $ids    the ids
     *
     * @throws \Exception code 409 when no administrator could sign in afterward
     * @return void
     */
    public static function assertAdminRemains($column, array $ids)
    {
        $ids = array_filter(array_map('intval', $ids));
        if (!$ids || !self::$FOGUser || !self::$FOGUser->isValid()) {
            return;
        }
        LDAPDatabase::holdAdminLock();
        $in = '`' . $column . '` IN (' . implode(',', $ids) . ')';
        $rows = LDAPDatabase::readRows(
            'SELECT `liID` AS `id`, `liUserID` AS `user`, `liServerID` AS `server`, '
            . $in . ' AS `goes` FROM `ldapIdentity`',
            []
        );
        $servers = array_column(LDAPDatabase::readRows('SELECT `lsID` AS `id` FROM `LDAPServers`', []), 'id');
        $domains = LDAP::domains();
        $lose = $keep = [];
        foreach ($rows as $row) {
            if (!$row['goes']) {
                $keep[] = $row;
            } elseif (!isset(self::$_judged[$row['id']])) {
                $lose[$row['id']] = $row['user'];
            }
        }
        $ldap = self::_ldapAccounts();
        // The accounts whose links are no way in already. A past link that
        // counts is none either, because the name does not let the person in.
        $out = array_diff(
            array_merge(array_column($rows, 'user'), LDAPPastLink::users(count($domains) < 2)),
            self::_usersLetIn($rows, $domains)
        );
        if ('liServerID' === $column) {
            $left = array_diff_key($domains, array_flip($ids));
            $users = array_diff($ldap, self::_usersLetIn($keep, $left));
        } else {
            $users = $servers ? array_intersect($ldap, array_merge($lose, $out)) : $ldap;
        }
        if ('liUserID' === $column && $users) {
            $users = array_merge($users, $ids);
        }
        if ($users && self::_adminRemains($servers ? $out : $ldap) && !self::_adminRemains($users)) {
            throw new \Exception(
                _('This would leave no administrator who can sign in to FOG. Make sure that another administrator can sign in first.'),
                409
            );
        }
        if ('liID' !== $column) {
            // Core deletes these links next, and asks about each of them.
            self::$_judged += $lose;
        }
    }
    /**
     * Refuses domains that would lock out every administrator, or the person
     * who stores them. Call it under the administrator lock.
     *
     * With two or more domains only a local account, or a link to a server
     * that has one, lets a person sign in for sure.
     *
     * @param array $domains the domains after the save, by server id
     *
     * @throws \Exception code 409
     * @return void
     */
    public static function assertDomainsLetIn(array $domains)
    {
        if (count($domains) < 2) {
            return;
        }
        $rows = LDAPDatabase::readRows(
            'SELECT `liServerID` AS `server`, `liUserID` AS `user` FROM `ldapIdentity`',
            []
        );
        $out = array_values(array_diff(self::_ldapAccounts(), self::_usersLetIn($rows, $domains)));
        if (self::$FOGUser && in_array((int)self::$FOGUser->get('id'), array_map('intval', $out), true)) {
            throw new \Exception(
                _('With this change you could not sign in to FOG any more, because two or more LDAP servers would have a domain. Sign out and in again, so that FOG links your account to your LDAP server. Then use "Set the domains" on the list of LDAP servers. If FOG still refuses, use a local administrator account.'),
                409
            );
        }
        if (!self::_adminRemains($out)) {
            throw new \Exception(
                _('With this change no administrator could sign in to FOG any more, because two or more LDAP servers would have a domain. First create a local administrator, or let an administrator of LDAP sign in once, so that FOG links that account to its LDAP server.'),
                409
            );
        }
    }
    /**
     * The accounts that a link lets in.
     *
     * @param array $links   rows of server and user
     * @param array $domains the domains, by server
     *
     * @return array ids
     */
    private static function _usersLetIn(array $links, array $domains)
    {
        return array_column(count($domains) < 2 ? $links : array_filter(
            $links,
            static function ($link) use ($domains) {
                return isset($domains[$link['server']]);
            }
        ), 'user');
    }
    /**
     * The accounts that LDAP owns.
     *
     * @throws \Exception when the database cannot answer
     * @return array ids
     */
    private static function _ldapAccounts()
    {
        return array_column(
            LDAPDatabase::readRows(
                'SELECT `uId` AS `id` FROM `users` WHERE `uAuthSource` = :source',
                ['source' => LDAPPluginHook::AUTH_SOURCE]
            ),
            'id'
        );
    }
    /**
     * Whether an administrator can use the web interface without some
     * accounts.
     *
     * @param array $without the ids of the accounts
     *
     * @return bool
     */
    private static function _adminRemains(array $without)
    {
        return \FOG\Auth\Authorization::adminExistsGiven(
            ['interactiveOnly' => true, 'excludeUsers' => $without]
        );
    }
    /**
     * Refuses a caller who does not hold full access.
     *
     * @throws \Exception code 403
     * @return void
     */
    public static function assertFullAccess()
    {
        $refusal = _('Only a user with full access can change how an account is linked to a directory.');
        if (method_exists(\FOG\Auth\Authorization::class, 'assertPermission')) {
            // Also writes the refusal to the audit log.
            \FOG\Auth\Authorization::assertPermission('*', $refusal);
        } elseif (!\FOG\Auth\Authorization::can('*')) {
            // FOG 1.6 has can() only.
            throw new \Exception($refusal, 403);
        }
    }
    /**
     * Writes one audit row about an account and its directory entry.
     *
     * @param string $type    the audit type
     * @param User   $user    the FOG account, which can be a new object
     * @param array  $details what the row says, in order
     * @param string $refused the username of a refused sign-in, or ''
     *
     * @return void
     */
    public static function audit($type, $user, array $details, $refused = '')
    {
        $row = [
            'type' => $type,
            'subjectType' => 'user',
            'subjectID' => (int)$user->get('id'),
            'subjectLabel' => (string)$user->get('name'),
            'renderable' => 1,
            // JSON quotes the values, because the directory chooses some.
            'text' => json_encode($details, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE)
        ];
        if ('' !== $refused) {
            // The actor is the attempted name, as in core's failed sign-in.
            $row += [
                'outcome' => \FOG\Audit\Audit::DENIED,
                'createdBy' => $refused,
                'authSource' => LDAPPluginHook::AUTH_SOURCE
            ];
        }
        \FOG\Audit\Audit::record($row);
    }
}
