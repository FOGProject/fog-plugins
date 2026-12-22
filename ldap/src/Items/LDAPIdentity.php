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
            $rows = LDAPDatabase::readRows(
                'SELECT COUNT(*) AS `n` FROM `information_schema`.`TABLES` '
                . 'WHERE `TABLE_SCHEMA` = DATABASE() '
                . "AND LOWER(`TABLE_NAME`) = 'ldapidentity'",
                []
            );
            self::$_installed = (int)($rows[0]['n'] ?? 0) > 0;
        }
        return self::$_installed;
    }
    /**
     * The links of one account, and every link of the given external IDs.
     *
     * @param int   $userId      the FOG account, or 0
     * @param array $externalIds the external IDs
     *
     * @throws \Exception when the database cannot answer
     * @return array rows of id, server, external and user. user is 0 when the
     *               account no longer exists
     */
    public static function related($userId, array $externalIds)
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
        return array_map(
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
     * @return array rows of id, server, address, name, external, createdTime
     */
    public static function forUser($userId)
    {
        if (!self::isInstalled()) {
            return [];
        }
        return LDAPDatabase::readRows(
            'SELECT `liID` AS `id`, `lsName` AS `server`, '
            . '`lsAddress` AS `address`, `liName` AS `name`, '
            . '`liExternalID` AS `external`, `liCreatedTime` AS `createdTime` '
            . 'FROM `ldapIdentity` '
            . 'INNER JOIN `LDAPServers` ON `lsID` = `liServerID` '
            . 'WHERE `liUserID` = :user ORDER BY `liID`',
            ['user' => (int)$userId]
        );
    }
    /**
     * Deletes the link, on the word of an administrator.
     *
     * The account can still sign in: with no link left, the next sign-in
     * with its name makes a new one. So this has no check for the last
     * administrator.
     *
     * @throws \Exception with the reason when it is refused
     * @return void
     */
    public function removeLink()
    {
        self::assertFullAccess();
        self::$DB->query(
            'DELETE FROM `ldapIdentity` WHERE `liID` = :id',
            [],
            ['id' => (int)$this->get('id')]
        );
        if (self::$DB->error) {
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
