<?php
/**
 * A first sign-in that waits for proof of the FOG account.
 *
 * PHP version 7.4+
 *
 * @category OIDCLinkRequest
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\OIDC\Items;

/**
 * A first sign-in that waits for proof of the FOG account.
 *
 * A provider sent an identity whose username is the name of a FOG account
 * that the identity is not linked to. OIDCFlow asks for the FOG password of
 * the account and records the request here. A person who has no FOG password
 * needs the other proof: a user with full access approves the request on the
 * page of the account.
 *
 * @category OIDCLinkRequest
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class OIDCLinkRequest extends \FOG\Base\FOGController
{
    /**
     * The request table.
     *
     * @var string
     */
    protected $databaseTable = 'oidcLinkRequest';
    /**
     * The request table fields and common names.
     *
     * @var array
     */
    protected $databaseFields = [
        'id' => 'olrID',
        // The username claim, as the provider sent it.
        'name' => 'olrName',
        'providerId' => 'olrProviderID',
        'subject' => 'olrSubject',
        'userId' => 'olrUserID',
        'createdTime' => 'olrCreatedTime'
    ];
    /**
     * The required fields.
     *
     * @var array
     */
    protected $databaseFieldsRequired = [
        'providerId',
        'subject',
        'userId'
    ];
    /**
     * Whether the table exists.
     *
     * It does not between an update of the plugin files and the database
     * update. Until then nothing can be recorded, and everything else works.
     *
     * @return bool
     */
    public static function hasTable()
    {
        return \FOG\Db\DatabaseManager::getColumns('oidcLinkRequest', 'olrID') > 0;
    }
    /**
     * Records a request. A repeat updates the row of the identity.
     *
     * A request that is not stored does not stop the sign-in: the person can
     * still prove the account with its password.
     *
     * @param int    $providerId the provider the subject came from
     * @param string $subject    the sub claim
     * @param string $name       the username claim
     * @param int    $userId     the FOG account with that name
     *
     * @return void
     */
    public static function record($providerId, $subject, $name, $userId)
    {
        self::$DB->query(
            'INSERT INTO `oidcLinkRequest` '
            . '(`olrProviderID`, `olrSubject`, `olrName`, `olrUserID`, `olrCreatedTime`) '
            . 'VALUES (:provider, :subject, :name, :user, :created) '
            . 'ON DUPLICATE KEY UPDATE `olrName` = VALUES(`olrName`), '
            . '`olrUserID` = VALUES(`olrUserID`), '
            . '`olrCreatedTime` = VALUES(`olrCreatedTime`)',
            [],
            [
                'provider' => (int)$providerId,
                'subject' => (string)$subject,
                'name' => (string)$name,
                'user' => (int)$userId,
                'created' => self::niceDate()->format('Y-m-d H:i:s')
            ]
        );
        if (self::$DB->error) {
            error_log('FOG OIDC: could not record the link request');
        }
    }
    /**
     * Deletes the request of one identity.
     *
     * @param int    $providerId the provider the subject came from
     * @param string $subject    the sub claim
     *
     * @return void
     */
    public static function forget($providerId, $subject)
    {
        if (!self::hasTable()) {
            return;
        }
        self::$DB->query(
            'DELETE FROM `oidcLinkRequest` '
            . 'WHERE `olrProviderID` = :provider AND `olrSubject` = :subject',
            [],
            ['provider' => (int)$providerId, 'subject' => (string)$subject]
        );
    }
    /**
     * Deletes the requests of identity links that are about to be deleted.
     *
     * @param array $identityIds the oidcIdentity ids
     *
     * @return void
     */
    public static function forgetIdentities(array $identityIds)
    {
        $ids = array_filter(array_map('intval', $identityIds));
        if (count($ids) < 1 || !self::hasTable()) {
            return;
        }
        self::$DB->query(
            'DELETE `oidcLinkRequest` FROM `oidcLinkRequest` '
            . 'INNER JOIN `oidcIdentity` ON `oiProviderID` = `olrProviderID` '
            . 'AND `oiSubject` = `olrSubject` '
            . 'WHERE `oiID` IN (' . implode(',', $ids) . ')'
        );
    }
    /**
     * The open requests for one FOG account.
     *
     * The join keeps out a request whose provider is gone.
     *
     * @param int $userId the FOG account
     *
     * @return array rows of id, provider, issuer, name, subject, createdTime
     */
    public static function forUser($userId)
    {
        if (!self::hasTable()) {
            return [];
        }
        return self::readRows(
            'SELECT `olrID` AS `id`, `opName` AS `provider`, '
            . '`opIssuer` AS `issuer`, '
            . '`olrName` AS `name`, `olrSubject` AS `subject`, '
            . '`olrCreatedTime` AS `createdTime` '
            . 'FROM `oidcLinkRequest` '
            . 'INNER JOIN `OIDCProviders` ON `opID` = `olrProviderID` '
            . 'WHERE `olrUserID` = :user '
            . 'ORDER BY `olrCreatedTime` DESC, `olrID` DESC',
            ['user' => (int)$userId]
        );
    }
    /**
     * Links the identity to the account, on the word of an administrator.
     *
     * Somebody other than the person may know the password of the account, or
     * hold a token for it. So the approval also ends every credential of the
     * account that core can end. Core cannot end a browser session that is
     * open now. An account that somebody signed in to with its password can
     * have one, so its approval is refused.
     *
     * A local account becomes an account of this plugin, like one that the
     * provider created: core then refuses its FOG password, and the last
     * administrator guards of core count it as such. "Return To Local Login"
     * on the user page takes that back. An account that already has an
     * authsource keeps it, and the refusal above does not apply to it.
     *
     * @throws \Exception with the reason when the link is refused
     * @return void
     */
    public function approve()
    {
        self::assertFullAccess();
        $provider = new OIDC((int)$this->get('providerId'));
        if (!$provider->isValid()) {
            throw new \Exception(_('Unknown identity provider'));
        }
        $userId = (int)$this->get('userId');
        $user = new \FOG\Items\User($userId);
        if (!$user->isValid()) {
            throw new \Exception(_('The FOG account no longer exists'));
        }
        // The next sign-in looks for the claimed name. If the account has
        // another name now, the request is about a different account.
        $named = (new \FOG\Items\User())->set('name', (string)$this->get('name'))->load('name');
        if ((int)$named->get('id') !== $userId) {
            throw new \Exception(
                _('This account no longer has the name that the provider sent. Dismiss the request and ask the person to sign in again.')
            );
        }
        if ($user->isAPIOnly()) {
            throw new \Exception(
                _('This account is for API access only and cannot sign in.')
            );
        }
        $isLocal = '' === trim((string)$user->get('authsource'));
        self::underAdminLock(
            function () use ($user, $userId, $isLocal) {
                if ($isLocal) {
                    self::_assertNeverUsedPassword($userId);
                    self::_assertLocalAdminRemains($userId);
                }
                self::inTransaction(
                    function () use ($user, $isLocal) {
                        $this->_linkAndEndCredentials($user, $isLocal);
                    }
                );
            }
        );
        self::audit(
            'oidc.link.approved',
            $user,
            $provider,
            (string)$this->get('name'),
            (string)$this->get('subject')
        );
    }
    /**
     * Deletes the request without a link.
     *
     * @throws \Exception when the caller does not hold full access
     * @return void
     */
    public function dismiss()
    {
        self::assertFullAccess();
        self::forget($this->get('providerId'), $this->get('subject'));
        self::audit(
            'oidc.link.dismissed',
            new \FOG\Items\User((int)$this->get('userId')),
            new OIDC((int)$this->get('providerId')),
            (string)$this->get('name'),
            (string)$this->get('subject')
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
        $refusal = _('Only a user with full access can change how an account is linked to an identity provider.');
        if (method_exists(\FOG\Auth\Authorization::class, 'assertPermission')) {
            // Also writes the refusal to the audit log.
            \FOG\Auth\Authorization::assertPermission('*', $refusal);
        } elseif (!\FOG\Auth\Authorization::can('*')) {
            // FOG 1.6 has can() only.
            throw new \Exception($refusal, 403);
        }
    }
    /**
     * Writes one audit row about the link of an identity to an account.
     *
     * @param string $type     the audit type
     * @param User   $user     the FOG account
     * @param OIDC   $provider the provider
     * @param string $name     the username claim
     * @param string $subject  the sub claim
     * @param string $actor    who did it, when that is not the signed-in user
     *
     * @return void
     */
    public static function audit($type, $user, $provider, $name, $subject, $actor = '')
    {
        $row = [
            'type' => $type,
            'subjectType' => 'user',
            'subjectID' => (int)$user->get('id'),
            'subjectLabel' => (string)$user->get('name'),
            'renderable' => 1,
            // JSON quotes the values, because the provider chooses two of
            // them and one could look like the next field.
            'text' => json_encode(
                [
                    'provider' => (string)$provider->get('name'),
                    'name' => $name,
                    'subject' => $subject
                ],
                JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE
            )
        ];
        if ('' !== $actor) {
            $row['createdBy'] = $actor;
        }
        \FOG\Audit\Audit::record($row);
    }
    /**
     * Writes the link and ends the credentials. Runs in one transaction.
     *
     * @param User $user    the FOG account
     * @param bool $isLocal whether the account signs in with a FOG password
     *
     * @throws \Exception when a credential is left
     * @return void
     */
    private function _linkAndEndCredentials($user, $isLocal)
    {
        $userId = (int)$user->get('id');
        OIDCIdentity::link(
            $this->get('providerId'),
            $this->get('subject'),
            $this->get('name'),
            $userId
        );
        if ($isLocal) {
            // The random password matters after "Return To Local Login": the
            // old one must not work again.
            $user
                ->set('authsource', OIDC::AUTH_SOURCE)
                ->set('password', self::getToken(64));
        }
        // A new value, not an empty one: core finds an account by its token.
        $user->set('token', self::createSecToken());
        if (!$user->save()) {
            throw new \Exception(_('The account could not be updated'));
        }
        $bind = ['user' => $userId];
        foreach (self::readRows('SELECT `atID` FROM `apiTokens` WHERE `atUserID` = :user', $bind) as $row) {
            (new \FOG\Items\APIToken((int)$row['atID']))->revoke();
        }
        // FOG 1.6 has no OAuth clients.
        $clients = '\FOG\Items\OAuthClient';
        if (class_exists($clients)) {
            foreach (self::readRows('SELECT `ocID` FROM `oauthClients` WHERE `ocUserID` = :user', $bind) as $row) {
                if (!(new $clients((int)$row['ocID']))->revoke()) {
                    throw new \Exception(_('The credentials of the account could not be removed'));
                }
            }
        }
        self::$DB->query('DELETE FROM `userAuths` WHERE `uaUserID` = :user', [], $bind);
        $left = self::readRows(
            'SELECT (SELECT COUNT(*) FROM `apiTokens` WHERE `atUserID` = :user1) '
            . '+ (SELECT COUNT(*) FROM `userAuths` WHERE `uaUserID` = :user2) AS `total`',
            ['user1' => $userId, 'user2' => $userId]
        );
        if (0 !== (int)($left[0]['total'] ?? 1)) {
            throw new \Exception(_('The credentials of the account could not be removed'));
        }
    }
    /**
     * Refuses an account that somebody signed in to with its FOG password.
     *
     * Core writes one audit row for each sign-in, with its source. A
     * remember-me row counts too: only a password sign-in makes one.
     *
     * @param int $userId the FOG account
     *
     * @throws \Exception when there was such a sign-in
     * @return void
     */
    private static function _assertNeverUsedPassword($userId)
    {
        $rows = self::readRows(
            'SELECT (SELECT COUNT(*) FROM `auditLog` '
            . 'WHERE `alType` = :type AND `alSubjectType` = \'user\' '
            . 'AND `alSubjectID` = :user1 '
            . 'AND `alAuthSource` IN (\'\', \'password\', \'unknown\')) '
            . '+ (SELECT COUNT(*) FROM `userAuths` WHERE `uaUserID` = :user2) AS `total`',
            ['type' => \FOG\Audit\Audit::LOGIN, 'user1' => $userId, 'user2' => $userId]
        );
        if (0 !== (int)($rows[0]['total'] ?? 1)) {
            throw new \Exception(
                _('Somebody signed in to this account with its FOG password before, so this link cannot be approved. Set a new password on the account and give it to the person. They sign in with the identity provider again and enter that password.')
            );
        }
    }
    /**
     * Refuses to take the password of the last local administrator.
     *
     * An API-only administrator cannot sign in, so it does not count. If no
     * local administrator can sign in now, that has nothing left to protect,
     * and the plain rule of core applies.
     *
     * @param int $userId the FOG account
     *
     * @throws \Exception from core, when no local administrator would remain
     * @return void
     */
    private static function _assertLocalAdminRemains($userId)
    {
        $change = ['authSources' => [$userId => OIDC::AUTH_SOURCE]];
        if (\FOG\Auth\Authorization::localAdminExists(['interactiveOnly' => true])) {
            $change['interactiveOnly'] = true;
        }
        \FOG\Auth\Authorization::assertLocalAdminRemains($change);
    }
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
