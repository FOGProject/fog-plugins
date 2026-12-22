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
     * The bcrypt cost of a password that approve() sets.
     *
     * A cost slows down guesses, and nobody can guess 64 random characters.
     * Core stores every typed password with a higher cost, so the cost also
     * tells the accounts whose password nobody knows from the others. See
     * _assertLocalAdminRemains().
     *
     * @var int
     */
    const REPLACED_COST = 4;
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
        if (count($ids) < 1) {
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
     * @return array rows of id, provider, name, subject and createdTime
     */
    public static function forUser($userId)
    {
        return self::_rows(
            'SELECT `olrID` AS `id`, `opName` AS `provider`, '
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
     * An account of a directory (authsource is not empty) has no usable
     * password in FOG. It keeps the stored value, and the refusal does not
     * apply to it.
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
        $locked = $isLocal && method_exists(\FOG\Auth\Authorization::class, 'lockAdminGuard');
        if ($locked) {
            \FOG\Auth\Authorization::lockAdminGuard();
        }
        try {
            if ($isLocal) {
                self::_assertNeverUsedPassword($userId);
                self::_assertLocalAdminRemains($userId);
            }
            self::_transaction(
                function () use ($user, $isLocal) {
                    $this->_linkAndEndCredentials($user, $isLocal);
                }
            );
        } finally {
            if ($locked) {
                \FOG\Auth\Authorization::unlockAdminGuard();
            }
        }
        self::audit(
            'oidc.link.approved',
            $user,
            $provider,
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
        $refusal = _('Only a user with full access can approve or dismiss a sign-in link request.');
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
     * @param string $subject  the sub claim
     * @param string $actor    who did it, when that is not the signed-in user
     *
     * @return void
     */
    public static function audit($type, $user, $provider, $subject, $actor = '')
    {
        $row = [
            'type' => $type,
            'subjectType' => 'user',
            'subjectID' => (int)$user->get('id'),
            'subjectLabel' => (string)$user->get('name'),
            'renderable' => 1,
            'text' => sprintf(
                'provider=%s subject=%s',
                (string)$provider->get('name'),
                $subject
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
     * @param bool $isLocal whether FOG owns the password of the account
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
            $user->set(
                'password',
                \FOG\Items\User::generateHash(self::getToken(64), self::REPLACED_COST),
                true
            );
        }
        // A new value, not an empty one: core finds an account by its token.
        $user->set('token', self::createSecToken());
        if (!$user->save()) {
            throw new \Exception(_('The account could not be updated'));
        }
        $bind = ['user' => $userId];
        foreach (self::_rows('SELECT `atID` FROM `apiTokens` WHERE `atUserID` = :user', $bind) as $row) {
            (new \FOG\Items\APIToken((int)$row['atID']))->revoke();
        }
        // FOG 1.6 has no OAuth clients.
        $clients = '\FOG\Items\OAuthClient';
        if (class_exists($clients)) {
            foreach (self::_rows('SELECT `ocID` FROM `oauthClients` WHERE `ocUserID` = :user', $bind) as $row) {
                if (!(new $clients((int)$row['ocID']))->revoke()) {
                    throw new \Exception(_('The credentials of the account could not be removed'));
                }
            }
        }
        self::$DB->query('DELETE FROM `userAuths` WHERE `uaUserID` = :user', [], $bind);
        $left = self::_rows(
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
        $rows = self::_rows(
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
     * Core counts an administrator as local when authsource is empty. An
     * account that an earlier approval gave a random password still looks
     * local, so those accounts are named to core as not local.
     *
     * @param int $userId the FOG account
     *
     * @throws \Exception from core, when no local administrator would remain
     * @return void
     */
    private static function _assertLocalAdminRemains($userId)
    {
        $replaced = [];
        $rows = self::_rows(
            'SELECT `uId` FROM `users` WHERE `uAuthSource` = \'\' '
            . 'AND `uPass` LIKE :marker',
            ['marker' => sprintf('$2y$%02d$%%', self::REPLACED_COST)]
        );
        foreach ($rows as $row) {
            $replaced[(int)$row['uId']] = OIDC::AUTH_SOURCE;
        }
        if (count($replaced) > 0
            && !\FOG\Auth\Authorization::localAdminExists(['authSources' => $replaced])
        ) {
            // No local administrator has a usable password now. There is
            // nothing left to protect, which is also what core decides.
            return;
        }
        \FOG\Auth\Authorization::assertLocalAdminRemains(
            ['authSources' => $replaced + [$userId => OIDC::AUTH_SOURCE]]
        );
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
    private static function _rows($sql, array $binds)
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
    private static function _transaction(callable $work)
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
