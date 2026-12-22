<?php
/**
 * The link between a provider's subject identifier and a FOG user.
 *
 * PHP version 7.4+
 *
 * @category OIDCIdentity
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\OIDC\Items;

use FOG\Plugins\OIDC\Util\OIDCDatabase;

/**
 * The link between a provider's subject identifier and a FOG user.
 *
 * Why this table exists rather than matching on the username every time:
 * the claim an admin configures (preferred_username, or email) is
 * REASSIGNABLE. Directories reissue a departed person's username to a new
 * starter, and matching on it alone means the new starter signs in and
 * receives the old one's FOG account, roles included. `sub` is the one
 * identifier OpenID Connect guarantees is stable and never reused within an
 * issuer.
 *
 * So `sub` is what decides. This plugin records it with the account that it
 * creates at the first sign-in, and at no other time: a new identity is never
 * linked to an account that exists. Older releases did that, and their links
 * stay. A login whose `sub` points at a different account than the claim does
 * is refused rather than guessed at.
 *
 * @category OIDCIdentity
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class OIDCIdentity extends \FOG\Base\FOGController
{
    /**
     * The identity table.
     *
     * @var string
     */
    protected $databaseTable = 'oidcIdentity';
    /**
     * The identity table fields and common names.
     *
     * @var array
     */
    protected $databaseFields = [
        'id' => 'oiID',
        // Route::ids() orders by name, so an association-shaped table without
        // one has every lookup against it fail. The LDAP plugin needed two
        // repair migrations to learn that; this one carries the column from
        // the start. Holds the username seen when the link was made, which
        // is also what makes the row readable in a list.
        'name' => 'oiName',
        'providerId' => 'oiProviderID',
        'subject' => 'oiSubject',
        'userId' => 'oiUserID',
        'createdTime' => 'oiCreatedTime'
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
     * The links that this request gave another account, provider or subject.
     *
     * @var array
     */
    private static $_changed = [];
    /**
     * Whether a VARCHAR(255) utf8 column holds this text unchanged.
     *
     * The sql_mode of the server applies. Without a strict mode MySQL cuts a
     * text that does not fit and does not say so: at 255 characters, or at
     * the first 4-byte character. The cut text can be the name or the subject
     * of somebody else.
     *
     * @param string $text the text
     *
     * @return bool
     */
    public static function isStorable($text)
    {
        return trim((string)$text) === (string)$text
            && 1 === preg_match('/^[\x{0}-\x{FFFF}]{1,255}$/Du', (string)$text);
    }
    /**
     * The user a provider's subject is linked to, if any.
     *
     * Raw bound SQL rather than Route::getIds(), and that is deliberate:
     * _buildSql() turns '*' and '+' in a scalar filter value into a SQL LIKE
     * wildcard. A subject identifier is an opaque string chosen by the
     * provider -- Entra ID's are base64url and routinely contain '-' and
     * '_', and nothing in the spec forbids the other two -- so a subject
     * containing one of them would match rows belonging to somebody else.
     * The LDAP plugin hit the identical trap with group names.
     *
     * Returns 0 for "no link", and refuses to answer at all if the table
     * somehow holds the same subject against two different users: there is
     * no correct guess between them, and picking one would be picking whose
     * account a stranger signs into.
     *
     * The column compares without case, and two subjects that differ in case
     * are two people. So PHP compares the stored subject again.
     *
     * @param int    $providerId the provider the subject came from
     * @param string $subject    the sub claim
     *
     * @throws Exception also when the column cannot hold the subject
     * @return int the user id, or 0
     */
    public static function userIdFor($providerId, $subject)
    {
        if (!self::isStorable($subject)) {
            throw new \Exception(
                _('The identity provider sent a subject that FOG cannot store. Ask your FOG administrator.')
            );
        }
        $sql = 'SELECT DISTINCT `oiUserID`, `oiSubject` FROM `oidcIdentity` '
            . 'WHERE `oiProviderID` = :provider AND `oiSubject` = :subject';
        $rows = self::$DB
            ->query(
                $sql,
                [],
                ['provider' => (int)$providerId, 'subject' => (string)$subject]
            )
            ->fetch('', 'fetch_all')
            ->get();
        $ids = [];
        foreach ((array)$rows as $row) {
            if (($row['oiSubject'] ?? null) !== (string)$subject) {
                continue;
            }
            $id = (int)($row['oiUserID'] ?? 0);
            if ($id > 0) {
                $ids[$id] = $id;
            }
        }
        if (count($ids) > 1) {
            throw new \Exception(
                _('This identity is linked to more than one FOG account')
            );
        }

        return (int)array_shift($ids);
    }
    /**
     * Records that a provider's subject is a FOG account.
     *
     * Only for an account that this plugin just created.
     *
     * @param int    $providerId the provider the subject came from
     * @param string $subject    the sub claim
     * @param string $name       the username claim, for the list
     * @param int    $userId     the FOG account
     *
     * @throws Exception when the subject is linked to another account, or
     *                   the link is not stored
     * @return void
     */
    public static function link($providerId, $subject, $name, $userId)
    {
        $linkedId = self::userIdFor($providerId, $subject);
        if ($linkedId > 0 && $linkedId !== (int)$userId) {
            throw new \Exception(
                _('This identity is linked to a different FOG account')
            );
        }
        if ($linkedId < 1) {
            $stored = (new self())
                ->set('name', $name)
                ->set('providerId', (int)$providerId)
                ->set('subject', $subject)
                ->set('userId', (int)$userId)
                ->save();
            if (!$stored) {
                throw new \Exception(_('The link could not be stored'));
            }
        }
    }
    /**
     * Refuses a link that gives an account a second owner.
     *
     * Only an account that OIDC owns can be linked, and not an API-only one,
     * which never signs in here. A link that keeps its account, provider and
     * subject passes, so a link that an older release made to a local account
     * can still get another name. The core bulk edit asks this before its
     * transaction.
     *
     * Any other change takes a sign-in away, as unlink() does, so it has the
     * same check for the last administrator.
     *
     * @throws \Exception code 409 when the account cannot have the link, or
     *                    no administrator could sign in afterward
     *
     * @return void
     */
    public function assertAssignable()
    {
        if ($this->_isSameLink()) {
            return;
        }
        self::assertOwned([$this->get('userId')]);
        self::assertOneAccount(
            $this->get('providerId'),
            $this->get('subject'),
            $this->get('userId'),
            $this->get('id')
        );
        self::assertAdminRemains('oiID', [$this->get('id')]);
    }
    /**
     * Refuses a subject that is linked to another account.
     *
     * userIdFor() signs nobody in with a subject that two accounts have, so
     * a second link would shut out the owner of the first one.
     *
     * @param int    $providerId the provider
     * @param string $subject    the sub claim
     * @param int    $userId     the FOG account that gets the link
     * @param int    $id         the link that is written, or 0
     *
     * @throws \Exception code 409
     * @return void
     */
    public static function assertOneAccount($providerId, $subject, $userId, $id)
    {
        if (!self::isStorable($subject)) {
            throw new \Exception(_('FOG cannot store this subject.'), 409);
        }
        if (self::$FOGUser && self::$FOGUser->isValid()) {
            // Two administrators cannot link it at the same time.
            OIDCDatabase::holdAdminLock();
        }
        $rows = OIDCDatabase::readRows(
            'SELECT `oiSubject` AS `subject` FROM `oidcIdentity` '
            . 'WHERE `oiProviderID` = :provider AND `oiSubject` = :subject '
            . 'AND `oiUserID` <> :user AND `oiID` <> :id',
            [
                'provider' => (int)$providerId,
                'subject' => (string)$subject,
                'user' => (int)$userId,
                'id' => (int)$id
            ]
        );
        if (in_array((string)$subject, array_column($rows, 'subject'), true)) {
            throw new \Exception(
                _('This identity is linked to a different FOG account'),
                409
            );
        }
    }
    /**
     * Whether the stored link has this account, provider and subject.
     *
     * @return bool
     */
    private function _isSameLink()
    {
        $stored = new self((int)$this->get('id'));
        return $stored->isValid()
            && (int)$stored->get('userId') === (int)$this->get('userId')
            && (int)$stored->get('providerId') === (int)$this->get('providerId')
            && (string)$stored->get('subject') === (string)$this->get('subject');
    }
    /**
     * Refuses accounts that OIDC does not own, and API-only accounts.
     *
     * @param array $userIds the FOG accounts
     *
     * @throws \Exception code 409
     *
     * @return void
     */
    public static function assertOwned(array $userIds)
    {
        foreach ($userIds as $userId) {
            $user = new \FOG\Items\User((int)$userId);
            if (OIDC::AUTH_SOURCE !== trim((string)$user->get('authsource'))
                || $user->isAPIOnly()
            ) {
                throw new \Exception(
                    _('Only an account that signs in with an identity provider can be linked to an identity.'),
                    409
                );
            }
        }
    }
    /**
     * Stores the link. The check is here, and in the manager's
     * insertBatch(), because every writer passes one of the two.
     *
     * @throws \Exception code 409 when the account cannot have the link
     *
     * @return bool|object
     */
    public function save()
    {
        $this->assertAssignable();
        if (!$this->_isSameLink()) {
            // The next link of a bulk edit must not count on this one.
            self::$_changed[] = (int)$this->get('id');
        }
        return parent::save();
    }
    /**
     * The identities that are linked to one FOG account.
     *
     * @param int $userId the FOG account
     *
     * @return array rows of id, provider, issuer, name, subject, createdTime
     */
    public static function forUser($userId)
    {
        return OIDCDatabase::readRows(
            'SELECT `oiID` AS `id`, `opName` AS `provider`, '
            . '`opIssuer` AS `issuer`, `oiName` AS `name`, '
            . '`oiSubject` AS `subject`, `oiCreatedTime` AS `createdTime` '
            . 'FROM `oidcIdentity` '
            . 'INNER JOIN `OIDCProviders` ON `opID` = `oiProviderID` '
            . 'WHERE `oiUserID` = :user ORDER BY `oiID`',
            ['user' => (int)$userId]
        );
    }
    /**
     * Deletes the link, on the word of an administrator.
     *
     * @throws \Exception with the reason when it is refused
     * @return void
     */
    public function unlink()
    {
        self::assertFullAccess();
        self::assertAdminRemains('oiID', [$this->get('id')]);
        self::$DB->query(
            'DELETE FROM `oidcIdentity` WHERE `oiID` = :id',
            [],
            ['id' => (int)$this->get('id')]
        );
        if (self::$DB->error) {
            throw new \Exception(_('The link could not be removed. Load the page again.'));
        }
        self::audit(
            'oidc.link.removed',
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
     * Writes one audit row about an identity and an account.
     *
     * @param string $type     the audit type
     * @param User   $user     the FOG account
     * @param OIDC   $provider the provider
     * @param string $name     the username claim
     * @param string $subject  the sub claim
     * @param string $reason   why a sign-in was refused, or ''
     *
     * @return string the text of the row
     */
    public static function audit($type, $user, $provider, $name, $subject, $reason = '')
    {
        // The columns cannot hold every claim, and a strict database would
        // refuse the row. The escapes of JSON always fit.
        $fits = self::isStorable($name);
        $label = $fits ? (string)$user->get('name') : '';
        $details = [
            'provider' => (string)$provider->get('name'),
            'name' => $name,
            'subject' => $subject
        ];
        $row = [
            'type' => $type,
            'subjectType' => 'user',
            'subjectID' => (int)$user->get('id'),
            'subjectLabel' => $label,
            'renderable' => 1
        ];
        if ('' !== $reason) {
            $details['reason'] = $reason;
            // The actor is the attempted name, as in core's failed sign-in.
            $row += [
                'outcome' => \FOG\Audit\Audit::DENIED,
                'createdBy' => $label,
                'authSource' => OIDC::AUTH_SOURCE
            ];
        }
        // JSON quotes the values, because the provider chooses two of them
        // and one could look like the next field.
        $row['text'] = json_encode(
            $details,
            JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE
            | ($fits ? JSON_UNESCAPED_UNICODE : 0)
        );
        \FOG\Audit\Audit::record($row);
        return $row['text'];
    }
    /**
     * Refuses to take away the last link that lets an administrator sign in.
     *
     * Call it before the write that deletes the links or disables their
     * provider. The administrator lock stays until the request ends, so the
     * write is under it too.
     *
     * An install that has no administrator who can sign in has nothing left
     * to protect. Core decides that the same way. A run with no signed-in
     * user, such as a service, is not judged.
     *
     * @param string $column what the ids are: oiID, oiProviderID or oiUserID.
     *                       With oiUserID the accounts go too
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
        OIDCDatabase::holdAdminLock();
        $links = array_column(
            OIDCDatabase::readRows(
                'SELECT `oiID` AS `id` FROM `oidcIdentity` '
                . 'WHERE `' . $column . '` IN (' . implode(',', $ids) . ')',
                []
            ),
            'id'
        );
        if (!$links) {
            return;
        }
        $links = array_merge($links, self::$_changed);
        $remains = static function (array $links, array $users) {
            return \FOG\Auth\Authorization::adminExistsGiven(
                [
                    'interactiveOnly' => true,
                    'excludeUsers' => array_merge($users, self::_usersWithoutLink($links))
                ]
            );
        };
        if ($remains([], []) && !$remains($links, 'oiUserID' === $column ? $ids : [])) {
            throw new \Exception(
                _('This would leave no administrator who can sign in to FOG. Make sure that another administrator can sign in first.'),
                409
            );
        }
    }
    /**
     * The accounts that only a provider signs in and that no provider can.
     *
     * @param array $without the links to leave out
     *
     * @return array user ids
     */
    private static function _usersWithoutLink(array $without)
    {
        return array_column(
            OIDCDatabase::readRows(
                'SELECT `uId` AS `id` FROM `users` '
                . 'WHERE `uAuthSource` = :source AND `uId` NOT IN ('
                . 'SELECT `oiUserID` FROM `oidcIdentity` '
                . 'INNER JOIN `OIDCProviders` ON `opID` = `oiProviderID` '
                . "WHERE `opEnabled` = '1' AND `oiID` NOT IN ("
                . implode(',', array_map('intval', array_merge([0], $without))) . '))',
                ['source' => OIDC::AUTH_SOURCE]
            ),
            'id'
        );
    }
}
