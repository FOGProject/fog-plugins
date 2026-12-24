<?php
/**
 * LDAPPluginHook enables our checks as required
 *
 * PHP version 5
 *
 * @category LDAPPluginHook
 * @package  FOGProject
 * @author   Fernando Gietz <nah@nah.com>
 * @author   george1421 <nah@nah.com>
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\LDAP\Hooks;

use FOG\Plugins\LDAP\Items\LDAP;
use FOG\Plugins\LDAP\Items\LDAPIdentity;
use FOG\Plugins\LDAP\Items\LDAPPastLink;
use FOG\Plugins\LDAP\Items\LDAPUserGrant;
use FOG\Plugins\LDAP\Util\LDAPDatabase;

/**
 * LDAPPluginHook enables our checks as required
 *
 * @category LDAPPluginHook
 * @package  FOGProject
 * @author   Fernando Gietz <nah@nah.com>
 * @author   george1421 <nah@nah.com>
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class LDAPPluginHook extends \FOG\Base\Hook
{
    /**
     * Legacy uType sentinels. No longer written -- retained only to read
     * rows created before provenance moved to uAuthSource: setLdapType()
     * and LDAPManager::backfillIdentities().
     */
    const LDAP_ADMIN = '990';
    const LDAP_MOBILE = '991';
    /**
     * Stamped on users.uAuthSource so core knows this account is
     * externally authenticated and must not fall back to implicit
     * administrator or to a local password compare.
     */
    const AUTH_SOURCE = 'ldap';
    /**
     * The database errors for a key that exists, and for a deadlock with
     * another sign-in.
     */
    const TAKEN = 1062;
    const DEADLOCK = 1213;
    /**
     * The code of a refusal that a rule for accounts and entries decided.
     */
    const NOT_THEIRS = 403;
    /**
     * The reason when a server gives IDs of another attribute than before.
     */
    const OTHER_KIND = 'the server gives no external ID, or another kind than the stored links of this server have';
    /**
     * The reason when FOG does not know which attribute has the ID.
     */
    const NO_ROOT = 'the root entry of the server could not be read, so FOG does not know which attribute has the external ID';
    /**
     * The ordered access tiers (TIER_NONE/NOMATCH/USER/ADMIN) are gone.
     *
     * They existed because authLDAP() returned a scalar access level, so
     * two servers answering for the same user had to be reconciled by
     * ranking them. Now that real group membership is available the
     * question does not arise: RBAC permissions are additive, so every
     * group the user matched on every server contributes its target and
     * nothing has to outrank anything.
     *
     * The one case that still needs a single configured answer -- a server
     * with group matching switched off, which cannot enumerate groups --
     * is handled inline in checkAddUser() by
     * FOG_PLUGIN_LDAP_NOMATCH_ROLE.
     *
     * Refs https://github.com/FOGProject/fogproject/issues/882
     */
    /**
     * The name of this hook.
     *
     * @var string
     */
    public $name = 'LDAPPluginHook';
    /**
     * The description of this hook.
     *
     * @var string
     */
    public $description = 'LDAP Hook';
    /**
     * The active flag.
     *
     * @var bool
     */
    public $active = true;
    /**
     * The node to enact upon.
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
        if (!in_array($this->node, self::$pluginsinstalled)) {
            return;
        }
        // FOG_PLUGIN_LDAP_USER_FILTER is gone. It existed to answer "which
        // existing user rows does this plugin own?" by listing the uType
        // sentinels it wrote (990,991), which made the answer an
        // admin-editable, API-writable list of magic numbers on a column
        // shared with every other consumer of uType. uAuthSource answers
        // the same question directly and cannot be confused with another
        // provider's rows, so the setting has no job left -- see
        // checkAddUser() and LDAPManager::uninstall().
        //
        // USER_TYPES_FILTER, USER_TYPE_VALID and USER_LOGGING_OUT are no
        // longer registered. All three defended the pre-RBAC two-tier model
        // and under roles they combined into "an LDAP user can never hold a
        // role":
        //  - USER_TYPES_FILTER made Role::loadUsers() and
        //    UserGroup::loadUsers() array_diff LDAP users out of their
        //    membership lists, so the next save of any role deleted their
        //    roleUserAssoc rows -- including rows nobody had touched.
        //  - USER_LOGGING_OUT destroyed the user row outright, taking its
        //    roles with it, and only fired on an explicit logout anyway.
        //  - USER_TYPE_VALID (isLdapType) was dead: USER_TYPE_HOOK rewrites
        //    990/991 to 0/1 one block earlier, so it only ever saw the
        //    rewritten value. Core's authsource check replaces it.
        // This plugin is the only registrant of all three, so the core
        // firings simply go inert.
        self::$HookManager->register(
            'USER_LOGGING_IN',
            [$this, 'checkAddUser']
        )->register(
            'USER_TYPE_HOOK',
            [$this, 'setLdapType']
        );
    }
    /**
     * Checks and creates users if they're valid
     *
     * @param mixed $arguments the item to adjust
     *
     * @throws Exception
     * @return void
     */
    public function checkAddUser($arguments)
    {
        // The sign-in page for FOG accounts: core checks the local account.
        // Plugin 1.6.49 asks its servers then, but it gives the form no list.
        if (':local' === ($arguments['domain'] ?? '')) {
            return;
        }
        $user = trim($arguments['username']);
        $pass = trim($arguments['password']);
        /**
         * The password path: every server is asked to bind as the user.
         * The display name and the check of another name use the same
         * credential, and only when provisionFromDirectory() needs them.
         */
        $foreign = false;
        $tmpUser = self::provisionFromDirectory(
            $user,
            function ($LDAP, $name) use ($pass) {
                return [
                    'matched' => $LDAP->authLDAP($name, $pass),
                    'display' => static function () use ($LDAP, $name, $pass) {
                        return $LDAP->getDisplayName($name, $pass);
                    },
                    'refusal' => static function ($otherName) use ($LDAP, $pass) {
                        return $LDAP->otherNameRefusal($otherName, $pass);
                    },
                    'lists' => static function ($address) use ($LDAP, $pass) {
                        return $LDAP->listsController($address, $pass);
                    }
                ];
            },
            $foreign,
            // From the Directory sign-in page. An older FOG has none.
            $arguments['domain'] ?? ''
        );
        if (null === $tmpUser) {
            // A row this plugin does not own is left for core's own local
            // compare; anything else means no server accepted the user. With
            // a chosen domain provisionFromDirectory() never sets $foreign.
            if (!$foreign) {
                $arguments['user'] = new \FOG\Items\User(-1);
            }
            return;
        }
        $arguments['user'] = $tmpUser;
        // Tell core we have already proven this identity, so it skips the
        // local password compare instead of us having to make one succeed.
        $arguments['authenticated'] = true;
    }
    /**
     * Finds or creates the FOG user a directory vouches for, and syncs what
     * the directory grants them.
     *
     * Shared by the password path (checkAddUser()) and Kerberos sign-in
     * (LDAPKerberos::signIn()): they differ only in how a server is asked,
     * which is the $askServer closure. Everything after that -- the
     * ownership check, the union across servers, provisioning, the grant
     * sync and its record -- is one code path, so the two cannot drift.
     *
     * _pickEntry() decides which servers are asked, before any server gets the
     * password.
     *
     * $askServer receives the server, and the name to ask it for. It returns
     * null to skip the server, or
     * ['matched' => false|array, 'display' => callable, 'refusal' =>
     * callable, 'lists' => callable]. 'matched' follows LDAP::authLDAP()'s
     * contract. 'display' gives the display name. 'refusal' receives the name
     * of a FOG account and follows LDAP::otherNameRefusal()'s contract.
     * 'lists' receives an address and follows LDAP::listsController()'s.
     *
     * _accountFor() decides which account it is, and which servers count.
     *
     * @param string   $username  the user to provision
     * @param callable $askServer asks one server about the user
     * @param bool     $foreign   set true when an existing row that is not
     *                            the person's was the reason for null
     * @param string|null $domain the domain that the person chose, or ''. null
     *                            to ask every server, whatever the name says
     *
     * @return \FOG\Items\User|null the saved user, or null when no
     *                              directory vouches for them
     */
    public static function provisionFromDirectory(
        $username,
        callable $askServer,
        &$foreign = false,
        $domain = ''
    ) {
        $foreign = false;
        $anyServer = null === $domain;
        $domain = trim((string)$domain);
        $user = $username;
        /**
         * An existing row that this plugin does not own is left alone --
         * a local account named the same as a directory account must not
         * be hijacked into an LDAP login, and neither must a row belonging
         * to some other auth provider.
         *
         * Ownership is the provenance stamp, not the uType sentinels this
         * used to read. Rows created before the stamp existed are stamped
         * by LDAPManager::backfillIdentities(), which runs from this
         * plugin's own migration list -- so the two always ship together
         * and a legacy row is never left unrecognised.
         *
         * A row that does not exist yet falls through, which is what
         * creates the account on a directory user's first login.
         *
         * This comes before the external ID of the person is known, because
         * the password of a local account must not go to a directory.
         *
         * A person who chose a domain does not mean the local account.
         */
        $tmpUser = self::_byName($user);
        if ('' === $domain && $tmpUser->isValid() && !self::_isOwned($tmpUser)) {
            $foreign = true;
            return null;
        }
        try {
            list($pick, $only, $linkedTo) = $anyServer ? [null, [], 0] : self::_pickEntry((string)$user, $domain, $tmpUser);
        } catch (\Exception $e) {
            self::_logRefusal($e->getMessage());
            return null;
        }
        if ($pick && !$pick['several']) {
            // One domain only: the rules for accounts are the usual ones, for
            // the name that the server knows, unless a past link decides, see
            // _accountFor().
            $user = $pick['name'];
            $tmpUser = self::_byName($user);
            if ($tmpUser->isValid() && !self::_isOwned($tmpUser)) {
                self::_logRefusal('an account that LDAP does not own has the name');
                return null;
            }
        }
        /**
         * The sql_mode of the server applies. Without a strict mode MySQL
         * cuts a name that the column cannot hold and does not say so: at
         * 255 characters, or at the first 4-byte character. The cut name can
         * be the name of a different account, so such a name never gets an
         * account.
         */
        if (!$tmpUser->isValid()
            && (trim((string)$user) !== (string)$user
            || 1 !== preg_match('/^[\x{0}-\x{FFFF}]{1,255}$/Du', (string)$user))
        ) {
            self::_logRefusal('the database cannot store the name');
            return null;
        }
        try {
            $hasLinks = LDAPIdentity::isInstalled();
        } catch (\Exception $e) {
            self::_logRefusal($e->getMessage());
            return null;
        }
        $chosen = $standsIn = 0;
        list($answers, $others, $several, $noGroup) = self::_askServers($askServer, $pick ? $pick['name'] : $user, $only, $hasLinks);
        try {
            $silent = $linkedTo && !$answers && !$several ? self::_silentServer($others, $only[0]) : null;
            if ($silent && count($others) > 1) {
                // The linked server does not say anything about the person. A
                // copy of it can, for the linked account only.
                $standsIn = $linkedTo;
                $pick = null;
                $user = $username;
                $only = array_diff(array_map(static function ($LDAP) {
                    return (int)$LDAP->get('id');
                }, $others), $only);
                list($answers, $others, $several, $noGroup) = self::_askServers($askServer, $user, $only, $hasLinks);
            } elseif ($pick && $answers
                && (($pick['open'] && ($tmpUser->isValid() || '' === $answers[0]['external']))
                || in_array($answers[0]['external'], $pick['linkedIDs'], true))
                && !self::_isLinked($pick, $answers[0])
            ) {
                // Only the name says who the person is, or the account with
                // the name is linked to the same entry of a copy. So every
                // server is asked, as without domains.
                $chosen = $pick['server'];
                $pick = null;
                list($answers, $others, $several, $noGroup) = self::_askServers($askServer, $user, [], $hasLinks);
            }
            /**
             * More than one entry has the name at a server, so the name does
             * not say who the person is. Only the link of the entry that
             * another server accepted does.
             */
            if ($several
                && !self::_linkOwners(
                    LDAPIdentity::related(0, array_filter(array_column($answers, 'external'), 'strlen')),
                    $answers
                )
            ) {
                self::_refuse($user, $several, new \Exception($several[0]['server']->nameRefusal()));
                return null;
            }
            if (!$answers) {
                self::_endRights($user, $noGroup, $others, $pick);
                return null;
            }
            $asked = $answers;
            list($tmpUser, $answers) = $pick && $pick['several']
                ? self::_accountInDomain($pick, $answers[0], $others)
                : self::_accountFor($user, $answers, $hasLinks ? $others : null);
            $chosen && self::_assertServer($chosen, $answers);
            if ($standsIn) {
                if ((int)$tmpUser->get('id') !== $standsIn) {
                    throw new \Exception('another server accepted another person than the linked one', self::NOT_THEIRS);
                }
                $answers[0]['silent'][] = $silent->get('name');
            }
            // A server that does not count, and whose root entry was not
            // read, gave no ID that FOG can trust. That is no definite answer.
            foreach ($asked as $answer) {
                if ($answer['server'] === $answers[0]['server']) {
                    break;
                }
                if ($answer['server']->rootUnread()) {
                    $answers[0]['silent'][] = $answer['server']->get('name');
                }
            }
        } catch (\Exception $e) {
            // With a domain core must not compare the password itself.
            $foreign = !$pick && !$chosen && !$standsIn && self::NOT_THEIRS === $e->getCode();
            self::_refuse($user, $answers, $e);
            return null;
        }
        /**
         * Union what each accepted server grants. Every server is asked,
         * because a user can be present in more than one directory and each
         * contributes its own group matches -- there is no "best" answer to
         * stop early on.
         *
         * A server where the user is absent contributes nothing and must
         * not take anything away from a server where they are present,
         * which is why the accumulators only ever grow.
         *
         * A server with group matching switched off cannot enumerate
         * groups, so it can only say "this account binds". That earns the
         * single configured fallback role and nothing more -- it means "we
         * could not check what this account is", not "this account is an
         * administrator".
         */
        $roleIds = [];
        $groupIds = [];
        foreach ($answers as $answer) {
            $LDAP = $answer['server'];
            if (!$LDAP->get('useGroupMatch')) {
                $nomatch = trim(
                    (string)self::getSetting('FOG_PLUGIN_LDAP_NOMATCH_ROLE')
                );
                if ('' !== $nomatch) {
                    $roleIds[] = $nomatch;
                }
                continue;
            }
            $targets = self::_targetsForGroups(
                (int)$LDAP->get('id'),
                (array)$answer['matched']
            );
            $roleIds = array_merge($roleIds, $targets['roles']);
            $groupIds = array_merge($groupIds, $targets['usergroups']);
        }
        // uType is no longer written. It carried two meanings at once --
        // "this plugin owns the row" and "this account is an admin" -- and
        // both have moved: provenance is authsource, authorization is the
        // role assigned below. Writing a sentinel nothing reads would only
        // invite something to start reading it again. Rows created before
        // this change keep their 990/991; nothing consults it.
        //
        // Display name and API access come from the first accepted server.
        // OR-ing allowapi across servers would let a server that grants
        // nothing else still hand out API access.
        //
        // A server before it that gave no definite answer could be the one that
        // keeps API access off. So this sign-in can turn it off, and never on.
        $api = $answers[0]['server']->get('allowapi');
        if ($answers[0]['silent']) {
            $api = $api && $tmpUser->get('api') ? $api : '0';
            error_log(
                'FOG LDAP: no definite answer from ' . implode(', ', $answers[0]['silent'])
                . ', so this sign-in does not turn on API access for FOG account ' . $tmpUser->get('id')
            );
        }
        // A lookup that fails answers false. That must not clear a name that
        // an earlier sign-in stored.
        $display = $answers[0]['display']();
        if (false === $display) {
            $display = (string)$tmpUser->get('display') ?: $tmpUser->get('name');
        }
        $tmpUser
            ->set('display', $display)
            ->set('api', $api)
            ->set('authsource', self::AUTH_SOURCE);
        self::_syncTargets($tmpUser, $roleIds, $groupIds);
        $tmpUser->save();
        self::_recordGrants($tmpUser, $roleIds, $groupIds);
        return $tmpUser;
    }
    /**
     * Asks the servers about a person.
     *
     * @param callable $askServer as for provisionFromDirectory()
     * @param string   $name      the username
     * @param array    $only      the ids of the servers to ask, or none for all
     * @param bool     $hasLinks  whether the table of the links exists
     *
     * @return array the answers of the servers that accepted the person; the
     *               other servers; those with several entries for the name;
     *               and those that found no mapped group
     */
    private static function _askServers(callable $askServer, $name, array $only, $hasLinks)
    {
        $answers = $others = $several = $noGroup = $silent = [];
        foreach (\FOG\Router\Route::getList('ldap') as $ldap) {
            $LDAP = new LDAP($ldap->id);
            if ($only && !in_array((int)$LDAP->get('id'), $only, true)) {
                // This one does not get the password.
                $others[] = $LDAP;
                continue;
            }
            $answer = $askServer($LDAP, $name);
            if ('' !== $LDAP->nameRefusal()) {
                $several[] = ['server' => $LDAP, 'external' => ''];
            }
            if (is_array($answer) && false !== $answer['matched']) {
                $answers[] = $answer + [
                    'server' => $LDAP,
                    'external' => $hasLinks ? $LDAP->signedInID() : '',
                    // The servers before this one that gave no definite answer.
                    'silent' => $silent
                ];
            } else {
                $others[] = $LDAP;
                // A server that $askServer skips was not asked.
                if (is_array($answer) && !$LDAP->answered()) {
                    $silent[] = $LDAP->get('name');
                }
                if ($LDAP->inNoMappedGroup()) {
                    $noGroup[] = [
                        'server' => $LDAP,
                        'external' => $hasLinks ? $LDAP->signedInID() : ''
                    ];
                }
            }
        }
        return [$answers, $others, $several, $noGroup];
    }
    /**
     * A server that was asked and gave no definite answer.
     *
     * @param array $others the servers that did not accept the person
     * @param int   $id     the server
     *
     * @return LDAP|null null when its answer is definite
     */
    private static function _silentServer(array $others, $id)
    {
        foreach ($others as $LDAP) {
            if ($id === (int)$LDAP->get('id') && !$LDAP->answered()) {
                return $LDAP;
            }
        }
        return null;
    }
    /**
     * Refuses unless the server of the chosen domain is one that accepted.
     *
     * @param int   $server  the server
     * @param array $answers the servers that accepted the person
     *
     * @throws \Exception when it is not
     * @return void
     */
    private static function _assertServer($server, array $answers)
    {
        foreach ($answers as $answer) {
            if ($server === (int)$answer['server']->get('id')) {
                return;
            }
        }
        throw new \Exception('the server of the chosen domain did not accept the person', self::NOT_THEIRS);
    }
    /**
     * Whether a link or a past link says whose an entry is.
     *
     * @param array $pick   the server, as from _pickEntry()
     * @param array $answer its answer
     *
     * @throws \Exception when it is not clear
     * @return bool
     */
    private static function _isLinked(array $pick, array $answer)
    {
        return '' !== $answer['external']
            && (self::_linkOwners(LDAPIdentity::related(0, [$answer['external']], $pick['server']), [$answer])
            || self::_accountOfPastLink($pick['domain'], $answer['external']));
    }
    /**
     * Decides which servers are asked, before any server is.
     *
     * A domain only adds a way to say who the person is. What it does not
     * decide goes to every server, with the same rules as without domains.
     *
     * The caller handled an account that LDAP does not own: without a chosen
     * domain its whole name wins over a domain.
     *
     * @param string          $typed   the username as typed
     * @param string          $chosen  the domain that the person chose, or ''
     * @param \FOG\Items\User $account the account that has the typed name
     *
     * @throws \Exception with the reason for the log, without the name
     * @return array the server that has the person, or null; the ids of the
     *               servers to ask, or none for all; and the account, when its
     *               one link says the server, or 0. The first is server,
     *               its id; domain; short, the username in FOG; name, what the
     *               server is asked for; account, the only account that the
     *               answer may be for, or 0; several, whether two or more
     *               servers have a domain; open, whether an account without a
     *               link has the name, or no account; and linkedIDs, the IDs in
     *               the links of the account that has the name, when the person
     *               chose the domain
     */
    private static function _pickEntry($typed, $chosen, $account)
    {
        $domains = LDAP::domains();
        // The column compares names in a loose way. Only case may differ.
        $hasName = $account->isValid() && self::_isOwned($account) && self::_isSameName($account->get('name'), $typed);
        $rows = $hasName && $domains ? LDAPIdentity::related($account->get('id'), []) : [];
        $links = array_column($rows, 'server');
        $linkedTo = 0;
        $at = strrpos($typed, '@');
        $typedAt = false === $at ? false : array_search(strtolower(substr($typed, $at + 1)), $domains, true);
        if ('' !== $chosen) {
            $server = array_search(strtolower($chosen), $domains, true);
            if (false === $server) {
                throw new \Exception('no server has the chosen domain');
            }
        } elseif ($hasName) {
            // The account comes first: another server can have the domain
            // that its name ends with.
            $mayPick = count($domains) > 1 || false !== $typedAt;
            if (!$mayPick || 1 !== count($links) || !isset($domains[$links[0]])) {
                return [null, $mayPick ? $links : [], $mayPick && 1 === count($links) ? (int)$account->get('id') : 0];
            }
            $server = $links[0];
            $linkedTo = (int)$account->get('id');
        } else {
            $server = $typedAt;
            if (false === $server) {
                return [null, [], 0];
            }
        }
        if (!LDAP::keepsAccount()) {
            throw new \Exception('this version of FOG cannot sign in with a domain. Update FOG');
        }
        $LDAP = new LDAP($server);
        $pick = self::_nameAt($LDAP, $domains[$server], $typed);
        foreach ([$typed, $pick['short'], $pick['name']] as $each) {
            if (1 !== preg_match(\FOG\Items\User::PATTERN, $each)) {
                throw new \Exception('the name is not a valid FOG username');
            }
        }
        // Another attribute, uid for example, can hold the whole typed name.
        // Then kim and kim@example.com are two people.
        if ($pick['short'] !== $typed && $pick['short'] === $pick['name'] && self::_hasEntry($LDAP, $typed)) {
            $pick['short'] = $pick['name'] = $typed;
        }
        $several = count($domains) > 1;
        return [
            $pick + [
                'account' => $linkedTo,
                'several' => $several,
                'linkedIDs' => $several && !$linkedTo ? array_column($rows, 'external') : [],
                'open' => $several && self::_isSameName($pick['name'], $typed)
                    && ($hasName ? !$links && !LDAPPastLink::forUser($account->get('id')) : !$account->isValid())
            ],
            [$server],
            $linkedTo
        ];
    }
    /**
     * Whether a server says that it has an entry with a username.
     *
     * @param \FOG\Plugins\LDAP\Items\LDAP $LDAP the server
     * @param string                        $name the username
     *
     * @return bool false also when it does not say it
     */
    private static function _hasEntry($LDAP, $name)
    {
        try {
            return (bool)$LDAP->entriesFor($name);
        } catch (\Exception $e) {
            return false;
        }
    }
    /**
     * A typed username at the server of a domain.
     *
     * @param \FOG\Plugins\LDAP\Items\LDAP $LDAP   the server
     * @param string                        $domain its domain
     * @param string                        $typed  the username, with or
     *                                              without the domain
     *
     * @return array server, domain, short and name, as for _pickEntry()
     */
    private static function _nameAt($LDAP, $domain, $typed)
    {
        $end = '@' . $domain;
        $short = strtolower(substr($typed, -strlen($end))) === $end ? substr($typed, 0, -strlen($end)) : $typed;
        return [
            'server' => (int)$LDAP->get('id'),
            'domain' => $domain,
            'short' => $short,
            'name' => $LDAP->nameInDomain($short, $domain)
        ];
    }
    /**
     * Whether two usernames are the same. Another case is the same name.
     *
     * @param string $one one name
     * @param string $two the other name
     *
     * @return bool
     */
    private static function _isSameName($one, $two)
    {
        return mb_strtolower((string)$one, 'UTF-8') === mb_strtolower((string)$two, 'UTF-8');
    }
    /**
     * Finds, or creates, the account of a person whom the server of a domain
     * accepted, when two or more servers have a domain.
     *
     * Then a server says only who its own people are. So a link counts only
     * for this server, and the same ID at another server says nothing.
     *
     * @param array $pick   the result of _pickEntry()
     * @param array $answer the server that accepted the person
     * @param array $others the other servers, to ask about the name
     * @param int   $tries  how often to try
     *
     * @throws \Exception with the reason for the log when it is refused
     * @return array the account, and the answers that count
     */
    private static function _accountInDomain(array $pick, array $answer, array $others, $tries = 2)
    {
        $server = $pick['server'];
        $ids = '' === $answer['external'] ? [] : [$answer['external']];
        $user = self::_linkedAccount(LDAPIdentity::related(0, $ids, $server), [$answer], new \FOG\Items\User(0));
        $byLink = $user->isValid();
        if ($pick['account'] && (int)$user->get('id') !== $pick['account']) {
            throw new \Exception('the server accepted another person than the one the account is linked to', self::NOT_THEIRS);
        }
        $name = $pick['short'];
        if (!$byLink) {
            list($user, $name) = self::_unlinkedInDomain($pick, $answer, $others);
        }
        $accepted = self::_storeLinks($name, [$answer], $ids, $byLink, $user, $tries > 1, $server);
        return null === $accepted
            ? self::_accountInDomain($pick, $answer, $others, $tries - 1)
            : [$user, $accepted];
    }
    /**
     * Runs _linkAnswers() in a transaction.
     *
     * @param string          $name     the username
     * @param array           $answers  the servers that accepted the person
     * @param array           $ids      their external IDs
     * @param bool            $byLink   whether a link found the account
     * @param \FOG\Items\User $user     the account. A new one is stored here
     * @param bool            $mayRetry whether the caller can start again
     * @param int             $server   as for _linkAnswers()
     *
     * @throws \Exception when the sign-in is refused
     * @return array|null the answers that count, or null to start again
     */
    private static function _storeLinks($name, array $answers, array $ids, $byLink, &$user, $mayRetry, $server = 0)
    {
        $code = 0;
        $accepted = [];
        try {
            LDAPDatabase::inTransaction(
                static function () use ($name, $answers, $ids, $byLink, $server, &$user, &$accepted, &$code) {
                    try {
                        $accepted = self::_linkAnswers($name, $answers, $ids, $byLink, $user, $server);
                    } catch (\Exception $e) {
                        // Read it here: the ROLLBACK resets it.
                        $code = in_array($e->getCode(), [self::TAKEN, self::NOT_THEIRS], true)
                            ? $e->getCode()
                            : (int)self::$DB->errorCode;
                        throw $e;
                    }
                }
            );
        } catch (\Exception $e) {
            // The same person can sign in twice at once. Then the other
            // sign-in made the link, for the same server and external ID.
            if ($mayRetry
                && (self::DEADLOCK === $code
                || (self::TAKEN === $code
                && self::_linkOwners(LDAPIdentity::related(0, $ids, $server), $answers)))
            ) {
                return null;
            }
            throw $e;
        }
        return $accepted;
    }
    /**
     * The account of a person in a domain who has no link: the account that
     * lost the link, an old account with the name, or a new one.
     *
     * A new account gets the name without the domain when that is free, and
     * else the name with the domain.
     *
     * @param array $pick   the result of _pickEntry()
     * @param array $answer the server that accepted the person
     * @param array $others the other servers
     *
     * @throws \Exception with the reason for the log when it is refused
     * @return array the account, not valid for a new one, and its name
     */
    private static function _unlinkedInDomain(array $pick, array $answer, array $others)
    {
        $user = self::_byName($pick['short']);
        $servers = $user->isValid()
            ? array_column(LDAPIdentity::related($user->get('id'), []), 'server')
            : [];
        self::_assertSameKind([$answer], [] !== $servers);
        $old = self::_accountOfPastLink($pick['domain'], $answer['external'])
            ?: self::_accountWithWholeName($pick, $others);
        if ($old) {
            return [$old, (string)$old->get('name')];
        }
        if (in_array($pick['server'], $servers, true)) {
            throw new \Exception('the account is linked to another entry of this server', self::NOT_THEIRS);
        }
        if ($user->isValid()
            && (!self::_isOwned($user) || $servers || LDAPPastLink::forUser($user->get('id')))
        ) {
            // Somebody else has the short name.
            if ('' === $answer['external']) {
                throw new \Exception(
                    'the server gives no external ID, and another account has the name',
                    self::NOT_THEIRS
                );
            }
            $name = $pick['short'] . '@' . $pick['domain'];
            if (1 !== preg_match(\FOG\Items\User::PATTERN, $name)) {
                throw new \Exception(
                    'another account has the name, and the name with the domain is not a valid FOG username',
                    self::NOT_THEIRS
                );
            }
            if (self::_byName($name)->isValid()) {
                throw new \Exception('other accounts have the name and the name with the domain', self::NOT_THEIRS);
            }
            return [new \FOG\Items\User(0), $name];
        }
        if ($user->isValid()) {
            // Before there were domains, the account got the name that the
            // server was asked for. Without an ID it can also be the account
            // that an earlier sign-in with the domain made.
            $made = '' === $answer['external'] ? $pick['short'] : $pick['name'];
            if (!self::_isSameName($user->get('name'), $made)) {
                throw new \Exception(
                    'an account without a link has the name, and it is not certain that it is this person\'s',
                    self::NOT_THEIRS
                );
            }
            self::_assertNobodyElse($pick['short'], $others);
        } elseif ('' === $answer['external']) {
            // Without an ID the name is all that says who the person is.
            self::_assertNobodyElse($pick['short'], $others);
        }
        return [$user, $pick['short']];
    }
    /**
     * The account without a link that was linked to the same entry before.
     *
     * The domain and the ID together say it, as for a server that was
     * deleted and added again. The name does not count.
     *
     * @param string $domain   the domain of the server
     * @param string $external the external ID, or ''
     *
     * @throws \Exception when there is more than one
     * @return \FOG\Items\User|null
     */
    private static function _accountOfPastLink($domain, $external)
    {
        $found = [];
        // A link always has an ID, so nothing is found without one.
        foreach (LDAPPastLink::owners($domain, $external) as $userId) {
            $user = new \FOG\Items\User($userId);
            if ($user->isValid() && self::_isOwned($user) && !LDAPIdentity::related($userId, [])) {
                $found[] = $user;
            }
        }
        if (count($found) > 1) {
            throw new \Exception('more than one account was linked to the directory entry', self::NOT_THEIRS);
        }
        return $found[0] ?? null;
    }
    /**
     * The account without a link that has the whole address as its name.
     *
     * Before there were domains, a server that knows people by a whole
     * address gave the account that name.
     *
     * @param array $pick   the result of _pickEntry()
     * @param array $others the other servers
     *
     * @throws \Exception when it is not certain that it is this person's
     * @return \FOG\Items\User|null null when another person has the account,
     *                              or nobody
     */
    private static function _accountWithWholeName(array $pick, array $others)
    {
        $user = $pick['name'] === $pick['short'] ? null : self::_byName($pick['name']);
        if (!$user
            || !$user->isValid()
            || !self::_isOwned($user)
            || !self::_isSameName($user->get('name'), $pick['name'])
            || LDAPIdentity::related($user->get('id'), [])
            || LDAPPastLink::forUser($user->get('id'))
        ) {
            return null;
        }
        self::_assertNobodyElse($pick['name'], $others);
        return $user;
    }
    /**
     * Refuses while another server has, or can have, a person with the name.
     *
     * Also when that entry has the same ID or the same DN: each directory
     * chooses its own, so they do not prove that it is the same person.
     *
     * @param string $account the name of the account
     * @param array  $others  the other servers
     *
     * @throws \Exception when it is not certain that nobody else has the name
     * @return void
     */
    private static function _assertNobodyElse($account, array $others)
    {
        $domains = LDAP::domains();
        foreach ($others as $LDAP) {
            $domain = $domains[(int)$LDAP->get('id')] ?? '';
            $names = [$account];
            if ('' !== $domain) {
                $names[] = $LDAP->nameInDomain($account, $domain);
            }
            foreach (array_unique($names) as $name) {
                try {
                    // null is a server that does not say it.
                    $entries = $LDAP->entriesFor($name);
                } catch (\Exception $e) {
                    throw new \Exception(
                        'could not check ' . $LDAP->get('name') . ': ' . $e->getMessage(),
                        self::NOT_THEIRS
                    );
                }
                if ([] !== $entries) {
                    throw new \Exception(
                        'an account or a person without a link has the name, and ' . $LDAP->get('name')
                        . (null === $entries ? ' does not say whether it' : '') . ' has a person with it too',
                        self::NOT_THEIRS
                    );
                }
            }
        }
    }
    /**
     * The account that has a name, as the column compares names.
     *
     * @param string $name the name
     *
     * @return \FOG\Items\User not valid when there is none
     */
    private static function _byName($name)
    {
        return (new \FOG\Items\User())
            ->set('name', $name)
            ->load('name');
    }
    /**
     * Whether this plugin owns an account.
     *
     * @param \FOG\Items\User $user the account
     *
     * @return bool
     */
    private static function _isOwned($user)
    {
        return self::AUTH_SOURCE === trim((string)$user->get('authsource'));
    }
    /**
     * The answer of the server that counts, when a past link decides about
     * the sign-in.
     *
     * @param array $answers    the servers that accepted the person
     * @param bool  $isReserved whether a past link keeps the account that has
     *                          the name
     *
     * @throws \Exception when the database cannot answer, or it is not clear
     * @return array|null null when only the usual rules decide
     */
    private static function _answerByPastLink(array $answers, $isReserved)
    {
        $domains = LDAPPastLink::isInstalled() ? LDAP::domains() : [];
        $first = null;
        foreach ($answers as $answer) {
            $domain = $domains[(int)$answer['server']->get('id')] ?? '';
            if ('' !== $domain && self::_accountOfPastLink($domain, $answer['external'])) {
                return $answer + ['domain' => $domain];
            }
            $first = $first ?: ('' !== $domain && $isReserved ? $answer + ['domain' => $domain] : null);
        }
        return $first;
    }
    /**
     * Finds, or creates, the account when a past link decides and only one
     * server has a domain. The rules are those for two or more domains, and
     * only that server counts.
     *
     * @param string          $name    the username
     * @param \FOG\Items\User $named   the account that has the name
     * @param array           $answer  the result of _answerByPastLink()
     * @param array           $answers the servers that accepted the person
     * @param array           $others  the other servers
     * @param int             $tries   how often to try
     *
     * @throws \Exception with the reason for the log when it is refused
     * @return array the account, and the answers that count
     */
    private static function _accountAfterPastLink($name, $named, array $answer, array $answers, array $others, $tries)
    {
        // Kerberos proves a name, so all entries must be the same one.
        self::_assertOnePerson($name, $named, $answers, []);
        foreach ($answers as $each) {
            if ($each['server'] !== $answer['server']) {
                $others[] = $each['server'];
            }
        }
        $pick = self::_nameAt($answer['server'], $answer['domain'], $name) + ['account' => 0];
        if ($pick['short'] === $pick['name']) {
            // The server accepted the whole name, so that is the name here.
            $pick['short'] = $pick['name'] = $name;
        }
        return self::_accountInDomain($pick, $answer, $others, $tries);
    }
    /**
     * Finds, or creates, the account of the person whom the servers accepted.
     *
     * The external ID of the directory entry decides (LDAPIdentity). The name
     * decides only when the ID has no link, for an account that has no link
     * either, unless a past link decides. Then this sign-in links it.
     *
     * @param string     $name    the username
     * @param array      $answers the servers that accepted the person
     * @param array|null $others  the other servers, to ask about the name.
     *                            null when that is done, or cannot be done
     * @param int        $tries   how often to try
     *
     * @throws \Exception with the reason for the log when it is refused. The
     *                    code is NOT_THEIRS when a rule decided that
     * @return array the account, and the answers that count
     */
    private static function _accountFor($name, array $answers, $others, $tries = 3)
    {
        $named = self::_byName($name);
        $ids = array_filter(array_column($answers, 'external'), 'strlen');
        $links = LDAPIdentity::related($named->get('id'), $ids);
        $user = self::_linkedAccount($links, $answers, $named);
        $byLink = $user->isValid();
        // Another case is the same name.
        $keepName = $byLink && !self::_isSameName($user->get('name'), $name);
        if ($byLink
            && $named->isValid()
            && (int)$named->get('id') !== (int)$user->get('id')
            && !LDAP::keepsAccount()
        ) {
            // An older FOG looks for the account by the typed name again.
            throw new \Exception(
                sprintf(
                    'the person has FOG account %d, and the username is the name of FOG account %d. '
                    . 'Rename one of them, or update FOG',
                    $user->get('id'),
                    $named->get('id')
                ),
                self::NOT_THEIRS
            );
        }
        if (!$byLink) {
            $user = $named;
            if ($user->isValid() && !self::_isOwned($user)) {
                throw new \Exception('another account took the name');
            }
            $hasLink = in_array((int)$user->get('id'), array_filter(array_column($links, 'user')), true);
            $isReserved = !$hasLink && $user->isValid() && LDAPPastLink::forUser($user->get('id'), true);
            $decides = null === $others ? null : self::_answerByPastLink($answers, $isReserved);
            if ($decides) {
                return self::_accountAfterPastLink($name, $named, $decides, $answers, $others, $tries);
            }
            self::_assertSameKind($answers, $hasLink);
            /**
             * The column compares names without accents and in a loose way,
             * so the row can be the account of somebody else. A difference in
             * case is the same name. For any other difference the directory
             * decides: both names must be the same entry, and every server
             * that accepts the person has to agree.
             */
            if ($user->isValid() && !self::_isSameName($user->get('name'), $name)) {
                foreach ($answers as $answer) {
                    $refusal = $answer['refusal']((string)$user->get('name'));
                    if ('' !== $refusal) {
                        throw new \Exception($refusal, self::NOT_THEIRS);
                    }
                }
            }
            // An account that has a link belongs to somebody else.
            // So does a reserved one, and _linkAnswers() says why.
            if (null !== $others && !$hasLink && !$isReserved) {
                self::_assertOnePerson($name, $user, $answers, $others);
            }
        }
        $accepted = self::_storeLinks($name, $answers, $ids, $byLink, $user, $tries > 1);
        if (null === $accepted) {
            // With a link the other servers were not asked yet.
            return self::_accountFor($name, $answers, $byLink ? $others : null, $tries - 1);
        }
        if (!$keepName) {
            $user->set('name', $name);
        }
        return [$user, $accepted];
    }
    /**
     * The accounts that own one of the links of the servers that answered.
     *
     * @param array $links   rows of LDAPIdentity::related()
     * @param array $answers the servers that accepted the person
     *
     * @return array user ids
     */
    private static function _linkOwners(array $links, array $answers)
    {
        $owners = [];
        foreach ($links as $link) {
            foreach ($answers as $answer) {
                if ($link['user'] > 0
                    && $link['external'] === $answer['external']
                    && $link['server'] === (int)$answer['server']->get('id')
                ) {
                    $owners[$link['user']] = $link['user'];
                }
            }
        }
        return $owners;
    }
    /**
     * The account that a person owns by link.
     *
     * A link of the server that answered comes first. The same external ID at
     * another server is the same entry too: two servers of one domain.
     *
     * @param array           $links   rows of LDAPIdentity::related()
     * @param array           $answers the servers that accepted the person
     * @param \FOG\Items\User $named   the account that has the username
     *
     * @throws \Exception when there is more than one, or LDAP does not own it
     * @return \FOG\Items\User not valid when there is none
     */
    private static function _linkedAccount(array $links, array $answers, $named)
    {
        $ids = array_column($answers, 'external');
        $owners = self::_linkOwners($links, $answers);
        foreach ($owners ? [] : $links as $link) {
            if ($link['user'] > 0 && in_array($link['external'], $ids, true)) {
                $owners[$link['user']] = $link['user'];
            }
        }
        $namedId = (int)$named->get('id');
        if (count($owners) > 1 && isset($owners[$namedId]) && self::_isProved($answers)) {
            // The person proved each entry, so each account is theirs.
            $owners = [$namedId];
        }
        if (count($owners) > 1) {
            throw new \Exception(
                'the directory entries are linked to different FOG accounts: ' . implode(', ', $owners),
                self::NOT_THEIRS
            );
        }
        $user = new \FOG\Items\User((int)array_shift($owners));
        if ($user->isValid() && !self::_isOwned($user)) {
            throw new \Exception(
                'the directory entry is linked to FOG account ' . $user->get('id') . ', which LDAP does not own',
                self::NOT_THEIRS
            );
        }
        return $user;
    }
    /**
     * Whether the person proved a password at each server that answered.
     * Kerberos proves a name only.
     *
     * @param array $answers the servers that accepted the person
     *
     * @return bool
     */
    private static function _isProved(array $answers)
    {
        foreach ($answers as $answer) {
            if (!$answer['server']->passwordProved()) {
                return false;
            }
        }
        return true;
    }
    /**
     * Refuses a person without a link when a server gives another kind of ID
     * than the one in its links: the person can have a link of that kind.
     *
     * An entry without an ID is refused only for an account that has a link.
     *
     * @param array $answers the servers that accepted the person
     * @param bool  $hasLink whether the account has a link
     *
     * @throws \Exception when the kinds differ
     * @return void
     */
    private static function _assertSameKind(array $answers, $hasLink)
    {
        $kinds = LDAPIdentity::kinds();
        foreach ($answers as $answer) {
            $stored = $kinds[(int)$answer['server']->get('id')] ?? [];
            $kind = LDAPIdentity::kindOf($answer['external']);
            if (!$stored || in_array($kind, $stored, true)) {
                continue;
            }
            // Without the root entry FOG reads entryUUID. Another stored kind
            // says that the server gave its root entry before.
            $unread = $answer['server']->rootUnread() && array_diff($stored, ['uuid']);
            if ($unread || $hasLink || '' !== $kind) {
                throw new \Exception(
                    $answer['server']->get('name') . ': ' . ($unread ? self::NO_ROOT : self::OTHER_KIND),
                    self::NOT_THEIRS
                );
            }
        }
    }
    /**
     * Refuses a first sign-in when another server has the username for
     * another person. FOG has one account for the name, and it must not
     * depend on who signs in first.
     *
     * Where no server gives an ID there is never a link, so each sign-in comes
     * here. Then a server that does not answer refuses nobody who has an
     * account.
     *
     * @param string          $name    the username
     * @param \FOG\Items\User $user    the account that has the name, if any
     * @param array           $answers the servers that accepted the person
     * @param array           $others  the servers that did not
     *
     * @throws \Exception when there is another person, or a server that has to
     *                    be asked does not answer
     * @return void
     */
    private static function _assertOnePerson($name, $user, array $answers, array $others)
    {
        // The stored name can have other case or accents.
        $names = array_unique([$name, $user->isValid() ? (string)$user->get('name') : $name]);
        $neverLinked = $user->isValid() && !array_filter(array_column($answers, 'external'), 'strlen');
        $found = [];
        $theirs = $answers;
        if (!self::_isProved($answers)) {
            // Kerberos proves a name, so all entries must be the same one.
            $theirs = [$answers[0]];
            foreach (array_slice($answers, 1) as $answer) {
                $found[] = [$answer['server'], ['dn' => $answer['server']->signedInDN(), 'external' => $answer['external']]];
            }
        }
        foreach ($others as $LDAP) {
            // The groups refused the person there, not the password.
            if ($LDAP->passwordProved()) {
                continue;
            }
            $hidden = false;
            $several = '';
            try {
                foreach ($names as $each) {
                    $entries = $LDAP->entriesFor($each);
                    if (count((array)$entries) > 1) {
                        $several = $LDAP->severalEntries($each);
                    }
                    $hidden = $hidden || null === $entries;
                    foreach ((array)$entries as $entry) {
                        $found[] = [$LDAP, $entry];
                    }
                }
            } catch (\Exception $e) {
                $failed = 'could not check ' . $LDAP->get('name') . ': ' . $e->getMessage();
                if ($neverLinked) {
                    error_log('FOG LDAP: ' . $failed);
                } elseif (!self::_isReplica($LDAP, $answers)) {
                    throw new \Exception($failed, self::NOT_THEIRS);
                }
            }
            if ('' !== $several) {
                throw new \Exception($several, self::NOT_THEIRS);
            }
            if ($hidden) {
                error_log(
                    'FOG LDAP: ' . $LDAP->get('name') . ' has no bind account, so FOG cannot see whether it has '
                    . 'another person with the username of a first sign-in'
                );
            }
        }
        foreach ($found as list($LDAP, $entry)) {
            foreach ($theirs as $answer) {
                if (self::_isSameEntry($entry, $answer)) {
                    continue 2;
                }
            }
            throw new \Exception(
                sprintf(
                    'the username %s is one person at %s and another person at %s',
                    $name,
                    $answers[0]['server']->get('name'),
                    $LDAP->get('name')
                ),
                self::NOT_THEIRS
            );
        }
    }
    /**
     * Whether an entry of a server is the entry that another one accepted.
     *
     * @param array $entry  a row of LDAP::entriesFor()
     * @param array $answer the answer of the other server
     *
     * @return bool
     */
    private static function _isSameEntry(array $entry, array $answer)
    {
        // Without an ID only the DN is left.
        return '' === $entry['external'] || '' === $answer['external']
            ? '' !== $entry['dn'] && 0 === strcasecmp($entry['dn'], $answer['server']->signedInDN())
            : $entry['external'] === $answer['external'];
    }
    /**
     * Whether a server that does not answer has the same directory as one
     * that accepted the person. Then it knows no other person.
     *
     * Both must find the same person for a name, and there must be a proof
     * that they have one directory: both gave the same external ID before, or
     * the Active Directory that accepted the person lists the other one.
     *
     * @param \FOG\Plugins\LDAP\Items\LDAP $LDAP    the server
     * @param array                         $answers the servers that accepted
     *
     * @return bool
     */
    private static function _isReplica($LDAP, array $answers)
    {
        foreach ($answers as $answer) {
            if ($LDAP->findsSamePerson($answer['server'])
                && (LDAPIdentity::shareEntry($LDAP->get('id'), $answer['server']->get('id'))
                || self::_listsEach($answer['lists'], $LDAP))
            ) {
                return true;
            }
        }
        return false;
    }
    /**
     * Whether a directory lists every address of a server. An address that it
     * does not list can be another directory.
     *
     * @param callable                      $lists says it for one address
     * @param \FOG\Plugins\LDAP\Items\LDAP $LDAP  the server
     *
     * @return bool
     */
    private static function _listsEach(callable $lists, $LDAP)
    {
        $addresses = $LDAP::addresses($LDAP->get('address'));
        foreach ($addresses as $address) {
            if (!$lists($address)) {
                return false;
            }
        }
        return [] !== $addresses;
    }
    /**
     * Decides about each server, creates the account when there is none, and
     * stores the new links. Runs in a transaction.
     *
     * @param string          $name     the username
     * @param array           $answers  the servers that accepted the person
     * @param array           $ids      their external IDs
     * @param bool            $needLink whether a link found the account
     * @param \FOG\Items\User $user     the account. A new one is stored here
     * @param int             $server   with domains: the one server that links
     *                                  count for. 0 for each server
     *
     * @throws \Exception when the sign-in is refused
     * @return array the answers that count
     */
    private static function _linkAnswers($name, array $answers, array $ids, $needLink, &$user, $server = 0)
    {
        $userId = (int)$user->get('id');
        if ($userId > 0) {
            // Another sign-in to this account waits here, and then reads the
            // links that this one stored.
            $locked = LDAPDatabase::readRows(
                'SELECT `uId` FROM `users` WHERE `uId` = :id '
                . 'AND `uAuthSource` = :source FOR UPDATE',
                ['id' => $userId, 'source' => self::AUTH_SOURCE]
            );
            if (!$locked) {
                throw new \Exception('the account changed during this sign-in');
            }
        }
        $links = LDAPIdentity::related($userId, $ids, $server);
        if ($userId < 1 && array_filter(array_column($links, 'user'))) {
            throw new \Exception('another sign-in linked the directory entry', self::TAKEN);
        }
        $own = [];
        $owners = [];
        foreach ($links as $link) {
            if ($link['user'] < 1) {
                continue;
            }
            $owners[$link['external']][$link['user']] = true;
            if ($link['user'] === $userId) {
                $own[$link['server']] = $link['external'];
            }
        }
        // Kerberos proves a name, so one server cannot vouch for the entry that
        // another one has.
        $confirmed = false;
        foreach (self::_isProved($answers) ? $answers : [] as $answer) {
            $confirmed = $confirmed || self::_isOwnLink($own, $answer);
        }
        // Read under the lock, because the link below makes FOG forget them.
        $past = [];
        foreach ($own || $userId < 1 ? [] : LDAPPastLink::forUser($userId, !$server) as $row) {
            $past[] = [(string)$row['domain'], (string)$row['external']];
        }
        $domains = $past ? LDAP::domains() : [];
        $accepted = [];
        $new = [];
        $refused = [];
        foreach ($answers as $answer) {
            $external = $answer['external'];
            $reason = '';
            $isNew = '' !== $external && !self::_isOwnLink($own, $answer);
            if ($past && !in_array([$domains[(int)$answer['server']->get('id')] ?? '', $external], $past, true)) {
                $reason = 'the account is reserved by a removed link. An administrator can remove '
                    . 'the past link on the Directory Links tab of the user';
            } elseif ('' === $external) {
                if ($own && !$confirmed) {
                    $reason = 'the server gives no external ID, and the account has a link';
                }
            } elseif (!$isNew) {
                // The account is linked to this entry.
                $reason = '';
            } elseif (array_diff_key($owners[$external] ?? [], [$userId => true])) {
                $reason = 'the directory entry is linked to FOG account '
                    . implode(', ', array_keys(array_diff_key($owners[$external], [$userId => true])));
            } elseif (isset($own[(int)$answer['server']->get('id')])) {
                $stored = $own[(int)$answer['server']->get('id')];
                $reason = LDAPIdentity::kindOf($stored) === LDAPIdentity::kindOf($external)
                    ? 'the account is linked to another entry of this server'
                    : self::OTHER_KIND;
            } elseif ($own && !$confirmed && ($server || !in_array($external, $own, true))) {
                $reason = 'the account has links, and none for this server';
            }
            if ('' !== $reason) {
                $refused[] = $answer['server']->get('name') . ': ' . $reason;
                continue;
            }
            $accepted[] = $answer;
            if ($isNew) {
                $new[] = $answer;
            }
        }
        // Without a link of the account there is only the name. Then one
        // server that knows better refuses the sign-in.
        if (!$accepted || (!$own && ($refused || $needLink))) {
            throw new \Exception(
                implode('; ', $refused) ?: 'the link of the account is gone',
                self::NOT_THEIRS
            );
        }
        foreach ($refused as $reason) {
            error_log('FOG LDAP: a server does not count for FOG account ' . $userId . ': ' . $reason);
        }
        if ($userId < 1) {
            $user = self::_createUser($name);
        }
        // An API-only account never signs in here.
        if ($user->isAPIOnly()) {
            return $accepted;
        }
        foreach ($new ? $links : [] as $link) {
            if ($link['user'] < 1) {
                // A link of a deleted account, on a FOG without its key.
                self::$DB->query(
                    'DELETE FROM `ldapIdentity` WHERE `liID` = :id',
                    [],
                    ['id' => $link['id']]
                );
            }
        }
        foreach ($new as $answer) {
            // The server can be gone since it was asked, and no page shows a
            // link without its server. The lock keeps it until the COMMIT.
            if (!LDAPDatabase::readRows(
                'SELECT `lsID` FROM `LDAPServers` WHERE `lsID` = :id LOCK IN SHARE MODE',
                ['id' => (int)$answer['server']->get('id')]
            )) {
                throw new \Exception('an LDAP server was deleted during this sign-in');
            }
            LDAPIdentity::link(
                $answer['server']->get('id'),
                $answer['external'],
                $name,
                $user->get('id')
            );
        }
        return $accepted;
    }
    /**
     * Whether the account is linked to the entry that a server accepted.
     *
     * @param array $own    the external IDs of the account, by server
     * @param array $answer the answer of the server
     *
     * @return bool
     */
    private static function _isOwnLink(array $own, array $answer)
    {
        return ($own[(int)$answer['server']->get('id')] ?? null) === $answer['external'];
    }
    /**
     * Creates the account of a directory user who has none.
     *
     * The directory servers were asked since the name was looked up, and an
     * account can take the name in that time. The normal save() of a new
     * object updates the row that has the name, so this inserts and fails
     * when the name exists.
     *
     * It starts without API access, because the column defaults to on.
     * provisionFromDirectory() then stores what the directory allows.
     *
     * @param string $name the username
     *
     * @throws \Exception when there is no new account
     * @return \FOG\Items\User the stored account
     */
    private static function _createUser($name)
    {
        $taken = new \Exception('another account took the name', self::TAKEN);
        $new = (new \FOG\Items\User())
            ->set('name', $name)
            ->set('authsource', self::AUTH_SOURCE)
            ->set('api', '0')
            // Never the directory password: only something that no typed
            // password can match.
            ->set('password', self::getToken(64));
        if (method_exists($new, 'plainInsert')) {
            try {
                $saved = $new->plainInsert()->save();
            } catch (\FOG\Exception\DuplicateKey $e) {
                throw $taken;
            }
        } else {
            // FOG 1.6: insert the name first, then save() by the id.
            try {
                self::$DB->query(
                    'INSERT INTO `users` (`uName`, `uPass`, `uAuthSource`, `uAllowAPI`) '
                    . 'VALUES (:name, :pass, :source, :api)',
                    [],
                    [
                        'name' => $name,
                        'pass' => $new->get('password'),
                        'source' => self::AUTH_SOURCE,
                        'api' => $new->get('api')
                    ]
                );
            } catch (\PDOException $e) {
                throw self::TAKEN === (int)self::$DB->errorCode ? $taken : $e;
            }
            $saved = $new->set('id', self::$DB->insertId())->save();
            // save() does this for an account that has no id yet.
            if (!\FOG\Auth\SiteScope::sitesInUse()) {
                \FOG\Auth\SiteScope::joinCatchAll((int)$new->get('id'));
            }
        }
        if (!$saved) {
            throw new \Exception('database error');
        }
        $stored = new \FOG\Items\User((int)$new->get('id'));
        if (!$stored->isValid() || $stored->get('name') !== $name) {
            throw new \Exception('the database stored a different name');
        }
        return $stored;
    }
    /**
     * Ends what LDAP gave to a person who is in no mapped group any more.
     *
     * Only when every server gave a definite answer: it proved the person and
     * found no mapped group, or it has no entry with the username. Then the
     * account loses the roles and user groups on its LDAPUserGrant record, and
     * its API access, API tokens, OAuth clients and remembered sign-ins stop.
     * What an administrator gave by hand stays.
     *
     * @param string $name    the username
     * @param array  $noGroup the servers that proved the person and found no
     *                        mapped group, as rows of server and external
     * @param array  $others  every server that did not accept the person
     * @param array|null $pick the result of _pickEntry()
     *
     * @return void
     */
    private static function _endRights($name, array $noGroup, array $others, $pick = null)
    {
        if (!$noGroup) {
            return;
        }
        $userId = 0;
        try {
            if ($pick && $pick['several']) {
                // Only the link says whose account it is, and with that link
                // alone no other server has a say.
                $user = self::_linkedAccount(
                    LDAPIdentity::related(0, array_filter([$noGroup[0]['external']], 'strlen'), $pick['server']),
                    $noGroup,
                    new \FOG\Items\User(0)
                );
                if ($pick['account'] && (int)$user->get('id') !== $pick['account']) {
                    return;
                }
                $others = [];
            } else {
                $user = self::_accountWithoutGroups($name, $noGroup);
            }
            $userId = (int)$user->get('id');
            if ($userId < 1) {
                return;
            }
            $prior = self::_priorGrants($userId);
            if (!array_filter($prior) && !$user->get('api') && !array_filter(self::_credentials($userId))) {
                return;
            }
            self::_assertNoServerLeft([$name, (string)$user->get('name')], $userId, $noGroup, $others);
            // The directory decides here, not an account that is signed in.
            $signIn = [\FOG\Auth\Authorization::class, 'asSignIn'];
            $work = static function () use ($userId) {
                return self::_takeRights($userId);
            };
            $done = is_callable($signIn) ? $signIn($work) : $work();
        } catch (\Exception $e) {
            error_log(
                'FOG LDAP: a person is in no mapped group, and the rights of FOG account ' . $userId . ' stay: '
                . ($e instanceof \PDOException ? 'database error' : $e->getMessage())
            );
            return;
        }
        if ($done['kept']) {
            error_log(
                'FOG LDAP: FOG account ' . $userId . ' is in no mapped group and keeps ' . implode(', ', $done['kept'])
                . ', because no other administrator is left'
            );
        }
        unset($done['kept']);
        if (array_filter($done)) {
            LDAPIdentity::audit(
                'ldap.rights.ended',
                $user,
                [
                    'name' => $name,
                    'servers' => array_map(static function ($answer) {
                        return (string)$answer['server']->get('name');
                    }, $noGroup),
                    'reason' => 'in no mapped group'
                ] + $done
            );
        }
    }
    /**
     * The account of a person whom the groups refused.
     *
     * By link, or by name for an account that has no link, as in a sign-in.
     *
     * @param string $name    the username
     * @param array  $noGroup the servers that proved the person
     *
     * @throws \Exception when it is not clear which account it is
     * @return \FOG\Items\User not valid when there is none
     */
    private static function _accountWithoutGroups($name, array $noGroup)
    {
        $named = self::_byName($name);
        $links = LDAPIdentity::related(
            $named->get('id'),
            array_filter(array_column($noGroup, 'external'), 'strlen')
        );
        $user = self::_linkedAccount($links, $noGroup, $named);
        if ($user->isValid()) {
            return $user;
        }
        if (!$named->isValid()
            || in_array((int)$named->get('id'), array_column($links, 'user'), true)
            || !self::_isSameName($named->get('name'), $name)
            || LDAPPastLink::forUser($named->get('id'), true)
        ) {
            // The account of somebody else.
            return new \FOG\Items\User(0);
        }
        self::_assertSameKind($noGroup, false);
        return $named;
    }
    /**
     * Refuses while a server can still give the person rights.
     *
     * @param array $names   the names of the person
     * @param int   $userId  the account
     * @param array $noGroup the servers that proved the person and found no
     *                       mapped group
     * @param array $others  every server that did not accept the person
     *
     * @throws \Exception with the reason
     * @return void
     */
    private static function _assertNoServerLeft(array $names, $userId, array $noGroup, array $others)
    {
        $proved = [];
        foreach ($noGroup as $answer) {
            $proved[(int)$answer['server']->get('id')] = $answer['external'];
        }
        foreach (LDAPIdentity::related($userId, []) as $link) {
            if ($link['external'] !== ($proved[$link['server']] ?? null)) {
                throw new \Exception('the account is linked to an entry that no server refused now');
            }
        }
        foreach ($others as $LDAP) {
            if ($LDAP->inNoMappedGroup()) {
                continue;
            }
            foreach (array_unique($names) as $name) {
                // null is a server that does not say it.
                if ([] !== $LDAP->entriesFor($name)) {
                    throw new \Exception($LDAP->get('name') . ' can have the person too');
                }
            }
        }
    }
    /**
     * The API tokens, OAuth clients and remembered sign-ins that work.
     *
     * @param int $userId the account
     *
     * @throws \Exception when the database cannot answer
     * @return array lists of ids, by class name
     */
    private static function _credentials($userId)
    {
        $queries = [
            'APIToken' => 'SELECT `atID` AS `id` FROM `apiTokens` WHERE `atUserID` = :user AND `atEnabled` = \'1\'',
            'OAuthClient' => 'SELECT `ocID` AS `id` FROM `oauthClients` WHERE `ocUserID` = :user AND `ocEnabled` = \'1\'',
            'UserAuth' => 'SELECT `uaID` AS `id` FROM `userAuths` WHERE `uaUserID` = :user'
        ];
        $found = [];
        foreach ($queries as $class => $sql) {
            // FOG 1.6 does not have each of them.
            $found[$class] = class_exists('FOG\\Items\\' . $class)
                ? array_column(LDAPDatabase::readRows($sql, ['user' => (int)$userId]), 'id')
                : [];
        }
        return $found;
    }
    /**
     * Whether FOG has an administrator after a change, also one who can use
     * the web interface.
     *
     * No when core cannot read it.
     *
     * @param array $changes the change, for Authorization::adminExistsGiven()
     *
     * @return bool
     */
    private static function _adminRemains(array $changes)
    {
        return \FOG\Auth\Authorization::adminExistsGiven($changes)
            && \FOG\Auth\Authorization::adminExistsGiven(['interactiveOnly' => true] + $changes);
    }
    /**
     * Takes the rights that LDAP gave, but never the last administrator.
     *
     * The tokens are disabled and not deleted, as an administrator does it.
     *
     * @param int $userId the account
     *
     * @throws \Exception when nothing was changed
     * @return array what was taken: roles, usergroups, api, tokens, clients
     *               and remembered; and kept, as text
     */
    private static function _takeRights($userId)
    {
        $done = [];
        LDAPDatabase::holdAdminLock();
        LDAPDatabase::inTransaction(static function () use ($userId, &$done) {
            $locked = LDAPDatabase::readRows(
                'SELECT `uId` FROM `users` WHERE `uId` = :id '
                . 'AND `uAuthSource` = :source FOR UPDATE',
                ['id' => $userId, 'source' => self::AUTH_SOURCE]
            );
            if (!$locked) {
                throw new \Exception('the account changed during this sign-in');
            }
            $user = new \FOG\Items\User($userId);
            $prior = self::_priorGrants($userId);
            $left = $keep = $done = [];
            foreach (['roles', 'usergroups'] as $kind) {
                $left[$kind] = array_map('strval', (array)$user->get($kind));
                $keep[$kind] = $done[$kind] = [];
            }
            $done['kept'] = [];
            foreach (['roles', 'usergroups'] as $kind) {
                foreach (array_intersect($prior[$kind], $left[$kind]) as $id) {
                    $without = [$kind => array_values(array_diff($left[$kind], [$id]))] + $left;
                    if (self::_adminRemains([
                        'userRoles' => [$userId => $without['roles']],
                        'userGroups' => [$userId => $without['usergroups']]
                    ])) {
                        $left = $without;
                        $done[$kind][] = (int)$id;
                    } else {
                        $keep[$kind][] = $id;
                        $done['kept'][] = ('roles' === $kind ? 'role ' : 'user group ') . $id;
                    }
                }
            }
            $credentials = self::_credentials($userId);
            $stop = self::_adminRemains(['excludeUsers' => [$userId]]);
            if (!$stop && ($user->get('api') || array_filter($credentials))) {
                $done['kept'][] = 'its API access and remembered sign-ins';
            }
            $done['api'] = $stop && (bool)$user->get('api');
            self::_syncTargets($user, $keep['roles'], $keep['usergroups']);
            if ($done['api']) {
                // This also stops the token on the account itself.
                $user->set('api', '0');
            }
            if ($done['api'] || $done['roles'] || $done['usergroups']) {
                if (!$user->save()) {
                    throw new \Exception('database error');
                }
            }
            if (array_filter($prior)) {
                self::_recordGrants($user, $keep['roles'], $keep['usergroups']);
            }
            foreach (['tokens' => 'APIToken', 'clients' => 'OAuthClient'] as $kind => $class) {
                $done[$kind] = $stop ? array_map('intval', $credentials[$class]) : [];
                $class = 'FOG\\Items\\' . $class;
                foreach ($done[$kind] as $id) {
                    // It can be off already: a client stops its own tokens.
                    (new $class($id))->setEnabled(false);
                }
            }
            $done['remembered'] = $stop ? count($credentials['UserAuth']) : 0;
            if ($stop) {
                self::$DB->query('DELETE FROM `userAuths` WHERE `uaUserID` = :user', [], ['user' => $userId]);
                if (array_filter(self::_credentials($userId))) {
                    throw new \Exception('the credentials of the account could not be stopped');
                }
            }
        });
        return $done;
    }
    /**
     * Records why a person whom a directory knows gets no account.
     *
     * @param string     $name    the username
     * @param array      $answers the servers that accepted the person, or
     *                            those that have several entries for the name
     * @param \Exception $why     the reason
     *
     * @return void
     */
    private static function _refuse($name, array $answers, $why)
    {
        $reason = $why instanceof \PDOException ? 'database error' : $why->getMessage();
        self::_logRefusal($reason);
        $servers = [];
        foreach ($answers as $answer) {
            $servers[] = [
                'server' => (string)$answer['server']->get('name'),
                'id' => $answer['external']
            ];
        }
        LDAPIdentity::audit(
            'ldap.signin.refused',
            self::_byName($name),
            ['name' => $name, 'servers' => $servers, 'reason' => $reason],
            $name
        );
    }
    /**
     * Logs why a directory user gets no account.
     *
     * Without the name: a person can type a password in its place.
     *
     * @param string $reason the reason
     *
     * @return void
     */
    private static function _logRefusal($reason)
    {
        error_log('FOG LDAP: a directory user was refused: ' . $reason);
    }
    /**
     * The roles and user groups a set of matched groups grants.
     *
     * One query per target kind, joining the group table to its
     * association table, rather than one query per group.
     *
     * Raw bound SQL rather than Route::getIds() on purpose: _buildSql()
     * turns '*' and '+' in a scalar filter value into a SQL LIKE wildcard,
     * and both are legal in an LDAP group name ('+' separates the parts of
     * a multi-valued RDN), so a group named "Techs+Chicago" would match
     * mappings it must not.
     *
     * @param int   $serverId the LDAP server the names came from
     * @param array $groups   the matched directory group names
     *
     * @return array ['roles' => [...], 'usergroups' => [...]]
     */
    private static function _targetsForGroups($serverId, array $groups)
    {
        $out = [
            'roles' => [],
            'usergroups' => []
        ];
        $groups = array_values(
            array_filter(
                array_map('trim', $groups),
                'strlen'
            )
        );
        if (empty($groups)) {
            return $out;
        }
        $names = [];
        $binds = ['server' => (int)$serverId];
        foreach ($groups as $index => $group) {
            $key = 'g' . $index;
            $names[] = ':' . $key;
            $binds[$key] = $group;
        }
        $in = implode(',', $names);
        $queries = [
            'roles' => 'SELECT `lgraRoleID` AS `target` '
                . 'FROM `ldapGroupRoleAssoc` '
                . 'INNER JOIN `LDAPGroups` ON `lgID` = `lgraGroupID` '
                . 'WHERE `lgServerID` = :server AND `lgName` IN (' . $in . ')',
            'usergroups' => 'SELECT `lgugUserGroupID` AS `target` '
                . 'FROM `ldapGroupUserGroupAssoc` '
                . 'INNER JOIN `LDAPGroups` ON `lgID` = `lgugGroupID` '
                . 'WHERE `lgServerID` = :server AND `lgName` IN (' . $in . ')'
        ];
        foreach ($queries as $kind => $sql) {
            $out[$kind] = self::_targetIds($sql, $binds);
        }
        return $out;
    }
    /**
     * Runs a target-id query and returns the ids it produced.
     *
     * @param string $sql   the query to run
     * @param array  $binds the bound values
     *
     * @return array
     */
    private static function _targetIds($sql, array $binds)
    {
        try {
            $rows = self::$DB
                ->query($sql, [], $binds)
                ->fetch('', 'fetch_all')
                ->get();
        } catch (\Exception $e) {
            error_log(
                sprintf(
                    '%s %s() %s: %s',
                    _('Plugin'),
                    __METHOD__,
                    _('Could not read the group mappings'),
                    $e->getMessage()
                )
            );
            return [];
        }
        /**
         * PDODB reports a failed query as false rather than throwing
         * (throwOnQueryError is off), and (array)false is [false], not [].
         */
        if (!is_array($rows)) {
            return [];
        }
        $ids = [];
        foreach ($rows as $row) {
            $id = trim((string)($row['target'] ?? ''));
            if ('' !== $id && '0' !== $id) {
                $ids[] = $id;
            }
        }
        return array_values(array_unique($ids));
    }
    /**
     * What this plugin previously granted one user.
     *
     * @param int $userId the user being authenticated
     *
     * @return array ['roles' => [...], 'usergroups' => [...]]
     */
    private static function _priorGrants($userId)
    {
        $out = [
            'roles' => [],
            'usergroups' => []
        ];
        if ((int)$userId < 1) {
            return $out;
        }
        try {
            $rows = self::$DB
                ->query(
                    'SELECT `lugTargetType`, `lugTargetID` '
                    . 'FROM `ldapUserGrant` WHERE `lugUserID` = :user',
                    [],
                    ['user' => (int)$userId]
                )
                ->fetch('', 'fetch_all')
                ->get();
        } catch (\Exception $e) {
            error_log(
                sprintf(
                    '%s %s() %s: %s',
                    _('Plugin'),
                    __METHOD__,
                    _('Could not read the recorded grants'),
                    $e->getMessage()
                )
            );
            return $out;
        }
        /**
         * PDODB reports a failed query as false rather than throwing
         * (throwOnQueryError is off), and (array)false is [false], not [].
         */
        if (!is_array($rows)) {
            return $out;
        }
        foreach ($rows as $row) {
            $id = trim((string)($row['lugTargetID'] ?? ''));
            if ('' === $id || '0' === $id) {
                continue;
            }
            $kind = (
                LDAPUserGrant::TARGET_USERGROUP
                === (string)($row['lugTargetType'] ?? '')
                ? 'usergroups'
                : 'roles'
            );
            $out[$kind][] = $id;
        }
        $out['roles'] = array_values(array_unique($out['roles']));
        $out['usergroups'] = array_values(array_unique($out['usergroups']));
        return $out;
    }
    /**
     * Replaces the record of what this plugin granted one user.
     *
     * Written after the save, because a first-time user has no id until
     * then. Delete-then-insert rather than a diff: the set is tiny, and
     * rewriting it wholesale means the record cannot drift out of step
     * with what was actually applied.
     *
     * @param User  $userObj  the user that was just saved
     * @param array $roleIds  the roles this login granted
     * @param array $groupIds the user groups this login granted
     *
     * @return void
     */
    private static function _recordGrants($userObj, array $roleIds, array $groupIds)
    {
        $userId = (int)$userObj->get('id');
        if ($userId < 1) {
            return;
        }
        try {
            self::$DB->query(
                'DELETE FROM `ldapUserGrant` WHERE `lugUserID` = :user',
                [],
                ['user' => $userId]
            );
            $targets = [
                LDAPUserGrant::TARGET_ROLE => $roleIds,
                LDAPUserGrant::TARGET_USERGROUP => $groupIds
            ];
            foreach ($targets as $type => $ids) {
                foreach (array_unique($ids) as $id) {
                    if ((int)$id < 1) {
                        continue;
                    }
                    self::$DB->query(
                        'INSERT IGNORE INTO `ldapUserGrant` '
                        . '(`lugUserID`, `lugTargetType`, `lugTargetID`) '
                        . 'VALUES (:user, :type, :target)',
                        [],
                        [
                            'user' => $userId,
                            'type' => $type,
                            'target' => (int)$id
                        ]
                    );
                }
            }
        } catch (\Exception $e) {
            error_log(
                sprintf(
                    '%s %s() %s: %s',
                    _('Plugin'),
                    __METHOD__,
                    _('Could not record the granted targets'),
                    $e->getMessage()
                )
            );
        }
    }
    /**
     * Makes the directory authoritative over this plugin's own grants.
     *
     * What the directory says is recomputed on each login, so removing
     * someone from an LDAP group downgrades them the next time they sign
     * in. Anything an admin attached by hand is left alone -- without that
     * carve-out the sync would silently revoke deliberate grants, and an
     * admin would have no way to give an LDAP user anything extra.
     *
     * The managed set is the union of what this plugin previously recorded
     * for this user and what the directory grants now. Reading it from the
     * record rather than from the mapping tables is what makes removing a
     * mapping actually revoke: a target with no mappings left is still in
     * the record, so it is still this plugin's to take away.
     *
     * A user whose record predates that table simply has nothing recorded,
     * so their first sign in after the upgrade revokes nothing and writes
     * the record; from the next one on, revocation is exact. Schema step 18
     * seeds the record for existing users so even that first sign in
     * behaves.
     *
     * Reading get('roles') and get('usergroups') here is also what arms the
     * sync: assocSetter() no-ops on an association that was never loaded or
     * set, so both reads are load-bearing, not just informational.
     *
     * @param User  $userObj  the user being authenticated
     * @param array $roleIds  the role ids this login earns
     * @param array $groupIds the user group ids this login earns
     *
     * @return void
     */
    private static function _syncTargets($userObj, array $roleIds, array $groupIds)
    {
        $prior = self::_priorGrants((int)$userObj->get('id'));
        $managedRoles = array_merge(
            $prior['roles'],
            array_map('strval', $roleIds)
        );
        $managedGroups = array_merge(
            $prior['usergroups'],
            array_map('strval', $groupIds)
        );

        $current = array_map('strval', (array)$userObj->get('roles'));
        $roles = array_diff($current, $managedRoles);
        $roles = array_merge($roles, array_map('strval', $roleIds));
        $userObj->set('roles', array_values(array_unique($roles)));

        $current = array_map('strval', (array)$userObj->get('usergroups'));
        $groups = array_diff($current, $managedGroups);
        $groups = array_merge($groups, array_map('strval', $groupIds));
        $userObj->set('usergroups', array_values(array_unique($groups)));
    }
    /**
     * Maps this plugin's legacy uType sentinels back onto core's 0/1.
     *
     * Retained for exactly one caller: FOGBase::isSchemaAdmin()'s fallback
     * for a database still below the schema step that backfills roles. On
     * such an install a directory administrator's row predates both the
     * role tables and the authsource stamp, and 990 is the only evidence
     * of what the account was -- without this mapping that admin could not
     * reach the schema updater to create the tables in the first place.
     *
     * Nothing writes 990/991 any more, and that fallback retires itself
     * once the backfill runs, so this goes inert on its own.
     *
     * @param mixed $arguments the item to adjust
     *
     * @return void
     */
    public function setLdapType($arguments)
    {
        if ($arguments['type'] == self::LDAP_ADMIN) {
            $arguments['type'] = 0;
        } elseif ($arguments['type'] == self::LDAP_MOBILE) {
            $arguments['type'] = 1;
        }
    }
}
