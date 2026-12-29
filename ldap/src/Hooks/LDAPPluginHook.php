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
     * The reason when an entry with the username can be the person's.
     */
    const NO_ID = 'the entry with the username has no external ID, so it can be the same person';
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
     * With a chosen domain its server is asked first, and it has to accept the
     * person. Without one every server is asked for the name as typed. When that
     * refuses a name that ends with a domain, it is as with that domain chosen.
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
        $user = (string)$username;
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
        try {
            $tmpUser = self::_byName($user);
        } catch (\Exception $e) {
            self::_logRefusal($e->getMessage());
            return null;
        }
        if ('' === $domain && $tmpUser->isValid() && !self::_isOwned($tmpUser)) {
            $foreign = true;
            return null;
        }
        try {
            $at = $anyServer ? null : self::_serverOf($user, $domain);
        } catch (\Exception $e) {
            self::_logRefusal($e->getMessage());
            return null;
        }
        /**
         * The sql_mode of the server applies. Without a strict mode MySQL
         * cuts a name that the column cannot hold and does not say so: at
         * 255 characters, or at the first 4-byte character. The cut name can
         * be the name of a different account, so such a name never gets an
         * account.
         */
        if (!$tmpUser->isValid()
            && (trim($user) !== $user
            || 1 !== preg_match('/^[\x{0}-\x{FFFF}]{1,255}$/Du', $user))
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
        $ask = self::_askOnce($askServer);
        $servers = [];
        foreach (\FOG\Router\Route::getList('ldap') as $row) {
            $servers[] = (int)$row->id;
        }
        $account = '' === $domain ? self::_accept($user, $ask, $servers, $hasLinks, !$at, $foreign) : null;
        if (!$account && $at) {
            $account = self::_acceptAt($at, $user, $ask, $servers, $hasLinks);
        }
        return $account ? self::_syncAccount(...$account) : null;
    }
    /**
     * Asks each server only once for a name.
     *
     * A server object holds what the last question gave, so each question has
     * its own one.
     *
     * @param callable $askServer as for provisionFromDirectory()
     *
     * @return callable receives the id of a server and a name, and returns
     *                  the server, what $askServer returned, and the name
     */
    private static function _askOnce(callable $askServer)
    {
        $asked = [];
        return static function ($server, $name) use ($askServer, &$asked) {
            if (!isset($asked[$server][$name])) {
                $LDAP = new LDAP($server);
                $asked[$server][$name] = [$LDAP, $askServer($LDAP, $name), $name];
            }
            return $asked[$server][$name];
        };
    }
    /**
     * Asks every server for the typed name, and finds or creates the account.
     *
     * @param string   $user     the username
     * @param callable $ask      the result of _askOnce()
     * @param array    $servers  the ids of the servers
     * @param bool     $hasLinks whether the table of the links exists
     * @param bool     $isLast   whether _acceptAt() does not follow
     * @param bool     $foreign  as for provisionFromDirectory()
     *
     * @return array|null the account and the answers that count, or null
     */
    private static function _accept($user, callable $ask, array $servers, $hasLinks, $isLast, &$foreign)
    {
        $answers = [];
        try {
            list($answers, $others, $several, $noGroup) = self::_askServers(static function ($server) use ($ask, $user) {
                return $ask($server, $user);
            }, $servers, $hasLinks);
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
                self::_endRights($user, $noGroup, $others);
                return null;
            }
            list($tmpUser, $accepted) = self::_accountAt(null, $user, $answers, $hasLinks ? $others : null, $isLast ? $ask : null);
        } catch (\Exception $e) {
            $foreign = self::NOT_THEIRS === $e->getCode();
            self::_refuse($user, $answers, $e);
            return null;
        }
        return [$tmpUser, self::_noteUnread($answers, $accepted)];
    }
    /**
     * Asks the server of a domain first, and finds or creates the account.
     *
     * With a chosen domain, no other server gets the password when it refuses.
     * With a typed one, every server was asked before.
     *
     * @param array    $at       the result of _serverOf()
     * @param string   $user     the username
     * @param callable $ask      the result of _askOnce()
     * @param array    $servers  the ids of the servers
     * @param bool     $hasLinks whether the table of the links exists
     *
     * @return array|null the account and the answers that count, or null
     */
    private static function _acceptAt(array $at, $user, callable $ask, array $servers, $hasLinks)
    {
        if (!LDAP::keepsAccount()) {
            self::_logRefusal('this version of FOG cannot sign in with a domain. Update FOG');
            return null;
        }
        if (!self::_isUsername($user)) {
            self::_logRefusal('the name is not a valid FOG username');
            return null;
        }
        $answers = [];
        try {
            $pick = self::_askFirst(self::_nameAt(new LDAP($at['server']), $at['domain'], $user), $ask);
            list($answers, , $several, $noGroup) = self::_askServers(static function ($server) use ($ask, $pick) {
                return $ask($server, $pick['name']);
            }, [$at['server']], $hasLinks);
            if (!$answers) {
                if ($several) {
                    self::_refuse($user, $several, new \Exception($several[0]['server']->nameRefusal()));
                }
                self::_endRights($pick['name'], $noGroup, array_map(static function ($server) {
                    return new LDAP($server);
                }, $servers));
                return null;
            }
            $askNext = self::_askNext($pick, $answers[0]['external'], $ask);
            list($answers, $others) = self::_askServers($askNext, $servers, $hasLinks);
            list($sure, $unsure) = self::_sameQuestion($pick, $answers);
            foreach ($unsure as $answer) {
                // It is asked again, without the password, who has the name.
                $others[] = new LDAP($answer['server']->get('id'));
            }
            list($tmpUser, $accepted) = self::_accountAt($pick, $user, $sure, $hasLinks ? $others : null, $ask);
            if ($unsure) {
                $accepted = self::_addRights((int)$tmpUser->get('id'), $user, $answers, $accepted);
            }
        } catch (\Exception $e) {
            // Core must not compare the password itself, so the caller does
            // not set $foreign.
            self::_refuse($user, $answers, $e);
            return null;
        }
        return [$tmpUser, self::_noteUnread($answers, $accepted)];
    }
    /**
     * Adds the servers that name no account and get no link, but give the
     * rights that the typed name gives this account without a domain.
     *
     * @param int    $userId   the account
     * @param string $typed    the username as typed
     * @param array  $answers  the servers that accepted the person
     * @param array  $accepted those that count
     *
     * @throws \Exception when the database cannot answer
     * @return array the answers that count, in the order of the servers: the
     *               first one decides about API access
     */
    private static function _addRights($userId, $typed, array $answers, array $accepted)
    {
        $same = array_filter($answers, static function ($answer) use ($typed) {
            return self::_isSameName($answer['name'], $typed);
        });
        $links = LDAPIdentity::related($userId, array_filter(array_column($same, 'external'), 'strlen'));
        $counted = self::_countAnswers($userId, $same, $links);
        // Without a link nothing says that they mean this account.
        $accepted = array_merge($accepted, $counted['own'] ? $counted['accepted'] : []);
        return array_values(array_filter($answers, static function ($answer) use ($accepted) {
            return self::_answerOf($answer['server'], $accepted);
        }));
    }
    /**
     * Adds the servers that gave no ID that FOG can trust to those that gave
     * no definite answer: the ones before the first server that counts, whose
     * root entry was not read.
     *
     * @param array $answers  the servers that accepted the person
     * @param array $accepted those that count
     *
     * @return array $accepted
     */
    private static function _noteUnread(array $answers, array $accepted)
    {
        foreach ($answers as $answer) {
            if ($answer['server'] === $accepted[0]['server']) {
                break;
            }
            if ($answer['server']->rootUnread()) {
                $accepted[0]['silent'][] = $answer['server']->get('name');
            }
        }
        return $accepted;
    }
    /**
     * Asks the server of a domain for one name, or for two.
     *
     * @param array    $pick the result of _nameAt()
     * @param callable $ask  the result of _askOnce()
     *
     * @return array $pick with the name that was asked last
     */
    private static function _askFirst(array $pick, callable $ask)
    {
        list($LDAP, $answer) = $ask((int)$pick['server']->get('id'), $pick['name']);
        if ('' !== $pick['other'] && self::_isUnknown($LDAP, $answer)) {
            // The server did not say which of the names it has.
            $pick['whole'] = $pick['other'] . substr($pick['whole'], strlen($pick['short']));
            $pick['short'] = $pick['name'] = $pick['other'];
            $ask((int)$pick['server']->get('id'), $pick['name']);
        }
        return $pick;
    }
    /**
     * Parts the servers that say who the person is from the others.
     *
     * A password can fit under another name, for another person. So a server
     * says it only when it was asked for the same name as the server of the
     * domain, or gives the same ID.
     *
     * @param array $pick    the result of _askFirst()
     * @param array $answers the servers that accepted the person
     *
     * @return array the answers that say it, and the others
     */
    private static function _sameQuestion(array $pick, array $answers)
    {
        $external = self::_answerOf($pick['server'], $answers)['external'];
        $parts = [[], []];
        foreach ($answers as $answer) {
            $isSame = self::_isSameName($answer['name'], $pick['name'])
                || ('' !== $external && $external === $answer['external']);
            $parts[$isSame ? 0 : 1][] = $answer;
        }
        return $parts;
    }
    /**
     * Whether a server definitely refused, and the password was not right.
     * Then it can be asked for another name of the person.
     *
     * @param LDAP       $LDAP   the server
     * @param array|null $answer what it answered
     *
     * @return bool
     */
    private static function _isUnknown($LDAP, $answer)
    {
        return false === ($answer['matched'] ?? null) && $LDAP->answered() && !$LDAP->passwordProved();
    }
    /**
     * How the servers are asked after the one of the domain.
     *
     * They get the name as typed, as without a domain. A server that the
     * account of the entry is linked to can know the name of the first server
     * instead.
     *
     * @param array    $pick     the result of _askFirst()
     * @param string   $external the external ID that the first server gave
     * @param callable $ask      the result of _askOnce()
     *
     * @throws \Exception when the database cannot answer
     * @return callable as for _askServers()
     */
    private static function _askNext(array $pick, $external, callable $ask)
    {
        $first = (int)$pick['server']->get('id');
        $linked = self::_linkedServers($external);
        // When LDAP does not own the account with the typed name, no other
        // server gets it.
        $isForeign = self::_isForeign($pick['typed']);
        return static function ($server) use ($pick, $ask, $first, $linked, $isForeign) {
            if ($server === $first) {
                return $ask($server, $pick['name']);
            }
            $typed = $isForeign ? [new LDAP($server), null, $pick['typed']] : $ask($server, $pick['typed']);
            return in_array($server, $linked, true) && ($isForeign || self::_isUnknown($typed[0], $typed[1]))
                ? $ask($server, $pick['name'])
                : $typed;
        };
    }
    /**
     * Stores what the servers grant to the account.
     *
     * @param \FOG\Items\User $tmpUser the account
     * @param array           $answers the servers that count
     *
     * @return \FOG\Items\User|null the saved account, or null when the group
     *                              mappings or the fallback role cannot be
     *                              read, or the account cannot be stored
     */
    private static function _syncAccount($tmpUser, array $answers)
    {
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
                try {
                    // getSetting() gives nothing for a failed read too, and
                    // that would take the role away.
                    $rows = LDAPDatabase::readRows(
                        'SELECT `settingValue` AS `value` FROM `globalSettings` '
                        . "WHERE `settingKey` = 'FOG_PLUGIN_LDAP_NOMATCH_ROLE'",
                        []
                    );
                } catch (\Exception $e) {
                    self::_logRefusal('could not read the fallback role: ' . $e->getMessage());
                    return null;
                }
                $nomatch = trim((string)($rows[0]['value'] ?? ''));
                if ('' !== $nomatch) {
                    $roleIds[] = $nomatch;
                }
                continue;
            }
            try {
                $targets = self::_targetsForGroups(
                    (int)$LDAP->get('id'),
                    (array)$answer['matched']
                );
            } catch (\Exception $e) {
                self::_logRefusal('could not read the group mappings: ' . $e->getMessage());
                return null;
            }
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
        // On a FOG that keeps an off of an administrator, _applyApi() decides.
        $api = $answers[0]['server']->get('allowapi');
        $isAllowed = (bool)$api;
        if ($answers[0]['silent']) {
            $api = $api && $tmpUser->get('api') ? $api : '0';
            error_log(
                'FOG LDAP: no definite answer from ' . implode(', ', $answers[0]['silent'])
                . ', so this sign-in does not turn on API access for FOG account ' . $tmpUser->get('id')
            );
        }
        // Off first and on last, so an old User API Token never has a new right.
        // directoryApi() saves the whole account, so only the name can be set on it yet:
        // a changed authsource would take the administrator lock after the row.
        if (!$isAllowed && !self::_applyApi($tmpUser, $answers[0])) {
            return null;
        }
        // A lookup that fails answers false. That must not clear a name that
        // an earlier sign-in stored.
        $display = $answers[0]['display']();
        if (false === $display) {
            $display = (string)$tmpUser->get('display') ?: $tmpUser->get('name');
        }
        $tmpUser->set('display', $display);
        if (!LDAP::keepsApiOff()) {
            $tmpUser->set('api', $api);
        }
        // Core checks for a local administrator when somebody sets this, also
        // to the same value.
        if (self::AUTH_SOURCE !== $tmpUser->get('authsource')) {
            $tmpUser->set('authsource', self::AUTH_SOURCE);
        }
        $prior = self::_priorGrants((int)$tmpUser->get('id'));
        $given = ['roles' => array_map('strval', $roleIds), 'usergroups' => array_map('strval', $groupIds)];
        try {
            if (array_filter(self::_toTake($prior, self::_held($tmpUser), $given))) {
                $user = self::_syncLess($tmpUser, $given);
                return $isAllowed ? self::_applyApi($user, $answers[0]) : $user;
            }
            self::_syncTargets($tmpUser, $roleIds, $groupIds, $prior);
            if (!$tmpUser->save()) {
                throw new \Exception('database error');
            }
        } catch (\Exception $e) {
            self::_logRefusal($e instanceof \PDOException ? 'database error' : $e->getMessage());
            return null;
        }
        self::_recordGrants($tmpUser, $roleIds, $groupIds, $prior);
        return $isAllowed ? self::_applyApi($tmpUser, $answers[0]) : $tmpUser;
    }
    /**
     * Applies "Allow API" of the first server that counts. The caller does it
     * before the grants are stored when it is off, and after them when it is
     * on. User::directoryApi() holds the rule.
     *
     * An older FOG stores API access together with the grants.
     *
     * @param \FOG\Items\User $user   the stored account
     * @param array           $answer the first answer that counts
     *
     * @return \FOG\Items\User|null the account, or null when API access cannot
     *                              be read or stored
     */
    private static function _applyApi($user, array $answer)
    {
        if (!LDAP::keepsApiOff()) {
            return $user;
        }
        try {
            // Not sure while a server before it gave no definite answer: that
            // one could be the one that keeps API access off.
            $user->directoryApi((bool)$answer['server']->get('allowapi'), !$answer['silent']);
        } catch (\Exception $e) {
            self::_logRefusal($e instanceof \PDOException ? 'database error' : $e->getMessage());
            return null;
        }
        return $user;
    }
    /**
     * Stores a sign-in that takes something away, but never the last
     * administrator.
     *
     * @param \FOG\Items\User $tmpUser the account, with the fields to store
     * @param array           $given   what the directory gives now: roles and
     *                                 usergroups
     *
     * @throws \Exception when nothing was changed
     * @return \FOG\Items\User the saved account
     */
    private static function _syncLess($tmpUser, array $given)
    {
        $userId = (int)$tmpUser->get('id');
        $user = null;
        $kept = [];
        LDAPDatabase::underAdminLock(static function () use ($userId, $tmpUser, $given, &$user, &$kept) {
            self::_lockAccount($userId);
            $user = self::_byId($userId);
            $prior = self::_priorGrants($userId);
            if (null === $prior) {
                throw new \Exception('database error');
            }
            $held = self::_held($user);
            $all = [];
            foreach ($given as $kind => $ids) {
                $all[$kind] = array_values(array_unique(array_merge($held[$kind], $ids)));
                // Core deletes before it inserts, and refuses the delete when
                // no administrator is left then. So what is new comes first.
                $user->set($kind, $all[$kind]);
            }
            // The lock read the source of the account, and it is LDAP.
            // _applyApi() stores API access on a FOG that keeps an off.
            foreach (LDAP::keepsApiOff() ? ['display'] : ['display', 'api'] as $key) {
                $user->set($key, $tmpUser->get($key));
            }
            if (!$user->save()) {
                throw new \Exception('database error');
            }
            list(, $keep, $kept) = self::_whatGoes($userId, $all, self::_toTake($prior, $held, $given));
            $roleIds = array_merge($given['roles'], $keep['roles']);
            $groupIds = array_merge($given['usergroups'], $keep['usergroups']);
            self::_syncTargets($user, $roleIds, $groupIds, $prior);
            if (!$user->save()) {
                throw new \Exception('database error');
            }
            self::_recordGrants($user, $roleIds, $groupIds, $prior);
        });
        if ($kept) {
            error_log(
                'FOG LDAP: FOG account ' . $userId . ' keeps ' . implode(', ', $kept)
                . ', because no other administrator is left'
            );
        }
        return $user;
    }
    /**
     * What LDAP gave, the account still has, and the directory does not give
     * now.
     *
     * @param array|null $prior the result of _priorGrants()
     * @param array      $held  what the account has: roles and usergroups
     * @param array      $given what the directory gives, likewise
     *
     * @return array likewise
     */
    private static function _toTake($prior, array $held, array $given)
    {
        $take = [];
        foreach ($given as $kind => $ids) {
            $take[$kind] = array_diff(array_intersect($prior[$kind] ?? [], $held[$kind]), $ids);
        }
        return $take;
    }
    /**
     * Asks servers about a person.
     *
     * @param callable $ask      receives the id of a server, and returns what
     *                           the result of _askOnce() does
     * @param array    $servers  the ids of the servers
     * @param bool     $hasLinks whether the table of the links exists
     *
     * @return array the answers of the servers that accepted the person; the
     *               other servers; those with several entries for the name;
     *               and those that found no mapped group
     */
    private static function _askServers(callable $ask, array $servers, $hasLinks)
    {
        $answers = $others = $several = $noGroup = $silent = [];
        foreach ($servers as $server) {
            list($LDAP, $answer, $name) = $ask($server);
            if ('' !== $LDAP->nameRefusal()) {
                $several[] = ['server' => $LDAP, 'external' => ''];
            }
            if (is_array($answer) && false !== $answer['matched']) {
                $answers[] = $answer + [
                    'server' => $LDAP,
                    'name' => $name,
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
     * The answer of one server.
     *
     * @param LDAP  $server  the server
     * @param array $answers the servers that accepted the person
     *
     * @return array|null
     */
    private static function _answerOf($server, array $answers)
    {
        foreach ($answers as $answer) {
            if ((int)$answer['server']->get('id') === (int)$server->get('id')) {
                return $answer;
            }
        }
        return null;
    }
    /**
     * The servers that the account of a directory entry is linked to.
     *
     * @param string $external the external ID, or ''
     *
     * @throws \Exception when the database cannot answer
     * @return array ids
     */
    private static function _linkedServers($external)
    {
        $ids = [];
        foreach ('' === $external ? [] : LDAPIdentity::related(0, [$external]) as $link) {
            $ids = array_merge(
                $ids,
                $link['user'] ? array_column(LDAPIdentity::related($link['user'], []), 'server') : []
            );
        }
        return $ids;
    }
    /**
     * Finds the server of the domain that the person chose, or else of the one
     * that the name ends with.
     *
     * @param string $typed  the username as typed
     * @param string $chosen the domain that the person chose, or ''
     *
     * @throws \Exception with the reason for the log, without the name
     * @return array|null the id of the server and its domain, or null
     */
    private static function _serverOf($typed, $chosen)
    {
        $domains = LDAP::domains();
        $domain = strtolower('' !== $chosen ? $chosen : substr((string)strrchr($typed, '@'), 1));
        $server = array_search($domain, $domains, true);
        if (false !== $server) {
            return compact('server', 'domain');
        }
        if ('' !== $chosen) {
            throw new \Exception('no server has the chosen domain');
        }
        return null;
    }
    /**
     * A typed username at the server of a domain.
     *
     * @param LDAP   $LDAP   the server
     * @param string $domain its domain
     * @param string $typed  the username, with or without the domain
     *
     * @throws \Exception when the database cannot answer
     * @return array server; typed; name, what the server is asked for; short
     *               and whole, the names that a new account can get, without
     *               and with the domain; and other, a second name to ask for
     *               when the server refuses the first, or ''
     */
    private static function _nameAt($LDAP, $domain, $typed)
    {
        $end = '@' . $domain;
        $short = strtolower(substr($typed, -strlen($end))) === $end ? substr($typed, 0, -strlen($end)) : $typed;
        $name = $LDAP->nameInDomain($short, $domain);
        $other = '';
        // Another attribute, uid for example, can hold the whole typed name.
        // Then kim and kim@example.com are two people.
        if ($short !== $typed && $short === $name) {
            try {
                $entries = $LDAP->entriesFor($typed);
            } catch (\Exception $e) {
                $entries = null;
            }
            if (null === $entries) {
                // The server does not say it. The typed name comes first, so
                // that nobody gets the account of the person with the short one.
                $other = $short;
            }
            if ([] !== $entries) {
                $short = $name = $typed;
            }
        }
        return ['server' => $LDAP, 'whole' => $short . $end] + compact('typed', 'name', 'short', 'other');
    }
    /**
     * Whether an account can have a name.
     *
     * @param string $name the name
     *
     * @return bool
     */
    private static function _isUsername($name)
    {
        return 1 === preg_match(\FOG\Items\User::PATTERN, $name);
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
     * Finds, or creates, the account, also with a domain.
     *
     * _accountFor() decides whose account it is. When it refuses because the
     * name is another person's, a server with a domain can still say who this
     * one is. Then the person gets an account of their own.
     *
     * @param array|null $pick    the result of _askFirst()
     * @param string     $name    the username
     * @param array      $answers the servers that accepted the person
     * @param array|null $others  as for _accountFor()
     * @param callable|null $ask  the result of _askOnce(). null when the
     *                            domain of the name decides after a refusal
     * @param int        $tries   how often to try
     *
     * @throws \Exception with the reason for the log when it is refused
     * @return array the account, and the answers that count
     */
    private static function _accountAt($pick, $name, array $answers, $others, $ask, $tries = 2)
    {
        try {
            return self::_accountFor(
                $pick ? self::_nameOfAccount($pick, $answers, $others ?? [], $ask) : $name,
                $answers,
                $others,
                3,
                $pick ? $pick['server'] : null
            );
        } catch (\Exception $e) {
            $at = null !== $others && $ask && self::NOT_THEIRS === $e->getCode()
                ? ($pick ?: self::_reservedAt($name, $answers))
                : null;
            if (!$at) {
                throw $e;
            }
            $answer = self::_answerOf($at['server'], $answers);
            if ($tries > 1 && self::_linkedServers($answer['external'])) {
                // The same person can sign in twice at once. The other
                // sign-in made the account.
                return self::_accountAt($pick, $name, $answers, $others, $ask, $tries - 1);
            }
            // Kerberos proves a name only, so another server says nothing
            // about this entry.
            $ids = self::_isProved($answers) ? array_filter(array_column($answers, 'external'), 'strlen') : [$answer['external']];
            if ('' === $answer['external'] || array_filter(array_column(LDAPIdentity::related(0, $ids), 'user'))) {
                throw $e;
            }
        }
        self::_assertSameKind([$answer], false);
        self::_assertNewPerson($at, $answers, $others, $ask);
        $newName = self::_newName($at);
        if ('' === $newName) {
            throw new \Exception(
                'the name, with and without the domain, is the name of another account or not a valid FOG username',
                self::NOT_THEIRS
            );
        }
        $user = new \FOG\Items\User(0);
        $accepted = self::_storeLinks($newName, [$answer], [$answer['external']], false, $user, $tries > 1);
        return null === $accepted
            ? self::_accountAt($pick, $name, $answers, $others, $ask, $tries - 1)
            : [$user, $accepted];
    }
    /**
     * The name of the account that the person can have, or gets.
     *
     * @param array    $pick    the result of _askFirst()
     * @param array    $answers the servers that say who the person is
     * @param array    $others  the servers that do not
     * @param callable $ask     the result of _askOnce()
     *
     * @throws \Exception when the name can be another person's
     * @return string
     */
    private static function _nameOfAccount(array $pick, array $answers, array $others, callable $ask)
    {
        $answer = self::_answerOf($pick['server'], $answers);
        $name = $pick['name'];
        // The name of a person without an ID says who they are.
        $isFixed = '' === $answer['external'];
        if ($isFixed) {
            self::_assertNameWithoutID($pick, $others);
        }
        foreach ($answers as $other) {
            if ($other['server'] !== $answer['server'] && self::_isSameName($other['name'], $pick['typed'])) {
                // It is as without a domain.
                $name = $pick['typed'];
                $isFixed = true;
            }
        }
        if (self::_isOwned(self::_byName($name))
            || self::_linkedServers($answer['external'])
            || self::_byPastLink($answers)
        ) {
            return $name;
        }
        // A free name that the server knows as typed is new without a domain
        // too, with the same rules.
        if ($pick['name'] === $pick['typed'] && !self::_byName($pick['typed'])->isValid()) {
            return $pick['typed'];
        }
        self::_assertNewPerson($pick, $answers, $others, $ask);
        return $isFixed ? $name : (self::_newName($pick) ?: $name);
    }
    /**
     * Refuses a person without an ID whose name can be another person's.
     *
     * Only the name that the server is asked for finds the account again. When
     * that is not the typed one, the other servers were not asked for it, and
     * one of them can have another person with it. So each one has to say,
     * without the password, that it does not know the name. A person who types
     * that name does not need this.
     *
     * @param array $pick   the result of _nameAt()
     * @param array $others the servers that did not accept the person
     *
     * @throws \Exception with the reason
     * @return void
     */
    private static function _assertNameWithoutID(array $pick, array $others)
    {
        foreach ($pick['name'] === $pick['typed'] ? [] : $others as $LDAP) {
            if ([] !== $LDAP->entriesFor($pick['name'])) {
                throw new \Exception('the name at the server of the domain can be another person\'s, at ' . $LDAP->get('name'));
            }
        }
    }
    /**
     * The name of a new account: without the domain when that is free, or
     * else with it.
     *
     * @param array $pick the result of _nameAt()
     *
     * @return string '' when neither is free and valid
     */
    private static function _newName(array $pick)
    {
        foreach ([$pick['short'], $pick['whole']] as $name) {
            if (self::_isUsername($name) && !self::_byName($name)->isValid()) {
                return $name;
            }
        }
        return '';
    }
    /**
     * The accounts that have one of the names of a person.
     *
     * @param array $pick the result of _nameAt()
     *
     * @return array accounts, by id
     */
    private static function _namesakes(array $pick)
    {
        $users = [];
        foreach ([$pick['typed'], $pick['short'], $pick['name'], $pick['whole']] as $name) {
            $user = self::_byName($name);
            if ($user->isValid()) {
                $users[(int)$user->get('id')] = $user;
            }
        }
        return $users;
    }
    /**
     * Refuses a new account for a person whom a sign-in without domains does
     * not let in, unless it is certain that they have none.
     *
     * Every other server has to answer. It can have another person with the
     * typed name, but then the ID of that entry is known. No account with one
     * of the names is the person's, and no disabled account is or was linked to
     * one of those entries. An enabled account that was linked to one is
     * another person's, unless the password fits there or it has the same ID.
     *
     * @param array    $pick    the result of _nameAt()
     * @param array    $answers the servers that say who the person is
     * @param array    $others  the servers that do not
     * @param callable $ask     the result of _askOnce()
     *
     * @throws \Exception with the reason when it is refused
     * @return void
     */
    private static function _assertNewPerson(array $pick, array $answers, array $others, callable $ask)
    {
        $first = self::_answerOf($pick['server'], $answers);
        $users = self::_namesakes($pick);
        self::_assertEnabled($users);
        $ids = [$first['external']];
        $pasts = self::_pastUsers($first['server'], $ids);
        $theirs = [];
        foreach ($answers as $answer) {
            if ($answer['server'] === $first['server']) {
                continue;
            }
            if ('' === $answer['external']) {
                throw new \Exception($answer['server']->get('name') . ': ' . self::NO_ID, self::NOT_THEIRS);
            }
            $ids[] = $answer['external'];
            $theirs += self::_pastUsers($answer['server'], [$answer['external']]);
        }
        $isForeign = self::_isForeign($pick['typed']);
        foreach ($others as $LDAP) {
            $found = self::_idsAt($LDAP, $pick, $ask);
            $ids = array_merge($ids, $found);
            $pasts += self::_pastUsers($LDAP, $found);
            // The same ID is the same entry, also under another name there. And
            // the password can fit, although the server does not count.
            $asked = $isForeign ? $LDAP : $ask((int)$LDAP->get('id'), $pick['typed'])[0];
            $theirs += self::_pastUsers($LDAP, [$first['external'], self::_provedID($asked)]);
        }
        // By the link, because the account can have any name.
        self::_assertEnabled(array_map(static function ($link) {
            return self::_byId($link['user']);
        }, LDAPIdentity::related(0, array_filter($ids, 'strlen'))));
        self::_assertEnabled($pasts + $theirs);
        if ($theirs) {
            throw new \Exception(
                'FOG account ' . key($theirs) . ' was linked to an entry that can be this person\'s'
                . '. An administrator can remove the past link. Then this person gets a new one',
                self::NOT_THEIRS
            );
        }
        foreach (array_filter($users, [self::class, '_isOwned']) as $userId => $user) {
            $reason = self::_whyTheirs($pick, $userId, $first['external'], $ask);
            if ('' !== $reason) {
                throw new \Exception(
                    'FOG account ' . $userId . ' has the name and can be the same person\'s: ' . $reason
                    . '. An administrator can rename that account. Then this person gets a new one',
                    self::NOT_THEIRS
                );
            }
        }
    }
    /**
     * Refuses a new account beside a disabled one that can be the person's.
     *
     * @param array $users accounts
     *
     * @throws \Exception when one is disabled
     * @return void
     */
    private static function _assertEnabled(array $users)
    {
        foreach ($users as $user) {
            if ((int)$user->get('disabled')) {
                throw new \Exception(
                    'FOG account ' . $user->get('id') . ' is disabled and can be the same person\'s. If it is, enable '
                    . 'that account. Only when it belongs to another person, rename it and remove its links and its past links',
                    self::NOT_THEIRS
                );
            }
        }
    }
    /**
     * Why an account with the name is not certainly another person's.
     *
     * @param array    $pick     the result of _nameAt()
     * @param int      $userId   the account
     * @param string   $external the ID of the person at the server of the domain
     * @param callable $ask      the result of _askOnce()
     *
     * @throws \Exception when the database cannot answer
     * @return string '' when it is
     */
    private static function _whyTheirs(array $pick, $userId, $external, callable $ask)
    {
        $links = LDAPIdentity::related($userId, []);
        if (!$links) {
            $pasts = array_column(LDAPPastLink::forUser($userId, true), 'external');
            return !$pasts || in_array($external, $pasts, true) ? 'no link says whose it is' : '';
        }
        foreach ($links as $link) {
            if ($link['server'] === (int)$pick['server']->get('id')) {
                return 'it is linked to another entry of ' . $pick['server']->get('name');
            }
            // The other servers do not get the password then, see _askNext().
            list($LDAP, $answer) = self::_isForeign($pick['typed'])
                ? [new LDAP($link['server']), null]
                : $ask($link['server'], $pick['typed']);
            if (!is_array($answer) || '' !== $LDAP->nameRefusal()) {
                return 'no definite answer from ' . $LDAP->get('name') . ', which it is linked to';
            }
            // Only another ID of the same kind is another person.
            if ($LDAP->passwordProved()
                && ($LDAP->signedInID() === $link['external']
                || LDAPIdentity::kindOf($LDAP->signedInID()) !== LDAPIdentity::kindOf($link['external']))
            ) {
                return 'the password fits at ' . $LDAP->get('name') . ', which it is linked to';
            }
        }
        return '';
    }
    /**
     * The external ID of the entry whose password a server proved.
     *
     * @param LDAP $LDAP the server, after its answer
     *
     * @return string '' when it proved none, or gave no ID
     */
    private static function _provedID($LDAP)
    {
        return $LDAP->passwordProved() ? $LDAP->signedInID() : '';
    }
    /**
     * The accounts that were linked to an entry of a server before.
     *
     * @param LDAP  $LDAP the server
     * @param array $ids  the external IDs of the entries
     *
     * @throws \Exception when the database cannot answer
     * @return array accounts, by id
     */
    private static function _pastUsers($LDAP, array $ids)
    {
        $domain = LDAPPastLink::isInstalled() ? LDAP::domains()[(int)$LDAP->get('id')] ?? '' : '';
        $users = [];
        foreach ('' === $domain ? [] : $ids as $external) {
            foreach (LDAPPastLink::owners($domain, $external) as $userId) {
                $user = self::_byId($userId);
                if ($user->isValid() && self::_isOwned($user)) {
                    $users[$userId] = $user;
                }
            }
        }
        return $users;
    }
    /**
     * The external IDs of the entries that have the username at a server, as
     * typed or as the short name in the domain of that server.
     *
     * @param LDAP     $LDAP the server
     * @param array    $pick the result of _nameAt()
     * @param callable $ask  the result of _askOnce()
     *
     * @throws \Exception when the server does not say it
     * @return array
     */
    private static function _idsAt($LDAP, array $pick, callable $ask)
    {
        $name = $pick['typed'];
        // The other servers do not get the password then, see _askNext().
        list($asked, $answer) = self::_isForeign($name) ? [null, null] : $ask((int)$LDAP->get('id'), $name);
        $failed = 'could not check ' . $LDAP->get('name') . ': ';
        if ($answer && !$asked->answered()) {
            throw new \Exception($failed . 'no definite answer', self::NOT_THEIRS);
        }
        $domain = LDAP::domains()[(int)$LDAP->get('id')] ?? '';
        $inDomain = '' === $domain ? $name : $LDAP->nameInDomain($pick['short'], $domain);
        try {
            $entries = $LDAP->entriesFor($name);
            if (null !== $entries && $inDomain !== $name) {
                $entries = array_merge($entries, (array)$LDAP->entriesFor($inDomain));
            }
        } catch (\Exception $e) {
            throw new \Exception($failed . $e->getMessage(), self::NOT_THEIRS);
        }
        if (null === $entries && !$answer) {
            throw new \Exception($failed . 'it has no bind account', self::NOT_THEIRS);
        }
        // Without a bind account it says only that the password is wrong, or
        // whose it is.
        $ids = null === $entries
            ? ($asked->passwordProved() ? [$asked->signedInID()] : [])
            : array_column($entries, 'external');
        if (in_array('', $ids, true)) {
            throw new \Exception($LDAP->get('name') . ': ' . self::NO_ID, self::NOT_THEIRS);
        }
        return $ids;
    }
    /**
     * The first server with a domain that accepted the person, when a past
     * link keeps the account that has the name.
     *
     * @param string $name    the username
     * @param array  $answers the servers that accepted the person
     *
     * @throws \Exception when the database cannot answer
     * @return array|null the result of _nameAt()
     */
    private static function _reservedAt($name, array $answers)
    {
        $user = self::_byName($name);
        if (!self::_isOwned($user)
            || LDAPIdentity::related($user->get('id'), [])
            || !LDAPPastLink::forUser($user->get('id'), true)
        ) {
            return null;
        }
        $domains = LDAP::domains();
        foreach ($answers as $answer) {
            $domain = $domains[(int)$answer['server']->get('id')] ?? '';
            if ('' !== $domain) {
                return self::_nameAt($answer['server'], $domain, $name);
            }
        }
        return null;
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
     * @param LDAP|null       $server   as for _linkAnswers()
     *
     * @throws \Exception when the sign-in is refused
     * @return array|null the answers that count, or null to start again
     */
    private static function _storeLinks($name, array $answers, array $ids, $byLink, &$user, $mayRetry, $server = null)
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
                && self::_linkOwners(LDAPIdentity::related(0, $ids), $answers)))
            ) {
                return null;
            }
            throw $e;
        }
        return $accepted;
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
            $user = self::_byId($userId);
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
     * The account that has a name, as the column compares names.
     *
     * @param string $name the name
     *
     * @throws \Exception when the database cannot answer
     * @return \FOG\Items\User not valid when there is none
     */
    private static function _byName($name)
    {
        return self::_loaded('uName', $name, static function () use ($name) {
            return (new \FOG\Items\User())->set('name', $name)->load('name');
        });
    }
    /**
     * The account that has an id.
     *
     * @param int $userId the id, or 0
     *
     * @throws \Exception when the database cannot answer
     * @return \FOG\Items\User not valid when there is none
     */
    private static function _byId($userId)
    {
        return self::_loaded('uId', (int)$userId, static function () use ($userId) {
            return new \FOG\Items\User((int)$userId);
        });
    }
    /**
     * Loads an account, and refuses when core could not read it.
     *
     * Core gives an account that is not valid for a failed read too. Then the
     * person would look new, so FOG first asks whether there is a row.
     *
     * @param string     $column the column that finds the account
     * @param int|string $value  its value
     * @param callable   $load   returns the account
     *
     * @throws \Exception when the database cannot answer
     * @return \FOG\Items\User not valid when there is none
     */
    private static function _loaded($column, $value, callable $load)
    {
        $rows = !$value ? [] : LDAPDatabase::readRows(
            'SELECT `uName` FROM `users` WHERE `' . $column . '` = :value',
            ['value' => $value]
        );
        $user = $load();
        if ($rows && !$user->isValid()) {
            throw new \Exception('database error');
        }
        return $user;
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
     * Whether an account that this plugin does not own has a name.
     *
     * @param string $name the name
     *
     * @return bool
     */
    private static function _isForeign($name)
    {
        $user = self::_byName($name);
        return $user->isValid() && !self::_isOwned($user);
    }
    /**
     * The account that a past link gives back, and the answer that says it.
     *
     * @param array $answers the servers that can say it
     *
     * @throws \Exception when the database cannot answer, or it is not clear
     * @return array|null the account and the answer, or null
     */
    private static function _byPastLink(array $answers)
    {
        $domains = LDAPPastLink::isInstalled() ? LDAP::domains() : [];
        foreach ($answers as $answer) {
            $domain = $domains[(int)$answer['server']->get('id')] ?? '';
            $user = '' === $domain ? null : self::_accountOfPastLink($domain, $answer['external']);
            if ($user) {
                return [$user, $answer];
            }
        }
        return null;
    }
    /**
     * As _byPastLink(), when the server of the domain has no past link.
     *
     * A disabled account refuses, also when its server refused the groups or
     * did not answer and has the same entry.
     *
     * @param LDAP  $server  the server of the domain
     * @param array $answers the servers that accepted the person
     * @param array $others  the servers that did not
     *
     * @throws \Exception with the reason when it is refused
     * @return array|null the account and the answer, or null
     */
    private static function _byOtherPastLink($server, array $answers, array $others)
    {
        $same = self::_answerOf($server, $answers)['external'];
        foreach ($answers as $answer) {
            self::_assertEnabled(self::_pastUsers($answer['server'], [$same, $answer['external']]));
        }
        foreach ($others as $LDAP) {
            self::_assertEnabled(self::_pastUsers($LDAP, [$same, self::_provedID($LDAP)]));
        }
        return self::_byPastLink($answers);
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
     * @param LDAP|null  $server  the server of the domain, or null. Its link
     *                            comes first, and it has to count, unless a
     *                            past link of another server decides
     *
     * @throws \Exception with the reason for the log when it is refused. The
     *                    code is NOT_THEIRS when a rule decided that
     * @return array the account, and the answers that count
     */
    private static function _accountFor($name, array $answers, $others, $tries = 3, $server = null)
    {
        $named = self::_byName($name);
        $ids = array_filter(array_column($answers, 'external'), 'strlen');
        $links = LDAPIdentity::related($named->get('id'), $ids);
        $first = $server ? array_filter([self::_answerOf($server, $answers)]) : $answers;
        $user = self::_linkedAccount($links, $first, $named);
        $past = $user->isValid() || null === $others ? null : self::_byPastLink($first);
        if ($server && !$past && !$user->isValid()) {
            // Now what the other servers say.
            $user = self::_linkedAccount($links, $answers, $named);
            if (!$user->isValid() && null !== $others) {
                $past = self::_byOtherPastLink($server, $answers, $others);
                $first = $answers;
            }
        }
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
        if ($past) {
            // Kerberos proves a name, so all entries must be the same one. With
            // a domain its server says which one it is, unless a past link of
            // another server decides.
            self::_assertOnePerson($name, $named, $first, []);
            list($user, $answer) = $past;
            // Only the server that says it counts.
            $answers = [$answer];
            $ids = [$answer['external']];
            $keepName = true;
        } elseif (!$byLink) {
            $user = $named;
            self::_assertNameDecides($name, $user, $links, $answers, $others);
            // _byPastLink() skips an account that has a link elsewhere. A
            // disabled one must still refuse.
            foreach ($user->isValid() ? [] : $answers as $answer) {
                self::_assertEnabled(self::_pastUsers($answer['server'], [$answer['external']]));
            }
        }
        // A past link of another server: the one of the domain counts from the
        // next sign-in on.
        $must = $server && self::_answerOf($server, $answers) ? $server : null;
        $accepted = self::_storeLinks($name, $answers, $ids, $byLink, $user, $tries > 1, $must);
        if (null === $accepted) {
            // With a link the other servers were not asked yet.
            return self::_accountFor($name, $answers, $byLink ? $others : null, $tries - 1, $server);
        }
        if (!$keepName) {
            $user->set('name', $name);
        }
        return [$user, $accepted];
    }
    /**
     * Refuses a person without a link when the name does not say that the
     * account that has it is theirs.
     *
     * @param string          $name    the username
     * @param \FOG\Items\User $user    the account that has the name, if any
     * @param array           $links   rows of LDAPIdentity::related()
     * @param array           $answers the servers that accepted the person
     * @param array|null      $others  as for _accountFor()
     *
     * @throws \Exception with the reason
     * @return void
     */
    private static function _assertNameDecides($name, $user, array $links, array $answers, $others)
    {
        if ($user->isValid() && !self::_isOwned($user)) {
            throw new \Exception('another account took the name');
        }
        $hasLink = in_array((int)$user->get('id'), array_filter(array_column($links, 'user')), true);
        $isReserved = !$hasLink && $user->isValid() && LDAPPastLink::forUser($user->get('id'), true);
        self::_assertSameKind($answers, $hasLink);
        /**
         * The column compares names without accents and in a loose way, so the
         * row can be the account of somebody else. A difference in case is the
         * same name. For any other difference the directory decides: both names
         * must be the same entry, and every server that accepts the person has
         * to agree.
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
        $user = self::_byId(array_shift($owners));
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
     * @param LDAP|null       $server   the server that has to count, or null
     *
     * @throws \Exception when the sign-in is refused
     * @return array the answers that count
     */
    private static function _linkAnswers($name, array $answers, array $ids, $needLink, &$user, $server = null)
    {
        $userId = (int)$user->get('id');
        if ($userId > 0) {
            // Another sign-in to this account waits here, and then reads the
            // links that this one stored.
            self::_lockAccount($userId);
        }
        $links = LDAPIdentity::related($userId, $ids);
        if ($userId < 1 && array_filter(array_column($links, 'user'))) {
            throw new \Exception('another sign-in linked the directory entry', self::TAKEN);
        }
        list('own' => $own, 'accepted' => $accepted, 'new' => $new, 'refused' => $refused) = self::_countAnswers($userId, $answers, $links);
        $counts = !$server || self::_answerOf($server, $accepted);
        // Without a link of the account there is only the name. Then one
        // server that knows better refuses the sign-in.
        if (!$accepted || !$counts || (!$own && ($refused || $needLink))) {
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
     * Decides which servers count for an account.
     *
     * @param int   $userId  the account, or 0 for a new one
     * @param array $answers the servers that accepted the person
     * @param array $links   rows of LDAPIdentity::related()
     *
     * @throws \Exception when the database cannot answer
     * @return array own, the external IDs of the account by server; accepted,
     *               the answers that count; new, those that need a link; and
     *               refused, why the others do not count
     */
    private static function _countAnswers($userId, array $answers, array $links)
    {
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
        foreach ($own || $userId < 1 ? [] : LDAPPastLink::forUser($userId, true) as $row) {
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
            } elseif ($own && !$confirmed && !in_array($external, $own, true)) {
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
        return compact('own', 'accepted', 'new', 'refused');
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
     * provisionFromDirectory() then stores what the directory allows. That off
     * is of the sign-in, so the first sure answer can turn it on.
     *
     * @param string $name the username
     *
     * @throws \Exception when there is no new account
     * @return \FOG\Items\User the stored account
     */
    private static function _createUser($name)
    {
        if (!self::_isUsername($name)) {
            throw new \Exception('the name is not a valid FOG username');
        }
        $taken = new \Exception('another account took the name', self::TAKEN);
        $new = (new \FOG\Items\User())
            ->set('name', $name)
            ->set('authsource', self::AUTH_SOURCE)
            // Never the directory password: only something that no typed
            // password can match.
            ->set('password', self::getToken(64));
        if (LDAP::keepsApiOff()) {
            $new->startDirectoryApi(false);
        } else {
            $new->set('api', '0');
        }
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
     *
     * @return void
     */
    private static function _endRights($name, array $noGroup, array $others)
    {
        if (!$noGroup) {
            return;
        }
        $userId = 0;
        try {
            $user = self::_accountWithoutGroups($name, $noGroup);
            $userId = (int)$user->get('id');
            if ($userId < 1) {
                return;
            }
            $prior = self::_priorGrants($userId);
            if (!array_filter((array)$prior) && !$user->get('api') && !array_filter(self::_credentials($userId))) {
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
                . ', because no other administrator is left, or none who can use the web interface'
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
            if (isset($proved[(int)$LDAP->get('id')])) {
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
     * Which roles and user groups an account can lose, so that FOG still has
     * an administrator.
     *
     * @param int   $userId the account
     * @param array $left   what the account has: roles and usergroups
     * @param array $take   what it would lose, likewise
     *
     * @return array what goes and what stays, likewise; and what stays, as text
     */
    private static function _whatGoes($userId, array $left, array $take)
    {
        $gone = $keep = ['roles' => [], 'usergroups' => []];
        $kept = [];
        foreach ($take as $kind => $ids) {
            foreach ($ids as $id) {
                $without = [$kind => array_values(array_diff($left[$kind], [$id]))] + $left;
                if (self::_losesAdmin($userId, $left, $without)) {
                    $keep[$kind][] = $id;
                    $kept[] = ('roles' === $kind ? 'role ' : 'user group ') . $id;
                } else {
                    $left = $without;
                    $gone[$kind][] = (int)$id;
                }
            }
        }
        return [$gone, $keep, $kept];
    }
    /**
     * Whether FOG has an administrator before a change of one account and none
     * after it, or none who can use the web interface.
     *
     * @param int        $userId the account
     * @param array      $before what it has: roles and usergroups
     * @param array|null $after  what it would have, likewise, or null when it
     *                           could not be used at all
     *
     * @return bool
     */
    private static function _losesAdmin($userId, array $before, $after)
    {
        foreach ([[], ['interactiveOnly' => true]] as $test) {
            $exists = [];
            foreach ([$before, $after] as $has) {
                $exists[] = \FOG\Auth\Authorization::adminExistsGiven($test + (null === $has ? ['excludeUsers' => [$userId]] : [
                    'userRoles' => [$userId => $has['roles']],
                    'userGroups' => [$userId => $has['usergroups']]
                ]));
            }
            if ([true, false] === $exists) {
                return true;
            }
        }
        return false;
    }
    /**
     * Locks the row of an account, inside a transaction.
     *
     * @param int $userId the account
     *
     * @throws \Exception when LDAP does not own it any more
     * @return void
     */
    private static function _lockAccount($userId)
    {
        $locked = LDAPDatabase::readRows(
            'SELECT `uId` FROM `users` WHERE `uId` = :id '
            . 'AND `uAuthSource` = :source FOR UPDATE',
            ['id' => $userId, 'source' => self::AUTH_SOURCE]
        );
        if (!$locked) {
            throw new \Exception('the account changed during this sign-in');
        }
    }
    /**
     * The roles and user groups that an account has.
     *
     * Core gives an empty list for a failed read too, so FOG first asks which
     * rows there are.
     *
     * @param \FOG\Items\User $user the account
     *
     * @throws \Exception when the database cannot answer
     * @return array roles and usergroups
     */
    private static function _held($user)
    {
        $held = [];
        foreach (
            [
                'roles' => 'SELECT `ruaRoleID` AS `id` FROM `roleUserAssoc` WHERE `ruaUserID` = :user',
                'usergroups' => 'SELECT `ugmGroupID` AS `id` FROM `userGroupMembers` WHERE `ugmUserID` = :user'
            ] as $kind => $sql
        ) {
            $rows = LDAPDatabase::readRows($sql, ['user' => (int)$user->get('id')]);
            $held[$kind] = array_map('strval', (array)$user->get($kind));
            if (array_diff(array_column($rows, 'id'), $held[$kind])) {
                throw new \Exception('database error');
            }
        }
        return $held;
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
        LDAPDatabase::underAdminLock(static function () use ($userId, &$done) {
            self::_lockAccount($userId);
            $user = self::_byId($userId);
            $prior = self::_priorGrants($userId);
            $held = self::_held($user);
            $take = self::_toTake($prior, $held, ['roles' => [], 'usergroups' => []]);
            list($done, $keep, $kept) = self::_whatGoes($userId, $held, $take);
            $done['kept'] = $kept;
            $credentials = self::_credentials($userId);
            // What the account has after this, also what was given by hand.
            $left = [
                'roles' => array_values(array_diff($held['roles'], $done['roles'])),
                'usergroups' => array_values(array_diff($held['usergroups'], $done['usergroups']))
            ];
            $stop = !self::_losesAdmin($userId, $left, null);
            if (!$stop && ($user->get('api') || array_filter($credentials))) {
                $done['kept'][] = 'its API access and remembered sign-ins';
            }
            $done['api'] = $stop && (bool)$user->get('api');
            // When the records could not be read, the roles and the user groups
            // stay until the next sign-in.
            self::_syncTargets($user, $keep['roles'], $keep['usergroups'], $prior);
            if ($done['api']) {
                // This also stops the token on the account itself. The off is
                // of the sign-in, so it ends when the person comes back.
                if (LDAP::keepsApiOff()) {
                    $user->endDirectoryApi();
                } else {
                    $user->set('api', '0');
                }
            }
            if ($done['api'] || $done['roles'] || $done['usergroups']) {
                if (!$user->save()) {
                    throw new \Exception('database error');
                }
            }
            self::_recordGrants($user, $keep['roles'], $keep['usergroups'], $prior);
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
            // Only for the audit row, so a failed read does not matter.
            (new \FOG\Items\User())->set('name', $name)->load('name'),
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
     * @throws \Exception when the database cannot answer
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
     * @throws \Exception when the database cannot answer. No ids would take
     *                    away what the user has
     * @return array
     */
    private static function _targetIds($sql, array $binds)
    {
        $ids = [];
        foreach (LDAPDatabase::readRows($sql, $binds) as $row) {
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
     * @return array|null ['roles' => [...], 'usergroups' => [...]], or null
     *                    when the database cannot answer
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
            $rows = LDAPDatabase::readRows(
                'SELECT `lugTargetType`, `lugTargetID` '
                . 'FROM `ldapUserGrant` WHERE `lugUserID` = :user',
                ['user' => (int)$userId]
            );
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
            return null;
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
     * Updates the record of what this plugin granted one user.
     *
     * Written after the save, because a first-time user has no id until
     * then. Only a record that this login read, and whose grant it took away,
     * goes. A record that appeared since then, such as one of a role restored
     * from Recently Deleted, stays: the next login takes that role away when
     * the directory does not give it. So does the record of a role that the
     * account has again, because another login at the same time gave it. An
     * administrator can also give the role by hand between the save and this
     * DELETE. The database cannot tell the two apart, so that role keeps its
     * record too, and the next login takes it away.
     *
     * @param User       $userObj  the user that was just saved
     * @param array      $roleIds  the roles this login granted
     * @param array      $groupIds the user groups this login granted
     * @param array|null $prior    the result of _priorGrants() that this login
     *                             used. With null nothing is deleted
     *
     * @return void
     */
    private static function _recordGrants($userObj, array $roleIds, array $groupIds, $prior)
    {
        $userId = (int)$userObj->get('id');
        if ($userId < 1) {
            return;
        }
        $targets = [
            LDAPUserGrant::TARGET_ROLE => [
                $roleIds,
                $prior['roles'] ?? [],
                '`roleUserAssoc` WHERE `ruaUserID` = `lugUserID` AND `ruaRoleID` = `lugTargetID`'
            ],
            LDAPUserGrant::TARGET_USERGROUP => [
                $groupIds,
                $prior['usergroups'] ?? [],
                '`userGroupMembers` WHERE `ugmUserID` = `lugUserID` AND `ugmGroupID` = `lugTargetID`'
            ]
        ];
        foreach ($targets as $type => list($new, $old, $held)) {
            $new = array_unique(array_map('intval', $new));
            foreach ($new as $id) {
                if ($id > 0) {
                    self::_writeGrant(
                        'INSERT IGNORE INTO `ldapUserGrant` '
                        . '(`lugUserID`, `lugTargetType`, `lugTargetID`) '
                        . 'VALUES (:user, :type, :target)',
                        ['user' => $userId, 'type' => $type, 'target' => $id]
                    );
                }
            }
            foreach (array_diff(array_map('intval', $old), $new) as $id) {
                self::_writeGrant(
                    'DELETE FROM `ldapUserGrant` WHERE `lugUserID` = :user '
                    . 'AND `lugTargetType` = :type AND `lugTargetID` = :target '
                    . 'AND NOT EXISTS (SELECT 1 FROM ' . $held . ')',
                    ['user' => $userId, 'type' => $type, 'target' => $id]
                );
            }
        }
    }
    /**
     * Writes one record of a grant. A failure goes to the log, and the login
     * goes on with the other records.
     *
     * @param string $sql   the query
     * @param array  $binds the bound values
     *
     * @return void
     */
    private static function _writeGrant($sql, array $binds)
    {
        try {
            self::$DB->query($sql, [], $binds);
            if (self::$DB->error) {
                throw new \Exception('database error');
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
     * @param array|null $prior the result of _priorGrants(). With null this
     *                          login takes nothing away
     *
     * @return void
     */
    private static function _syncTargets($userObj, array $roleIds, array $groupIds, $prior)
    {
        $managedRoles = array_merge(
            $prior['roles'] ?? [],
            array_map('strval', $roleIds)
        );
        $managedGroups = array_merge(
            $prior['usergroups'] ?? [],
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
