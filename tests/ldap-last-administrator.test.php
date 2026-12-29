<?php
/**
 * A sign-in does not take the rights of the last administrator.
 *
 * A person leaves the group that gives the administrator role, and stays in
 * another mapped group. The sign-in took the role away without a look at who
 * else could administer FOG (fogproject#3706).
 *
 * Runs the real LDAPPluginHook on the stand-ins of tests/stubs/ldap-sign-in.php,
 * on the current core and on FOG 1.6.
 *
 * Usage: php tests/ldap-last-administrator.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace {
    require __DIR__ . '/stubs/ldap-sign-in.php';

    use FOG\Plugins\LDAP\Hooks\LDAPPluginHook;

    $fails = 0;
    $n = 0;
    $check = static function ($label, $ok) use (&$fails, &$n) {
        $n++;
        if (!$ok) {
            $fails++;
            echo "FAIL: $label\n";
        }
    };

    // Role 1 and user group 7 make an administrator.
    $adminBy = ['roles' => ['1'], 'usergroups' => ['7']];
    $directory = $dc(1, null, ['kim' => $id('1')], [
        'useGroupMatch' => '1', 'grpSearchDN' => 'dc=x', 'grpNamAttr' => 'cn', 'grpMemberAttr' => 'member', 'nestedGroups' => 'off'
    ]);
    $directory['groups'] = ['cn=staff,dc=x' => ['cn' => ['staff'], 'member' => ['uid=kim,dc=x']]];
    // Kim (3) has role 5 and user group 8 by hand, and the rest from LDAP. Lee
    // (4) is another account.
    $given = static function (array $prior, array $roles, array $groups = [], array $lee = []) use ($directory) {
        $target = static function ($id) {
            return ['target' => $id];
        };
        $GLOBALS['servers'] = [1 => $directory];
        $GLOBALS['mapped'] = [1 => ['staff']];
        $GLOBALS['roleRows'] = array_map($target, $roles);
        $GLOBALS['groupRows'] = array_map($target, $groups);
        $GLOBALS['before'] = $GLOBALS['groupCodes'] = [];
        $GLOBALS['failAfter'] = $GLOBALS['saveFails'] = $GLOBALS['unread'] = null;
        $GLOBALS['saveThrows'] = $GLOBALS['adminUnread'] = null;
        $GLOBALS['lockLog'] = [];
        $GLOBALS['asked'] = 0;
        $GLOBALS['onLock'] = static function () {
            $GLOBALS['asked']++;
        };
        TableDb::$links = TableDb::$pasts = [];
        TableDb::$grants = [3 => []];
        $held = ['role' => ['5'], 'usergroup' => ['8']];
        foreach ($prior as $grant) {
            TableDb::$grants[3][] = $grant;
            $held[$grant[0]][] = $grant[1];
        }
        $account = ['authsource' => 'ldap', 'password' => 'x', 'display' => '', 'api' => '1', 'roles' => [], 'usergroups' => []];
        TableUser::$rows = [
            3 => ['id' => 3, 'name' => 'kim', 'roles' => $held['role'], 'usergroups' => $held['usergroup']] + $account,
            4 => $lee + ['id' => 4, 'name' => 'lee'] + $account
        ];
        newRequest();
        $lock = new ReflectionProperty(\FOG\Plugins\LDAP\Util\LDAPDatabase::class, '_held');
        $lock->setAccessible(true);
        $lock->setValue(null, false);
    };
    // API access is off already. Otherwise the current core stores an off before
    // the lock, and that stays after a refusal.
    $isOff = static function () {
        TableUser::$rows[3] = ['api' => '0', 'apiOffBy' => 'signin'] + TableUser::$rows[3];
    };
    $holds = static function (array $roles, array $groups) {
        $has = [TableUser::$rows[3]['roles'], TableUser::$rows[3]['usergroups']];
        array_walk($has, 'sort');
        return [$roles, $groups] === $has;
    };
    $records = static function () {
        $rows = TableDb::$grants[3] ?? [];
        sort($rows);
        return $rows;
    };
    $state = static function () {
        return [TableUser::$rows, TableDb::$grants];
    };
    $keeps = static function ($what) {
        return ["FOG LDAP: FOG account 3 keeps $what, because no other administrator is left"] === $GLOBALS['errorLog'];
    };
    $refused = static function ($why) {
        return ["FOG LDAP: a directory user was refused: $why"] === $GLOBALS['errorLog'];
    };
    $kerberos = static function ($name) {
        $GLOBALS['errorLog'] = $GLOBALS['serverLog'] = [];
        $account = LDAPPluginHook::provisionFromDirectory($name, static function ($LDAP) use ($name) {
            return [
                'matched' => $LDAP->kerberosLookup($name),
                'display' => static function () {
                    return '';
                },
                'refusal' => [$LDAP, 'otherNameRefusal'],
                'lists' => [$LDAP, 'listsController']
            ];
        });
        return $account ? (int)$account->get('id') : 0;
    };

    // What happened from the lock on.
    $fromLock = static function () {
        return array_slice($GLOBALS['lockLog'], (int)array_search('lock', $GLOBALS['lockLog'], true));
    };

    foreach (['password' => $signIn, 'Kerberos' => $kerberos] as $how => $way) {
        $is = static function ($label, $ok) use ($check, $how) {
            $check("$how: $label", $ok);
        };
        // An exception here is an error page.
        $enter = static function ($name) use ($way) {
            try {
                return $way($name);
            } catch (\Exception $e) {
                return 'uncaught: ' . $e->getMessage();
            }
        };
        $given([['role', '1'], ['role', '3']], ['2']);
        $is('the last administrator signs in', 3 === $enter('kim'));
        $is('keeps the role, loses the other one and gets the new one', $holds(['1', '2', '5'], ['8']));
        $is('and the role keeps its record', [['role', '1'], ['role', '2']] === $records());
        $is('the log says it', $keeps('role 1'));
        $is('the rest of the account is stored', '0' === (string)TableUser::$rows[3]['api']);
        // Another administrator is there now.
        TableUser::$rows[4]['roles'] = ['1'];
        $is('the next sign-in takes it', 3 === $enter('kim') && $holds(['2', '5'], ['8']) && [['role', '2']] === $records() && [] === $errorLog);

        foreach (['disabled', 'apiOnly'] as $flag) {
            $given([['role', '1']], ['2'], [], ['roles' => ['1'], $flag => '1']);
            $is("the other administrator is $flag", 3 === $enter('kim') && $holds(['1', '2', '5'], ['8']) && $keeps('role 1'));
        }

        // The same rights come from somewhere else in this sign-in.
        $given([['role', '1']], ['2'], ['7']);
        $is(
            'a user group gives the same rights: the role goes',
            3 === $enter('kim') && $holds(['2', '5'], ['7', '8']) && [['role', '2'], ['usergroup', '7']] === $records() && [] === $errorLog
        );
        $given([['usergroup', '7']], ['1']);
        $is(
            'a role gives the same rights: the user group goes',
            3 === $enter('kim') && $holds(['1', '5'], ['8']) && [['role', '1']] === $records() && [] === $errorLog
        );

        $given([['usergroup', '7'], ['usergroup', '9']], ['2']);
        $is(
            'an administrator through a user group only',
            3 === $enter('kim') && $holds(['2', '5'], ['7', '8']) && [['role', '2'], ['usergroup', '7']] === $records() && $keeps('user group 7')
        );
        $given([['role', '1'], ['usergroup', '7']], ['2']);
        $is('one of the two is enough', 3 === $enter('kim') && $holds(['2', '5'], ['7', '8']) && $keeps('user group 7'));

        // Kim and lee sign in at once, and both lose the role.
        $given([['role', '1']], ['2'], [], ['roles' => ['1']]);
        $onLock = static function () {
            TableUser::$rows[4]['roles'] = ['2'];
        };
        $is('two at once: the second one keeps the role', 3 === $enter('kim') && $holds(['1', '2', '5'], ['8']) && $keeps('role 1'));

        // What another request did before the lock.
        $given([['role', '1']], ['2'], [], ['roles' => ['1']]);
        $onLock = static function () {
            TableUser::$rows[3]['roles'][] = '6';
        };
        $is('a role given by hand meanwhile stays', 3 === $enter('kim') && $holds(['2', '5', '6'], ['8']) && [['role', '2']] === $records());
        $given([['role', '1']], ['2'], [], ['roles' => ['1']]);
        $onLock = static function () {
            TableUser::$rows[3]['authsource'] = '';
        };
        $is('the account went back to local meanwhile: refused', 0 === $enter('kim') && $holds(['1', '5'], ['8']) && $refused('the account changed during this sign-in'));

        $given([['role', '1']], ['2'], [], ['roles' => ['1']]);
        $onLock = static function () {
            throw new \Exception('busy', 409);
        };
        $isOff();
        $start = $state();
        $is('the lock is busy: refused, and nothing changes', 0 === $enter('kim') && $start === $state() && $refused('busy'));

        $given([['role', '2']], ['1', '2']);
        $is('nothing goes: no lock', 3 === $enter('kim') && 0 === $asked && $holds(['1', '2', '5'], ['8']));
        $given([['role', '1']], ['2'], [], ['roles' => ['1']]);
        $is(
            'something goes: the lock, until the COMMIT',
            3 === $enter('kim') && 1 === $asked && $holds(['2', '5'], ['8']) && ['lock', 'COMMIT', 'unlock'] === $fromLock()
        );
        $given([['role', '1']], ['2'], [], ['roles' => ['1']]);
        $saveFails = 2;
        $is('or until the ROLLBACK', 0 === $enter('kim') && ['lock', 'ROLLBACK', 'unlock'] === $fromLock());
        $given([['role', '1']], ['2'], [], ['roles' => ['1']]);
        \FOG\Plugins\LDAP\Util\LDAPDatabase::holdAdminLock();
        $is(
            'a lock that the request has stays',
            3 === $enter('kim') && $holds(['2', '5'], ['8']) && 1 === count(array_keys($fromLock(), 'lock')) - count(array_keys($fromLock(), 'unlock'))
        );
        // The person is in no mapped group any more.
        $given([['role', '1']], [], [], ['roles' => ['1']]);
        $servers[1]['groups']['cn=staff,dc=x']['member'] = ['uid=lee,dc=x'];
        $is('no mapped group: the lock, until the COMMIT', 0 === $enter('kim') && $holds(['5'], ['8']) && ['lock', 'COMMIT', 'unlock'] === $fromLock());
        $given([['role', '1']], [], [], ['roles' => ['1']]);
        $servers[1]['groups']['cn=staff,dc=x']['member'] = ['uid=lee,dc=x'];
        $onLock = static function () {
            TableUser::$rows[3]['authsource'] = '';
        };
        $is('the account went back to local meanwhile: nothing goes', 0 === $enter('kim') && $holds(['1', '5'], ['8']) && [['role', '1']] === $records());
        $given([['role', '2']], ['2']);
        $before = ['START TRANSACTION' => static function () {
            TableUser::$rows[3]['authsource'] = '';
        }];
        $is('also before the link is stored: refused', 0 === $enter('kim') && [] === TableDb::$links);
        // Kim is the only administrator, and API-only.
        $given([['role', '1'], ['role', '3']], []);
        $servers[1]['groups']['cn=staff,dc=x']['member'] = ['uid=lee,dc=x'];
        TableUser::$rows[3]['apiOnly'] = '1';
        $is('the last administrator of the API stays one too', 0 === $enter('kim') && $holds(['1', '5'], ['8']) && [['role', '1']] === $records());

        // Nobody but an API-only account is an administrator.
        $apiOnly = ['roles' => ['1'], 'apiOnly' => '1'];
        $given([['role', '3'], ['usergroup', '9']], ['2'], [], $apiOnly);
        $is(
            'what makes no administrator goes, also when none can use the web interface',
            3 === $enter('kim') && $holds(['2', '5'], ['8']) && [['role', '2']] === $records() && [] === $errorLog
        );
        $given([['role', '3']], [], [], $apiOnly);
        $servers[1]['groups']['cn=staff,dc=x']['member'] = ['uid=lee,dc=x'];
        $is('so it does without a mapped group', 0 === $enter('kim') && $holds(['5'], ['8']) && [] === $records());
        // Kim has API access, and leaves every mapped group.
        $leaves = static function (array $prior, array $kim, array $lee) use ($given) {
            $given($prior, [], [], $lee);
            $GLOBALS['servers'][1]['groups']['cn=staff,dc=x']['member'] = ['uid=lee,dc=x'];
            TableUser::$rows[3] = $kim + TableUser::$rows[3];
            TableDb::$credentials = ['apiTokens' => [30 => 3], 'oauthClients' => [31 => 3], 'userAuths' => [32 => 3]];
        };
        $api = static function () {
            return [TableUser::$rows[3]['api'], array_filter(TableDb::$credentials)];
        };
        $still = ['1', ['apiTokens' => [30 => 3], 'oauthClients' => [31 => 3], 'userAuths' => [32 => 3]]];
        $says = static function ($what) {
            return ["FOG LDAP: FOG account 3 is in no mapped group and keeps $what, because no other administrator is left, or none who can use the web interface"] === $GLOBALS['errorLog'];
        };
        foreach (['with a role of LDAP' => [['role', '3']], 'without one' => []] as $label => $prior) {
            $leaves($prior, [], $apiOnly);
            $is("no administrator, $label: the API access and remembered sign-ins stop", 0 === $enter('kim') && ['0', []] === $api() && $holds(['5'], ['8']) && [] === $errorLog);
        }
        $leaves([], [], []);
        $is('so they do when FOG has no administrator at all', 0 === $enter('kim') && ['0', []] === $api() && [] === $errorLog);
        foreach (['nobody else is one' => [], 'the other one is API-only' => $apiOnly] as $label => $lee) {
            $leaves([], ['roles' => ['1', '5']], $lee);
            $is("an administrator by hand, $label: they stay", 0 === $enter('kim') && $still === $api() && $says('its API access and remembered sign-ins'));
            $leaves([['role', '1'], ['role', '3']], [], $lee);
            $is(
                "an administrator by LDAP, $label: they stay with the role",
                0 === $enter('kim') && $still === $api() && $holds(['1', '5'], ['8']) && $says('role 1, its API access and remembered sign-ins')
            );
        }
        $leaves([], ['roles' => ['1', '5']], ['roles' => ['1']]);
        $is('another administrator is left: they stop', 0 === $enter('kim') && ['0', []] === $api() && [] === $errorLog);
        foreach (['any', 'interactiveOnly'] as $test) {
            $leaves([], [], ['roles' => ['1']]);
            $adminUnread = $test;
            $is(
                "the test for $test cannot be read: they stay",
                0 === $enter('kim') && $still === $api()
                && ['FOG LDAP: a person is in no mapped group, and the rights of FOG account 3 stay: database error'] === $errorLog
            );
        }
        TableDb::$credentials = [];
        // Core takes no role from anybody then.
        $given([['role', '3']], ['2']);
        $isOff();
        $start = $state();
        $is('FOG has no administrator at all: core refuses', 0 === $enter('kim') && $start === $state() && $refused('core: no administrator would remain'));
        foreach (['any', 'interactiveOnly'] as $test) {
            $given([['role', '3']], ['2'], [], ['roles' => ['1']]);
            $adminUnread = $test;
            $isOff();
            $start = $state();
            $is("the test for $test cannot be read: refused, and nothing changes", 0 === $enter('kim') && $start === $state() && $refused('database error'));
        }

        // The only local administrator is disabled.
        $local = ['authsource' => '', 'roles' => ['1'], 'disabled' => '1'];
        $given([['role', '1']], ['1'], [], $local);
        $is('the only local administrator is disabled: the others sign in', 3 === $enter('kim') && $holds(['1', '5'], ['8']) && [] === $errorLog);
        $given([['role', '1'], ['role', '3']], ['1'], [], $local);
        $is('also when a role goes', 3 === $enter('kim') && $holds(['1', '5'], ['8']) && [] === $errorLog);

        // A save that takes nothing.
        foreach (['database error' => new \PDOException('SELECT secret'), 'core says no' => new \Exception('core says no')] as $text => $thrown) {
            $given([['role', '2']], ['1', '2']);
            $saveThrows = $thrown;
            $isOff();
            $start = $state();
            $is("the save throws, and nothing goes: refused, and the log says \"$text\"", 0 === $enter('kim') && $start === $state() && $refused($text));
        }
        $given([['role', '2']], ['1', '2']);
        $saveFails = 1;
        $saveThrows = null;
        $isOff();
        $start = $state();
        $is('the save fails, and nothing goes: refused, and nothing is recorded', 0 === $enter('kim') && $start === $state() && $refused('database error'));

        // Each read and each save under the lock fails in turn, by "Allow API"
        // and the API access before.
        $cases = [
            'off, and off before' => ['0', ['api' => '0', 'apiOffBy' => 'signin']],
            'off, and on before' => ['0', ['api' => '1', 'apiOffBy' => '']],
            'on, and off before' => ['1', ['api' => '0', 'apiOffBy' => 'signin']]
        ];
        foreach ($cases as $case => list($allowed, $access)) {
            foreach (['failAfter' => 8, 'saveFails' => 2] as $what => $least) {
                $late = 0;
                for ($i = 0; $i < 30; $i++) {
                    $given([['role', '1']], ['2'], [], ['roles' => ['1']]);
                    $servers[1]['row']['allowapi'] = $allowed;
                    TableUser::$rows[3] = $access + TableUser::$rows[3];
                    $onLock = static function () use ($what, $i) {
                        $GLOBALS[$what] = 'saveFails' === $what ? $i + 1 : $i;
                    };
                    $start = $state();
                    if (!$old && 'off, and on before' === $case) {
                        // The off is stored before the lock, and it stays.
                        $start[0][3] = ['api' => '0', 'apiOffBy' => 'signin'] + $start[0][3];
                    }
                    $got = $enter('kim');
                    if (3 === $got && $holds(['2', '5'], ['8'])) {
                        break;
                    }
                    $isRefused = 0 === $got && 1 === count(preg_grep('/was refused: /', $errorLog));
                    if (!$old && '1' === $allowed && $holds(['2', '5'], ['8'])) {
                        // The current core turns API access on after the lock.
                        $late++;
                        $is("$case, $what $i: refused, the grants are stored, and API access stays off", $isRefused && '0' === TableUser::$rows[3]['api']);
                        continue;
                    }
                    $now = $state();
                    ksort($start[0][3]);
                    ksort($now[0][3]);
                    $is("$case, $what $i: refused, and nothing changes" . ('1' === $access['api'] ? ' but the off' : ''), $isRefused && $start === $now);
                }
                $is("$case, $what: each one was tried", $i >= $least && $i < 30);
                $is("$case, $what: also the on of API access", (!$old && '1' === $allowed ? 1 : 0) === $late);
            }
        }
        // The off itself fails.
        $given([['role', '1']], ['2'], [], ['roles' => ['1']]);
        $start = $state();
        $saveFails = $old ? null : 1;
        $is('the off of API access fails: refused, and nothing changes', $old || (0 === $enter('kim') && $start === $state() && 0 === $asked));
        $saveFails = null;
    }

    if (!$old) {
        exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' old-core 2>&1', $out, $status);
        $check('the same on FOG 1.6: ' . implode("\n", $out), 0 === $status);
    }
    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
