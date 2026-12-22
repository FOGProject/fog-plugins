<?php
/**
 * The external ID of a directory entry says who a FOG account belongs to.
 *
 * Runs the real LDAPPluginHook, LDAP and LDAPIdentity on the stand-ins of
 * tests/stubs/ldap-sign-in.php, on the current core and on FOG 1.6:
 *
 *   - which attribute gives the ID, and its one spelling;
 *   - each rule for a linked, a linked elsewhere and a new account, with one
 *     and with two servers, with a password and with Kerberos;
 *   - a refusal changes nothing, and gives one log line and one audit row;
 *   - two sign-ins at once;
 *   - the link goes with its server and its account.
 *
 * Usage: php tests/ldap-identity-link.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace {
    require __DIR__ . '/stubs/ldap-sign-in.php';

    use FOG\Audit\Audit;
    use FOG\Plugins\LDAP\Hooks\LDAPPluginHook;
    use FOG\Plugins\LDAP\Items\LDAP;

    $fails = 0;
    $n = 0;
    $check = static function ($label, $ok) use (&$fails, &$n) {
        $n++;
        if (!$ok) {
            $fails++;
            echo "FAIL: $label\n";
        }
    };
    $id = static function ($digit) {
        return str_repeat($digit, 8) . '-0000-4000-8000-000000000000';
    };
    list($one, $two, $three) = [$id('1'), $id('2'), $id('3')];
    $text = static function ($name, ...$values) {
        return [strtolower($name) => ['count' => count($values)] + $values];
    };
    // A server where each username has one entry, with this ID or with none.
    $with = static function (array $people, array $row = []) use ($server, $text) {
        $of = $server;
        $of['row'] = $row + ['name' => 'dc', 'bindDN' => 'cn=svc', 'bindPwd' => 'svc'] + $of['row'];
        $of['passwords'] = ['cn=svc' => 'svc'];
        $i = 0;
        foreach ($people as $name => $external) {
            $dn = 'uid=' . $name . ',dc=x';
            $of['passwords'][$dn] = 'secret';
            $of['names'][$name] = [$dn];
            $of['ids'][$dn] = '' === $external ? [] : $text('entryUUID', $external);
        }
        return $of;
    };
    // The accounts as name => auth source, from id 3 on.
    $accounts = static function (array $names) {
        TableUser::$rows = [];
        $i = 3;
        foreach ($names as $name => $source) {
            TableUser::$rows[$i] = ['id' => $i, 'name' => (string)$name, 'authsource' => $source, 'password' => 'x', 'display' => ''];
            $i++;
        }
    };
    // The links as [server, external, user].
    $linked = static function (array ...$rows) {
        TableDb::$links = [];
        foreach ($rows as $row) {
            TableDb::link(...$row);
        }
    };
    $links = static function () {
        $rows = array_map(static function ($row) {
            return [$row['server'], $row['external'], $row['user']];
        }, TableDb::$links);
        sort($rows);
        return $rows;
    };
    $foreign = false;
    $signIn = static function ($name, $kerberos = false) use (&$foreign) {
        $GLOBALS['errorLog'] = Audit::$rows = $GLOBALS['granted'] = [];
        if ($kerberos) {
            $user = LDAPPluginHook::provisionFromDirectory($name, static function ($LDAP) use ($name) {
                $matched = $LDAP->kerberosLookup($name);
                // From here on the server grants groups.
                $LDAP->set('useGroupMatch', '1');
                return [
                    'matched' => false === $matched ? false : ['g'],
                    'display' => static function () use ($LDAP) {
                        return 'from ' . $LDAP->get('id');
                    },
                    'refusal' => [$LDAP, 'otherNameRefusal']
                ];
            }, $foreign);
        } else {
            $user = $authenticated = null;
            (new LDAPPluginHook())->checkAddUser(
                ['username' => $name, 'password' => 'secret', 'user' => &$user, 'authenticated' => &$authenticated]
            );
            $user = $authenticated ? $user : null;
        }
        return $user ? (int)$user->get('id') : 0;
    };
    // Whether the last sign-in was refused for this reason, and changed nothing.
    $refused = static function ($reason, $before) use ($links) {
        $row = Audit::$rows[0] ?? [];
        return ['FOG LDAP: a directory user was refused: ' . $reason] === $GLOBALS['errorLog']
            && 1 === count(Audit::$rows)
            && 'ldap.signin.refused' === $row['type'] && Audit::DENIED === $row['outcome']
            && $reason === json_decode($row['text'], true)['reason']
            && $before === [TableUser::$rows, $links()];
    };
    $state = static function () use ($links) {
        return [TableUser::$rows, $links()];
    };
    $elsewhere = 'the directory entry is linked to another FOG account';
    $other = 'the account is linked to another entry of this server';
    $none = 'the account has links, and none for this server';
    $noId = 'the server gives no external ID, and the account has a link';

    /*
     * The external ID.
     */
    $raw = hex2bin('00112233445566778899aabbccddeeff');
    $upper = '6BA7B810-9DAD-11D1-80B4-00C04FD430C8';
    foreach (
        [
            'objectGUID in the order of Active Directory' => [$text('objectGUID', $raw), '33221100-5544-7766-8899-aabbccddeeff'],
            'the GUID of eDirectory' => [$text('GUID', $raw), '00112233-4455-6677-8899-aabbccddeeff'],
            'a text in lower case' => [$text('entryUUID', $upper), strtolower($upper)],
            'ipaUniqueID' => [$text('ipaUniqueID', $upper), strtolower($upper)],
            'nsUniqueId' => [$text('nsUniqueId', '66446001-1dd211b2-66225011-2ee211db'), '66446001-1dd211b2-66225011-2ee211db'],
            'the first of the list' => [$text('entryUUID', $one) + $text('nsUniqueId', $two) + $text('ipaUniqueID', $three), $three],
            'objectGUID before the others' => [$text('entryUUID', $one) + $text('objectGUID', $raw), '33221100-5544-7766-8899-aabbccddeeff'],
            'two values' => [$text('entryUUID', $one, $two), ''],
            'a value that is no ID' => [$text('ipaUniqueID', 'autogenerate') + $text('entryUUID', $one), ''],
            'all zeros' => [$text('entryUUID', '00000000-0000-0000-0000-000000000000'), ''],
            'a line break at the end' => [$text('entryUUID', $one . "\n"), ''],
            'a short objectGUID' => [$text('objectGUID', 'short') + $text('entryUUID', $one), ''],
            'none' => [[], '']
        ] as $label => list($entry, $want)
    ) {
        foreach (['the bind account' => ['useGroupMatch' => '0'], 'no bind account' => ['bindDN' => '']] as $how => $row) {
            $servers = [1 => $with(['kim' => ''], $row)];
            $servers[1]['ids']['uid=kim,dc=x'] = $entry;
            $LDAP = new LDAP(1);
            $LDAP->authLDAP('kim', 'secret');
            $check("the ID with $how: $label", $want === $LDAP->signedInID());
            if ('' === ($row['bindDN'] ?? 'svc')) {
                continue;
            }
            $LDAP->kerberosLookup('kim');
            $check("the ID with Kerberos: $label", $want === $LDAP->signedInID());
            $LDAP->authLDAP('kim', 'wrong');
            $check("no ID after a wrong password: $label", '' === $LDAP->signedInID());
        }
    }

    foreach (['password' => false, 'Kerberos' => true] as $how => $kerberos) {
        $is = static function ($label, $ok) use ($check, $how) {
            $check("$how: $label", $ok);
        };
        $in = static function ($name) use ($signIn, $kerberos) {
            return $signIn($name, $kerberos);
        };
        /*
         * One server.
         */
        $servers = [1 => $with(['kim' => $one])];
        $accounts([]);
        $linked();
        $new = $in('kim');
        $is('a new account is linked', $new > 0 && [[1, $one, $new]] === $links() && 'kim' === TableDb::$links[0]['name']);
        $is('and signs in again', $new === $in('kim') && 1 === count($links()) && [] === Audit::$rows);
        $accounts(['Kim' => 'ldap']);
        $linked();
        $is('an account from before is linked at its next sign-in', 3 === $in('kim') && [[1, $one, 3]] === $links());

        // The directory renamed the person.
        $servers = [1 => $with(['kim2' => $one])];
        $accounts(['kim' => 'ldap']);
        $linked([1, $one, 3]);
        $is('another username is the same account', 3 === $in('kim2') && 1 === count(TableUser::$rows) && [[1, $one, 3]] === $links());
        $is('which keeps its FOG name', 'kim' === TableUser::$rows[3]['name']);
        $accounts(['kim' => 'ldap', 'kim2' => 'ldap']);
        $before = $state();
        $is('not when the username belongs to another account', 0 === $in('kim2') && $refused("dc: $elsewhere", $before));
        foreach (['', 'oidc'] as $source) {
            $accounts(['kim' => 'ldap', 'kim2' => $source]);
            $before = $state();
            $is("not when the username belongs to an account of '$source'", 0 === $in('kim2') && $before === $state());
        }
        $accounts(['kim' => '']);
        $before = $state();
        $is('nor when the linked account is local by now', 0 === $in('kim2') && $refused('the directory entry is linked to an account that LDAP does not own', $before));

        // Somebody else has the username now.
        $servers = [1 => $with(['kim' => $two])];
        $accounts(['kim' => 'ldap']);
        $linked([1, $one, 3]);
        $before = $state();
        $is('another entry with the username is refused', 0 === $in('kim') && $refused("dc: $other", $before) && (!$kerberos || $foreign));
        $linked();
        $is('until the link is removed', 3 === $in('kim') && [[1, $two, 3]] === $links());
        TableUser::$rows = [];
        $is('or the account is deleted', 0 < $in('kim') && 1 === count($links()) && $links()[0][1] === $two && isset(TableUser::$rows[$links()[0][2]]));

        // No ID.
        $servers = [1 => $with(['kim' => ''])];
        $accounts([]);
        $linked();
        $is('without an ID the name decides, as before', 0 < ($new = $in('kim')) && $new === $in('kim') && [] === $links());
        $accounts(['kim' => 'ldap']);
        $linked([1, $one, 3]);
        $before = $state();
        $is('but not for an account that has a link', 0 === $in('kim') && $refused("dc: $noId", $before));

        // Accounts of others.
        foreach (['', 'oidc'] as $source) {
            $servers = [1 => $with(['kim' => $one])];
            $accounts(['kim' => $source]);
            $linked();
            $before = $state();
            $is("an account of '$source' is left alone", 0 === $in('kim') && $before === $state());
        }
        $accounts(['kim' => 'ldap']);
        TableUser::$rows[3]['apiOnly'] = true;
        $in('kim');
        $is('an API-only account gets no link', [] === $links());

        // The column finds the account in a loose way.
        $servers = [1 => $with(['rene' => $one])];
        $accounts(["ren\u{E9}" => 'ldap']);
        $linked([1, $one, 3]);
        $is('an accent: the link decides', 3 === $in('rene') && "ren\u{E9}" === TableUser::$rows[3]['name'] && [] === $GLOBALS['errorLog']);
        $linked([1, $two, 3]);
        $before = $state();
        $is('an accent: another entry', 0 === $in('rene') && $refused('the directory has no entry for the name of the FOG account', $before));
        $servers = [1 => $with(['rene' => $one, "ren\u{E9}" => $one])];
        $servers[1]['names']["ren\u{E9}"] = $servers[1]['names']['rene'];
        $is('an accent: one entry with both names, and another link', 0 === $in('rene') && $refused("dc: $other", $before));
        $linked();
        $is('an accent: one entry with both names', 3 === $in('rene') && [[1, $one, 3]] === $links());
        $servers = [1 => $with(['KIM' => $one])];
        $accounts(['kim' => 'ldap']);
        $linked([1, $one, 3]);
        $is('another case is the same name', 3 === $in('KIM') && 'KIM' === TableUser::$rows[3]['name']);

        /*
         * Two servers.
         */
        $servers = [1 => $with(['kim' => $one]), 2 => $with(['kim' => $one])];
        $accounts(['kim' => 'ldap']);
        $linked();
        $is('two servers of one domain are both linked', 3 === $in('kim') && [[1, $one, 3], [2, $one, 3]] === $links());
        $linked([1, $one, 3]);
        unset($servers[1]);
        $is('the second one alone, with the same ID', 3 === $in('kim') && [[1, $one, 3], [2, $one, 3]] === $links());
        $linked([1, $one, 3]);
        $servers = [2 => $with(['kim2' => $one])];
        $is('and with another username', 3 === $in('kim2') && [[1, $one, 3], [2, $one, 3]] === $links() && 'kim' === TableUser::$rows[3]['name']);
        $linked([1, $one, 3], [2, $two, 3]);
        $servers = [2 => $with(['kim' => $one])];
        $before = $state();
        $is('an equal ID does not replace a link', 0 === $in('kim') && $refused("dc: $other", $before));

        $both = [1 => $with(['kim' => $one]), 2 => $with(['kim' => $two])];
        $servers = $both;
        $linked();
        $is('two directories, first use', 3 === $in('kim') && [[1, $one, 3], [2, $two, 3]] === $links());
        $linked([1, $one, 3]);
        $is('the linked one confirms the other', 3 === $in('kim') && [[1, $one, 3], [2, $two, 3]] === $links());
        $linked([1, $one, 3]);
        $servers = [2 => $both[2]];
        $before = $state();
        $is('the other one alone is refused', 0 === $in('kim') && $refused("dc: $none", $before));
        $servers = [1 => $both[1], 2 => $with(['kim' => ''])];
        $is('a server without IDs counts when the linked one confirms', 3 === $in('kim') && [[1, $one, 3]] === $links() && [] === $GLOBALS['errorLog']);

        // One of them points at somebody else.
        $accounts(['kim' => 'ldap', 'lee' => 'ldap']);
        $linked([1, $one, 3], [2, $three, 3]);
        $servers = $both;
        $is('a server with another entry does not count', 3 === $in('kim') && [[1, $one, 3], [2, $three, 3]] === $links()
            && ["FOG LDAP: a server does not count for FOG account 3: dc: $other"] === $GLOBALS['errorLog'] && [] === Audit::$rows);
        $is('nor do its groups', !$kerberos || [1] === array_values(array_unique($GLOBALS['granted'])));
        $servers = [1 => $both[2], 2 => $both[1]];
        $linked([2, $one, 3], [1, $three, 3]);
        $is('nor its display name', 3 === $in('kim') && (!$kerberos || 'from 2' === TableUser::$rows[3]['display']));
        $servers = $both;
        $linked([2, $two, 4]);
        $before = $state();
        $is('an account without a link is not taken when a server knows the person as another', 0 === $in('kim') && $refused("dc: $elsewhere", $before));
        $linked([1, $one, 3], [2, $two, 4]);
        $servers = [1 => $with(['new' => $one]), 2 => $with(['new' => $two])];
        $before = $state();
        $is('two entries of two accounts are refused', 0 === $in('new') && $refused('the directory entries are linked to different FOG accounts', $before));
        // Two accounts of one person, one for each server.
        $linked([1, $one, 3], [2, $one, 4]);
        $servers = [1 => $with(['kim' => $one])];
        $is('the link of the server itself comes first', 3 === $in('kim'));
        $servers = [1 => $with(['new' => $one])];
        $is('also for another username', 3 === $in('new'));

        /*
         * Another request in the middle of the sign-in.
         */
        $servers = [1 => $with(['kim' => $one])];
        $insert = $old ? 'INSERT INTO `users`' : 'START TRANSACTION';
        $other3 = static function ($source, ...$rows) use ($accounts) {
            return static function () use ($source, $rows, $accounts) {
                $accounts(['kim' => $source]);
                foreach ($rows as $row) {
                    TableDb::link(...$row);
                }
            };
        };
        $accounts([]);
        $linked();
        $GLOBALS['before'] = [$insert => $other3('ldap', [1, $one, 3])];
        $is('the same person twice at once', 3 === $in('kim') && [[1, $one, 3]] === $links() && [] === $GLOBALS['errorLog']);
        foreach (['another entry' => ['ldap', [1, $two, 3]], 'the same ID at another server' => ['ldap', [2, $one, 3]], 'an account with no link' => ['ldap'], 'a local account' => ['']] as $label => $args) {
            if ($old || 'the same ID at another server' !== $label) {
                $accounts([]);
                $linked();
                $GLOBALS['before'] = [$insert => $other3(...$args)];
                $is("$label took the name", 0 === $in('kim') && 1 === count(TableUser::$rows) && 1 === count(Audit::$rows));
            }
        }
        $accounts(['kim' => 'ldap']);
        $linked();
        $GLOBALS['before'] = ['INSERT INTO `ldapIdentity`' => static function () use ($one) {
            TableUser::$rows[4] = ['id' => 4, 'name' => 'lee'] + TableUser::$rows[3];
            TableDb::link(1, $one, 4);
        }];
        $is('another account took the link', 0 === $in('kim') && [[1, $one, 4]] === $links() && 1 === count(Audit::$rows));
        $linked();
        $accounts(['kim' => 'ldap']);
        $GLOBALS['before'] = ['SELECT `uId` FROM `users`' => static function () {
            TableUser::$rows[3]['authsource'] = '';
        }];
        $is('the account became local', 0 === $in('kim') && [] === $links() && '' === TableUser::$rows[3]['authsource']);
        $servers = [1 => $with(['kim2' => $one])];
        $linked([1, $one, 3]);
        $accounts(['kim' => 'ldap']);
        $GLOBALS['before'] = ['SELECT `uId` FROM `users`' => static function () {
            TableDb::$links = [];
        }];
        $is('the only link was removed', 0 === $in('kim2') && [] === $links() && 1 === count(TableUser::$rows));
        $servers = [1 => $with(['kim' => $one])];
        foreach ([2 => true, 3 => false] as $times => $works) {
            $accounts([]);
            $linked();
            $GLOBALS['deadlocks'] = $times;
            $is("$times deadlocks", $works === (0 < $in('kim')) && (int)$works === count($links()) && (int)$works === count(TableUser::$rows));
        }
        $GLOBALS['before'] = [];
        $GLOBALS['deadlocks'] = 0;
    }

    /*
     * The link goes with its server and its account. Core runs the entries.
     */
    require dirname(__DIR__) . '/ldap/src/Hooks/LDAPDeleteMassItems.php';
    $delete = (new ReflectionClass('FOG\Plugins\LDAP\Hooks\LDAPDeleteMassItems'))->newInstanceWithoutConstructor();
    $installed = new ReflectionProperty('FOG\Plugins\LDAP\Items\LDAPIdentity', '_installed');
    $installed->setAccessible(true);
    foreach ([false, true] as $missing) {
        $noTable = $missing;
        $installed->setValue(null, null);
        foreach (['ldap' => 'serverID', 'user' => 'userID'] as $class => $key) {
            $items = [];
            $delete->deletemassitems(['classname' => $class, 'itemIDs' => [7, 8], 'removeItems' => &$items]);
            $check("deleting $class deletes its links", ($missing ? null : [$key => [7, 8]]) === ($items['ldapidentity'] ?? null));
        }
    }

    // Core takes a field that ends in ID for a number, unless the model says so.
    $check('the external ID is a text', ['externalID'] === ((new ReflectionClass('FOG\Plugins\LDAP\Items\LDAPIdentity'))->getDefaultProperties()['databaseFieldsNotInt'] ?? null));

    // The new files are there, and the update of the plugin did not run yet.
    $servers = [1 => $with(['kim' => $one])];
    $linked();
    $accounts(['kim' => 'ldap']);
    $check('without the table the name decides', 3 === $signIn('kim') && [] === $links() && [] === $GLOBALS['errorLog']);
    $accounts([]);
    $check('also for a new account', 0 < $signIn('kim') && 1 === count(TableUser::$rows));

    if (!$old) {
        exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' old-core 2>&1', $out, $status);
        $check('the same on FOG 1.6: ' . implode("\n", $out), 0 === $status);
    }
    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
