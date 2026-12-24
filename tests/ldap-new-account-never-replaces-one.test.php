<?php
/**
 * A first directory sign-in never writes to a FOG account that exists.
 *
 * Runs the real LDAPPluginHook and LDAP against the stand-ins of
 * tests/stubs/ldap-sign-in.php:
 *
 *   - an account that takes the name while the directory answers stays what
 *     it is, and the sign-in is refused;
 *   - a name that the column would cut gets no account;
 *   - a name that differs in more than case is the same account only when
 *     the directory has both names on the entry that signed in;
 *   - each refusal logs one line with the reason;
 *   - the first and the later sign-ins of a directory user still work;
 *   - FOG 1.6, which has no plainInsert(), behaves the same.
 *
 * Usage: php tests/ldap-new-account-never-replaces-one.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace {
    // Core's own pattern refuses a typed name with an accent. The rules here
    // must hold for such a name too, so that core can allow it one day.
    define('FOG_STUB_PATTERN', '/./');
    require __DIR__ . '/stubs/ldap-sign-in.php';

    $fails = 0;
    $n = 0;
    $check = static function ($label, $ok) use (&$fails, &$n) {
        $n++;
        if (!$ok) {
            $fails++;
            echo "FAIL: $label\n";
        }
    };
    $local = ['id' => 3, 'name' => 'anna', 'password' => 'theirs', 'authsource' => '', 'display' => 'Anna'];
    // Signs in with the directory. $meanwhile runs while a server answers.
    $asked = 0;
    $foreign = false;
    $signIn = static function ($name, ?callable $meanwhile = null) use (&$asked, &$foreign) {
        $asked = 0;
        $GLOBALS['errorLog'] = [];
        return \FOG\Plugins\LDAP\Hooks\LDAPPluginHook::provisionFromDirectory(
            $name,
            static function () use ($meanwhile, &$asked) {
                $asked++;
                if ($meanwhile) {
                    $meanwhile();
                }
                return [
                    'matched' => ['group'],
                    'display' => static function () {
                        return 'From the directory';
                    },
                    'refusal' => static function () {
                        return 'the directory has no entry for the name of the FOG account';
                    }
                ];
            },
            $foreign
        );
    };
    // Whether the last sign-in logged one line, with this reason.
    $logged = static function ($reason) {
        return ['FOG LDAP: a directory user was refused: ' . $reason] === $GLOBALS['errorLog'];
    };

    TableUser::$rows = [3 => $local];
    $check('a name that a local account has is left alone', null === $signIn('anna') && [3 => $local] === TableUser::$rows);

    TableUser::$rows = [];
    $check(
        'an account that takes the name meanwhile is not touched',
        null === $signIn('Anna', static function () use ($local) {
            TableUser::$rows = [3 => $local];
        }) && [3 => $local] === TableUser::$rows
    );
    $check('and the log says why', $logged('another account took the name'));

    TableUser::$rows = [];
    $GLOBALS['broken'] = true;
    $check('a database error makes no account', null === $signIn('ben') && [] === TableUser::$rows);
    $check('and the log says so', $logged('database error'));
    $GLOBALS['broken'] = false;

    // Case only: the same account, and the directory gets no question.
    TableUser::$rows = [3 => ['name' => "Ren\u{E9}", 'authsource' => 'ldap'] + $local];
    $searched = [];
    $same = $signIn("REN\u{C9}");
    $check('a name in other case is the same account', null !== $same && 3 === $same->get('id') && !$foreign && [] === $GLOBALS['errorLog'] && [] === $searched);
    $check('the directory has the last word on another name', null === $signIn('rene') && $foreign && $logged('the directory has no entry for the name of the FOG account'));

    /*
     * The column cannot tell the stored name from the typed one. The
     * directory decides, through the same hook that core calls. The person
     * signs in as themselves, or the bind account searches.
     */
    $typed = static function ($name, $pass = 'secret') use (&$searched) {
        $GLOBALS['errorLog'] = $searched = [];
        $user = $authenticated = null;
        (new \FOG\Plugins\LDAP\Hooks\LDAPPluginHook())->checkAddUser(
            ['username' => $name, 'password' => $pass, 'user' => &$user, 'authenticated' => &$authenticated]
        );
        return $authenticated ? $user : null;
    };
    // The same decision after a Kerberos sign-in, which has no password.
    $kerberos = static function ($name) use (&$foreign, &$searched) {
        $GLOBALS['errorLog'] = $searched = [];
        return \FOG\Plugins\LDAP\Hooks\LDAPPluginHook::provisionFromDirectory(
            $name,
            static function ($LDAP) use ($name) {
                return [
                    'matched' => $LDAP->kerberosLookup($name),
                    'display' => static function () {
                        return '';
                    },
                    'refusal' => [$LDAP, 'otherNameRefusal']
                ];
            },
            $foreign
        );
    };
    $service = ['bindDN' => 'cn=svc', 'bindPwd' => 'svc'];
    // A server that lets $name in, and has these DNs for the stored name.
    $has = static function ($name, $storedName, array $dns, array $row = []) use ($server) {
        $of = $server;
        $of['row'] = $row + $of['row'];
        $of['passwords'] = ["uid=$name,dc=x" => 'secret', 'uid=p1,dc=x' => 'secret', 'cn=svc' => 'svc'];
        $of['names'] = [$storedName => $dns, $name => ['uid=p1,dc=x']];
        return $of;
    };
    $stored = static function ($name, $source = 'ldap') use ($local) {
        return TableUser::$rows = [3 => ['name' => $name, 'authsource' => $source] + $local];
    };
    $none = 'the directory has no entry for the name of the FOG account';
    $differs = 'the FOG account belongs to a different entry in the directory';
    $failed = 'the directory could not look up the name of the FOG account';
    foreach (
        [
            'an accent' => ['renee', "ren\u{E9}e"],
            'an accent that was typed' => ["ren\u{E9}e", 'renee'],
            'a dotted I' => ['ibrahim', "\u{130}brahim"],
            'two Unicode forms' => ["ren\u{E9}e", "rene\u{301}e"]
        ] as $label => list($name, $old3)
    ) {
        foreach (['as the person' => [], 'with the bind account' => $service, 'with Kerberos' => $service] as $how => $row) {
            $in = 'with Kerberos' === $how ? $kerberos : $typed;
            $label2 = "$label, $how";
            $stored($old3);
            $servers = [1 => $has($name, $old3, ['uid=p1,dc=x'], $row)];
            $user = $in($name);
            $check("$label2: the same entry signs in", null !== $user && 3 === $user->get('id') && [] === $GLOBALS['errorLog']);
            $check("$label2: and the name is stored as typed", $name === TableUser::$rows[3]['name'] && 1 === count(TableUser::$rows));
            $check("$label2: one more search, as the sign-in does it", [1, $old3, $row ? 'cn=svc' : 'uid=p1,dc=x'] === end($searched) && 2 === count($searched));
            foreach ([$differs => ['uid=p2,dc=x'], $none => [], $failed => false, ': the directory has more than one entry for the name ' . $old3 => ['uid=p1,dc=x', 'uid=p2,dc=x']] as $reason => $dns) {
                $before = $stored($old3);
                $servers = [1 => $has($name, $old3, (array)$dns, $row)];
                if (false === $dns) {
                    $servers[1]['codes'][$old3] = 11;
                    $servers[1]['names'][$old3] = ['uid=p1,dc=x'];
                }
                $check("$label2: refused, $reason", null === $in($name) && $before === TableUser::$rows && $logged($reason));
            }
        }
    }

    // Some naming attributes are case-sensitive, so this is another entry.
    $before = $stored("ren\u{E9}e");
    $servers = [1 => $has('renee', "ren\u{E9}e", ['uid=P1,dc=x'])];
    $check('a DN in other case is another entry', null === $typed('renee') && $before === TableUser::$rows && $logged($differs));

    // The search after the sign-in cannot bind any more, or finds two people.
    $before = $stored("ren\u{E9}e");
    $servers = [1 => $has('renee', "ren\u{E9}e", ['uid=p1,dc=x'])];
    $later = new \FOG\Plugins\LDAP\Items\LDAP(1);
    $later->authLDAP('renee', 'secret');
    unset($servers[1]['passwords']['uid=p1,dc=x']);
    $check('a failed bind is refused', $failed === $later->otherNameRefusal("ren\u{E9}e", 'secret'));
    $servers = [1 => $has('renee', "ren\u{E9}e", ['uid=p1,dc=x'])];
    $servers[1]['names']["ren\u{E9}e"] = false;
    $check('so is a search that the server rejects', null === $typed('renee') && $before === TableUser::$rows && $logged($failed));
    $servers = [1 => $has('renee', "ren\u{E9}e", ['uid=p1,dc=x'])];
    $servers[1]['names']['renee'][] = 'uid=p2,dc=x';
    $check('two entries for the typed name are refused', null === $typed('renee') && $before === TableUser::$rows && $logged(': the directory has more than one entry for the name renee'));
    $check('a wrong password asks nothing about the other name', null === $typed('renee', 'wrong') && [] === $searched && [] === $GLOBALS['errorLog']);
    // The stored name goes into the filter as text.
    $before = $stored("ren\u{E9}(*)");
    TableUser::$rows[3]['name'] = "ren\u{E9}(*)";
    $servers = [1 => $has('rene(*)', "ren\u{E9}\\28\\2a\\29", ['uid=p1,dc=x'], $service)];
    $servers[1]['names']['rene\\28\\2a\\29'] = ['uid=p1,dc=x'];
    $servers[1]['passwords']['uid=rene(*),dc=x'] = 'secret';
    $check('the other name is escaped', null !== $typed('rene(*)') && "ren\u{E9}\\28\\2a\\29" === end($searched)[1]);

    // An empty password would be an anonymous bind, and that works.
    $servers = [1 => $has('renee', "ren\u{E9}e", ['uid=p1,dc=x'])];
    $direct = new \FOG\Plugins\LDAP\Items\LDAP(1);
    $direct->authLDAP('renee', 'secret');
    $check('without a password it does not search', $failed === $direct->otherNameRefusal("ren\u{E9}e"));

    // Two servers. Each one that accepts the person decides.
    $yes = $has('renee', "ren\u{E9}e", ['uid=p1,dc=x']);
    $no = $has('renee', "ren\u{E9}e", ['uid=p2,dc=x']);
    $stored("ren\u{E9}e");
    $servers = [1 => $server, 2 => $yes];
    $check('a server that knows neither name has no say', null !== $typed('renee') && ['renee', "ren\u{E9}e"] === array_values(array_unique(array_column(array_filter($searched, static function ($row) {
        return 1 === $row[0];
    }), 1))));
    $before = $stored("ren\u{E9}e");
    $servers = [1 => $server, 2 => $no];
    $check('the one that accepts the person refuses', null === $typed('renee') && $before === TableUser::$rows && $logged($differs));
    foreach ([[1 => $yes, 2 => $no], [1 => $no, 2 => $yes]] as $servers) {
        $check('two that accept the person must agree', null === $typed('renee') && $before === TableUser::$rows && $logged($differs));
    }

    $servers = [1 => $yes];
    $before = $stored("ren\u{E9}e", '');
    $check('a local account is never asked about', null === $typed('renee') && [] === $searched && $before === TableUser::$rows);
    $before = $stored('renee');
    $servers[1]['passwords']['uid=renee,dc=x'] = 'secret';
    $check('an ordinary sign-in searches once', null !== $typed('renee') && 1 === count($searched));
    $servers = [1 => $server];

    /*
     * A server that takes name@domain and not the DN that the plugin builds.
     * The password must also be the one of the entry that the search finds.
     */
    foreach (['no bind account' => [], 'a bind account' => $service] as $label => $row) {
        $one = $has('kim', 'none', [], $row);
        unset($one['passwords']['uid=kim,dc=x']);
        foreach (['kim@', 'kim@x', '\\kim'] as $form) {
            $one['passwords'][$form] = 'secret';
        }
        TableUser::$rows = [];
        $servers = [1 => $one];
        $check("$label, name@domain: the person signs in", null !== $typed('kim') && 1 === count(TableUser::$rows));
        $servers[1]['passwords']['uid=p1,dc=x'] = 'other';
        TableUser::$rows = [];
        $check("$label, name@domain: another entry is refused", null === $typed('kim') && [] === TableUser::$rows);
        $servers[1]['passwords']['uid=kim,dc=x'] = 'secret';
        $check("$label, its own DN: another entry is refused", null === $typed('kim') && [] === TableUser::$rows);
        // The bind account is bound again before the groups are read.
        $LDAP = new \FOG\Plugins\LDAP\Items\LDAP(1);
        $servers = [1 => $one];
        $binds = [];
        $check("$label: the server accepts the person", [] === $LDAP->authLDAP('kim', 'secret'));
        $want = $row ? ['uid=p1,dc=x', 'cn=svc'] : ['uid=p1,dc=x'];
        $check("$label: bound last as the right account", $want === array_slice($binds, -count($want)));
    }
    $servers = [1 => $server];
    \FOG\Auth\SiteScope::$joined = [];

    $long = str_repeat('a', 255);
    foreach (["anna\u{1F600}" => 'anna', $long . 'x' => $long, 'anna ' => 'other'] as $name => $existing) {
        TableUser::$rows = $before = [3 => ['name' => $existing] + $local];
        $check('a name that the column would change gets no account', null === $signIn($name) && $before === TableUser::$rows);
        $check('and no server is asked', 0 === $asked);
        $check('and the log says that the name does not fit', $logged('the database cannot store the name'));
    }

    TableUser::$rows = [3 => $local];
    $first = $signIn('ben');
    $check('a first sign-in makes an account', null !== $first && 2 === count(TableUser::$rows));
    $row = end(TableUser::$rows);
    $check('of the directory', ['ben', 'ldap', 'From the directory', 'random'] === [$row['name'], $row['authsource'], $row['display'], $row['password']]);
    $check('in the catch-all site', !$old || [$row['id']] === \FOG\Auth\SiteScope::$joined);
    $again = $signIn('ben');
    $check('the next one uses it', null !== $again && $again->get('id') === $first->get('id') && 2 === count(TableUser::$rows));

    if (!$old) {
        exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' old-core 2>&1', $out, $status);
        $check('the same on FOG 1.6: ' . implode("\n", $out), 0 === $status);
    }
    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
