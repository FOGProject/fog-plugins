<?php
/**
 * API access does not turn on while a directory server gives no answer.
 *
 * API access comes from the first server that accepts the person. When a
 * server before it was down or stalled, the next one decided, and a person
 * whose API access was off got it. Now such a sign-in keeps API access as it
 * is stored, or turns it off. Roles and user groups follow the servers that
 * accepted, as before.
 *
 * Runs the real LDAP and LDAPPluginHook on the stand-ins of
 * tests/stubs/ldap-sign-in.php, on the current core and on FOG 1.6.
 *
 * Usage: php tests/ldap-api-access-in-outage.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace {
    require __DIR__ . '/stubs/ldap-sign-in.php';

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

    $dn = 'uid=kim,dc=x';
    $guid = static function ($letter) {
        return ['objectguid' => ['count' => 1, 0 => str_repeat($letter, 16)]];
    };
    $external = static function ($letter) {
        return 'ad:' . vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(str_repeat(bin2hex($letter), 16), 4));
    };
    $directory = $server;
    $directory['row'] = [
        'bindDN' => 'cn=svc', 'bindPwd' => 'svc', 'useGroupMatch' => '1',
        'grpSearchDN' => 'dc=x', 'grpNamAttr' => 'cn', 'grpMemberAttr' => 'member', 'nestedGroups' => 'off'
    ] + $directory['row'];
    // Domain controllers that list each other, so that a person can get an
    // account while one of them is down.
    $directory['root'] = ['supportedcapabilities' => LDAP::AD_CAPABILITIES];
    $directory['controllers'] = ['dc1', 'dc2', 'dc3'];
    $directory['passwords'] = ['cn=svc' => 'svc', $dn => 'secret'];
    $directory['names'] = ['kim' => [$dn]];
    $directory['ids'] = [$dn => $guid('a')];
    $directory['groups'] = ['cn=fog-admins,dc=x' => ['cn' => ['fog-admins'], 'member' => [$dn]]];

    // $api holds the API setting of each server, $stored that of the account.
    // $offBy says who turned an off of the account off: a sign-in, or '' for an
    // administrator.
    $start = static function (array $api, $stored, $offBy = 'signin') use ($directory) {
        $GLOBALS['servers'] = $GLOBALS['mapped'] = [];
        foreach ($api as $i => $allowed) {
            $id = $i + 1;
            $GLOBALS['servers'][$id] = $directory;
            $GLOBALS['servers'][$id]['row'] = ['name' => "server$id", 'address' => "dc$id", 'allowapi' => $allowed]
                + $directory['row'];
            $GLOBALS['mapped'][$id] = ['fog-admins'];
        }
        $GLOBALS['roleRows'] = [['target' => '2']];
        $GLOBALS['admins'] = [2];
        $GLOBALS['settings'] = $GLOBALS['groupCodes'] = $GLOBALS['down'] = $GLOBALS['noMapping'] = [];
        \FOG\Db\PDODB::$throwOnQueryError = false;
        TableUser::$rows = null === $stored ? [] : [3 => [
            'id' => 3, 'name' => 'kim', 'authsource' => 'ldap', 'password' => 'x',
            'api' => $stored, 'apiOffBy' => '0' === $stored ? $offBy : '', 'roles' => ['1', '5'], 'usergroups' => []
        ]];
        TableDb::$links = [];
        TableDb::$grants = null === $stored ? [] : [3 => [['role', '1']]];
        TableDb::$credentials = [];
    };
    // Signs kim in and gives the stored row, or null when it is refused.
    $in = static function ($kerberos, array $skip = []) {
        $GLOBALS['errorLog'] = $GLOBALS['serverLog'] = [];
        if ($kerberos) {
            $account = LDAPPluginHook::provisionFromDirectory('kim', static function ($LDAP) use ($skip) {
                return in_array($LDAP->get('id'), $skip, true) ? null : [
                    'matched' => $LDAP->kerberosLookup('kim'),
                    'display' => static function () {
                        return 'Kim';
                    },
                    'refusal' => [$LDAP, 'otherNameRefusal'],
                    'lists' => [$LDAP, 'listsController']
                ];
            });
            return $account ? TableUser::$rows[$account->get('id')] : null;
        }
        $account = $authenticated = null;
        (new LDAPPluginHook())->checkAddUser(
            ['username' => 'kim', 'password' => 'secret', 'user' => &$account, 'authenticated' => &$authenticated]
        );
        return $authenticated ? TableUser::$rows[$account->get('id')] : null;
    };
    // The log lines of this rule.
    $lines = static function () {
        return array_values(preg_grep('/no definite answer from/', $GLOBALS['errorLog']));
    };
    $names = static function ($servers) use ($lines) {
        return 1 === count($lines()) && false !== strpos($lines()[0], "no definite answer from $servers,");
    };

    /*
     * What server 1 does. Each one changes the servers after $start().
     */
    $silent = [
        'is down' => static function () {
            $GLOBALS['down'] = ['dc1'];
        },
        'stalls in the group search' => static function () {
            $GLOBALS['groupCodes'] = [-5];
        },
        'stalls in the search for the person' => static function () {
            $GLOBALS['servers'][1]['codes'] = ['kim' => -5];
        },
        'fails in the search for the person' => static function () {
            $GLOBALS['servers'][1]['codes'] = ['kim' => 52];
            $GLOBALS['servers'][1]['names'] = ['kim' => false];
        },
        'does not take the bind account' => static function () {
            $GLOBALS['servers'][1]['bindCodes'] = ['cn=svc' => 52];
            $GLOBALS['servers'][1]['passwords']['cn=svc'] = 'other';
        },
        'fails in each group search' => static function () {
            $GLOBALS['groupCodes'] = [1, 1];
        },
        // kim is in team, team is in fog-admins, and FOG looks one level up.
        'has more nested groups than FOG looks at' => static function () {
            $GLOBALS['servers'][1]['row'] = ['nestedGroups' => 'expand', 'nestedDepth' => '1'] + $GLOBALS['servers'][1]['row'];
            $GLOBALS['servers'][1]['groups'] = [
                'cn=fog-admins,dc=x' => ['cn' => ['fog-admins'], 'member' => ['cn=team,dc=x']],
                'cn=team,dc=x' => ['cn' => ['team'], 'member' => ['uid=kim,dc=x']]
            ];
        },
        'has mappings that the database does not give' => static function () {
            $GLOBALS['noMapping'] = [1];
        },
        'has mappings whose query throws' => static function () {
            $GLOBALS['noMapping'] = [1];
            \FOG\Db\PDODB::$throwOnQueryError = true;
        }
    ];
    // Here FOG cannot look up the name at server 1, so a new person gets no
    // account at all.
    $noNew = ['fails in the search for the person', 'stalls in the search for the person', 'does not take the bind account'];
    $answers = [
        'has no such person' => static function () {
            $GLOBALS['servers'][1]['names'] = [];
        },
        'finds no mapped group' => static function () {
            $GLOBALS['servers'][1]['groups']['cn=fog-admins,dc=x']['member'] = ['uid=lee,dc=x'];
        },
        'knows the person in a group in another way' => static function () {
            $GLOBALS['mapped'][1] = ['cn=fog-admins,dc=x'];
            $GLOBALS['servers'][1]['groups']['cn=fog-admins,dc=x']['member'] = ['kim'];
        },
        'has a port that the settings exclude' => static function () {
            $GLOBALS['servers'][1]['row']['port'] = '10389';
        }
    ];
    $refuses = [
        'refuses the password' => static function () {
            $GLOBALS['servers'][1]['passwords']['uid=kim,dc=x'] = 'other';
        },
        'refuses the password, with no bind account' => static function () {
            $GLOBALS['servers'][1]['row']['bindDN'] = '';
            $GLOBALS['servers'][1]['passwords']['uid=kim,dc=x'] = 'other';
        },
        // OpenLDAP says for the other two formats that they are no DN.
        'refuses the password, and the other formats of the name' => static function () {
            $GLOBALS['servers'][1]['row']['bindDN'] = '';
            $GLOBALS['servers'][1]['passwords']['uid=kim,dc=x'] = 'other';
            $GLOBALS['servers'][1]['bindCodes'] = ['kim@x' => 34, 'x\kim' => 34];
        }
    ];
    $unsure = [
        'gives another error for the password' => static function () {
            $GLOBALS['servers'][1]['passwords']['uid=kim,dc=x'] = 'other';
            $GLOBALS['servers'][1]['bindCodes'] = ['uid=kim,dc=x' => 52];
        },
        'stalls when it checks the password' => static function () {
            $GLOBALS['servers'][1]['passwords']['uid=kim,dc=x'] = 'other';
            $GLOBALS['servers'][1]['bindCodes'] = ['uid=kim,dc=x' => -5];
        },
        'refuses one format of the name and stalls at the last' => static function () {
            $GLOBALS['servers'][1]['row']['bindDN'] = '';
            $GLOBALS['servers'][1]['passwords']['uid=kim,dc=x'] = 'other';
            $GLOBALS['servers'][1]['bindCodes'] = ['x\kim' => -5];
        }
    ];

    /*
     * Active Directory says in the message of result 49 why it refused. The
     * three places where FOG binds as the person, and the name of that bind.
     */
    $message = static function ($code) {
        return "80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data $code, v4563";
    };
    $places = [
        'the entry that the bind account found' => ['uid=kim,dc=x', static function () {
            $GLOBALS['servers'][1]['passwords']['uid=kim,dc=x'] = 'other';
        }],
        'the first format of the name' => ['uid=kim,dc=x', $refuses['refuses the password, with no bind account']],
        'the second format of the name' => ['kim@x', $refuses['refuses the password, with no bind account']],
        'the third format of the name' => ['x\kim', $refuses['refuses the password, with no bind account']],
        // kim@x works, and the search then finds an entry with another DN.
        'the entry that the person found' => ['cn=Kim,dc=x', static function () {
            $GLOBALS['servers'][1]['row']['bindDN'] = '';
            $GLOBALS['servers'][1]['passwords'] = ['kim@x' => 'secret'];
            $GLOBALS['servers'][1]['names'] = ['kim' => ['cn=Kim,dc=x']];
            $GLOBALS['servers'][1]['ids'] = ['cn=Kim,dc=x' => $GLOBALS['servers'][2]['ids']['uid=kim,dc=x']];
        }]
    ];
    foreach ($places as $place => list($name, $set)) {
        foreach (['51f' => $message('51f'), '51F' => $message('51F')] as $code => $text) {
            $unsure["finds no logon server ($code), $place"] = static function () use ($name, $set, $text) {
                $set();
                $GLOBALS['servers'][1]['diagnostics'] = [$name => $text];
            };
        }
        $other = ['52e' => $message('52e'), '51f0' => $message('51f0'), '151f' => $message('151f'), 'not readable' => false];
        foreach ($other as $code => $text) {
            $refuses["refuses the password ($code), $place"] = static function () use ($name, $set, $text) {
                $set();
                $GLOBALS['servers'][1]['diagnostics'] = [$name => $text];
            };
        }
    }

    // An off by an administrator stays, whatever the servers say. FOG 1.6 does
    // not know who did it.
    $kept = $old ? '1' : '0';
    foreach (['password' => false, 'Kerberos' => true] as $how => $kerberos) {
        foreach ($silent + ($kerberos ? [] : $unsure) as $what => $break) {
            $label = "$how: server 1 $what";
            $start(['0', '1'], '0');
            $break();
            $row = $in($kerberos);
            $check("$label: API access that is off stays off", $row && '0' === (string)$row['api']);
            $check("$label: one log line names it", $names('server1'));
            $check("$label: the log has no message of the server", !preg_grep('/LdapErr/', array_merge($GLOBALS['errorLog'], $GLOBALS['serverLog'])));
            $check("$label: the roles follow server 2", $row && ['5', '2'] === array_values($row['roles']));
            if (!$old) {
                $check("$label: the next sure sign-in can turn it on", 'signin' === $row['apiOffBy']);
            }

            $start(['0', '1'], '0', '');
            $break();
            $row = $in($kerberos);
            $check("$label: an off by an administrator stays theirs", $row && '0' === (string)$row['api'] && '' === $row['apiOffBy']);

            $start(['0', '1'], '1');
            $break();
            $row = $in($kerberos);
            $check("$label: API access that is on stays on", $row && '1' === (string)$row['api']);

            $start(['1', '0'], '1');
            $break();
            $row = $in($kerberos);
            $check("$label: server 2 can turn API access off", $row && '0' === (string)$row['api']);

            if (!isset($unsure[$what]) && !in_array($what, $noNew, true)) {
                $start(['0', '1'], null);
                $break();
                $GLOBALS['before']['INSERT INTO `ldapIdentity`'] = static function () use (&$made) {
                    $made = array_column(TableUser::$rows, 'api');
                };
                $made = null;
                $row = $in($kerberos);
                $check("$label: a new account has API access off", $row && '0' === (string)$row['api']);
                $check("$label: a new account starts with it off", ['0'] === $made);
                $check("$label: a new account gets its roles", $row && in_array('2', $row['roles'], true));
                unset($GLOBALS['before']);
            }
        }

        // A definite answer: server 2 decides, as before.
        foreach ($answers + ($kerberos ? [] : $refuses) as $what => $set) {
            foreach (['0' => '1', '1' => '0'] as $stored => $allowed) {
                $start(['0', $allowed], (string)$stored);
                $set();
                $row = $in($kerberos);
                $check("$how: server 1 $what: API access goes from $stored to $allowed", $row && $allowed === (string)$row['api']);
                $check("$how: server 1 $what: no log line", [] === $lines());
            }
            $start(['0', '1'], '0', '');
            $set();
            $row = $in($kerberos);
            $check("$how: server 1 $what: an off by an administrator goes to $kept", $row && $kept === (string)$row['api']);
        }

        // Both accept: server 1 decides, as before.
        foreach (['0', '1'] as $allowed) {
            foreach (['0', '1', null] as $stored) {
                $start([$allowed, '1' === $allowed ? '0' : '1'], $stored);
                $made = null;
                if (null === $stored) {
                    $GLOBALS['before']['INSERT INTO `ldapIdentity`'] = static function () use (&$made) {
                        $made = array_column(TableUser::$rows, 'api');
                    };
                }
                $row = $in($kerberos);
                if (null === $stored) {
                    $check("$how: both accept: a new account starts with API access off, allowed $allowed", ['0'] === $made);
                }
                $check("$how: both accept: API access is $allowed, stored " . var_export($stored, true), $row && $allowed === (string)$row['api']);
                $check("$how: both accept: no log line, stored " . var_export($stored, true), [] === $lines());
            }
        }

        $start(['1', '0'], '0', '');
        $row = $in($kerberos);
        $check("$how: both accept: an off by an administrator goes to $kept", $row && $kept === (string)$row['api']);

        // The setting of server 1 applies, so an outage after it does not count.
        $start(['1', '0'], '0');
        $GLOBALS['down'] = ['dc2'];
        $row = $in($kerberos);
        $check("$how: a server that is down after the first one that accepts does not count", $row && '1' === (string)$row['api'] && [] === $lines());

        // Two servers, one line.
        $start(['0', '0', '1'], '0');
        $GLOBALS['down'] = ['dc1', 'dc2'];
        $row = $in($kerberos);
        $check("$how: one line names both servers that are down", $row && '0' === (string)$row['api'] && $names('server1, server2'));

        // Server 1 accepts another entry than the linked one, so it does not
        // count, and the setting of server 3 applies.
        $start(['1', '0', '1'], '0');
        $GLOBALS['servers'][1]['ids'][$dn] = $guid('b');
        $GLOBALS['down'] = ['dc2'];
        TableDb::link(1, $external('c'), 3);
        TableDb::link(3, $external('a'), 3);
        $row = $in($kerberos);
        $check("$how: a server that is down before the first one that counts", $row && '0' === (string)$row['api'] && $names('server2'));

        // Server 1 accepts, but FOG could not read its root entry, so there
        // is no ID to compare with the link and server 1 does not count.
        $link = $kerberos ? 2 : 1;
        foreach ([['0', '1', '0'], ['1', '1', '1'], ['1', '0', '0']] as list($stored, $allowed, $want)) {
            $start(['0', $allowed], $stored);
            unset($GLOBALS['servers'][1]['root']);
            TableDb::link($link, $external('a'), 3);
            $row = $in($kerberos);
            $check(
                "$how: no root entry of server 1, server 2 allows $allowed: API access goes from $stored to $want",
                $row && $want === (string)$row['api'] && $names('server1')
            );
        }
        // Both kinds, in one line.
        $start(['0', '0', '1'], '0');
        unset($GLOBALS['servers'][2]['root']);
        $GLOBALS['down'] = ['dc1'];
        TableDb::link($kerberos ? 3 : 2, $external('a'), 3);
        $row = $in($kerberos);
        $check("$how: one line names both kinds", $row && '0' === (string)$row['api'] && $names('server1, server2'));
        // It stands after the first server that counts.
        $start(['1', '0'], '0');
        unset($GLOBALS['servers'][2]['root']);
        TableDb::link(1, $external('a'), 3);
        $row = $in($kerberos);
        $check("$how: no root entry of a later server does not count", $row && '1' === (string)$row['api'] && [] === $lines());
        // A definite answer: the ID of another entry.
        $start(['0', '1'], '0');
        $GLOBALS['servers'][1]['ids'][$dn] = $guid('b');
        TableDb::link(1, $external('c'), 3);
        TableDb::link(2, $external('a'), 3);
        $row = $in($kerberos);
        $check("$how: another entry at server 1 is a definite answer", $row && '1' === (string)$row['api'] && [] === $lines());
    }

    // Kerberos asks only the servers of the realm.
    foreach (['0' => '1', '1' => '0'] as $stored => $allowed) {
        $start(['0', $allowed], (string)$stored);
        $GLOBALS['down'] = ['dc1'];
        $row = $in(true, [1]);
        $check("a server that is skipped does not count: API access goes from $stored to $allowed", $row && $allowed === (string)$row['api']);
        $check("a server that is skipped does not count: no log line, stored $stored", [] === $lines());
    }

    // Each sign-in starts again, on the same object.
    $start(['0'], '0');
    $LDAP = new LDAP(1);
    $check('no answer before the first question', !$LDAP->answered());
    foreach (['authLDAP' => ['kim', 'secret'], 'kerberosLookup' => ['kim']] as $method => $typed) {
        $GLOBALS['down'] = [];
        $LDAP->$method(...$typed);
        $check("$method: an accepted person is an answer", $LDAP->answered());
        $GLOBALS['down'] = ['dc1'];
        $LDAP->$method(...$typed);
        $check("$method: the answer before does not count", !$LDAP->answered());
    }

    if (!$old) {
        exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' old-core 2>&1', $out, $status);
        $check('the same on FOG 1.6: ' . implode("\n", $out), 0 === $status);
    }
    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
