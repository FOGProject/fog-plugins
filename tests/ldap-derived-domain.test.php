<?php
/**
 * FOG sets the domain of an LDAP server, and nobody types it.
 *
 * Runs the real LDAP, LDAPIdentity and LDAPManager on the stand-ins of
 * tests/stubs/ldap-sign-in.php, as FOG 1.8 and as FOG 1.9, which has the list
 * of domains on the sign-in form:
 *
 *   - the domain comes from the search base, and every server gets another one;
 *   - a domain that a caller sends is ignored;
 *   - a new server is stored whatever happens to its domain, except when the
 *     domains cannot be read;
 *   - on FOG 1.9 the update of the plugin and every save set all missing
 *     domains, and nothing holds one back;
 *   - on FOG 1.8 "Set the domains" sets them, unless that would lock out the
 *     administrators or the person who asks. A new server gets one only when
 *     two or more others have one;
 *   - another search base gives another domain only when it names one.
 *
 * tests/ldap-domains.test.php has the guard itself and FOG 1.6, and
 * tests/ldap-domain-page.test.php has the pages.
 *
 * Usage: php tests/ldap-derived-domain.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Base {
    class FOGManagerController
    {
        public function createTableSql(...$args)
        {
            return '';
        }
    }
}

namespace FOG\Plugins\LDAP\Managers {
    function error_log($line)
    {
        $GLOBALS['errorLog'][] = $line;
    }
}

namespace {
    // One process holds one core, so FOG 1.9 runs in a child.
    $list = 'list-core' === ($argv[1] ?? '');
    if ($list) {
        define('FOG_STUB_LIST', true);
    }
    require __DIR__ . '/stubs/ldap-sign-in.php';
    require dirname(__DIR__) . '/ldap/src/Managers/LDAPManager.php';

    use FOG\Audit\Audit;
    use FOG\Plugins\LDAP\Items\LDAP;
    use FOG\Plugins\LDAP\Managers\LDAPManager;

    $fails = 0;
    $n = 0;
    $check = static function ($label, $ok) use (&$fails, &$n) {
        $n++;
        if (!$ok) {
            $fails++;
            echo "FAIL: $label\n";
        }
    };
    $one = $id('1');
    $core = $list ? 'FOG 1.9' : 'FOG 1.8';
    $check("$core has the list or not", $list === LDAP::hasSignInList() && LDAP::keepsAccount());

    $held = new ReflectionProperty('FOG\Plugins\LDAP\Util\LDAPDatabase', '_held');
    $held->setAccessible(true);
    // The servers as id => [search base, domain, name]. 99 is a local
    // administrator, so nothing is refused unless a case changes that.
    $given = static function (array $dcs) use ($dc, $held) {
        $GLOBALS['servers'] = [];
        foreach ($dcs as $id => $one) {
            $GLOBALS['servers'][$id] = $dc($id, $one[1] ?? null, [], ['id' => $id, 'searchDN' => $one[0], 'name' => $one[2] ?? "server$id"]);
        }
        $GLOBALS['admins'] = [99];
        $GLOBALS['savedRows'] = Audit::$rows = $GLOBALS['errorLog'] = $GLOBALS['serverLog'] = $GLOBALS['before'] = [];
        $GLOBALS['onLock'] = null;
        $GLOBALS['updateFails'] = $GLOBALS['domainsFail'] = $GLOBALS['notFull'] = false;
        TableUser::$rows = [3 => ['id' => 3, 'name' => 'kim', 'authsource' => 'ldap', 'password' => 'x', 'display' => '']];
        TableDb::$links = TableDb::$pasts = [];
        FOG\Base\FOGBase::$FOGUser = null;
        $held->setValue(null, false);
        newRequest();
    };
    // Saves a new server. The result is '' or the text of the exception.
    $add = static function ($base, $name = 'new', array $more = []) {
        $server = new LDAP(0);
        foreach ($more + ['name' => $name, 'address' => 'dc9', 'port' => '389', 'searchDN' => $base, 'nestedGroups' => 'off', 'tlsVerify' => 'inherit'] as $key => $value) {
            $server->set($key, $value);
        }
        $GLOBALS['added'] = $server;
        return run(static function () use ($server) {
            $server->save();
        });
    };
    function run(callable $work)
    {
        try {
            $work();
        } catch (Exception $e) {
            return $e->getMessage() ?: 'an exception';
        }
        return '';
    }
    $set = static function () {
        return run([LDAP::class, 'setDomains']);
    };
    $notes = static function () {
        return implode(' ', LDAP::domainNotes());
    };
    $domains = static function () {
        return array_map(static function ($one) {
            return $one['row']['domain'] ?? null;
        }, $GLOBALS['servers']);
    };

    // One more server without a domain. Only the button sets it on FOG 1.8.
    $fill = static function (array $dcs, $base, $name = 'new') use ($list, $given, $add, $set) {
        if ($list) {
            $given($dcs);
            return $add($base, $name);
        }
        $given($dcs + [count($dcs) + 1 => [$base, null, $name]]);
        return $set();
    };

    /*
     * The domain of a search base. The new server is the only one.
     */
    $long = str_repeat('a', 40);
    foreach (
        [
            'ou=people,dc=example1,dc=com' => 'example1.com',
            'DC=Example1 , DC=COM' => 'example1.com',
            'dc=corp' => 'corp',
            'ou=a,o=Example Inc.' => 'example-inc',
            'ou=a,o=inner,o=outer,c=us' => 'outer',
            'ou=people,c=US' => 'us',
            'o=x,dc=y' => 'y',
            'ou=a\, b,o=x\, y' => 'x-y',
            'dc=a\2cb,dc=com' => 'a-b.com',
            'ou=a,o=-- x__y --' => 'x-y',
            "ou=a,o=\u{E9}cole" => 'cole',
            'dc=students,dc=faculty,dc=long-name,dc=edu' => 'students',
            "dc=$long,dc=com" => substr($long, 0, 29),
            'dc=' . str_repeat('a', 28) . '-b,dc=com' => str_repeat('a', 28),
            'dc=aaaaaaaaaaaaaaaaaaaaaaaaa,dc=com' => 'aaaaaaaaaaaaaaaaaaaaaaaaa.com',
            'dc=aaaaaaaaaaaaaaaaaaaaaaaaaa,dc=com' => 'aaaaaaaaaaaaaaaaaaaaaaaaaa',
            // Nothing is left of the base, so the name of the server counts.
            '' => 'my-server',
            'not a base' => 'my-server',
            "o=\u{65E5}\u{672C}" => 'my-server'
        ] as $base => $wanted
    ) {
        $why = $fill([], $base, 'My Server');
        $check("'$base' gives $wanted: " . json_encode($domains()) . $why, [1 => $wanted] === $domains() && '' === $why);
        $check("'$base': FOG says so", "FOG set the domain of these LDAP servers: My Server ($wanted)." === $notes());
        $check("'$base': the saved object has the domain", !$list || $wanted === $GLOBALS['added']->get('domain'));
    }

    /*
     * Every server gets a domain that no other one has.
     */
    $base = 'ou=students,dc=example,dc=com';
    foreach (
        [
            'the domain of the base' => [[1 => ['dc=other', 'other']], 'example.com'],
            'taken: the first part in front' => [[1 => ['dc=example,dc=com', 'example.com']], 'students.example.com'],
            'taken in capitals' => [[1 => ['dc=example,dc=com', 'EXAMPLE.COM']], 'students.example.com'],
            'taken too: the name' => [[1 => [$base, 'example.com'], 2 => ['ou=students,dc=x', 'students.example.com']], 'new'],
            'the same base in another spelling' => [[1 => ['OU=Students, DC=example ,dc=COM', 'example.com']], 'students.example.com'],
            'the same base in escapes' => [[1 => ['ou=\73tudents,dc=example,dc=com', 'example.com']], 'students.example.com'],
            'taken too: the name and the id' => [
                [1 => [$base, 'example.com'], 2 => ['dc=x', 'students.example.com'], 3 => ['dc=y', 'new']], 'new-4'
            ]
        ] as $label => list($dcs, $wanted)
    ) {
        $why = $fill($dcs, $base);
        $got = $domains();
        $check("$label: " . end($got) . $why, $wanted === end($got) && '' === $why);
    }
    $name = str_repeat('n', 29);
    $fill([1 => ['o=x', 'x'], 2 => ['o=y', 'x.x'], 3 => ['o=z', $name]], 'o=x', $name);
    $check('a long name with the id fits', str_repeat('n', 27) . '-4' === $domains()[4]);
    $fill([1 => ['dc=b', 'b'], 2 => ['dc=c', 'b.b']], 'dc=b', "\u{65E5}");
    $check('a name of which nothing is left: the id', '3' === $domains()[3]);

    /*
     * No caller sets a domain.
     */
    foreach (['mine', '', ' ', null, ['mine'], 0] as $value) {
        $label = json_encode($value);
        $given([1 => ['dc=a', 'a'], 2 => ['dc=b', 'typed']]);
        $why = $add('dc=new', 'new', ['domain' => $value]);
        $check("a new server with the domain $label: $why", [1 => 'a', 2 => 'typed', 3 => 'new'] === $domains() && '' === $why);
        $given([]);
        $add('dc=new', 'new', ['domain' => $value]);
        $check("the first server with the domain $label", [1 => $list ? 'new' : null] === $domains());
        $given([1 => ['dc=a', 'a'], 2 => ['dc=b', 'typed'], 3 => ['dc=c']]);
        foreach ([2, 3] as $id) {
            $server = (new LDAP($id))->set('domain', $value)->set('address', 'dc7');
            $why = run([$server, 'save']);
            $check("server $id changed with the domain $label: $why", [1 => 'a', 2 => 'typed', 3 => $list ? 'c' : null] === $domains() && '' === $why);
            $check("server $id changed with the domain $label: the object", (2 === $id ? 'typed' : ($list ? 'c' : '')) === $server->get('domain') && 'dc7' === $GLOBALS['servers'][$id]['row']['address']);
        }
    }
    // A user who may change only the name and the description still can.
    foreach ([1 => 'typed', 2 => null] as $id => $stored) {
        $given([1 => ['dc=a', 'typed'], 2 => ['dc=b']]);
        $notFull = true;
        $why = run([(new LDAP($id))->set('name', 'other')->set('description', 'z')->set('domain', 'mine'), 'save']);
        $check("without full access server $id gets another name: $why", '' === $why && 'other' === $servers[$id]['row']['name'] && [1 => 'typed', 2 => $list ? 'b' : null] === $domains());
        $check("without full access server $id gets no other base", '' !== run([(new LDAP($id))->set('searchDN', 'dc=z'), 'save']) && [1 => 'typed', 2 => $list ? 'b' : null] === $domains());
    }
    $given([1 => ['dc=a', 'Typed']]);
    $notFull = true;
    $check('nor does a stored domain in capitals stop the name', '' === run([(new LDAP(1))->set('name', 'other'), 'save']) && [1 => 'Typed'] === $domains());
    $given([]);
    $notFull = true;
    $check('without full access no server is added', '' !== $add('dc=a') && [] === $servers);

    /*
     * A new server and the ones without a domain.
     */
    $two = [1 => ['dc=a'], 2 => ['dc=b']];
    $given($two);
    $why = $add('dc=c');
    $check("a new server beside two without a domain: $why", '' === $why && $domains() === ($list
        ? [1 => 'a', 2 => 'b', 3 => 'c']
        : [1 => null, 2 => null, 3 => null]));
    $check('FOG names the servers that it changed', $notes() === ($list
        ? 'FOG set the domain of these LDAP servers: server1 (a), server2 (b), new (c).'
        : ''));
    // Servers that are added one after the other.
    $given([]);
    $got = [];
    foreach (['dc=a', 'dc=b', 'dc=c'] as $dn) {
        $add($dn, "name $dn");
        $got[] = count(LDAP::domains());
    }
    $check('a first, a second and a third server: ' . json_encode($got), ($list ? [1, 2, 3] : [0, 0, 0]) === $got);
    $check('the button sets the others', '' === $set() && [1 => 'a', 2 => 'b', 3 => 'c'] === $domains());
    $add('dc=d', 'fourth');
    $check('beside three domains a fourth server gets its own', [1 => 'a', 2 => 'b', 3 => 'c', 4 => 'd'] === $domains() && 'FOG set the domain of these LDAP servers: fourth (d).' === $notes());
    // An old server without a domain beside one that has one.
    $given([1 => ['dc=a', 'a'], 2 => ['dc=b']]);
    $why = $add('dc=a');
    $check("beside a domain and a blank server: $why", '' === $why && [1 => 'a', 2 => $list ? 'b' : null, 3 => $list ? 'a.a' : null] === $domains());
    $check('the audit log has a row for each server that changed', ($list ? [[2, '{"domain":"b"}'], [3, '{"domain":"a.a"}']] : []) === array_map(static function ($row) {
        return [$row['subjectID'], $row['text']];
    }, Audit::$rows));
    $given([1 => ['dc=a', 'a'], 2 => ['dc=b', 'b'], 3 => ['dc=c']]);
    $why = $add('dc=d');
    $check("beside two domains and a blank server: $why", '' === $why && [1 => 'a', 2 => 'b', 3 => $list ? 'c' : null, 4 => 'd'] === $domains());
    // An edit, by a person who changes neither the base nor the domain.
    $given([1 => ['dc=a', 'a'], 2 => ['dc=b'], 3 => ['dc=c', 'c']]);
    $check('an edit sets the missing ones on FOG 1.9', '' === run([(new LDAP(1))->set('address', 'dc7'), 'save']) && [1 => 'a', 2 => $list ? 'b' : null, 3 => 'c'] === $domains());
    $given([1 => ['dc=a', 'a'], 2 => ['dc=b']]);
    $why = run([(new LDAP(1))->set('searchDN', 'dc=z'), 'save']);
    $check('an edit that moves a domain and sets another one says both', '' === $why && [1 => 'z', 2 => $list ? 'b' : null] === $domains()
        && false !== strpos($notes(), 'server1 (z)') && $list === (false !== strpos($notes(), 'server2 (b)')));

    /*
     * Nothing holds a domain back in a save: the administrators need a link
     * or a name, and both work as before.
     */
    $noAdmin = 'no administrator could sign in';
    foreach (['no administrator with a link' => 0, 'the person who saves has none' => 3] as $label => $saver) {
        $given([1 => ['dc=a', 'a'], 2 => ['dc=b', 'b']]);
        $admins = $saver ? [99] : [3];
        FOG\Base\FOGBase::$FOGUser = $saver ? new TableUser($saver) : null;
        $why = $add('dc=d');
        $check("a create, $label: $why", '' === $why && [1 => 'a', 2 => 'b', 3 => 'd'] === $domains());
    }
    $given($two);
    $admins = [3];
    $check('a save on FOG 1.9 has no guard', '' === $add('dc=c') && ($list ? [1 => 'a', 2 => 'b', 3 => 'c'] : [1 => null, 2 => null, 3 => null]) === $domains());

    /*
     * Two requests at once, and errors. The server is stored, and the next
     * save sets its domain.
     */
    $pair = [1 => ['dc=a', 'a'], 2 => ['dc=c', 'c']];
    $late = 'FOG could not set the domain of every LDAP server now.';
    $given($pair);
    $onLock = static function () use ($dc) {
        $GLOBALS['servers'][4] = $dc(4, 'b', [], ['id' => 4, 'searchDN' => 'dc=b']);
    };
    $why = $add('ou=x,dc=b');
    $check("another server took the domain before the lock: $why", 'x.b' === $domains()[3] && '' === $why);
    // An older plugin writes a domain without the lock.
    $causes = [
        'the unique key refuses the domain' => static function () {
            $GLOBALS['before'] = ['UPDATE `LDAPServers`' => static function () {
                $GLOBALS['servers'][1]['row']['domain'] = 'b';
            }];
        },
        'no lock' => static function () {
            $GLOBALS['onLock'] = static function () {
                throw new Exception('Another change runs', 409);
            };
        },
        'the database fails' => static function () {
            $GLOBALS['updateFails'] = true;
        }
    ];
    foreach ($causes as $label => $break) {
        $given($pair);
        $break();
        $why = $add('dc=b');
        $check("$label: the server is stored without a domain: $why", '' === $why && [1, 2, 3] === array_keys($domains()) && null === $domains()[3]);
        $check("$label: the answer says so, without the reason", $late === $notes() && 1 === count($serverLog));
        $check("$label: the saved object has no domain", '' === (string)$GLOBALS['added']->get('domain'));
        $before = [];
        $onLock = null;
        $updateFails = false;
        $servers[1]['row']['domain'] = 'a';
        $held->setValue(null, false);
        run([(new LDAP(1))->set('address', 'dc7'), 'save']);
        $check("$label: the next save sets it on FOG 1.9", ($list ? 'b' : null) === $domains()[3]);
    }
    $given($pair);
    $domainsFail = true;
    $check('the domains cannot be read: the save fails', '' !== $add('dc=b') && [1, 2] === array_keys($servers));
    $check('and so does a change', '' !== run([(new LDAP(1))->set('address', 'dc7'), 'save']) && [] === $savedRows);

    /*
     * "Set the domains", the button of FOG 1.8, and the update of FOG 1.9.
     */
    $given([1 => ['dc=a'], 2 => ['dc=b', 'typed'], 3 => ['dc=a']]);
    $check('only FOG 1.8 has a button', !$list === LDAP::canSetDomains());
    $why = $set();
    $check("each missing domain: $why", '' === $why && [1 => 'a', 2 => 'typed', 3 => 'a.a'] === $domains());
    Audit::$rows = [];
    $check('a second time changes nothing', '' === $set() && [1 => 'a', 2 => 'typed', 3 => 'a.a'] === $domains() && [] === Audit::$rows && '' === $notes() && !LDAP::canSetDomains());
    $given([]);
    $check('no server', '' === $set() && !LDAP::canSetDomains());
    $given([1 => ['dc=a']]);
    $check('one server: no button', !LDAP::canSetDomains());
    $given($two);
    $updateFails = true;
    $check('one server fails: none is changed', '' !== $set() && [1 => null, 2 => null] === $domains());
    $given($two);
    $admins = [3];
    $why = $set();
    $check('no administrator could sign in: refused on FOG 1.8', $list
        ? '' === $why && [1 => 'a', 2 => 'b'] === $domains()
        : false !== strpos($why, $noAdmin) && [1 => null, 2 => null] === $domains());
    $given($two);
    $before = ['UPDATE `LDAPServers`' => static function () use ($dc) {
        $GLOBALS['servers'][3] = $dc(3, 'b', [], ['id' => 3, 'searchDN' => 'dc=b']);
    }];
    $check('the unique key refuses one: none is changed', '' !== $set() && null === $domains()[1] && null === $domains()[2]);
    $given($two);
    $onLock = static function () {
        unset($GLOBALS['servers'][2]);
    };
    $admins = [3];
    $check('another server is deleted before the lock: one domain locks nobody out', '' === $set() && [1 => 'a'] === $domains());
    $given($two);
    $noDomains = true;
    $check('before the step that adds the column', '' === $set() && !LDAP::canSetDomains() && [1 => null, 2 => null] === $domains());
    // That step runs in the same request as the one that sets the domains.
    $noDomains = false;
    $check('after it, in the same request', '' === $set() && [1 => 'a', 2 => 'b'] === $domains());

    /*
     * Another search base.
     */
    $change = static function ($id, $base) {
        return run([(new LDAP($id))->set('searchDN', $base), 'save']);
    };
    foreach (
        [
            'the base names another domain' => ['ou=x,dc=a', 'a', 'dc=c', 'c'],
            'the base names the same domain' => ['ou=x,dc=a', 'a', 'ou=y,dc=a', 'a'],
            'a typed domain, the base names the same one' => ['ou=x,dc=a', 'typed', 'ou=y,DC=A', 'typed'],
            'a typed domain, the base names another one' => ['ou=x,dc=a', 'typed', 'dc=c', 'c'],
            'the new domain is taken' => ['ou=x,dc=a', 'a', 'ou=y,dc=b', 'y.b'],
            'a server without a domain gets one on FOG 1.9' => ['ou=x,dc=a', null, 'dc=c', $list ? 'c' : null]
        ] as $label => list($old, $domain, $new, $wanted)
    ) {
        $given([1 => [$old, $domain], 2 => ['dc=b', 'b']]);
        $why = $change(1, $new);
        $check("$label: " . json_encode([$domains(), $servers[1]['row']['searchDN'], $why]), '' === $why && [1 => $wanted, 2 => 'b'] === $domains() && strtolower($new) === $servers[1]['row']['searchDN']);
        $check("$label: the answer", ($domain === $wanted ? '' : "FOG set the domain of these LDAP servers: server1 ($wanted).") === $notes());
    }
    $given([1 => ['dc=a', 'a'], 2 => ['dc=b', 'b']]);
    $admins = [3];
    $why = $change(1, 'dc=c');
    $check('a change of the base that would lock out is refused on FOG 1.8', $list
        ? '' === $why && [1 => 'c', 2 => 'b'] === $domains()
        : false !== strpos($why, $noAdmin) && [] === $savedRows && [1 => 'a', 2 => 'b'] === $domains());
    $check('a change without another domain is not', '' === $change(1, 'ou=z,dc=a') && 'ou=z,dc=a' === $servers[1]['row']['searchDN']);

    /*
     * The update of the plugin.
     */
    $step = static function () {
        return (new LDAPManager())->schema()[38]();
    };
    $given([1 => ['dc=a'], 2 => ['dc=b', 'typed']]);
    $check('the update sets the domains with the list only', true === $step() && [1 => $list ? 'a' : null, 2 => 'typed'] === $domains() && [] === $errorLog);
    $given([1 => ['dc=a']]);
    $check('the update with one server', true === $step() && [1 => $list ? 'a' : null] === $domains());
    if ($list) {
        $given($two);
        $admins = [3];
        $check('no administrator with a link: the update sets them', true === $step() && [1 => 'a', 2 => 'b'] === $domains());
        $given($two);
        $onLock = static function () {
            throw new Exception('Another change runs', 409);
        };
        $check('a busy lock runs the step again later', 'Another change runs' === $step() && [1 => null, 2 => null] === $domains());
        $given($two);
        $updateFails = true;
        $check('an error of the database runs the step again later', is_string($step()) && [1 => null, 2 => null] === $domains());
    } else {
        exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' list-core 2>&1', $out, $status);
        $check('the same on FOG 1.9: ' . implode("\n", $out), 0 === $status);
    }

    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
