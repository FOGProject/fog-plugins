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
 *   - "Set the domains" sets each missing domain or none;
 *   - domains that would lock out the administrators, or the person who
 *     saves, are not set;
 *   - another search base gives another domain only when it names one;
 *   - the update of the plugin sets them on FOG 1.9 only, and a refusal does
 *     not fail it;
 *   - FOG by itself sets no domain that can take a sign-in away: from copies
 *     of a directory, a shared Kerberos realm or accounts without a link.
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
    // The servers as id => [search base, domain, name, realm]. 99 is a local
    // administrator, so nothing is refused unless a case changes that. kim
    // had a link to a server that is gone, so kim is no account without one.
    $given = static function (array $dcs) use ($dc, $held) {
        $GLOBALS['servers'] = [];
        foreach ($dcs as $id => $one) {
            $GLOBALS['servers'][$id] = $dc($id, $one[1] ?? null, [], ['id' => $id, 'searchDN' => $one[0], 'name' => $one[2] ?? "server$id"]
                + (isset($one[3]) ? ['kerberos' => '1', 'kerberosRealms' => $one[3]] : []));
        }
        $GLOBALS['admins'] = [99];
        $GLOBALS['savedRows'] = Audit::$rows = $GLOBALS['errorLog'] = $GLOBALS['before'] = [];
        $GLOBALS['onLock'] = null;
        $GLOBALS['updateFails'] = $GLOBALS['domainsFail'] = $GLOBALS['notFull'] = $GLOBALS['countFails'] = false;
        TableUser::$rows = [3 => ['id' => 3, 'name' => 'kim', 'authsource' => 'ldap', 'password' => 'x', 'display' => '']];
        TableDb::$links = TableDb::$pasts = [];
        TableDb::past(3, $GLOBALS['one'], 'gone');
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
        $given([]);
        $why = $add($base, 'My Server');
        $check("'$base' gives $wanted: " . json_encode($domains()) . $why, [1 => $wanted] === $domains() && '' === $why);
        $check("'$base': FOG says so", "FOG set the domain of these LDAP servers: My Server ($wanted)." === $notes());
        $check("'$base': the saved object has the domain", $wanted === $GLOBALS['added']->get('domain'));
    }

    /*
     * Every server gets a domain that no other one has. The button sets it,
     * because FOG by itself sets none for a copy.
     */
    $fill = static function (array $dcs, $base, $name = 'new') use ($given, $set) {
        $given($dcs + [count($dcs) + 1 => [$base, null, $name]]);
        return $set();
    };
    $inside = 'The search bases of new and server1 are the same, or one is inside the other.';
    $copy = $inside . ' If new is a copy of the same directory, add its address to server1 instead.';
    $base = 'ou=students,dc=example,dc=com';
    foreach (
        [
            'the domain of the base' => [[1 => ['dc=other', 'other']], 'example.com', false],
            'taken: the first part in front' => [[1 => ['dc=example,dc=com', 'example.com']], 'students.example.com', true],
            'taken in capitals' => [[1 => ['dc=example,dc=com', 'EXAMPLE.COM']], 'students.example.com', true],
            'taken too: the name' => [[1 => [$base, 'example.com'], 2 => ['ou=students,dc=x', 'students.example.com']], 'new', true],
            'the same base in another spelling' => [[1 => ['OU=Students, DC=example ,dc=COM', 'example.com']], 'students.example.com', true],
            'the same base in escapes' => [[1 => ['ou=\73tudents,dc=example,dc=com', 'example.com']], 'students.example.com', true],
            'taken too: the name and the id' => [
                [1 => [$base, 'example.com'], 2 => ['dc=x', 'students.example.com'], 3 => ['dc=y', 'new']], 'new-4', true
            ]
        ] as $label => list($dcs, $wanted, $same)
    ) {
        $why = $fill($dcs, $base);
        $got = $domains();
        $check("$label: " . end($got) . $why, $wanted === end($got) && '' === $why);
        $check("$label: the advice", $same === (false !== strpos($notes(), $copy)));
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
        $check("the first server with the domain $label", [1 => 'new'] === $domains());
        $given([1 => ['dc=a', 'a'], 2 => ['dc=b', 'typed'], 3 => ['dc=c']]);
        foreach ([2, 3] as $id) {
            $server = (new LDAP($id))->set('domain', $value)->set('address', 'dc7');
            $why = run([$server, 'save']);
            $check("server $id changed with the domain $label: $why", [1 => 'a', 2 => 'typed', 3 => null] === $domains() && '' === $why);
            $check("server $id changed with the domain $label: the object", (2 === $id ? 'typed' : '') === $server->get('domain') && 'dc7' === $GLOBALS['servers'][$id]['row']['address']);
        }
    }
    // A user who may change only the name and the description still can.
    foreach ([1 => 'typed', 2 => null] as $id => $stored) {
        $given([1 => ['dc=a', 'typed'], 2 => ['dc=b']]);
        $notFull = true;
        $why = run([(new LDAP($id))->set('name', 'other')->set('description', 'z')->set('domain', 'mine'), 'save']);
        $check("without full access server $id gets another name: $why", '' === $why && 'other' === $servers[$id]['row']['name'] && [1 => 'typed', 2 => null] === $domains());
        $check("without full access server $id gets no other base", '' !== run([(new LDAP($id))->set('searchDN', 'dc=z'), 'save']) && [1 => 'typed', 2 => null] === $domains());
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
    $check('a new server beside two without a domain: ' . $add('dc=c'), $domains() === ($list
        ? [1 => 'a', 2 => 'b', 3 => 'c']
        : [1 => null, 2 => null, 3 => null]));
    $button = '"Set the domains" on the list of LDAP servers sets one for every server. People then type the domain to sign in, for example kim@example.com.';
    $check('FOG names the servers that it changed', ($list
        ? 'FOG set the domain of these LDAP servers: server1 (a), server2 (b), new (c).'
        : "FOG set no domain for this LDAP server. $button") === $notes());
    // Servers that are added one after the other.
    $given([]);
    $got = [];
    foreach (['dc=a', 'dc=b', 'dc=c'] as $dn) {
        $add($dn, "name $dn");
        $got[] = count(LDAP::domains());
        $last = $notes();
    }
    $check('a first, a second and a third server: ' . json_encode($got), ($list ? [1, 2, 3] : [1, 1, 1]) === $got);
    $check('the answer for the third names the button', $list === (false === strpos($last, 'FOG set no domain for this LDAP server. "Set the domains"')));
    $check('and the button sets the others', '' === $set() && [1 => 'a', 2 => 'b', 3 => 'c'] === $domains());
    $add('dc=d', 'fourth');
    $check('domains are on, so a fourth server gets its own', [1 => 'a', 2 => 'b', 3 => 'c', 4 => 'd'] === $domains() && 'FOG set the domain of these LDAP servers: fourth (d).' === $notes());
    // An old server without a domain beside one that has one.
    $given([1 => ['dc=a', 'a'], 2 => ['dc=b']]);
    $why = $add('dc=d');
    $check("beside a domain and a blank server: $why", '' === $why && [1 => 'a', 2 => $list ? 'b' : null, 3 => $list ? 'd' : null] === $domains() && [] === LDAP::leftOut());
    $check('the audit log has a row for each server that changed', ($list ? [[2, '{"domain":"b"}'], [3, '{"domain":"d"}']] : []) === array_map(static function ($row) {
        return [$row['subjectID'], $row['text']];
    }, Audit::$rows));

    /*
     * A create never fails because of the domain, and never locks out. On FOG
     * 1.8 it never makes the second domain and sets no other server, so there
     * is nothing to refuse.
     */
    $noAdmin = 'no administrator could sign in';
    $you = 'you could not sign in';
    foreach (
        [
            'no administrator' => [[1 => ['dc=a', 'a'], 2 => ['dc=b']], 0, false, [1 => 'a', 2 => null, 3 => null], $noAdmin],
            'no administrator, and two have a domain already' => [
                [1 => ['dc=a', 'a'], 2 => ['dc=b', 'b'], 3 => ['dc=c']], 0, false, [1 => 'a', 2 => 'b', 3 => null, 4 => 'd'], $noAdmin
            ],
            'the person who saves' => [[1 => ['dc=a', 'a'], 2 => ['dc=b']], 3, false, [1 => 'a', 2 => null, 3 => null], $you],
            'a link to a server that gets its domain now' => [[1 => ['dc=a', 'a'], 2 => ['dc=b']], 0, true, [1 => 'a', 2 => 'b', 3 => 'd'], '']
        ] as $label => list($dcs, $saver, $linked, $wanted, $text)
    ) {
        $given($dcs);
        $admins = $saver ? [99] : [3];
        FOG\Base\FOGBase::$FOGUser = $saver ? new TableUser($saver) : null;
        if ($linked) {
            TableDb::link(2, $one, 3);
        }
        $why = $add('dc=d');
        $wanted = $list ? $wanted : array_map(static function ($dc) {
            return $dc[1] ?? null;
        }, $dcs) + [count($dcs) + 1 => 3 === count($dcs) ? 'd' : null];
        $check("a create, $label: " . json_encode($domains()) . $why, '' === $why && $wanted === $domains());
        $check("a create, $label: the answer", ($list && '' !== $text) === (false !== strpos($notes(), 'FOG did not set every domain.'))
            && (!$list || '' === $text || false !== strpos($notes(), $text)));
        $check("a create, $label: the answer names what was set", in_array('d', $wanted, true) === (false !== strpos($notes(), 'new (d).')));
    }
    foreach ($list ? [[1 => ['dc=a', 'a']], [1 => ['dc=a', 'a'], 2 => ['dc=b', 'b']]] : [] as $dcs) {
        $given($dcs);
        $before = ['SELECT `liServerID` AS `server`, `liUserID` AS `user` FROM `ldapIdentity`' => static function () {
            throw new Exception('gone away');
        }];
        $why = $add('dc=c');
        $got = $domains();
        $check('the check itself fails: the server is stored, and no domain: ' . $why, '' === $why && count($got) === count($dcs) + 1 && null === end($got));
        $check('without the text of the database', false !== strpos($notes(), 'The check for administrators failed.') && false === strpos($notes(), 'gone away'));
    }

    /*
     * Two requests at once.
     */
    $given([1 => ['dc=a', 'a']]);
    $onLock = static function () use ($dc) {
        $GLOBALS['servers'][2] = $dc(2, 'b', [], ['id' => 2, 'searchDN' => 'dc=z']);
    };
    $why = $add('ou=x,dc=b');
    $check("another server took the domain before the lock: $why", [1 => 'a', 2 => 'b', 3 => 'x.b'] === $domains() && '' === $why);
    // An older plugin writes a domain without the lock.
    $given([1 => ['dc=a', 'a'], 2 => ['dc=c', 'c']]);
    $before = ['UPDATE `LDAPServers`' => static function () {
        $GLOBALS['servers'][1]['row']['domain'] = 'b';
    }];
    $why = $add('dc=b');
    $check("the unique key refuses the domain, and the server stays: $why", '' === $why && [1 => 'b', 2 => 'c', 3 => null] === $domains() && false !== strpos($notes(), 'at the same time'));
    $check('the saved object has no domain then', '' === $GLOBALS['added']->get('domain'));
    $given([1 => ['dc=a', 'a']]);
    $onLock = static function () {
        throw new Exception('Another change runs', 409);
    };
    $why = $add('dc=b');
    $check("no lock: the server is stored without a domain: $why", '' === $why && [1 => 'a', 2 => null] === $domains() && false !== strpos($notes(), 'Another change runs'));
    $given([1 => ['dc=a', 'a']]);
    $domainsFail = true;
    $check('the domains cannot be read: the save fails', '' !== $add('dc=b') && [1] === array_keys($servers));
    $check('and so does a change', '' !== run([(new LDAP(1))->set('address', 'dc7'), 'save']) && [] === $savedRows);
    $given([1 => ['dc=a', 'a'], 2 => ['dc=c', 'c']]);
    $updateFails = true;
    $check('the database fails on the domain: nothing is stored', '' !== $add('dc=b') && [1, 2] === array_keys($servers));

    /*
     * "Set the domains".
     */
    $given([1 => ['dc=a'], 2 => ['dc=b', 'typed'], 3 => ['dc=a']]);
    $check('there is something to set', LDAP::canSetDomains());
    $why = $set();
    $check("each missing domain: $why", '' === $why && [1 => 'a', 2 => 'typed', 3 => 'a.a'] === $domains());
    $check('with the advice for a copy', false !== strpos($notes(), 'The search bases of server3 and server1 are the same'));
    Audit::$rows = [];
    $check('a second time changes nothing', '' === $set() && [1 => 'a', 2 => 'typed', 3 => 'a.a'] === $domains() && [] === Audit::$rows && '' === $notes() && !LDAP::canSetDomains());
    $given([]);
    $check('no server', '' === $set() && !LDAP::canSetDomains());
    $given([1 => ['dc=a']]);
    $check('one server: only the list on the sign-in form makes it useful', $list === LDAP::canSetDomains());
    $given($two);
    $updateFails = true;
    $check('one server fails: none is changed', '' !== $set() && [1 => null, 2 => null] === $domains());
    $given($two);
    $admins = [3];
    $check('no administrator could sign in: refused with the text', false !== strpos($set(), $noAdmin) && [1 => null, 2 => null] === $domains());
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
            'a server without a domain keeps none' => ['ou=x,dc=a', null, 'dc=c', null]
        ] as $label => list($old, $domain, $new, $wanted)
    ) {
        $given([1 => [$old, $domain], 2 => ['dc=z', 'b']]);
        $why = $change(1, $new);
        $check("$label: " . json_encode([$domains(), $servers[1]['row']['searchDN'], $why]), '' === $why && [1 => $wanted, 2 => 'b'] === $domains() && strtolower($new) === $servers[1]['row']['searchDN']);
        $check("$label: the answer", ($domain === $wanted ? '' : "FOG set the domain of these LDAP servers: server1 ($wanted).") === $notes());
    }
    $given([1 => ['dc=a', 'a'], 2 => ['dc=b', 'b']]);
    $admins = [3];
    $check('a change of the base that would lock out is refused', false !== strpos($change(1, 'dc=c'), $noAdmin) && [] === $savedRows && [1 => 'a', 2 => 'b'] === $domains());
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
        $check('a refusal does not fail the update', true === $step() && [1 => null, 2 => null] === $domains());
        $check('and writes one log line', 1 === count($errorLog) && false !== strpos($errorLog[0], $noAdmin));
        $given($two);
        $updateFails = true;
        $check('an error of the database runs the step again later', is_string($step()) && [1 => null, 2 => null] === $domains());
        $given($two);
        $onLock = static function () {
            throw new Exception('Another change runs', 409);
        };
        $check('a busy lock runs the step again later', 'Another change runs' === $step() && [1 => null, 2 => null] === $domains() && [] === $errorLog);
    }

    /*
     * What can take a sign-in away. The two servers of a case are copies, or
     * share a realm, when the case has a text.
     */
    $realm = 'share a Kerberos realm: CORP.';
    $bases = 'are the same, or one is inside the other.';
    foreach (
        [
            'the same base' => [['dc=a,dc=b'], ['DC=A , dc=b'], [$bases]],
            'the new base is inside' => [['dc=a,dc=b'], ['ou=x,dc=a,dc=b'], [$bases]],
            'the old base is inside' => [['ou=x,dc=a,dc=b'], ['dc=a,dc=b'], [$bases]],
            'the same text that is no DN' => [['here'], ['Here '], [$bases]],
            'no base on both' => [[''], [''], []],
            'bases that only end alike' => [['dc=example,dc=com'], ['dc=myexample,dc=com'], []],
            'two parts of one directory' => [['ou=x,dc=a'], ['ou=y,dc=a'], []],
            'a shared realm' => [['dc=a', 'OTHER,Corp'], ['dc=b', ' corp ,NEW'], [$realm]],
            'two realms' => [['dc=a', 'CORP'], ['dc=b', 'CORP.EXAMPLE'], []],
            'the same base and a shared realm' => [['dc=a', 'CORP'], ['dc=a', 'CORP'], [$bases, $realm]]
        ] as $label => list($first, $second, $texts)
    ) {
        $row = static function (array $of, $domain, $name) {
            return [$of[0], $domain, $name, $of[1] ?? null];
        };
        $more = isset($second[1]) ? ['kerberos' => '1', 'kerberosRealms' => $second[1], 'bindDN' => 'cn=svc', 'bindPwd' => 'svc'] : [];
        $says = static function ($text) use ($texts) {
            return $texts === array_values(array_filter($texts, static function ($each) use ($text) {
                return false !== strpos($text, $each);
            })) && ([] !== $texts) === (false !== strpos($text, 'If new is a copy of the same directory, add its address to old instead.'));
        };
        $both = [1 => $row($first, null, 'old'), 2 => $row($second, null, 'new')];
        if ($list) {
            $given($both);
            $done = $step();
            $check("the update, $label: " . json_encode([$domains(), $errorLog]), true === $done && ([] === $texts) === !in_array(null, $domains(), true)
                && ([] === $texts || ([] === array_filter($domains()) && [] === LDAP::listedDomains() && 1 === count($errorLog) && $says($errorLog[0]))));
        }
        $given([1 => $row($first, 'one', 'old')]);
        $why = $add($second[0], 'new', $more);
        $check("a second server, $label: $why", '' === $why && 'one' === $domains()[1] && ($list && !$texts) === (null !== $domains()[2]) && $says($notes()));
        $given([1 => $row($first, 'one', 'old'), 2 => ['dc=zz', 'zz']]);
        $why = $add($second[0], 'new', $more);
        $check("a third server beside two domains, $label: $why", '' === $why && ([] === $texts) === (null !== $domains()[3]) && $says($notes()));
        $given([1 => $row($first, 'one', 'old'), 2 => $row($second, 'two', 'new')]);
        $check("domains are on, and two old servers are so, $label", '' === $add('dc=zz') && 'zz' === $domains()[3]);
        $given($both);
        $check("the button sets both, $label", '' === $set() && 2 === count(array_unique(array_filter($domains()))) && $says($notes()));
    }
    $given([1 => ['dc=a', 'a', null, 'CORP'], 2 => ['dc=b', 'b']]);
    $servers[2]['row']['kerberosRealms'] = 'CORP';
    $check('Kerberos is off at one of them, so no realm is shared', [LDAP::domainWarnings()[0]] === preg_grep('/iPXE/', LDAP::domainWarnings()));

    // An account without a link: kim, who never had one.
    $unlinked = 'LDAP accounts that are not linked to a directory entry yet: 1.';
    foreach (
        [
            'one domain' => [[1 => ['dc=a', 'a']], false],
            'no domain' => [[1 => ['dc=a']], false],
            'a domain and a blank server' => [[1 => ['dc=a', 'a'], 2 => ['dc=b']], false],
            'two domains and a blank server' => [[1 => ['dc=a', 'a'], 2 => ['dc=b', 'b'], 3 => ['dc=c']], false],
            'two domains' => [[1 => ['dc=a', 'a'], 2 => ['dc=b', 'b']], true],
            'no server' => [[], true]
        ] as $label => list($dcs, $own)
    ) {
        $given($dcs);
        TableDb::$pasts = [];
        $was = $domains();
        $why = $add('dc=d');
        $check("an account without a link, a create beside $label: " . json_encode($domains()) . $why, '' === $why && $was + [count($dcs) + 1 => $own ? 'd' : null] === $domains());
        $check("an account without a link, a create beside $label: the answer", $own !== (false !== strpos($notes(), $unlinked)));
    }
    $given([1 => ['dc=a', 'a'], 2 => ['dc=b', 'b'], 3 => ['dc=c']]);
    $check('without such an account a third domain', '' === $add('dc=d') && [1 => 'a', 2 => 'b', 3 => $list ? 'c' : null, 4 => 'd'] === $domains());
    $given([1 => ['dc=a', 'a'], 2 => ['dc=b', 'b'], 3 => ['dc=c']]);
    TableDb::$pasts = [];
    $check('the button sets them with such an account', '' === $set() && [1 => 'a', 2 => 'b', 3 => 'c'] === $domains());
    $given([1 => ['dc=a', 'a'], 2 => ['dc=b', 'b']]);
    $countFails = true;
    $why = $add('dc=d');
    $check("the accounts cannot be counted: the server is stored without a domain: $why", '' === $why && [1 => 'a', 2 => 'b', 3 => null] === $domains() && false === strpos($notes(), 'gone away') && '' !== $notes());
    if ($list) {
        $given($two);
        $countFails = true;
        $check('the accounts cannot be counted: the step runs again later', is_string($step()) && [1 => null, 2 => null] === $domains());
        $given($two);
        TableDb::$pasts = [];
        $check('the update with an account without a link', true === $step() && [1 => null, 2 => null] === $domains());
        $check('its log line has the number', 1 === count($errorLog) && false !== strpos($errorLog[0], $unlinked));
        $given([1 => ['dc=a']]);
        TableDb::$pasts = [];
        $check('the update with one server and such an account', true === $step() && [1 => 'a'] === $domains() && [] === $errorLog);

        // Two copies from an update of FOG 1.8.0. No account has a link.
        $given([]);
        TableDb::$pasts = [];
        foreach ([1, 2] as $id) {
            $servers[$id] = $dc($id, null, ['kim' => $one, 'lee' => 'uuid:' . str_repeat('2', 8) . '-0000-4000-8000-000000000000'], ['id' => $id, 'searchDN' => 'dc=x']);
        }
        TableUser::$rows[4] = ['id' => 4, 'name' => 'lee'] + TableUser::$rows[3];
        $check('two copies: kim signs in before the update', 3 === $signIn('kim'));
        $held->setValue(null, false);
        $errorLog = [];
        $check('two copies: the update sets no domain', true === $step() && [1 => null, 2 => null] === $domains() && 1 === count($errorLog));
        newRequest();
        $check('two copies: both sign in after it as before', 3 === $signIn('kim') && 4 === $signIn('lee') && [3, 4] === array_column(TableUser::$rows, 'id'));
    } else {
        exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' list-core 2>&1', $out, $status);
        $check('the same on FOG 1.9: ' . implode("\n", $out), 0 === $status);
    }

    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
