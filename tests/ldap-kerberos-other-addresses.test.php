<?php
/**
 * Kerberos sign-in on a FOG server with more than one address: which host
 * goes in a URL.
 *
 * The browser chooses the Host header. It goes in a URL only when it is
 * exactly a saved other address of a server that has Kerberos on. In every
 * other case the host is FOG_WEB_HOST.
 *
 * Runs the real LDAP, LDAPKerberos, LDAPManager, LDAPManagement and the
 * Kerberos hook against stand-ins for core and the database:
 *
 *   - the redirect of the login page and the page after a sign-out use a
 *     listed host, and FOG_WEB_HOST for each trick with a host that is not;
 *   - a list that cannot be read counts as empty;
 *   - a bad value is refused, and names itself, from the page, the REST API
 *     and an import;
 *   - without full access no list changes, by any way in;
 *   - the update adds the column. Until then the host is FOG_WEB_HOST, the
 *     forms do not show the field, and every other field can be saved.
 *
 * The cases are those of tests/oidc-other-addresses.test.php.
 *
 * Usage: php tests/ldap-kerberos-other-addresses.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Base {
    /** The parent of LDAPKerberos and LDAPDatabase. */
    class FOGBase
    {
        public static $DB;
        public static $httphost = '';
        public static function getSetting($key)
        {
            return FOGController::getSetting($key);
        }
    }
}

namespace FOG\Plugins\LDAP\Pages {
    /** The posted form. */
    function filter_input($type, $name)
    {
        return $_POST[$name] ?? null;
    }
}

namespace {
    $root = dirname(__DIR__);
    // fieldWhen() too, as FOG 1.9 has it.
    define('FOG_STUB_RULE', true);
    require $root . '/tests/stubs/fog-stubs.php';
    require $root . '/tests/stubs/page-stubs.php';
    foreach (
        [
            'Util/LDAPDatabase', 'Util/LDAPKerberos', 'Items/LDAP',
            'Managers/LDAPManager', 'Pages/LDAPManagement', 'Hooks/AddLDAPKerberos'
        ] as $file
    ) {
        require $root . "/ldap/src/$file.php";
    }

    use FOG\Auth\Authorization;
    use FOG\Base\FOGBase;
    use FOG\Base\FOGController;
    use FOG\Plugins\LDAP\Hooks\AddLDAPKerberos;
    use FOG\Plugins\LDAP\Items\LDAP;
    use FOG\Plugins\LDAP\Managers\LDAPManager;
    use FOG\Plugins\LDAP\Pages\LDAPManagement;
    use FOG\Plugins\LDAP\Util\LDAPKerberos;
    use FOG\Router\Route;

    /** The LDAPServers table. */
    class AddressDb
    {
        public $error = false;
        /** Whether the server answers: true, false, or 'throws'. */
        public $answers = true;
        /** Whether the table has the new column. */
        public $column = true;
        /** How often the lists were read. */
        public $reads = 0;
        private $_rows = [];
        public function query($sql, $data = [], $binds = [])
        {
            $this->error = false;
            $this->_rows = [];
            if ('throws' === $this->answers) {
                throw new \PDOException('gone away');
            }
            if (!$this->answers) {
                $this->error = 'gone away';
                $this->_rows = false;
            } elseif (0 === strpos($sql, 'ALTER TABLE `LDAPServers` ADD COLUMN `lsOtherHosts` ')) {
                $this->column = true;
            } elseif (false !== strpos($sql, "'lsotherhosts'")) {
                // The column of the domain is there: its step comes first.
                $this->_rows = [['n' => '1', 'hosts' => $this->column ? '1' : '0']];
            } elseif (false !== strpos($sql, 'lsOtherHosts')) {
                $this->reads++;
                if (!$this->column) {
                    $this->error = "Unknown column 'lsOtherHosts'";
                    return $this;
                }
                foreach (FOGController::$stored[LDAP::class] as $row) {
                    if ('1' === $row['kerberos'] || false === strpos($sql, 'WHERE `lsKerberos` = 1')) {
                        $this->_rows[] = ['hosts' => $row['otherHosts'] ?? ''];
                    }
                }
            }
            return $this;
        }
        public function fetch($type = '', $how = '')
        {
            return $this;
        }
        public function get()
        {
            return $this->_rows;
        }
    }

    /** A server that keeps which fields were set: core writes those. */
    class RecordedServer extends LDAP
    {
        public $wasSet = [];
        public function set($key, $value)
        {
            $this->wasSet[$key] = true;
            return parent::set($key, $value);
        }
    }

    $fails = 0;
    $n = 0;
    $check = static function ($label, $ok) use (&$fails, &$n) {
        $n++;
        if (!$ok) {
            $fails++;
            echo "FAIL: $label\n";
        }
    };

    // Servers 1 and 3 have Kerberos on, each with its own list. Server 2 has a
    // list, and Kerberos off.
    $reset = static function ($hosts, $asked, $column = true) {
        FOGController::$settings = [
            'FOG_WEB_ROOT' => 'fog', 'FOG_WEB_HOST' => '10.0.0.5',
            'FOG_PLUGIN_LDAP_PORTS' => '389,636', LDAPKerberos::REDIRECT_SETTING => '1'
        ];
        $row = [
            'address' => 'dc1', 'port' => '389', 'searchDN' => 'dc=a', 'searchScope' => '2',
            'bindDN' => 'cn=svc', 'nestedGroups' => 'off', 'tlsVerify' => 'inherit',
            'kerberos' => '1', 'kerberosRealms' => 'A.EXAMPLE'
        ];
        FOGController::$stored = [LDAP::class => [
            1 => ['id' => 1, 'name' => 'a', 'otherHosts' => $hosts] + $row,
            2 => ['id' => 2, 'name' => 'b', 'otherHosts' => 'off.example', 'kerberos' => '0'] + $row,
            3 => ['id' => 3, 'name' => 'c', 'otherHosts' => 'third.example'] + $row
        ]];
        FOGBase::$httphost = $asked;
        $db = FOGController::$DB = FOGBase::$DB = new AddressDb();
        $db->column = $column;
        FOGController::$saved = [];
        Authorization::$full = true;
        Route::$ids = ['ldap' => [1, 3]];
        $known = new \ReflectionProperty(LDAP::class, '_hasDomains');
        if (PHP_VERSION_ID < 80100) {
            $known->setAccessible(true);
        }
        $known->setValue(null, null);
    };
    // Every absolute URL that a request makes, and the button, on one host.
    $everywhere = static function ($label, $host) use ($check) {
        $hook = new AddLDAPKerberos();
        $login = $logout = '';
        $hook->loginRedirect(['redirect' => &$login]);
        $hook->logout(['redirect' => &$logout]);
        $buttons = [];
        $hook->loginButtons(['providers' => &$buttons]);
        $check("$label: login page: $login", "https://$host/fog/ext/ldap/kerberos" === $login);
        $check("$label: sign-out: $logout", "https://$host/fog/management/login.php" === $logout);
        // Relative, so it stays on the address that the person has open.
        $check("$label: button", '/fog/ext/ldap/kerberos' === ($buttons[0]['url'] ?? null));
    };

    /*
     * 1. A listed host. The URL has the saved spelling.
     */
    $list = "listed.example\nother.example:8443\n192.0.2.7\n[2001:db8::1]:8443";
    foreach (
        [
            'listed.example' => 'listed.example',
            'LISTED.Example' => 'listed.example',
            'other.example:8443' => 'other.example:8443',
            '192.0.2.7' => '192.0.2.7',
            '[2001:DB8::1]:8443' => '[2001:db8::1]:8443',
            // Of another server that has Kerberos on: one URL is for all.
            'third.example' => 'third.example'
        ] as $asked => $host
    ) {
        $reset($list, (string)$asked);
        $everywhere("listed $asked", $host);
    }

    /*
     * 2. A host that is not listed goes to FOG_WEB_HOST.
     */
    foreach (
        [
            '', '10.0.0.5', 'unknown.example', 'listed.example.evil', 'evil.listed.example',
            'evil@listed.example', 'listed.example@evil', 'listed.example:444', 'listed.example:443',
            'listed.example:', 'listed.example.', ' listed.example', 'listed.example ',
            "listed.example\n", "listed.example\nother.example:8443", 'listed.example,other.example:8443',
            'listed.example/', 'listed.example#', 'listed', 'example', 'other.example', '%', '*', '0',
            '[2001:db8::1]', '2001:db8::1', "listed.example\r\nX-Evil: 1",
            // Only a server with Kerberos off lists it.
            'off.example', 'OFF.example'
        ] as $asked
    ) {
        $reset($list, $asked);
        $everywhere('not listed ' . json_encode($asked), '10.0.0.5');
    }
    $reset($list, null);
    $everywhere('no Host header', '10.0.0.5');
    $reset($list, 'listed.example');
    FOGController::$stored[LDAP::class][1]['kerberos'] = '0';
    $everywhere('Kerberos of the server that lists it goes off', '10.0.0.5');

    /*
     * 3. An empty field changes nothing, whatever the request asks for.
     */
    foreach (['', null] as $empty) {
        foreach (['', '10.0.0.5', 'listed.example', 'null'] as $asked) {
            $reset($empty, $asked);
            $everywhere('empty field, ' . json_encode($asked), '10.0.0.5');
        }
    }
    // FOG_WEB_HOST keeps its own spelling, also when the list has it too.
    $reset("fog.example\nlisted.example", 'fog.example');
    FOGController::$settings['FOG_WEB_HOST'] = 'FOG.example/';
    $everywhere('FOG_WEB_HOST is listed', 'FOG.example');
    $check('a request on FOG_WEB_HOST reads no list', 0 === FOGController::$DB->reads);

    /*
     * 4. The lists cannot be read.
     */
    foreach ([false, 'throws'] as $answers) {
        $reset($list, 'listed.example');
        FOGController::$DB->answers = $answers;
        $everywhere('failed read ' . json_encode($answers), '10.0.0.5');
    }

    /*
     * 5. What can be saved. The REST API and an import set the field and call
     * save(). The page does it in addPost() and ldapGeneralPost().
     */
    $page = static function ($id) {
        $page = (new \ReflectionClass(LDAPManagement::class))->newInstanceWithoutConstructor();
        $page->obj = new LDAP($id);
        return $page;
    };
    \PageStubBase::$HookManager = new class {
        public function processEvent($event, $arguments = [])
        {
        }
    };
    // The form of server 1, unchanged.
    $form = [
        'ldap' => 'a', 'address' => 'dc1', 'port' => '389', 'searchDN' => 'dc=a', 'searchScope' => '2',
        'bindDN' => 'cn=svc', 'nestedGroups' => 'off', 'tlsVerify' => 'inherit',
        'kerberos' => '', 'kerberosRealms' => 'A.EXAMPLE'
    ];
    // Each way in: gives the error, or null.
    $ways = [
        'model' => static function ($hosts) {
            try {
                (new LDAP(1))->set('otherHosts', $hosts)->save();
            } catch (\Exception $e) {
                return $e->getMessage();
            }
            return null;
        },
        'create page' => static function ($hosts) use ($page, $form) {
            $_POST = ['otherHosts' => $hosts, 'ldap' => 'new'] + $form;
            $page = $page(0);
            $page->addPost();
            return $page->answer['error'] ?? null;
        },
        'edit page' => static function ($hosts) use ($page, $form) {
            $_POST = ['otherHosts' => $hosts] + $form;
            $GLOBALS['tab'] = 'ldap-general';
            $page = $page(1);
            $page->editPost();
            return $page->answer['error'] ?? null;
        }
    ];
    // The longest label, and the longest name: 253 characters.
    $long = str_repeat('a', 63);
    $longest = "$long.$long.$long." . substr($long, 0, 61);
    $good = [
        '' => '',
        " \r\n , \n" => '',
        'Listed.Example' => 'listed.example',
        "b.example\r\na.example" => "b.example\na.example",
        'b.example, a.example,' => "b.example\na.example",
        "a.example\nA.EXAMPLE,a.example" => 'a.example',
        "a.example\na.example:8443" => "a.example\na.example:8443",
        'fog' => 'fog',
        '192.0.2.7:8443' => '192.0.2.7:8443',
        '[2001:DB8::1]' => '[2001:db8::1]',
        '[2001:db8::1]:65535' => '[2001:db8::1]:65535',
        'xn--bcher-kva.example' => 'xn--bcher-kva.example',
        $longest => $longest
    ];
    $bad = [
        'https://listed.example', '//listed.example', 'listed.example/fog', 'listed.example/',
        'evil@listed.example', 'user:pw@listed.example', 'listed example', "listed\texample",
        '*.example', '*', '%', 'listed.example:', 'listed.example:0', 'listed.example:080',
        'listed.example:65536', 'listed.example:99999', 'listed.example:80:80', 'listed.example:https',
        'listed.example.', '.example', 'listed..example', '-listed.example', 'listed-.example',
        'listed_host.example', 'listed.example?x', 'listed.example#x', 'listed.example\\x',
        '192.0.2', '192.0.2.256', '192.0.2.07', '1', '2001:db8::1', '[2001:db8::1', '[2001:db8::g]',
        '[192.0.2.7]', '[]', '[::1]x', "b\u{fc}cher.example", '"><script>', $long . 'a.example', "a.$longest"
    ];
    // A new server that has no other addresses keeps the field unset, and
    // core stores '' then.
    $savedHosts = static function () {
        return (string)(FOGController::$saved[0][1]['otherHosts'] ?? '');
    };
    foreach ($ways as $way => $save) {
        foreach ($good as $in => $want) {
            $reset('', '');
            $error = $save((string)$in);
            $got = $savedHosts();
            $check(
                "$way: " . json_encode((string)$in) . ' is stored as ' . json_encode($got) . " $error",
                null === $error && $want === $got && 1 === count(FOGController::$saved)
            );
        }
        foreach ($bad as $in) {
            $reset('', '');
            $error = $save("good.example\n$in");
            $check(
                "$way: " . json_encode($in) . ' is refused by name: ' . json_encode($error),
                false !== strpos((string)$error, $in) && [] === FOGController::$saved
            );
        }
        // 255 characters fit, and 256 do not.
        $reset('', '');
        $check("$way: 255 characters fit", null === $save("$longest,a") && 255 === strlen($savedHosts()));
        $reset('', '');
        $check("$way: 256 characters do not", false !== strpos((string)$save("$longest,ab"), 'too long') && [] === FOGController::$saved);
        $reset('', '');
        $check("$way: no value is an empty list", null === $save(null) && '' === $savedHosts() && 1 === count(FOGController::$saved));
    }
    $reset('', '');
    $check('a JSON list is refused', null !== $ways['model'](['listed.example']) && [] === FOGController::$saved);
    $reset('a.example', '');
    $ways['edit page'](null);
    $check('a form without the field keeps the list', 'a.example' === $savedHosts());

    /*
     * 6. Without full access.
     */
    $refusal = 'Only a user with full access can add an LDAP server or change more than its name and description.';
    foreach ($ways as $way => $save) {
        foreach (['evil.example', "a.example\nb.example\nevil.example", 'a.example', ''] as $hosts) {
            $reset("a.example\nb.example", '');
            Authorization::$full = false;
            $check("$way: the list " . json_encode($hosts) . ' needs full access', $refusal === $save($hosts) && [] === FOGController::$saved);
        }
    }
    $reset("a.example\nb.example", '');
    Authorization::$full = false;
    $check('the same list in another spelling is no change', null === $ways['edit page']("A.example\r\nb.example\r\n") && "a.example\nb.example" === $savedHosts());
    // The bulk edit of core asks assertAssignable() before any save().
    $bulk = static function ($hosts) {
        try {
            (new LDAP(1))->set('otherHosts', $hosts)->assertAssignable();
        } catch (\Exception $e) {
            return $e->getCode();
        }
        return 0;
    };
    foreach (['evil.example' => 403, 'https://evil' => 403, '' => 403, 'B.example,a.example' => 403, 'A.example, b.example' => 0] as $hosts => $code) {
        $check('bulk edit without full access: ' . json_encode($hosts), $code === $bulk($hosts));
    }

    /*
     * 7. The forms.
     */
    $shown = static function ($id) use ($page) {
        $page = $page($id);
        $_POST = [];
        if ($id) {
            ob_start();
            $page->ldapGeneral();
            return ob_get_clean();
        }
        $method = new \ReflectionMethod(LDAPManagement::class, '_addFields');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        return LDAPManagement::formFields($method->invoke($page));
    };
    foreach ([0 => 'the form of a new server', 1 => 'the form of a server'] as $id => $label) {
        $reset("a.example\nb.example", '');
        $html = $shown($id);
        $check("$label has the field", 1 === preg_match('#<textarea [^\']*id="otherHosts" ([^>]*)>([^<]*)</textarea>#', $html, $field));
        $check("$label shows the list", ($id ? "a.example\nb.example" : '') === ($field[2] ?? null));
        $check("$label shows the field with Kerberos on: " . ($field[1] ?? ''), false !== strpos($field[1] ?? '', 'data-show-when=') && false !== strpos($field[1] ?? '', 'kerberos'));
        $check("$label says what the keytab needs", false !== strpos($html, 'HTTP/&lt;name&gt; entry in the keytab'));
        $check("$label has it below the realms", strpos($html, 'id="kerberosRealms"') < strpos($html, 'id="otherHosts"'));
        $reset('', '', false);
        $check("$label has no such field before the update", false === strpos($shown($id), 'otherHosts'));
        $reset('', '');
        FOGController::$DB->answers = false;
        $check("$label has no such field when the database does not answer", false === strpos($shown($id), 'otherHosts'));
    }

    /*
     * 8. The update from a table without the column (38 steps), and a new
     * table.
     */
    // What a save set and stored, with the column or without it.
    $writes = static function (callable $save, $column) use ($reset) {
        $reset("a.example\nb.example", '', $column);
        FOGController::$stored[RecordedServer::class] = FOGController::$stored[LDAP::class];
        $server = $save();
        $saved = FOGController::$saved;
        return [isset($server->wasSet['otherHosts']), count($saved), $saved[0][1]['otherHosts'] ?? null];
    };
    $rename = static function () {
        $server = new RecordedServer(1);
        $server->wasSet = [];
        $server->set('name', 'new')->save();
        return $server;
    };
    $edit = static function ($posted) use ($page, $form) {
        return static function () use ($posted, $page, $form) {
            $server = new RecordedServer(1);
            $server->wasSet = [];
            $_POST = (null === $posted ? [] : ['otherHosts' => $posted]) + ['ldap' => 'new'] + $form;
            $GLOBALS['tab'] = 'ldap-general';
            $page = $page(0);
            $page->obj = $server;
            $page->editPost();
            return $server;
        };
    };
    $same = "a.example\nb.example";
    $check('a save of another field leaves the list out', [false, 1, $same] === $writes($rename, true));
    $check('the page with the same list leaves it out', [false, 1, $same] === $writes($edit("A.example\r\nb.example"), true));
    $check('the page with another list writes it', [true, 1, 'c.example'] === $writes($edit('c.example'), true));
    $check('the page with an empty list clears it', [true, 1, ''] === $writes($edit(''), true));
    // Core knows no such field then, so nothing names the missing column.
    foreach (['another field' => $rename, 'the page' => $edit(null), 'a posted list' => $edit('c.example')] as $label => $save) {
        $got = $writes($save, false);
        $check("before the update, $label is saved without the column", 1 === $got[1] && null === $got[2]);
    }

    $steps = (new LDAPManager())->schema();
    $reset($list, 'listed.example', false);
    $everywhere('before the update', '10.0.0.5');
    $new = array_slice($steps, 38);
    foreach ($new as $step) {
        FOGController::$DB->query($step);
    }
    $check(
        'the update adds an empty column',
        ["ALTER TABLE `LDAPServers` ADD COLUMN `lsOtherHosts` VARCHAR(255) NOT NULL DEFAULT ''"] === $new
    );
    $everywhere('after the update', 'listed.example');
    (new LDAPManager())->createSql();
    list(, , $columns, $types, $nulls, $defaults) = \FOG\Items\Schema::$lastCall;
    $at = array_search('lsOtherHosts', $columns, true);
    $check(
        'a new table has the same column',
        false !== $at && ['VARCHAR(255)', false, "''"] === [$types[$at], $nulls[$at], $defaults[$at]]
    );
    $check(
        'each column has its type, null and default',
        [count($columns)] === array_unique(array_map('count', [$types, $nulls, $defaults]))
    );

    if ($fails) {
        echo "FAIL: ldap-kerberos-other-addresses ($fails of $n checks)\n";
        exit(1);
    }
    echo "PASS: ldap-kerberos-other-addresses ($n checks)\n";
}
