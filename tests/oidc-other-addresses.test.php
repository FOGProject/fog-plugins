<?php
/**
 * A FOG server with more than one address: which host goes in a URL.
 *
 * The browser chooses the Host header. It goes in a URL only when it is
 * exactly a saved other address of an enabled provider. In every other case
 * the host is FOG_WEB_HOST.
 *
 * Runs the real OIDC, OIDCFlow, OIDCManager, OIDCManagement and the login and
 * logout hooks against stand-ins for core, the provider and the database:
 *
 *   - the start, the token exchange, the logout and the login page use a
 *     listed host, and FOG_WEB_HOST for each trick with a host that is not;
 *   - the token exchange sends the redirect URI of the start;
 *   - a bad value is refused, and names itself, from the page, the REST API
 *     and an import;
 *   - the page prints the same URLs whichever address is open;
 *   - the update adds the column, and until then the host is FOG_WEB_HOST.
 *
 * Usage: php tests/oidc-other-addresses.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Base {
    /** Stand-in for core's base class, with what the flow reads. */
    class FOGBase
    {
        public static $DB;
        public static $FOGUser;
        public static function setMessage($text, $title = '', $type = '')
        {
        }
        public static function getSetting($key)
        {
            return FOGController::getSetting($key);
        }
    }
}

namespace FOG\Net {
    /** The provider. Keeps what the token endpoint got. */
    class FOGURLRequests
    {
        public static $exchanges = [];
        public function process($url, $method, $body, $a, $b, $callback)
        {
            $callback('', 200);
            $issuer = 'https://idp.example';
            if ('POST' === $method) {
                parse_str($body, $sent);
                self::$exchanges[] = $sent;
                return [json_encode(['error' => 'the test ends here'])];
            }
            return [json_encode([
                'issuer' => $issuer,
                'authorization_endpoint' => "$issuer/auth",
                'token_endpoint' => "$issuer/token",
                'jwks_uri' => "$issuer/keys"
            ])];
        }
    }
}

namespace FOG\Plugins\OIDC\Util {
    /** Thrown where the real flow sends a redirect and exits. */
    class Sent extends \Error
    {
    }
    function header($line)
    {
        if (0 === strpos($line, 'Location: ')) {
            throw new Sent(substr($line, 10));
        }
    }
    function session_status()
    {
        return PHP_SESSION_ACTIVE;
    }
    function session_write_close()
    {
    }
    function error_log($line)
    {
    }
}

namespace FOG\Plugins\OIDC\Pages {
    function filter_input($type, $name)
    {
        return $GLOBALS['rawPost'][$name] ?? null;
    }
}

namespace {
    $root = dirname(__DIR__);
    require $root . '/tests/stubs/fog-stubs.php';
    require $root . '/tests/stubs/page-stubs.php';
    foreach (
        [
            'Items/OIDC', 'Util/OIDCDatabase', 'Util/OIDCFlow',
            'Managers/OIDCManager', 'Pages/OIDCManagement',
            'Hooks/OIDCLoginRedirect', 'Hooks/OIDCLogout'
        ] as $file
    ) {
        require $root . "/oidc/src/$file.php";
    }

    use FOG\Base\FOGBase;
    use FOG\Base\FOGController;
    use FOG\Net\FOGURLRequests;
    use FOG\Plugins\OIDC\Items\OIDC;
    use FOG\Plugins\OIDC\Managers\OIDCManager;
    use FOG\Plugins\OIDC\Pages\OIDCManagement;
    use FOG\Plugins\OIDC\Util\OIDCFlow;
    use FOG\Plugins\OIDC\Util\Sent;
    use FOG\Router\Route;

    /** The providers table. */
    class AddressDb
    {
        public $error = false;
        /** Whether the server answers: true, false, or 'throws'. */
        public $answers = true;
        /** Whether the table has the new column. */
        public $column = true;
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
                return $this;
            }
            if (0 === strpos($sql, 'ALTER TABLE `OIDCProviders` ADD COLUMN `opOtherHosts` ')) {
                $this->column = true;
                return $this;
            }
            if (false !== strpos($sql, 'opOtherHosts')) {
                if (!$this->column) {
                    $this->error = "Unknown column 'opOtherHosts'";
                    return $this;
                }
                foreach (FOGController::$stored[OIDC::class] as $row) {
                    if ('1' === $row['enabled'] || false === strpos($sql, "`opEnabled` = '1'")) {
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

    $fails = 0;
    $n = 0;
    $check = static function ($label, $ok) use (&$fails, &$n) {
        $n++;
        if (!$ok) {
            $fails++;
            echo "FAIL: $label\n";
        }
    };

    // Provider 1 is the one that signs people in. Provider 2 is disabled.
    $reset = static function ($hosts, $asked) {
        FOGController::$settings = ['FOG_WEB_ROOT' => 'fog', 'FOG_WEB_HOST' => '10.0.0.5'];
        $row = [
            'issuer' => 'https://idp.example', 'clientId' => 'fog', 'scopes' => 'openid',
            'userClaim' => 'preferred_username', 'enabled' => '1', 'autoRedirect' => '1', 'singleLogout' => '1'
        ];
        FOGController::$stored = [OIDC::class => [
            1 => ['id' => 1, 'name' => 'Acme', 'otherHosts' => $hosts] + $row,
            2 => ['id' => 2, 'name' => 'Old', 'otherHosts' => 'disabled.example', 'enabled' => '0'] + $row
        ]];
        FOGController::$httphost = $asked;
        FOGController::$DB = FOGBase::$DB = new AddressDb();
        FOGController::$saved = FOGURLRequests::$exchanges = [];
        Route::$ids = ['oidc' => [1]];
        $_SESSION = [];
    };
    // Runs an endpoint, and returns where the browser goes.
    $run = static function ($endpoint) {
        try {
            OIDCFlow::$endpoint();
        } catch (Sent $e) {
            return $e->getMessage();
        }
        return 'nothing';
    };
    $param = static function ($url, $name) {
        parse_str((string)parse_url($url, PHP_URL_QUERY), $query);
        return $query[$name] ?? null;
    };
    $start = static function () use ($run, $param) {
        Route::$query = ['provider' => '1'];
        return $param($run('start'), 'redirect_uri');
    };
    // Comes back from the provider, and returns what the exchange sent.
    $back = static function () use ($run) {
        Route::$query = ['state' => $_SESSION[OIDCFlow::SESSION_KEY]['state'], 'code' => 'c'];
        $run('callback');
        return FOGURLRequests::$exchanges[0]['redirect_uri'] ?? null;
    };
    $logout = static function (array $stored) {
        $_SESSION[OIDCFlow::LOGOUT_KEY] = $stored;
        $redirect = '';
        (new \FOG\Plugins\OIDC\Hooks\OIDCLogout())->providerLogout(['redirect' => &$redirect]);
        return $redirect;
    };
    $login = static function () {
        $redirect = '';
        (new \FOG\Plugins\OIDC\Hooks\OIDCLoginRedirect())->loginRedirect(['redirect' => &$redirect]);
        return $redirect;
    };
    // Every URL that a request makes, on one host.
    $everywhere = static function ($label, $host) use ($check, $start, $back, $logout, $login, $param) {
        $at = "https://$host/fog/";
        $got = [
            'start' => $start(),
            'exchange' => $back(),
            'logout' => $param(
                $logout(['provider' => 1, 'endpoint' => 'https://idp.example/end', 'idToken' => 't']),
                'post_logout_redirect_uri'
            ),
            'logout with no provider session' => $logout([]),
            'login page' => $login()
        ];
        $want = [
            'start' => $at . 'ext/oidc/callback',
            'exchange' => $at . 'ext/oidc/callback',
            'logout' => $at . 'management/index.php',
            'logout with no provider session' => $at . 'management/login.php',
            'login page' => $at . 'ext/oidc/start?provider=1'
        ];
        foreach ($want as $what => $url) {
            $check("$label: $what: " . var_export($got[$what], true), $url === $got[$what]);
        }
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
            '[2001:DB8::1]:8443' => '[2001:db8::1]:8443'
        ] as $asked => $host
    ) {
        $reset($list, (string)$asked);
        $everywhere("listed $asked", $host);
    }

    /*
     * 2. A host that is not listed.
     */
    foreach (
        [
            '', '10.0.0.5', 'unknown.example', 'listed.example.evil', 'evil.listed.example',
            'evil@listed.example', 'listed.example@evil', 'listed.example:444', 'listed.example:443',
            'listed.example:', 'listed.example.', ' listed.example', 'listed.example ',
            "listed.example\n", "listed.example\nother.example:8443", 'listed.example,other.example:8443',
            'listed.example/', 'listed.example#', 'listed', 'example', 'other.example', '%', '*',
            '[2001:db8::1]', '2001:db8::1', "listed.example\r\nX-Evil: 1", 'disabled.example'
        ] as $asked
    ) {
        $reset($list, $asked);
        $everywhere('not listed ' . json_encode($asked), '10.0.0.5');
    }
    $reset($list, null);
    $everywhere('no Host header', '10.0.0.5');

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

    /*
     * 4. The list cannot be read.
     */
    foreach ([false, 'throws'] as $answers) {
        $reset($list, 'listed.example');
        FOGController::$DB->answers = $answers;
        $everywhere('failed read ' . json_encode($answers), '10.0.0.5');
    }

    /*
     * 5. The exchange sends the redirect URI of the start.
     */
    $listed = 'https://listed.example/fog/ext/oidc/callback';
    $main = 'https://10.0.0.5/fog/ext/oidc/callback';
    foreach (['10.0.0.5', 'evil.example', 'other.example:8443'] as $asked) {
        $reset($list, 'listed.example');
        $start();
        FOGController::$httphost = $asked;
        $check("back on $asked: the exchange sends the start value", $listed === $back());
    }
    $reset($list, 'listed.example');
    $start();
    FOGController::$stored[OIDC::class][1]['otherHosts'] = '';
    $check('the address goes from the list meanwhile: the exchange sends the start value', $listed === $back());
    $reset($list, 'evil.example');
    $start();
    FOGController::$httphost = 'listed.example';
    $check('a start on an unknown host: the exchange sends FOG_WEB_HOST', $main === $back());
    foreach (['listed.example' => $listed, 'evil.example' => $main] as $asked => $want) {
        $reset($list, $asked);
        $start();
        unset($_SESSION[OIDCFlow::SESSION_KEY]['redirectUri']);
        $check("a flow from before the upgrade, on $asked", $want === $back());
    }

    /*
     * 6. What can be saved. The REST API and an import set the field and call
     * save(). The page does it in addPost() and oidcGeneralPost().
     */
    $page = static function ($id) {
        $page = (new \ReflectionClass(OIDCManagement::class))->newInstanceWithoutConstructor();
        $page->obj = new OIDC($id);
        return $page;
    };
    \PageStubBase::$HookManager = new class {
        public function processEvent($event, $arguments = [])
        {
        }
    };
    $form = [
        'name' => 'Acme', 'issuer' => 'https://idp.example', 'clientId' => 'fog',
        'scopes' => 'openid', 'userClaim' => 'preferred_username', 'groupClaim' => 'groups'
    ];
    // Each way in: gives the error, or null.
    $ways = [
        'model' => static function ($hosts) {
            try {
                (new OIDC(1))->set('otherHosts', $hosts)->save();
            } catch (\Exception $e) {
                return $e->getMessage();
            }
            return null;
        },
        'create page' => static function ($hosts) use ($page, $form) {
            $GLOBALS['rawPost'] = ['otherHosts' => $hosts] + $form;
            $page = $page(0);
            $page->addPost();
            return $page->answer['error'] ?? null;
        },
        'edit page' => static function ($hosts) use ($page, $form) {
            $GLOBALS['rawPost'] = ['otherHosts' => $hosts] + $form;
            $GLOBALS['tab'] = 'oidc-general';
            $_POST = ['enabled' => 'on'];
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
    foreach ($ways as $way => $save) {
        foreach ($good as $in => $want) {
            $reset('', '');
            $error = $save((string)$in);
            $got = FOGController::$saved[0][1]['otherHosts'] ?? null;
            $check("$way: " . json_encode((string)$in) . ' is stored as ' . json_encode($got) . " $error", null === $error && $want === $got);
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
        $check("$way: 255 characters fit", null === $save("$longest,a") && 255 === strlen(FOGController::$saved[0][1]['otherHosts']));
        $reset('', '');
        $check("$way: 256 characters do not", false !== strpos((string)$save("$longest,ab"), 'too long') && [] === FOGController::$saved);
        $reset('', '');
        $check("$way: no value is an empty list", null === $save(null) && '' === FOGController::$saved[0][1]['otherHosts']);
    }
    $reset('', '');
    $check('a JSON list is refused', null !== $ways['model'](['listed.example']) && [] === FOGController::$saved);

    /*
     * 7. The page prints the same URLs whichever address is open.
     */
    $printed = static function ($hosts, $asked) use ($reset, $page) {
        $reset($hosts, $asked);
        $GLOBALS['rawPost'] = [];
        $edit = $page(1);
        ob_start();
        $edit->oidcGeneral();
        $html = ob_get_clean();
        $method = new \ReflectionMethod(OIDCManagement::class, '_addFields');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $html .= '|' . implode('', $method->invoke($page(0)));
        preg_match_all('#name="((?:redirectUri|postLogoutUri)\d*)"[^>]*value="([^"]*)"|\|#', $html, $m, PREG_SET_ORDER);
        return array_map(
            static function ($one) {
                return isset($one[1]) ? $one[1] . ' ' . $one[2] : '|';
            },
            $m
        );
    };
    $one = ["redirectUri $main", 'postLogoutUri https://10.0.0.5/fog/management/index.php', '|', "redirectUri $main"];
    $two = [
        "redirectUri $main", "redirectUri2 $listed", 'redirectUri3 https://b.example:8443/fog/ext/oidc/callback',
        'postLogoutUri https://10.0.0.5/fog/management/index.php',
        'postLogoutUri2 https://listed.example/fog/management/index.php',
        'postLogoutUri3 https://b.example:8443/fog/management/index.php',
        '|', "redirectUri $main"
    ];
    foreach (['10.0.0.5', 'listed.example', 'evil.example'] as $asked) {
        $check("empty field: the page on $asked", $one === $printed('', $asked));
        $check("two other addresses: the page on $asked", $two === $printed("listed.example\nb.example:8443", $asked));
        $check("FOG_WEB_HOST in the list is not printed twice, on $asked", $one === $printed('10.0.0.5', $asked));
    }

    /*
     * 8. The update from a table without the column (12 steps), and a new
     * table.
     */
    $steps = (new OIDCManager())->schema();
    $reset($list, 'listed.example');
    FOGController::$DB->column = false;
    $everywhere('before the update', '10.0.0.5');
    $new = array_slice($steps, 12);
    foreach ($new as $step) {
        FOGController::$DB->query($step);
    }
    $check(
        'the update adds an empty column',
        ["ALTER TABLE `OIDCProviders` ADD COLUMN `opOtherHosts` VARCHAR(255) NOT NULL DEFAULT ''"] === $new
    );
    $reset($list, 'listed.example');
    $everywhere('after the update', 'listed.example');
    (new OIDCManager())->createSql();
    list(, , $columns, $types, $nulls, $defaults, $uniques) = \FOG\Items\Schema::$lastCall;
    $at = array_search('opOtherHosts', $columns, true);
    $check(
        'a new table has the same column',
        false !== $at && ['VARCHAR(255)', false, "''", false] === [$types[$at], $nulls[$at], $defaults[$at], $uniques[$at]]
    );
    $check(
        'each column has its type, null, default and index',
        [count($columns)] === array_unique(array_map('count', [$types, $nulls, $defaults, $uniques]))
    );

    if ($fails) {
        echo "FAIL: oidc-other-addresses ($fails of $n checks)\n";
        exit(1);
    }
    echo "PASS: oidc-other-addresses ($n checks)\n";
}
