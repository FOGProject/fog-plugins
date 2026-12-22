<?php
/**
 * Kerberos sign-in must not be talked into a session it should not give.
 *
 * The route /ext/ldap/kerberos is public and ends in a logged-in session, and
 * the only proof it has is what the web server put in $_SERVER. Every refusal
 * below is an input where removing the check leaves a sign-in that still
 * WORKS for a real user and only the attack becomes possible, so nothing
 * fails visibly if one regresses:
 *
 *   AUTH_TYPE      anything but Negotiate means the web server did not run a
 *                  SPNEGO exchange (Basic fallback, or none at all)
 *   PHP_AUTH_USER  set only from a client Authorization: Basic header, which
 *                  an nginx front end can copy into REMOTE_USER
 *   REMOTE_USER    the only variable trusted; REDIRECT_REMOTE_USER and HTTP_*
 *                  are client- or redirect-controlled
 *   principal      user@REALM split on the LAST @, both halves non-empty
 *   realm          a server must list it, case-insensitively
 *
 * The pure gate and the realm rules run for real against stubbed base
 * classes; the sign-in itself needs a database, a session and a directory, so
 * it is pinned by inspecting what it does.
 *
 * Usage: php tests/ldap-kerberos-gate.test.php
 * Exit status 0 = pass, 1 = fail.
 */

$root = dirname(__DIR__);
$fails = [];

if (!function_exists('_')) {
    /**
     * Stand-in for gettext.
     *
     * @param string $s the string
     *
     * @return string
     */
    function _($s)
    {
        return $s;
    }
}

/**
 * Records a failure.
 *
 * @param string $why what went wrong
 *
 * @return void
 */
function fail($why)
{
    global $fails;
    $fails[] = $why;
}

/**
 * Method body with comments and whitespace stripped.
 *
 * Comments go first, because the prose above and inside each method names
 * every symbol searched for below and would satisfy the search on its own.
 *
 * @param string $src    the file contents
 * @param string $method the method to extract
 *
 * @return string|null
 */
function methodBody($src, $method)
{
    $t = token_get_all($src);
    $n = count($t);
    for ($i = 0; $i < $n; $i++) {
        if (!is_array($t[$i]) || T_FUNCTION !== $t[$i][0]) {
            continue;
        }
        $j = $i + 1;
        while ($j < $n && is_array($t[$j]) && T_WHITESPACE === $t[$j][0]) {
            $j++;
        }
        if ($j >= $n || !is_array($t[$j]) || $t[$j][1] !== $method) {
            continue;
        }
        $depth = 0;
        $out = '';
        $started = false;
        for ($k = $j; $k < $n; $k++) {
            $c = $t[$k];
            if (is_array($c)
                && in_array($c[0], [T_COMMENT, T_DOC_COMMENT], true)
            ) {
                continue;
            }
            if (!is_array($c)) {
                if ('{' === $c) {
                    $depth++;
                    $started = true;
                } elseif ('}' === $c) {
                    if (0 === --$depth && $started) {
                        return preg_replace('#\s+#', '', $out);
                    }
                }
            }
            if ($started) {
                $out .= is_array($c) ? $c[1] : $c;
            }
        }
        return preg_replace('#\s+#', '', $out);
    }
    return null;
}

$kerbFile = $root . '/ldap/src/Util/LDAPKerberos.php';
$hookFile = $root . '/ldap/src/Hooks/AddLDAPKerberos.php';
$modelFile = $root . '/ldap/src/Items/LDAP.php';
foreach ([$kerbFile, $hookFile, $modelFile] as $f) {
    if (!is_readable($f)) {
        echo "cannot read $f -- run this from the repository\n";
        exit(1);
    }
}

require $root . '/tests/stubs/fog-stubs.php';
require $kerbFile;
require $modelFile;

use FOG\Plugins\LDAP\Items\LDAP;
use FOG\Plugins\LDAP\Util\LDAPKerberos;

/*
 * 1. The gate, for real. Each case is [server variables, expected].
 *    Expected is ['user', 'realm'] or null for a refusal.
 */
$good = ['AUTH_TYPE' => 'Negotiate', 'REMOTE_USER' => 'dave@FOGLAB.TEST'];
$cases = [
    'a real Negotiate sign-in' => [$good, ['dave', 'FOGLAB.TEST']],
    'AUTH_TYPE missing' => [['REMOTE_USER' => 'dave@FOGLAB.TEST'], null],
    'AUTH_TYPE Basic' => [
        ['AUTH_TYPE' => 'Basic'] + $good,
        null
    ],
    'AUTH_TYPE lower case' => [
        ['AUTH_TYPE' => 'negotiate'] + $good,
        null
    ],
    'AUTH_TYPE Negotiate with a suffix' => [
        ['AUTH_TYPE' => 'Negotiate '] + $good,
        null
    ],
    'PHP_AUTH_USER set' => [
        $good + ['PHP_AUTH_USER' => 'dave'],
        null
    ],
    'PHP_AUTH_USER set but empty' => [
        $good + ['PHP_AUTH_USER' => ''],
        null
    ],
    'REMOTE_USER missing' => [['AUTH_TYPE' => 'Negotiate'], null],
    'REMOTE_USER empty' => [
        ['AUTH_TYPE' => 'Negotiate', 'REMOTE_USER' => ''],
        null
    ],
    'only REDIRECT_REMOTE_USER set' => [
        [
            'AUTH_TYPE' => 'Negotiate',
            'REDIRECT_REMOTE_USER' => 'dave@FOGLAB.TEST'
        ],
        null
    ],
    'only an HTTP_ header set' => [
        [
            'AUTH_TYPE' => 'Negotiate',
            'HTTP_REMOTE_USER' => 'dave@FOGLAB.TEST',
            'HTTP_X_REMOTE_USER' => 'dave@FOGLAB.TEST'
        ],
        null
    ],
    'no @ (GssapiLocalName stripped the realm)' => [
        ['REMOTE_USER' => 'dave'] + $good,
        null
    ],
    'empty realm' => [['REMOTE_USER' => 'dave@'] + $good, null],
    'empty user' => [['REMOTE_USER' => '@FOGLAB.TEST'] + $good, null],
    'splits on the last @' => [
        ['REMOTE_USER' => 'user@a@FOGLAB.TEST'] + $good,
        ['user@a', 'FOGLAB.TEST']
    ],
    'a service principal keeps its slash for User::PATTERN to refuse' => [
        ['REMOTE_USER' => 'HTTP/host@FOGLAB.TEST'] + $good,
        ['HTTP/host', 'FOGLAB.TEST']
    ],
    'REMOTE_USER not a string' => [
        ['REMOTE_USER' => ['dave@FOGLAB.TEST']] + $good,
        null
    ],
];
foreach ($cases as $label => $case) {
    list($server, $want) = $case;
    try {
        $got = LDAPKerberos::principalFromServer($server);
        $got = [$got['user'], $got['realm']];
    } catch (\Exception $e) {
        $got = null;
    }
    if ($got !== $want) {
        fail(
            sprintf(
                'principalFromServer(): %s gave %s, expected %s',
                $label,
                var_export($got, true),
                var_export($want, true)
            )
        );
    }
}

/*
 * 2. The gate reads nothing but the array it is handed, and signIn() hands
 *    it $_SERVER and nothing else. A getenv() or an HTTP_ read added later
 *    would reopen what the cases above close.
 */
$kerbSrc = (string)file_get_contents($kerbFile);
$gate = methodBody($kerbSrc, 'principalFromServer');
$signIn = methodBody($kerbSrc, 'signIn');
if (null === $gate || null === $signIn) {
    fail('LDAPKerberos::principalFromServer() or signIn() is missing');
} else {
    foreach (['getenv', 'HTTP_', 'REDIRECT_REMOTE_USER', '$_SERVER', '$_GET',
        '$_POST', '$_COOKIE'] as $bad) {
        if (false !== strpos($gate, $bad)) {
            fail(
                "principalFromServer() mentions $bad; it may read only the"
                . ' array it is given, and only REMOTE_USER from it'
            );
        }
    }
    if (false === strpos($signIn, 'principalFromServer($_SERVER)')) {
        fail('signIn() no longer passes $_SERVER to principalFromServer()');
    }
    foreach (['getenv', 'HTTP_', 'REDIRECT_REMOTE_USER', 'REMOTE_USER',
        '$_GET', '$_POST', '$_COOKIE'] as $bad) {
        if (false !== strpos($signIn, $bad)) {
            fail("signIn() mentions $bad; the gate is the only reader");
        }
    }
    // Order: the gate, then the realm filter, then the directory, then the
    // session. Reordering any of them makes an earlier step see input the
    // gate has not cleared.
    $order = [
        'principalFromServer($_SERVER)',
        'acceptsRealm(',
        'provisionFromDirectory(',
        '$LDAP->kerberosLookup($user)',
        '$LDAP->otherNameRefusal($otherName)',
        '$_SESSION=[];session_regenerate_id(true);',
        'establishSession(self::AUTH_SOURCE)',
        '_redirect(self::webrootBase()'
    ];
    $last = -1;
    foreach ($order as $needle) {
        $pos = strpos($signIn, $needle);
        if (false === $pos) {
            fail("signIn() no longer contains $needle");
            continue;
        }
        if ($pos < $last) {
            fail("signIn() runs $needle out of order");
        }
        $last = $pos;
    }
    if (false === strpos($signIn, 'self::$FOGUser=new\FOG\Items\User(0)')) {
        fail(
            'signIn() no longer resets the boot-time user; a session already'
            . ' signed in as A would stay A'
        );
    }
}
if (\FOG\Plugins\LDAP\Util\LDAPKerberos::AUTH_SOURCE !== 'kerberos') {
    fail("the session source is not 'kerberos'");
}

/*
 * 3. A refusal lands on login.php, never index.php: with automatic redirect
 *    on, index.php sends the visitor straight back here, which is an
 *    infinite redirect for a browser with no ticket.
 */
$failBody = methodBody($kerbSrc, '_fail');
if (null === $failBody) {
    fail('LDAPKerberos::_fail() is missing');
} else {
    if (false === strpos($failBody, "'management/login.php'")) {
        fail('_fail() no longer sends the browser to management/login.php');
    }
    if (false !== strpos($failBody, 'index.php')) {
        fail('_fail() mentions index.php; that is a redirect loop');
    }
}
if (false === strpos($kerbSrc, "_('Kerberos sign-in did not complete')")) {
    fail('the generic refusal message is gone');
}

/*
 * 4. The route: public, under /ext/ldap/, GET, and nothing else registered
 *    as public by this hook.
 */
$hookSrc = (string)file_get_contents($hookFile);
$routes = methodBody($hookSrc, 'routes');
if (null === $routes) {
    fail('AddLDAPKerberos::routes() is missing');
} else {
    if (false === strpos($routes, "'path'=>'/ext/ldap/kerberos'")) {
        fail('the route is not /ext/ldap/kerberos');
    }
    if (false === strpos($routes, "'auth'=>'public'")) {
        fail("the route is not declared 'auth' => 'public'");
    }
    if (1 !== substr_count($routes, "'path'=>")) {
        fail('AddLDAPKerberos declares more than the one sign-in route');
    }
    if (false === strpos($routes, "'method'=>'GET'")) {
        fail('the route is not GET only');
    }
}
foreach (['API_PLUGIN_ROUTES', 'LOGIN_PAGE_PROVIDERS', 'LOGIN_PAGE_REDIRECT',
    'USER_LOGGING_OUT'] as $event) {
    if (false === strpos($hookSrc, "'$event'")) {
        fail("AddLDAPKerberos no longer registers $event");
    }
}
$redirect = methodBody($hookSrc, 'loginRedirect');
if (null === $redirect
    || false === strpos($redirect, 'redirectWanted()')
    || false === strpos($redirect, "!==(string)\$arguments['redirect']")
) {
    fail(
        'loginRedirect() must need the setting and must leave a redirect'
        . ' another provider already set'
    );
}

/*
 * 5. The realm allow-list, for real.
 */
/**
 * A server fixture.
 *
 * @param string $kerberos the kerberos column
 * @param string $realms   the kerberosRealms column
 *
 * @return LDAP
 */
function server($kerberos, $realms)
{
    return (new LDAP())
        ->set('kerberos', $kerberos)
        ->set('kerberosRealms', $realms);
}
$accept = [
    'listed' => [server('1', 'FOGLAB.TEST'), 'FOGLAB.TEST', true],
    'listed, other case' => [server('1', 'FOGLAB.TEST'), 'foglab.test', true],
    'stored lower case' => [server('1', 'foglab.test'), 'FOGLAB.TEST', true],
    'second of two' => [
        server('1', 'A.TEST, FOGLAB.TEST'),
        'FOGLAB.TEST',
        true
    ],
    'not listed' => [server('1', 'A.TEST'), 'FOGLAB.TEST', false],
    'a prefix of a listed realm' => [
        server('1', 'FOGLAB.TEST'),
        'FOGLAB',
        false
    ],
    'a suffix match' => [server('1', 'FOGLAB.TEST'), 'EVIL.FOGLAB.TEST', false],
    'kerberos off' => [server('0', 'FOGLAB.TEST'), 'FOGLAB.TEST', false],
    'kerberos unset' => [server('', 'FOGLAB.TEST'), 'FOGLAB.TEST', false],
    'empty list' => [server('1', ''), 'FOGLAB.TEST', false],
    'list of blanks' => [server('1', ' , ,'), '', false],
    'empty realm' => [server('1', 'FOGLAB.TEST'), '', false],
];
foreach ($accept as $label => $case) {
    list($srv, $realm, $want) = $case;
    if ($srv->acceptsRealm($realm) !== $want) {
        fail(
            sprintf(
                'acceptsRealm(): %s gave %s, expected %s',
                $label,
                var_export(!$want, true),
                var_export($want, true)
            )
        );
    }
}

/*
 * 6. Realm normalization on the way in.
 */
$norm = [
    'foglab.test' => 'FOGLAB.TEST',
    ' a.test , B.TEST ,, a.test ' => 'A.TEST,B.TEST',
    '' => '',
    ' , ' => '',
];
foreach ($norm as $in => $want) {
    try {
        $got = LDAP::normalizeRealms($in);
    } catch (\Exception $e) {
        $got = 'threw';
    }
    if ($got !== $want) {
        fail(
            sprintf(
                'normalizeRealms(%s) gave %s, expected %s',
                var_export($in, true),
                var_export($got, true),
                var_export($want, true)
            )
        );
    }
}
foreach (['bad realm', 'A.TEST,-X', 'a/b', 'A@B', '.A', str_repeat('A', 256)]
    as $in) {
    try {
        LDAP::normalizeRealms($in);
        fail(sprintf('normalizeRealms(%s) accepted it', var_export($in, true)));
    } catch (\Exception $e) {
        // refused, as intended
    }
}

/*
 * 7. The lookup never binds as the user and never takes an ambiguous entry.
 */
$modelSrc = (string)file_get_contents($modelFile);
$lookup = methodBody($modelSrc, 'kerberosLookup');
if (null === $lookup) {
    fail('LDAP::kerberosLookup() is missing');
} else {
    if (false === strpos($lookup, '$this->bind($bindDN,$bindPass)')) {
        fail('kerberosLookup() no longer binds with the bind account');
    }
    if (1 !== substr_count($lookup, '->bind(')) {
        fail('kerberosLookup() binds more than once; only the bind account');
    }
    if (false === strpos($lookup, '$entries=$this->_findUser(')
        || false === strpos((string)methodBody($modelSrc, '_findUser'), "1!==(int)(\$entries['count']??0)")
    ) {
        fail('kerberosLookup() no longer refuses 0 or 2+ matching entries');
    }
    if (false === strpos($lookup, 'User::PATTERN')) {
        fail('kerberosLookup() no longer checks the name against User::PATTERN');
    }
}

if (count($fails) > 0) {
    fwrite(STDERR, 'FAIL: ' . count($fails) . " problem(s):\n");
    foreach ($fails as $f) {
        fwrite(STDERR, "  - $f\n");
    }
    exit(1);
}

echo "ok: Kerberos sign-in keeps its trust gate\n";
exit(0);
