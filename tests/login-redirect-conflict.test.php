<?php
/**
 * OIDC and LDAP Kerberos both want to redirect the sign-in page.
 *
 * Runs the real listeners of LOGIN_PAGE_REDIRECT in both orders:
 *
 *   - a core that passes 'conflict' gets true, and the first redirect stays;
 *   - an older core passes no such key, and OIDC wins in both orders;
 *   - with one of them, or none, there is no conflict.
 *
 * Usage: php tests/login-redirect-conflict.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Base {
    class Hook
    {
    }
}

namespace FOG\Plugins\OIDC\Util {
    class OIDCFlow
    {
        public static $url = '';
        public static function loginRedirectUrl()
        {
            return self::$url;
        }
    }
}

namespace FOG\Plugins\LDAP\Util {
    class LDAPKerberos
    {
        public static $wanted = false;
        public static function redirectWanted()
        {
            return self::$wanted;
        }
        public static function startUrl()
        {
            return 'https://fog/kerberos';
        }
    }
}

namespace FOG\Plugins\OIDC\Hooks {
    function error_log($line)
    {
        $GLOBALS['log'][] = $line;
    }
}

namespace FOG\Plugins\LDAP\Hooks {
    function error_log($line)
    {
        $GLOBALS['log'][] = $line;
    }
}

namespace {
    require dirname(__DIR__) . '/oidc/src/Hooks/OIDCLoginRedirect.php';
    require dirname(__DIR__) . '/ldap/src/Hooks/AddLDAPKerberos.php';

    $listeners = [];
    foreach (['oidc' => 'FOG\Plugins\OIDC\Hooks\OIDCLoginRedirect', 'ldap' => 'FOG\Plugins\LDAP\Hooks\AddLDAPKerberos'] as $name => $class) {
        $listeners[$name] = (new ReflectionClass($class))->newInstanceWithoutConstructor();
    }
    $oidc = 'https://fog/oidc';
    $kerberos = 'https://fog/kerberos';
    $fails = 0;
    $n = 0;
    // Who wants it, in the order they run => redirect and conflict on a core
    // with the key, redirect and the log lines on a core without it.
    foreach (
        [
            'oidc ldap' => [['oidc', 'ldap'], $oidc, true, $oidc, 1],
            'ldap oidc' => [['ldap', 'oidc'], $kerberos, true, $oidc, 0],
            'oidc' => [['oidc'], $oidc, false, $oidc, 0],
            'ldap' => [['ldap'], $kerberos, false, $kerberos, 0],
            'nobody' => [[], '', false, '', 0]
        ] as $label => list($want, $first, $clash, $old, $oldLines)
    ) {
        FOG\Plugins\OIDC\Util\OIDCFlow::$url = in_array('oidc', $want, true) ? $oidc : '';
        FOG\Plugins\LDAP\Util\LDAPKerberos::$wanted = in_array('ldap', $want, true);
        // One that does not want it still runs, first and last.
        $orders = 2 === count($want) ? [$want] : [['oidc', 'ldap'], ['ldap', 'oidc']];
        foreach ($orders as $order) {
            foreach ([true, false] as $key) {
                $redirect = '';
                $conflict = false;
                $log = [];
                // As core: an array that holds references.
                $arguments = ['redirect' => &$redirect];
                if ($key) {
                    $arguments['conflict'] = &$conflict;
                }
                foreach ($order as $name) {
                    $listeners[$name]->loginRedirect($arguments);
                }
                unset($arguments);
                $n++;
                $wanted = $key ? [$first, $clash, $clash ? 1 : 0] : [$old, false, $oldLines];
                // The log says what happens: only a core with the key redirects nobody.
                $says = $key ? 'FOG redirects nobody' : 'leaving the first one in place';
                if ($wanted !== [$redirect, $conflict, count($log)] || ($log && false === strpos($log[0], $says))) {
                    $fails++;
                    echo "FAIL: $label wants it, order " . implode(' ', $order) . ($key ? ', with' : ', without')
                        . ' the key: ' . json_encode([$redirect, $conflict, $log]) . "\n";
                }
            }
        }
    }

    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
