<?php
/**
 * The domains that the sign-in form gets from the LDAP plugin.
 *
 *   - the only server with its domain gives a list already, and so do two
 *     domains. One domain beside a server without one gives none;
 *   - no setting hides the list;
 *   - a database that does not answer gives no list and one log line, and the
 *     form does not fail;
 *   - the list names domains only, and no server.
 *
 * tests/ldap-domains.test.php has the sign-in with a chosen domain.
 *
 * Usage: php tests/ldap-login-list.test.php
 * Exit status 0 = pass, 1 = fail.
 */
require __DIR__ . '/stubs/ldap-sign-in.php';
require dirname(__DIR__) . '/ldap/src/Util/LDAPKerberos.php';
require dirname(__DIR__) . '/ldap/src/Hooks/AddLDAPLoginList.php';
require dirname(__DIR__) . '/ldap/src/Hooks/AddLDAPKerberos.php';

use FOG\Plugins\LDAP\Hooks\AddLDAPKerberos;
use FOG\Plugins\LDAP\Hooks\AddLDAPLoginList;

$fails = 0;
$n = 0;
$check = static function ($label, $ok) use (&$fails, &$n) {
    $n++;
    if (!$ok) {
        $fails++;
        echo "FAIL: $label\n";
    }
};
new AddLDAPLoginList();
$check('the hook listens to one event', ['LOGIN_PAGE_DOMAINS'] === array_keys($listeners));
new AddLDAPKerberos();
$boxes = ['FOG_API_ENABLED' => true];
$listeners['NEEDSTOBECHECKBOX'][0](['needstobecheckbox' => &$boxes]);
$check('FOG Settings shows the on/off setting as a switch', [
    'FOG_API_ENABLED' => true,
    'FOG_PLUGIN_LDAP_KERBEROS_REDIRECT' => true
] === $boxes);
$check('with one listener', 1 === count($listeners['LOGIN_PAGE_DOMAINS']));

// What the form gets, as core asks for it.
$list = static function (array $dcs, array $before = [], array $settings = []) {
    $GLOBALS['servers'] = $dcs;
    $GLOBALS['settings'] = $settings;
    $GLOBALS['errorLog'] = [];
    newRequest();
    $domains = $before;
    foreach ($GLOBALS['listeners']['LOGIN_PAGE_DOMAINS'] as $listener) {
        $listener(['event' => 'LOGIN_PAGE_DOMAINS', 'domains' => &$domains]);
    }
    return $domains;
};
$two = [1 => $dc(1, 'example1', []), 2 => $dc(2, 'example2', [])];
$both = ['example1', 'example2'];

$check('two domains', $both === $list($two));
$check('a server without a domain is not in the list', $both === $list($two + [3 => $dc(3, null, [])]));
$check('what another plugin gave stays', ['other', 'example1', 'example2'] === $list($two, ['other']));
$check('no server', [] === $list([]));
$check('no domain', [] === $list([1 => $dc(1, null, []), 2 => $dc(2, null, [])]));
$check('one domain and two servers: the others could not sign in', [] === $list([1 => $two[1], 2 => $dc(2, null, [])]) && [] === $list([1 => $two[1], 2 => $dc(2, null, []), 3 => $dc(3, '', [])]));
$check('one server', ['example1'] === $list([1 => $two[1]]));
$check('the stored domain, and not the one of the search base', ['example1'] === $list([1 => $dc(1, 'example1', [], ['searchDN' => 'dc=other,dc=com'])]));
$check('nothing in the log', [] === $errorLog);

$check('the setting of an unreleased version hides nothing', $both === $list($two, [], ['FOG_PLUGIN_LDAP_LOGIN_LIST' => '0']));

$noDomains = true;
$check('before the step that adds the column', [] === $list($two) && [] === $errorLog);
$noDomains = false;

$domainsFail = true;
$check('the database does not answer: no list', [] === $list($two));
$check('and one log line', 1 === count($errorLog) && false !== strpos($errorLog[0], 'no list of domains'));
$domainsFail = false;

echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
exit($fails ? 1 : 0);
