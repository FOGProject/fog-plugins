<?php
/**
 * The domains that the sign-in form gets from the LDAP plugin.
 *
 *   - two or more servers with a domain give a list, fewer give none;
 *   - the setting must be there and on;
 *   - a database that does not answer gives no list and one log line, and the
 *     form does not fail;
 *   - the list names domains only, and no server.
 *
 * tests/ldap-domains.test.php has the sign-in with a chosen domain, and
 * tests/ldap-domain-page.test.php has the step that adds the setting.
 *
 * Usage: php tests/ldap-login-list.test.php
 * Exit status 0 = pass, 1 = fail.
 */
require __DIR__ . '/stubs/ldap-sign-in.php';
require dirname(__DIR__) . '/ldap/src/Util/LDAPKerberos.php';
require dirname(__DIR__) . '/ldap/src/Hooks/AddLDAPLoginList.php';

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
$check('the plugin listens to two events', ['LOGIN_PAGE_DOMAINS', 'NEEDSTOBECHECKBOX'] === array_keys($listeners));
$boxes = ['FOG_API_ENABLED' => true];
$listeners['NEEDSTOBECHECKBOX'][0](['needstobecheckbox' => &$boxes]);
$check('FOG Settings shows the on/off settings as a switch', [
    'FOG_API_ENABLED' => true,
    'FOG_PLUGIN_LDAP_LOGIN_LIST' => true,
    'FOG_PLUGIN_LDAP_KERBEROS_REDIRECT' => true
] === $boxes);
$check('with one listener', 1 === count($listeners['LOGIN_PAGE_DOMAINS']));

// What the form gets, as core asks for it.
$list = static function (array $dcs, $setting = '1', array $before = []) {
    $GLOBALS['servers'] = $dcs;
    $GLOBALS['settings'] = null === $setting ? [] : ['FOG_PLUGIN_LDAP_LOGIN_LIST' => $setting];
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
$check('what another plugin gave stays', ['other', 'example1', 'example2'] === $list($two, '1', ['other']));
$check('no server', [] === $list([]));
$check('no domain', [] === $list([1 => $dc(1, null, []), 2 => $dc(2, null, [])]));
$check('one domain', [] === $list([1 => $two[1], 2 => $dc(2, null, [])]));
$check('nothing in the log', [] === $errorLog);

$check('the setting is off', [] === $list($two, '0'));
$check('the setting is blank', [] === $list($two, ''));
$check('the setting is not there before the update', [] === $list($two, null));

$noDomains = true;
$check('before the step that adds the column', [] === $list($two) && [] === $errorLog);
$noDomains = false;

$domainsFail = true;
$check('the database does not answer: no list', [] === $list($two));
$check('and one log line', 1 === count($errorLog) && false !== strpos($errorLog[0], 'no list of domains'));
$domainsFail = false;

echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
exit($fails ? 1 : 0);
