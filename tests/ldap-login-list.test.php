<?php
/**
 * The domains that the Directory sign-in page gets from the LDAP plugin.
 *
 *   - one server gives a list already;
 *   - the page sets each missing domain. While one cannot be set there is no
 *     list, so nobody has to choose from a list that lacks their server;
 *   - an error gives no list and one log line, and the page does not fail;
 *   - the list names domains only, and no server.
 *
 * tests/ldap-domains.test.php has the sign-in with a chosen domain.
 *
 * Usage: php tests/ldap-login-list.test.php
 * Exit status 0 = pass, 1 = fail.
 */
define('FOG_STUB_LIST', true);
require __DIR__ . '/stubs/ldap-sign-in.php';
require dirname(__DIR__) . '/ldap/src/Util/LDAPKerberos.php';
require dirname(__DIR__) . '/ldap/src/Hooks/AddLDAPLoginList.php';
require dirname(__DIR__) . '/ldap/src/Hooks/AddLDAPKerberos.php';

use FOG\Audit\Audit;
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

// What the form gets, as core asks for it.
$list = static function (array $dcs, array $before = []) {
    $GLOBALS['servers'] = $dcs;
    $GLOBALS['errorLog'] = $GLOBALS['serverLog'] = $GLOBALS['locks'] = Audit::$rows = [];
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
$stored = static function () {
    return array_map(static function ($one) {
        return $one['row']['domain'];
    }, $GLOBALS['servers']);
};
$blank = $dc(3, null, [], ['searchDN' => 'dc=example3']);
$check('a missing domain is set', array_merge($both, ['example3']) === $list($two + [3 => $blank]) && [1 => 'example1', 2 => 'example2', 3 => 'example3'] === $stored());
$check('the lock: it does not wait, and gives it back', ['GET, 0', 'RELEASE'] === $locks);
$check('one log line, and no audit row', ['FOG LDAP: the sign-in page set the domains example3'] === $serverLog && [] === $errorLog && [] === Audit::$rows);
$check('nothing is missing: no lock', $both === $list($two) && [] === $locks);
// FOG finds no domain for server 3: server 1 has the only one that is left.
$never = [1 => $dc(1, '3', []), 3 => $dc(3, null, [], ['name' => '...', 'searchDN' => ''])];
$check('the domain of one server stays missing: no list', ['other'] === $list($never, ['other']) && [1 => '3', 3 => null] === $stored());
$check('what another plugin gave stays', ['other', 'example1', 'example2'] === $list($two, ['other']));
$check('no server', [] === $list([]));
$check('no domain yet: both are set', ['example3', 'x.example3'] === $list([1 => $blank, 2 => $dc(2, null, [], ['searchDN' => 'ou=x,dc=example3'])]));
$check('one server without a domain', ['example3'] === $list([1 => $blank]));
$check('one server', ['example1'] === $list([1 => $two[1]]));
$check('the stored domain, and not the one of the search base', ['example1'] === $list([1 => $dc(1, 'example1', [], ['searchDN' => 'dc=other,dc=com'])]));
$check('nothing in the log', [] === $errorLog);

// Another request has the lock, or the database refuses the domains.
foreach (['lockBusy', 'updateFails'] as $cause) {
    $GLOBALS[$cause] = true;
    $check("$cause: no list, and nothing is set", ['other'] === $list([1 => $two[1], 3 => $blank], ['other']) && [1 => 'example1', 3 => null] === $stored());
    $check("$cause: one log line", 1 === count($errorLog) && false !== strpos($errorLog[0], 'no list of domains') && [] === Audit::$rows);
    $check("$cause: the lock: " . implode(' ', $locks), ('lockBusy' === $cause ? ['GET, 0'] : ['GET, 0', 'RELEASE']) === $locks);
    $GLOBALS[$cause] = false;
    $check("$cause: the next page has the list", ['example1', 'example3'] === $list([1 => $two[1], 3 => $blank]));
}

$noDomains = true;
$check('before the step that adds the column', [] === $list($two) && [] === $errorLog);
$noDomains = false;

$domainsFail = true;
$check('the database does not answer: no list', [] === $list($two));
$check('and one log line', 1 === count($errorLog) && false !== strpos($errorLog[0], 'no list of domains'));
$domainsFail = false;

echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
exit($fails ? 1 : 0);
