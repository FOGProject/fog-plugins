<?php
/**
 * The domain that the LDAP server form suggests from the search base.
 *
 * It runs ldap/js/fog.ldap.domain.js in node, on a small form. tests/stubs/
 * run-domain-suggest.js is that form.
 *
 * Usage: php tests/ldap-domain-suggest.test.php
 * Exit status 0 = pass, 1 = fail.
 */
$root = dirname(__DIR__);
$fails = 0;
$n = 0;
$check = static function ($label, $ok) use (&$fails, &$n) {
    $n++;
    if (!$ok) {
        $fails++;
        echo "FAIL: $label\n";
    }
};
$source = file_get_contents("$root/ldap/js/fog.ldap.domain.js");
$page = file_get_contents("$root/ldap/src/Pages/LDAPManagement.php");
$check('the page has the button', false !== strpos($page, 'ldap-domain-suggest" data-text="'));
$check('the button does not submit the form', false !== strpos($page, '<button type="button" class="btn btn-link btn-sm p-0 d-none ldap-domain-suggest"'));
$check('only a user who may set a domain gets it', 1 === preg_match("/\\\$suggest = [^;]*Authorization::can\('\*'\)\s*\?/", $page));
$check('the script is loaded', false !== strpos(file_get_contents("$root/ldap/src/Hooks/AddLDAPJS.php"), "['template', 'domain']"));
$found = preg_match('/^    function suggested\(base\) \{.*?^    \}$/ms', $source, $function);
$check('the function is there', 1 === $found);

$cases = [
    'ou=people,dc=example1,dc=com' => 'example1.com',
    'DC=ldapserver,DC=local' => 'ldapserver.local',
    'OU=Staff, DC=AD , DC=Example, DC=com' => 'ad.example.com',
    'ou=abcdc=x,dc=example' => 'example',
    'o=company' => '',
    '' => '',
    'dc=<b>x,dc=com' => '',
    'dc=,dc=com' => '',
    // LDAP::DOMAIN_LENGTH is 29: this one has 29, the next one 30.
    'dc=abcdefghijklmnopqrstuvwxy,dc=com' => 'abcdefghijklmnopqrstuvwxy.com',
    'dc=abcdefghijklmnopqrstuvwxyz,dc=com' => ''
];
$item = file_get_contents("$root/ldap/src/Items/LDAP.php");
$check('the length is the one of the model', false !== strpos($item, 'const DOMAIN_LENGTH = 29;') && false !== strpos($source, 'domain.length <= 29'));
if ('' === trim((string)shell_exec('command -v node'))) {
    echo "skip: node is not present, so the function does not run\n";
} elseif ($found) {
    $js = $function[0] . ';console.log(JSON.stringify(' . json_encode(array_map('strval', array_keys($cases))) . '.map(suggested)))';
    $got = json_decode((string)shell_exec('node -e ' . escapeshellarg($js) . ' 2>&1'), true);
    foreach (array_values($cases) as $i => $want) {
        $check('from ' . json_encode(array_keys($cases)[$i]) . ' got ' . json_encode($got[$i] ?? null), $want === ($got[$i] ?? null));
    }
}
if ('' !== trim((string)shell_exec('command -v node'))) {
    $steps = json_decode((string)shell_exec('node ' . escapeshellarg("$root/tests/stubs/run-domain-suggest.js") . ' ' . escapeshellarg("$root/ldap/js/fog.ldap.domain.js") . ' 2>&1'), true);
    $offer = 'Use example1.com, from the search base';
    $want = [
        'load' => [$offer, ''],
        'click' => ['', 'example1.com'],
        'typed domain, new base' => ['', 'mine.org'],
        'domain cleared' => ['Use other.org, from the search base', ''],
        'form reset' => ['', '']
    ];
    foreach ($want as $step => $state) {
        $check("$step: the button and the domain, got " . json_encode($steps[$step] ?? null), $state === ($steps[$step] ?? null));
    }
}
echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
exit($fails ? 1 : 0);
