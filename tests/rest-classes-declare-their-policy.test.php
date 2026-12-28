<?php
/**
 * The LDAP and OIDC plugins declare the policy of the REST classes that match
 * no permission node (#56).
 *
 * `ldapusergrant`, `ldapidentity`, `ldappastlink`, `oidcidentity` and
 * `oidcusergrant` are REST classes so DELETEMASS_API can name them as removeItems targets. None of them matches a
 * permission node, so core fell back to "administrators only" and logged
 * "API class is not mapped to a permission node" on every request. The
 * plugins now say what they mean through API_CLASS_POLICY:
 *
 *   - oidcidentity: admin-only, full create, update and delete. Linking an
 *     account is an administrator's action. Whoever holds a link signs in as
 *     that account, so write access to it is an escalation path.
 *   - oidcusergrant, ldapusergrant: admin-only AND read-and-delete-only. The
 *     ledger of what a plugin granted is written only by the plugin, at sign
 *     in, so no create or update route has a legitimate caller.
 *   - ldapidentity: the same, because only a sign-in writes a link.
 *   - ldappastlink: the same, because only the end of a link writes it.
 *
 * Driven against the real hook classes, with core's Hook stubbed. The hook
 * is called the way core calls it: the policy array arrives by reference.
 *
 * Usage: php tests/rest-classes-declare-their-policy.test.php
 * Exit status 0 = pass, 1 = fail.
 *
 * PHP version 7.4+
 *
 * @category Tests
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

$root = dirname(__DIR__);
require $root . '/tests/stubs/fog-stubs.php';
require $root . '/ldap/src/Hooks/AddLDAPAPI.php';
require $root . '/oidc/src/Hooks/AddOIDCAPI.php';

$fails = [];

/**
 * What a plugin hook declares, and the classes it adds to validClasses.
 *
 * @param object $hook the hook
 *
 * @return array [policies, validClasses, registeredEvents]
 */
$declared = function ($hook) {
    $policies = [];
    $hook->declareClassPolicy(['policies' => &$policies]);
    $valid = [];
    $hook->injectAPIElements(['validClasses' => &$valid]);
    // The [event, method] pairs, so the method name is checked and not only
    // the event: core calls the method it was registered with.
    $events = $hook->registered;
    return [$policies, $valid, $events, $hook];
};

$ldap = $declared(new \FOG\Plugins\LDAP\Hooks\AddLDAPAPI());
$oidc = $declared(new \FOG\Plugins\OIDC\Hooks\AddOIDCAPI());

$expect = [
    'ldap' => [
        $ldap,
        [
            'ldapusergrant' => ['adminOnly' => true, 'readDeleteOnly' => true],
            'ldapidentity' => ['adminOnly' => true, 'readDeleteOnly' => true],
            'ldappastlink' => ['adminOnly' => true, 'readDeleteOnly' => true],
            'ldap' => [
                'v2Path' => 'ldap-servers',
                'v2Fields' => [
                    'allowapi' => 'allowApi',
                    'userNamAttr' => 'userNameAttr',
                    'grpNamAttr' => 'groupNameAttr',
                    'grpMemberAttr' => 'groupMemberAttr',
                    'grpSearchDN' => 'groupSearchDn'
                ],
                'v2Added' => ['otherHosts'],
                'v2Values' => ['searchScope' => ['base' => ['0', ''], 'one-level' => ['1'], 'subtree' => ['2']]]
            ],
            'ldapgrouproleassociation' => ['v2Fields' => ['ldapgroupID' => 'ldapGroupId']],
            'ldapgroupusergroupassociation' => ['v2Fields' => ['ldapgroupID' => 'ldapGroupId']]
        ]
    ],
    'oidc' => [
        $oidc,
        [
            'oidcidentity' => ['adminOnly' => true],
            'oidcusergrant' => ['adminOnly' => true, 'readDeleteOnly' => true],
            'oidc' => ['v2Path' => 'oidc-providers', 'v2Fields' => ['allowapi' => 'allowApi']],
            'oidcgrouproleassociation' => ['v2Fields' => ['oidcgroupID' => 'oidcGroupId']],
            'oidcgroupusergroupassociation' => ['v2Fields' => ['oidcgroupID' => 'oidcGroupId']]
        ]
    ]
];
foreach ($expect as $plugin => $row) {
    list($got, $want) = $row;
    if ($got[0] !== $want) {
        $fails[] = "$plugin declares " . json_encode($got[0])
            . ', expected ' . json_encode($want);
    }
    $pairs = array_values(
        array_filter(
            $got[2],
            function ($pair) {
                return 'API_CLASS_POLICY' === $pair[0];
            }
        )
    );
    if ($pairs !== [['API_CLASS_POLICY', 'declareClassPolicy']]) {
        $fails[] = "$plugin registers " . json_encode($pairs) . ', expected '
            . '[["API_CLASS_POLICY","declareClassPolicy"]], so core never '
            . 'asks it or calls a method that does not exist';
    }
    foreach ($pairs as $pair) {
        if (!method_exists($got[3], $pair[1])) {
            $fails[] = "$plugin registers API_CLASS_POLICY for {$pair[1]}, "
                . 'which is not a method of its hook';
        }
    }
    // A declaration for a class the plugin does not add is a typo that the
    // core silently accepts.
    foreach (array_keys($want) as $class) {
        if (!in_array($class, $got[1], true)) {
            $fails[] = "$plugin declares a policy for '$class', which it does "
                . 'not add to validClasses';
        }
    }
}

// These are the whole set the plugins add that match no permission node. 'ldapgroup' and 'oidcgroup' match their own node, and
// the *association classes match by their suffix, so they declare no access
// rule. A declaration of what /api/v2 calls things is no access rule.
$mustDeclare = ['ldapidentity', 'ldappastlink', 'ldapusergrant', 'oidcidentity', 'oidcusergrant'];
$access = static function (array $policy) {
    return array_diff_key($policy, ['v2Path' => 1, 'v2Fields' => 1, 'v2Added' => 1, 'v2Values' => 1]) !== [];
};
$all = array_keys(array_filter(array_merge($ldap[0], $oidc[0]), $access));
sort($all);
if ($all !== $mustDeclare) {
    $fails[] = 'the plugins declare ' . json_encode($all) . ', expected '
        . json_encode($mustDeclare);
}

// The grant ledgers and the directory links are never writable over REST.
// oidcidentity is the only one an administrator may write.
foreach (['ldapusergrant' => $ldap, 'ldapidentity' => $ldap, 'ldappastlink' => $ldap, 'oidcusergrant' => $oidc] as $class => $d) {
    if (true !== ($d[0][$class]['readDeleteOnly'] ?? false)) {
        $fails[] = "$class must be read-and-delete-only: only the plugin "
            . 'writes it, at a sign-in';
    }
}
if (isset($oidc[0]['oidcidentity']['readDeleteOnly'])) {
    $fails[] = 'oidcidentity must keep create and update for administrators';
}

if ($fails) {
    fwrite(STDERR, "FAIL:\n  - " . implode("\n  - ", $fails) . "\n");
    exit(1);
}
echo "ok  rest classes declare their policy\n";
exit(0);
