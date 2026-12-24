<?php
/**
 * The LDAP server form: the initial templates and the Kerberos rule.
 *
 *   - one table of templates, on the select of every form that shows it, and
 *     every template fills all three attributes;
 *   - one script reads it, loaded for the create, edit and list pages;
 *   - LDAP::save() refuses a server that this save leaves with Kerberos
 *     sign-in on and no realm or no bind account, for every writer;
 *   - a server that is stored like that can still be saved.
 *
 * Usage: php tests/ldap-form-templates.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Base {
    /** Stand-in for core's page: the select, with the table's labels. */
    class FOGPage
    {
        public static function selectForm($name, $items = [], $selected = '', $useidsel = false)
        {
            $html = '<select id="' . $name . '">';
            foreach ($items as $id => $item) {
                $html .= '<option value="' . $id . '"' . ($id == $selected ? ' selected' : '') . '>' . $item . '</option>';
            }
            return $html . '</select>';
        }
    }
}

namespace FOG\Items {
    class Plugin
    {
        public static function bundledWebRoot()
        {
            return '../lib/plugins/';
        }
    }
}

namespace FOG\Auth {
    class Authorization
    {
        public static function assertPermission($perm, $message = '')
        {
        }
    }
}

namespace {
    class Initiator
    {
        public static function e($value)
        {
            return htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8', false);
        }
    }

    $root = dirname(__DIR__);
    require $root . '/tests/stubs/fog-stubs.php';
    require $root . '/ldap/src/Items/LDAP.php';
    require $root . '/ldap/src/Pages/LDAPManagement.php';
    require $root . '/ldap/src/Hooks/AddLDAPJS.php';

    $fails = 0;
    $n = 0;
    $check = static function ($label, $ok) use (&$fails, &$n) {
        $n++;
        if (!$ok) {
            $fails++;
            echo "FAIL: $label\n";
        }
    };

    // The templates, as the browser gets them.
    $page = 'FOG\Plugins\LDAP\Pages\LDAPManagement';
    $got = [];
    if (method_exists($page, '_templateSelect')) {
        $render = new ReflectionMethod($page, '_templateSelect');
        $render->setAccessible(true);
        $html = $render->invoke(null, null);
        if (preg_match('/data-ldap-templates="([^"]*)"/', $html, $m)) {
            $got = (array)json_decode(html_entity_decode($m[1], ENT_QUOTES), true);
        }
        $check('no template is selected on a page load', false === strpos($html, ' selected'));
        $check('a posted template stays selected', false !== strpos($render->invoke(null, '0'), 'value="0" selected'));
    }
    $want = [
        ['Microsoft AD', 'samAccountName', 'name', 'member'],
        ['OpenLDAP', 'cn', 'cn', 'member'],
        ['Generic LDAP', 'uid', 'cn', 'uniqueMember'],
        ['FreeIPA', 'uid', 'cn', 'member'],
    ];
    foreach ($want as $id => list($label, $user, $group, $member)) {
        $check(
            "$label: " . json_encode($got[$id] ?? null),
            ['label' => $label, 'userNameAttr' => $user, 'groupNameAttr' => $group, 'grpMemberAttr' => $member] === ($got[$id] ?? null)
        );
    }
    $source = file_get_contents($root . '/ldap/src/Pages/LDAPManagement.php');
    $check('both forms use the one select', 2 === substr_count($source, '= self::_templateSelect($template);'));
    foreach (glob($root . '/ldap/js/*.js') as $file) {
        $check(basename($file) . ' holds no template of its own', false === stripos(file_get_contents($file), 'samAccountName'));
    }

    // The script, on each page that can show the form.
    $check('the template script exists', is_file($root . '/ldap/js/fog.ldap.template.js'));
    $hook = (new ReflectionClass('FOG\Plugins\LDAP\Hooks\AddLDAPJS'))->newInstanceWithoutConstructor();
    foreach (['ldap' => 1, 'host' => 0] as $node => $count) {
        // Core passes the list by reference.
        $files = [];
        $hook->injectJSFiles(['files' => &$files]);
        $check("the template script on the $node pages", $count === count(array_keys($files, '../lib/plugins/ldap/js/fog.ldap.template.js', true)));
    }

    // The Kerberos rule. '' is a save that went through.
    $save = static function (array $stored, array $set) {
        $ldap = 'FOG\Plugins\LDAP\Items\LDAP';
        \FOG\Base\FOGController::$stored[$ldap] = $stored ? [1 => ['id' => 1, 'name' => 'a', 'address' => 'dc1'] + $stored] : [];
        \FOG\Base\FOGController::$saved = [];
        $server = new $ldap($stored ? 1 : 0);
        foreach ($set + ['address' => 'dc1'] as $key => $value) {
            $server->set($key, $value);
        }
        try {
            $server->save();
        } catch (\Exception $e) {
            return $e->getMessage();
        }
        return count(\FOG\Base\FOGController::$saved) ? '' : 'nothing was saved';
    };
    $realm = 'Kerberos sign-in needs at least one realm';
    $bind = 'Kerberos sign-in needs a bind account';
    $on = ['kerberos' => '1', 'kerberosRealms' => 'A.EXAMPLE', 'bindDN' => 'cn=svc'];
    foreach ([
        ['a new server with both', [], $on, ''],
        ['a new server with Kerberos off', [], ['kerberos' => '0'], ''],
        ['a new server with no realm', [], ['kerberosRealms' => ''] + $on, $realm],
        ['a new server with an empty list of realms', [], ['kerberosRealms' => ' , '] + $on, $realm],
        ['a new server with no bind account', [], ['bindDN' => ' '] + $on, $bind],
        ['the API sends true', [], ['kerberos' => true, 'bindDN' => ''] + $on, $bind],
        ['turned on with no realm', ['kerberos' => '0', 'bindDN' => 'cn=svc'], ['kerberos' => 1], $realm],
        ['turned on with no bind account', ['kerberos' => '0'], ['kerberos' => 1, 'kerberosRealms' => 'A.EXAMPLE'], $bind],
        ['the realms are removed', $on, ['kerberosRealms' => ''], $realm],
        ['the bind account is removed', $on, ['bindDN' => ''], $bind],
        ['stored with no realm: another field', ['kerberosRealms' => ''] + $on, ['address' => 'dc2'], ''],
        ['stored with no bind account: another field', ['bindDN' => ''] + $on, ['address' => 'dc2'], ''],
        ['stored with neither: turned off', ['kerberos' => '1'], ['kerberos' => 0], ''],
        ['stored with neither: one is filled in', ['kerberos' => '1'], ['kerberosRealms' => 'A.EXAMPLE'], ''],
        ['stored with no realm: the bind account is removed too', ['kerberosRealms' => ''] + $on, ['bindDN' => ''], $bind],
    ] as list($label, $stored, $set, $expect)) {
        $answer = $save($stored, $set);
        $check("$label: '$answer'", $expect === $answer);
    }
    $check('the page leaves the rule to save()', false === strpos($source, 'Kerberos sign-in needs'));

    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
