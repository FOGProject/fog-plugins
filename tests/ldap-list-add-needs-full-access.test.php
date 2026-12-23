<?php
/**
 * The LDAP server list shows Add only to a user who can add a server.
 *
 * Core draws Add for ldap.create. LDAP::save() also needs full access, so the
 * plugin takes the button off the list's buttons for anybody else.
 *
 * Usage: php tests/ldap-list-add-needs-full-access.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace {
    require __DIR__ . '/stubs/fog-stubs.php';

    /** Stand-in for core: the caller holds everything, or ldap.create only. */
    class ListAuthorization
    {
        public static $full = false;
        public static function can($perm)
        {
            return self::$full || 'ldap.create' === $perm;
        }
    }
    class_alias('ListAuthorization', 'FOG\Auth\Authorization');
    require dirname(__DIR__) . '/ldap/src/Hooks/AddLDAPMenuItem.php';

    $fails = 0;
    $n = 0;
    $check = static function ($label, $ok) use (&$fails, &$n) {
        $n++;
        if (!$ok) {
            $fails++;
            echo "FAIL: $label\n";
        }
    };

    $class = 'FOG\Plugins\LDAP\Hooks\AddLDAPMenuItem';
    $hook = (new \ReflectionClass($class))->newInstanceWithoutConstructor();
    // As FOGPage::makeButton() writes them.
    $delete = '<button id="deleteSelected" class="btn btn-danger float-start">Delete selected</button>';
    $add = '<button id="createnew" class="btn btn-primary float-end">Add</button>';
    $run = static function ($page, $full) use ($hook, $delete, $add) {
        ListAuthorization::$full = $full;
        $GLOBALS['node'] = $page;
        $actionbox = $delete . '<div class="btn-group float-end">' . $add . '</div>';
        if (method_exists($hook, 'hideAdd')) {
            // Core passes the buttons by reference.
            $hook->hideAdd(['actionbox' => &$actionbox]);
        }
        return $actionbox;
    };
    $without = $delete . '<div class="btn-group float-end"></div>';
    $with = $delete . '<div class="btn-group float-end">' . $add . '</div>';

    $check('ldap.create without full access gets no Add', $without === $run('ldap', false));
    $check('full access keeps Add', $with === $run('ldap', true));
    $check('another list keeps its Add', $with === $run('ldapgroup', false));
    $check(
        'the hook listens for the list buttons',
        false !== strpos(file_get_contents(dirname(__DIR__) . '/ldap/src/Hooks/AddLDAPMenuItem.php'), "['ACTIONBOX', 'hideAdd']")
    );

    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
