<?php
/**
 * The OpenID Connect provider list and menu offer a new provider only to a
 * user who can add one.
 *
 * Core offers both for oidc.create. OIDC::save() also needs full access, so
 * the plugin takes them away for anybody else.
 *
 * Usage: php tests/oidc-list-add-needs-full-access.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace {
    require __DIR__ . '/stubs/fog-stubs.php';

    /** Stand-in for core: the caller holds everything, or oidc.create only. */
    class ListAuthorization
    {
        public static $full = false;
        public static function can($perm)
        {
            return self::$full || 'oidc.create' === $perm;
        }
    }
    class_alias('ListAuthorization', 'FOG\Auth\Authorization');
    $file = dirname(__DIR__) . '/oidc/src/Hooks/AddOIDCMenuItem.php';
    require $file;

    $fails = 0;
    $n = 0;
    $check = static function ($label, $ok) use (&$fails, &$n) {
        $n++;
        if (!$ok) {
            $fails++;
            echo "FAIL: $label\n";
        }
    };

    $hook = (new \ReflectionClass('FOG\Plugins\OIDC\Hooks\AddOIDCMenuItem'))
        ->newInstanceWithoutConstructor();

    // The list's buttons, as FOGPage::makeButton() writes them.
    $delete = '<button id="deleteSelected" class="btn btn-danger float-start">Delete selected</button>';
    $add = '<button id="createnew" class="btn btn-primary float-end">Add</button>';
    $list = static function ($page, $full) use ($hook, $delete, $add) {
        ListAuthorization::$full = $full;
        $GLOBALS['node'] = $page;
        $actionbox = $delete . $add;
        if (method_exists($hook, 'hideAdd')) {
            // Core passes the buttons by reference.
            $hook->hideAdd(['actionbox' => &$actionbox]);
        }
        return $actionbox;
    };
    $check('oidc.create without full access gets no Add', $delete === $list('oidc', false));
    $check('full access keeps Add', $delete . $add === $list('oidc', true));
    $check('the group list keeps its Add', $delete . $add === $list('oidcgroup', false));
    $check(
        'the hook listens for the list buttons',
        false !== strpos(file_get_contents($file), "['ACTIONBOX', 'hideAdd']")
    );

    $menu = static function ($node, $full) use ($hook) {
        ListAuthorization::$full = $full;
        $menu = ['list' => '', 'add' => ''];
        $hook->menuUpdate(['node' => $node, 'menu' => &$menu]);
        return $menu;
    };
    $without = $menu('oidc', false);
    $check(
        'oidc.create without full access gets no Create New',
        !isset($without['add']) && isset($without['list'], $without['export'])
    );
    $check('full access keeps Create New', isset($menu('oidc', true)['add']));
    $check('the group menu keeps its Create New', isset($menu('oidcgroup', false)['add']));

    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
