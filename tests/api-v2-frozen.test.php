<?php
/**
 * The plugin part of the /api/v2 document changes only by additions
 * (fogproject ADR 0050, "The change policy of a frozen v2").
 *
 * fogproject owns the shape of /ext/, and freezes it. This repository owns the
 * fields of its plugins, and core's saved document holds no plugin. So this
 * test makes the tables of every plugin with the plugin's own install code,
 * registers the hooks of every plugin, builds the v2 document with core, and
 * compares its plugin part with tests/fixtures/openapi-v2-ext.json. The rules
 * are core's, in tests/lib/openapi-frozen.php.
 *
 * The plugin part is the paths under /ext/, their tags, and the schemas whose
 * name starts with Ext. A schema of core stays a $ref by name: core freezes it.
 * The helloworld plugin is an example to copy, so nothing holds its fields.
 *
 * An addition is allowed, and it is frozen from the pull request that adds it:
 * this test fails until the capture holds it. A capture refuses a break, and
 * prints it. --approved captures a break that the policy allows.
 *
 * Needs FOG_CORE, a fogproject checkout, and FOG_TEST_DSN (and FOG_TEST_USER /
 * FOG_TEST_PASS), a MySQL server. Without either, the test is skipped. It
 * makes its database, named per run, and drops it.
 *
 * Usage: FOG_CORE=/path/to/fogproject FOG_TEST_DSN='mysql:host=127.0.0.1;port=3306' \
 *     php tests/api-v2-frozen.test.php [--capture [--approved]]
 * Exit status 0 = pass or skip, 1 = fail.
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
$core = (string)getenv('FOG_CORE');
if ('' === $core) {
    echo "skip: FOG_CORE is not set\n";
    exit(0);
}
if (!getenv('FOG_TEST_DSN')) {
    echo "skip: FOG_TEST_DSN is not set\n";
    exit(0);
}
$lib = $core . '/tests/lib';
if (!is_file($lib . '/openapi-frozen.php')) {
    echo "FAIL: FOG_CORE is not a fogproject checkout with a frozen v2\n";
    exit(1);
}
// Core finds the plugins of this repository here, as it finds uploaded ones.
define('FOG_PLUGIN_DIR', $root);
require_once $lib . '/fog-test-harness.php';
require_once $lib . '/directory-db-connect.php';
require_once $lib . '/openapi-frozen.php';

FogTestHarness::boot('plugins-api-v2-frozen');
if (!defined('FOG_VERSION')) {
    define('FOG_VERSION', '1.9.0-plugins-frozen-test');
}
$t = new FogChecks();

// Core's tables, in a database of this run.
$db = 'fog_plugins_v2_' . getmypid();
putenv('FOG_DIRECTORY_TEST_DB=' . $db);
$admin = new \PDO(
    rtrim((string)preg_replace('/;?dbname=[^;]*/i', '', (string)getenv('FOG_TEST_DSN')), ';'),
    false === getenv('FOG_TEST_USER') ? 'root' : getenv('FOG_TEST_USER'),
    false === getenv('FOG_TEST_PASS') ? '' : getenv('FOG_TEST_PASS'),
    [\PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION]
);
$admin->exec("CREATE DATABASE `$db`");
register_shutdown_function(static function () use ($admin, $db) {
    $admin->exec("DROP DATABASE IF EXISTS `$db`");
});
$pdo = directoryTestPdo();
$manifest = require $core . '/packages/web/commons/schema-expected.php';
foreach ($manifest['tables'] as $table) {
    $pdo->exec(portableCreate($pdo, $table['create']));
}
directoryTestBindPdodb($pdo);

// Every plugin, installed: its tables, then its hooks.
$plugins = array_map(
    static function ($config) {
        return basename(dirname($config, 2));
    },
    glob($root . '/*/config/plugin.config.php')
);
$plugins = array_values(array_diff($plugins, ['helloworld']));
\FOG\Base\FOGBase::$pluginsinstalled = $plugins;
foreach ($plugins as $name) {
    $plugin = new \FOG\Items\Plugin();
    $plugin->set('name', $name)->set('location', "$root/$name/")->set('state', 1)->set('installed', 1);
    // As on a server: the sweep of the stored secrets widens the column of an
    // installed plugin only, and the document says its length.
    $t->check("$name is on", $plugin->save());
    $t->check("$name installs its tables", $plugin->installdb());
}
$hooks = FogTestHarness::getStatic('FOGBase', 'HookManager');
$hooks->load();
$hooks->processEvent('API_VALID_CLASSES', ['validClasses' => &\FOG\Router\Route::$validClasses]);

// The plugin part of the document.
$full = json_decode((string)json_encode(\FOG\Router\V2OpenAPI::document()));
$paths = $schemas = $used = [];
foreach ($full->paths as $path => $item) {
    if (0 !== strpos($path, '/ext/')) {
        continue;
    }
    $paths[$path] = $item;
    foreach ($item as $operation) {
        if (!is_object($operation)) {
            continue;
        }
        $used += array_flip((array)($operation->tags ?? []));
        // The headers and the errors of an answer are core's, for every route.
        // Held here, an addition to them in core would fail each pull request.
        foreach ($operation->responses as $status => $answer) {
            unset($answer->headers);
            if ('2' !== substr((string)$status, 0, 1)) {
                unset($operation->responses->{$status});
            }
        }
    }
}
foreach ($full->components->schemas as $name => $schema) {
    if (0 === strpos($name, 'Ext')) {
        $schemas[$name] = $schema;
    }
}
$part = (object)[
    'openapi' => $full->openapi,
    'info' => (object)[
        'x-fog-stability' => $full->info->{'x-fog-stability'},
    ],
    'tags' => array_values(array_filter($full->tags, static function ($tag) use ($used) {
        return 0 === strpos($tag->name, 'Ext') || isset($used[$tag->name]);
    })),
    'paths' => (object)$paths,
    'components' => (object)['schemas' => (object)$schemas],
];

// A plugin that did not load has no path, and the compare would not see it.
$shown = [];
foreach (\FOG\Router\V2Routes::all() as $route) {
    if (isset($paths[$route['path']])) {
        $shown[strtolower(explode('\\', \FOG\Base\FOGBase::qualify($route['class']))[2])] = true;
    }
}
foreach ($plugins as $name) {
    $source = implode('', array_map('file_get_contents', glob("$root/$name/src/Hooks/*.php")));
    if (false !== strpos($source, "'API_VALID_CLASSES'")) {
        $t->check("$name adds classes, so it has a path under /ext/", isset($shown[$name]));
    }
}

// The v2Fields names (#102). DirectoryGroupsAssociation is not in the API.
$named = [
    'ldap' => 'allowApi',
    'oidc' => 'allowApi',
    'ldapgrouproleassociation' => 'ldapGroupId',
    'ldapgroupusergroupassociation' => 'ldapGroupId',
    'oidcgrouproleassociation' => 'oidcGroupId',
    'oidcgroupusergroupassociation' => 'oidcGroupId',
    'windowskeyassociation' => 'windowsKeyId',
];
foreach ($named as $class => $field) {
    $noun = \FOG\Router\V2Routes::noun($class);
    $t->check("$noun has $field", isset($schemas[$noun]->properties->{$field}));
}

$fixture = __DIR__ . '/fixtures/openapi-v2-ext.json';
$captured = is_readable($fixture) ? (string)file_get_contents($fixture) : '';
$was = json_decode($captured);
$now = OpenApiFrozen::text($part);
/**
 * The walker resolves each parameter of an operation, and these are core's. So
 * both sides get the current ones.
 */
$resolved = static function (\stdClass $document) use ($full) {
    $document->components->parameters = $full->components->parameters;

    return $document;
};
$misses = $was instanceof \stdClass
    ? OpenApiFrozen::misses($resolved($was), $resolved(json_decode($now)), true)
    : ['there is no captured document'];
if (in_array('--capture', $argv, true) && [] !== $t->failures) {
    echo "not captured: a check failed, so the document can lack a plugin\n";
    $t->finish();
}
if (in_array('--capture', $argv, true) && ([] === $misses || in_array('--approved', $argv, true))) {
    foreach ($misses as $miss) {
        echo "approved: $miss\n";
    }
    file_put_contents($fixture, $now);
    echo 'captured: ' . strlen($now) . " bytes\n";
    $t->finish();
}
$t->check(
    "the plugin part of v2 changed only by additions. The policy is in fogproject ADR 0050:\n    " . implode("\n    ", array_slice($misses, 0, 20)),
    [] === $misses
);
$new = array_diff(explode("\n", $now), explode("\n", $captured));
$t->check(
    "the plugin part of v2 is captured as it is now. Nothing holds an addition until it is. Run\n"
    . "    php tests/api-v2-frozen.test.php --capture\n"
    . '    and commit tests/fixtures. New: ' . substr(implode("\n    ", array_slice($new, 0, 5)), 0, 600),
    [] !== $misses || $now === $captured
);
$t->finish();
