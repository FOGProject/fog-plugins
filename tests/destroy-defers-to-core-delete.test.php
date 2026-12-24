<?php
/**
 * A plugin's destroy() leaves its cleanup to core when core has one delete
 * path, and keeps it when core does not (fogproject#3158).
 *
 * Six plugin classes override destroy() to delete their link rows before
 * the row itself: LDAP, LDAPGroup, OU, Location, WindowsKey and OIDCGroup.
 *
 * THE RISK.
 *  - On a core with Recently Deleted (fogproject#3158, unit 6), core's
 *    destroy() deletes a plugin type through Route::deletemass(), and the
 *    plugin's DELETEMASS_API listener removes the link rows inside that
 *    delete, where the copy is made. An override that deletes the links
 *    first deletes them before the copy: a restored LDAP group comes back
 *    with no role mappings, a restored server without its groups.
 *  - On an older core (the 1.8 line on dev-branch), core's destroy()
 *    deletes the row directly. An override that leaves the cleanup to core
 *    there leaves orphaned links, which a row that reuses the id inherits.
 *
 * So the same plugin release must do both. It asks core
 * FOGController::destroysThroughDeleteMass(), a method an older core does
 * not have. Three cores are stubbed here, each in its own process:
 *
 *  - old:        no such method;
 *  - new:        the method answers true;
 *  - unregistered: the method answers false (the type is not kept).
 *
 * And one edge input: a destroy() by a key other than id, which core never
 * routes through deletemass(), keeps the old cleanup on every core.
 *
 * No database, and no FOG checkout: the base classes are stubs that record
 * what was called.
 *
 * Usage: php tests/destroy-defers-to-core-delete.test.php
 * Exit status 0 = pass, 1 = fail.
 */

$root = dirname(__DIR__);

// The six classes, the class name core is asked about, and the plugin file.
$cases = [
    'LDAP' => ['ldap', 'ldap/src/Items/LDAP.php', '\\FOG\\Plugins\\LDAP\\Items\\LDAP'],
    'LDAPGroup' => ['ldapgroup', 'ldap/src/Items/LDAPGroup.php', '\\FOG\\Plugins\\LDAP\\Items\\LDAPGroup'],
    'OU' => ['ou', 'ou/src/Items/OU.php', '\\FOG\\Plugins\\OU\\Items\\OU'],
    'Location' => ['location', 'location/src/Items/Location.php', '\\FOG\\Plugins\\Location\\Items\\Location'],
    'WindowsKey' => [
        'windowskey', 'windowskey/src/Items/WindowsKey.php', '\\FOG\\Plugins\\WindowsKey\\Items\\WindowsKey'
    ],
    'OIDCGroup' => ['oidcgroup', 'oidc/src/Items/OIDCGroup.php', '\\FOG\\Plugins\\OIDC\\Items\\OIDCGroup']
];

if (false !== getenv('DEFER_CORE')) {
    $core = (string)getenv('DEFER_CORE');
    $method = '';
    if ('old' !== $core) {
        $answer = 'new' === $core ? 'true' : 'false';
        $method = "    public static function destroysThroughDeleteMass(\$short)\n    {\n"
            . "        \\DeferLog::\$calls[] = 'ask:' . \$short;\n        return $answer;\n    }\n";
    }
    $stub = tempnam(sys_get_temp_dir(), 'fog-defer-stub-');
    file_put_contents(
        $stub,
        "<?php\nnamespace {\n    class DeferLog\n    {\n        public static \$calls = [];\n    }\n}\n"
        . "namespace FOG\\Base {\n    class FOGController\n    {\n        protected \$data = [];\n"
        . "        public function __construct(\$id = 0)\n        {\n            \$this->data['id'] = \$id;\n        }\n"
        . "        public function get(\$key)\n        {\n            return \$this->data[\$key] ?? '';\n        }\n"
        // As core's key(): a column name becomes its field name.
        . "        public function key(&\$key)\n        {\n            \$key = trim(\$key);\n"
        . "            \$flipped = array_flip(\$this->databaseFields ?? []);\n"
        . "            if (isset(\$flipped[\$key])) {\n                \$key = \$flipped[\$key];\n            }\n"
        . "            return \$key;\n        }\n"
        . "        public function destroy(\$key = 'id')\n        {\n"
        . "            \\DeferLog::\$calls[] = 'core-destroy:' . (\$this->data['id'] ?? 0) . ':' . \$key;\n"
        . "            return true;\n        }\n" . $method . "    }\n}\n"
        . "namespace FOG\\Router {\n    class Route\n    {\n"
        . "        public static function deletemass(\$class, \$where = [])\n        {\n"
        . "            \\DeferLog::\$calls[] = 'deletemass:' . \$class;\n        }\n"
        . "        public static function getIds(\$class, \$where = [], \$field = 'id')\n        {\n"
        . "            \\DeferLog::\$calls[] = 'getIds:' . \$class;\n            return [71];\n        }\n"
        . "    }\n}\n"
    );
    require $stub;
    unlink($stub);
    // The table of the links is there.
    eval('namespace FOG\Plugins\LDAP\Items; class LDAPIdentity { public static function isInstalled() { return true; } public static function assertAdminRemains() {} } '
        . 'class LDAPPastLink { public static function ofServers() {} }');
    foreach ($cases as $case) {
        require_once $root . '/' . $case[1];
    }
    $out = [];
    foreach ($cases as $name => $case) {
        DeferLog::$calls = [];
        $class = $case[2];
        (new $class(5))->destroy();
        $out[$name] = DeferLog::$calls;
    }
    DeferLog::$calls = [];
    (new $cases['OU'][2](6))->destroy('name');
    $out['OU by name'] = DeferLog::$calls;
    DeferLog::$calls = [];
    (new $cases['OU'][2](7))->destroy('ouID');
    $out['OU by id column'] = DeferLog::$calls;
    echo json_encode($out);
    exit(0);
}

$fails = [];
$run = static function ($core) {
    $cmd = escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__);
    $proc = proc_open($cmd, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, ['DEFER_CORE' => $core]);
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    proc_close($proc);
    $decoded = json_decode((string)$out, true);
    if (!is_array($decoded)) {
        fwrite(STDERR, "core $core: no result: $out $err\n");
        return [];
    }
    return $decoded;
};

// The cleanup each class did before this change, on an older core.
$cleanup = [
    // The links first: LDAPDeleteMassItems can refuse to remove them.
    'LDAP' => ['deletemass:ldapidentity', 'getIds:ldapgroup', 'deletemass:ldapgrouproleassociation',
        'deletemass:ldapgroupusergroupassociation', 'core-destroy:71:id', 'core-destroy:5:id'],
    'LDAPGroup' => ['deletemass:ldapgrouproleassociation', 'deletemass:ldapgroupusergroupassociation',
        'core-destroy:5:id'],
    'OU' => ['deletemass:ouassociation', 'core-destroy:5:id'],
    'Location' => ['deletemass:locationassociation', 'core-destroy:5:id'],
    'WindowsKey' => ['deletemass:windowskeyassociation', 'core-destroy:5:id'],
    'OIDCGroup' => ['deletemass:oidcgrouproleassociation', 'deletemass:oidcgroupusergroupassociation',
        'core-destroy:5:id']
];

$old = $run('old');
foreach ($cleanup as $name => $want) {
    if (($old[$name] ?? null) !== $want) {
        $fails[] = "old core: $name keeps its own cleanup: " . json_encode($old[$name] ?? null);
    }
}

// A core with one delete path: core's destroy() only, nothing deleted first.
$new = $run('new');
foreach ($cases as $name => $case) {
    $want = ['ask:' . $case[0], 'core-destroy:5:id'];
    if (($new[$name] ?? null) !== $want) {
        $fails[] = "new core: $name leaves its cleanup to core's delete: " . json_encode($new[$name] ?? null);
    }
}

// A core that has the method but does not keep the type: the old cleanup.
$unregistered = $run('unregistered');
foreach ($cleanup as $name => $want) {
    $ask = ['ask:' . $cases[$name][0]];
    // LDAP asks again for each group it destroys.
    $expect = 'LDAP' === $name
        ? array_merge($ask, ['deletemass:ldapidentity', 'getIds:ldapgroup', 'ask:ldapgroup',
            'deletemass:ldapgrouproleassociation', 'deletemass:ldapgroupusergroupassociation',
            'core-destroy:71:id', 'core-destroy:5:id'])
        : array_merge($ask, $want);
    if (($unregistered[$name] ?? null) !== $expect) {
        $fails[] = "unregistered type: $name keeps its own cleanup: " . json_encode($unregistered[$name] ?? null);
    }
}

// A destroy() by another key is never routed through deletemass().
foreach (['old' => $old, 'new' => $new, 'unregistered' => $unregistered] as $core => $result) {
    if (($result['OU by name'] ?? null) !== ['deletemass:ouassociation', 'core-destroy:6:name']) {
        $fails[] = "$core core: a destroy by name keeps the cleanup: " . json_encode($result['OU by name'] ?? null);
    }
}

// A destroy by the id column name is a destroy by id, as core sees it.
$byColumn = [
    'old' => ['deletemass:ouassociation', 'core-destroy:7:ouID'],
    'new' => ['ask:ou', 'core-destroy:7:ouID'],
    'unregistered' => ['ask:ou', 'deletemass:ouassociation', 'core-destroy:7:ouID']
];
foreach (['old' => $old, 'new' => $new, 'unregistered' => $unregistered] as $core => $result) {
    if (($result['OU by id column'] ?? null) !== $byColumn[$core]) {
        $fails[] = "$core core: a destroy by the id column: " . json_encode($result['OU by id column'] ?? null);
    }
}

if ($fails) {
    fwrite(STDERR, 'FAIL (' . count($fails) . "):\n  - " . implode("\n  - ", $fails) . "\n");
    exit(1);
}
echo "ok  destroy() defers to core's delete on a new core and keeps its cleanup on an older one\n";
exit(0);
