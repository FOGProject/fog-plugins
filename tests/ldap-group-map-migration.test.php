<?php
/**
 * An LDAPGroupMap table is copied before the schema step that drops it.
 *
 * WHAT THIS EXISTS FOR. The migration asked "is the table there?" with
 * SHOW TABLES LIKE :table. MySQL and MariaDB refuse a placeholder in SHOW,
 * and the refusal read as "no table". So the migration used the older server
 * columns and the next step dropped the table with the mappings in it.
 *
 * WHAT IS CHECKED. No plugin puts a placeholder in a SHOW statement. The
 * schema steps run from step 7, where an install with LDAPGroupMap stands:
 * every mapping arrives, and a database error stops the updater while
 * LDAPGroupMap is still there. The same holds for the server columns, where a
 * part of the mappings must not look like all of them.
 *
 * The database is a fake that knows only the statements of the migration. It
 * refuses a placeholder in SHOW, as the real servers do.
 *
 * Usage: php tests/ldap-group-map-migration.test.php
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
require __DIR__ . '/stubs/fog-stubs.php';
// The managers and LDAPDatabase have one database handle.
class_alias('FOG\Base\FOGManagerController', 'FOG\Base\FOGBase');
require $root . '/ldap/src/Util/LDAPDatabase.php';
foreach (['LDAPGroup', 'LDAPGroupRoleAssociation', 'LDAPGroupUserGroupAssociation', 'LDAP'] as $name) {
    require $root . '/ldap/src/Managers/' . $name . 'Manager.php';
}

/**
 * The statements of the migration, on arrays.
 */
class MapDatabase
{
    public $error = false;
    public $tables = [];
    public $failOn = '';
    /** How many queries with failOn work before one fails. */
    public $worksFor = 0;
    /** Core gives false or no rows for a query that failed. */
    public $failsEmpty = false;
    private $_rows = [];
    private $_throws = false;

    /** As core does it: a failed query throws, and nothing stays. */
    public function transaction(callable $work)
    {
        $tables = $this->tables;
        $this->_throws = true;
        try {
            $work();
        } catch (\Throwable $e) {
            $this->tables = $tables;
            throw $e;
        } finally {
            $this->_throws = false;
            $this->error = false;
        }
    }

    public function query($sql, $data = [], $binds = [])
    {
        $this->error = false;
        $this->_rows = [];
        if (preg_match('/^SHOW\b.*:\w/s', $sql)
            || ('' !== $this->failOn && false !== strpos($sql, $this->failOn) && 0 > --$this->worksFor)
        ) {
            $this->error = 'refused: ' . $sql;
            if ($this->_throws) {
                throw new \PDOException($this->error);
            }
            return $this;
        }
        if ('CREATE TABLE ...' === $sql) {
            $this->tables += [\FOG\Items\Schema::$lastCall[0] => []];
        } elseif (preg_match('/^DROP TABLE IF EXISTS `(\w+)`/', $sql, $m)) {
            unset($this->tables[$m[1]]);
        } elseif (false !== strpos($sql, 'information_schema')) {
            $this->_rows = [['c' => (int)isset($this->tables[$binds['table']])]];
        } elseif (preg_match('/(?:FROM|INTO|TABLE) `(\w+)`/', $sql, $m)) {
            $this->_table($m[1], $sql, $binds);
        }
        return $this;
    }

    private function _table($table, $sql, $binds)
    {
        if (!isset($this->tables[$table])) {
            $this->error = 'no such table: ' . $table;
            return;
        }
        $rows = &$this->tables[$table];
        if (0 === strpos($sql, 'INSERT IGNORE')) {
            if (!in_array($binds, $rows, false)) {
                $rows[count($rows) + 1] = $binds;
            }
        } elseif (false !== strpos($sql, 'COUNT(')) {
            $this->_rows = [['cnt' => count($rows)]];
        } elseif ('LDAPGroups' === $table && 0 === strpos($sql, 'SELECT')) {
            $this->_rows = [['lgID' => array_search($binds, $rows, false)]];
        } elseif (0 === strpos($sql, 'SELECT')) {
            $this->_rows = array_values($rows);
        }
    }

    public function fetch($type = '', $all = '')
    {
        return $this;
    }

    public function get($field = '')
    {
        if ($this->error) {
            return $this->failsEmpty && '' === $field ? [] : false;
        }
        return '' === $field ? $this->_rows : ($this->_rows[0][$field] ?? null);
    }
}

$failed = 0;
$check = static function ($ok, $what) use (&$failed) {
    if (!$ok) {
        $failed++;
    }
    fwrite($ok ? STDOUT : STDERR, ($ok ? 'ok: ' : 'FAIL: ') . $what . "\n");
};
$map = static function ($server, $group, $type, $target) {
    return [
        'lgmServerID' => $server,
        'lgmGroup' => $group,
        'lgmTargetType' => $type,
        'lgmTargetID' => $target,
    ];
};
/**
 * Runs schema steps 7 to 16 as Schema::applyUpdates() does.
 *
 * @return string the error that stopped it, or ''
 */
$update = static function () {
    $db = \FOG\Base\FOGManagerController::$DB;
    $steps = (new \FOG\Plugins\LDAP\Managers\LDAPManager())->schema();
    foreach (array_slice($steps, 7, 10) as $step) {
        $result = is_string($step) ? $db->query($step)->error : $step();
        if (is_string($result)) {
            return $result;
        }
    }
    return '';
};
$start = static function () use ($map) {
    $db = new MapDatabase();
    $db->tables['LDAPGroupMap'] = [
        $map(1, 'admins', 'role', 2),
        $map(1, 'admins', 'usergroup', 5),
        $map(1, 'staff', 'role', 3),
    ];
    \FOG\Base\FOGManagerController::$DB = $db;
    return $db;
};
$copied = static function ($db) {
    return array_values($db->tables['LDAPGroups'] ?? []) == [
        ['server' => 1, 'name' => 'admins'],
        ['server' => 1, 'name' => 'staff'],
    ]
    && array_values($db->tables['ldapGroupRoleAssoc'] ?? []) == [
        ['group' => 1, 'target' => 2],
        ['group' => 2, 'target' => 3],
    ]
    && array_values($db->tables['ldapGroupUserGroupAssoc'] ?? []) == [
        ['group' => 1, 'target' => 5],
    ];
};

// No plugin asks SHOW with a placeholder.
$found = [];
foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS)) as $file) {
    if ('php' !== $file->getExtension() || 0 === strpos($file->getPathname(), $root . '/tests/')) {
        continue;
    }
    foreach (token_get_all(file_get_contents($file->getPathname())) as $token) {
        if (is_array($token)
            && in_array($token[0], [T_CONSTANT_ENCAPSED_STRING, T_ENCAPSED_AND_WHITESPACE], true)
            && preg_match('/^[\'"]?\s*SHOW\s.*(:\w|\?)/is', $token[1])
        ) {
            $found[] = $file->getPathname() . ':' . $token[2];
        }
    }
}
$check(!$found, 'no plugin puts a placeholder in a SHOW statement ' . implode(' ', $found));

$db = $start();
$check('' === $update(), 'the update from step 7 finishes');
$check($copied($db), 'every mapping arrives in the tables that replace LDAPGroupMap');
$check(!isset($db->tables['LDAPGroupMap']), 'then LDAPGroupMap is dropped');

$errors = [
    'information_schema' => 'the table cannot be looked up',
    'CREATE TABLE' => 'a table cannot be created',
    'FROM `LDAPGroupMap`' => 'LDAPGroupMap cannot be read',
    'INTO `LDAPGroups`' => 'a group cannot be written',
    'INTO `ldapGroupRoleAssoc`' => 'a role link cannot be written',
    'INTO `ldapGroupUserGroupAssoc`' => 'a user group link cannot be written',
];
foreach ($errors as $sql => $what) {
    $db = $start();
    $db->failOn = $sql;
    $check('' !== $update() && 3 === count($db->tables['LDAPGroupMap'] ?? []), "$what: the update stops and LDAPGroupMap stays");
    $db->failOn = '';
    $check('' === $update() && $copied($db), "$what: the next update copies every mapping");
}

// An administrator changed the mappings after the copy.
$db = $start();
$update();
$db->tables['LDAPGroups'] = [1 => ['server' => 1, 'name' => 'admins']];
$before = $db->tables;
$check('' === $update() && $before == $db->tables, 'a second update changes nothing');

// No LDAPGroupMap: the mappings come from the columns of the servers.
\FOG\Base\FOGBase::$settings = ['FOG_PLUGIN_LDAP_ADMIN_ROLE' => '2', 'FOG_PLUGIN_LDAP_USER_ROLE' => '3'];
$fromColumns = static function () use ($start) {
    $db = $start();
    unset($db->tables['LDAPGroupMap']);
    $db->tables['LDAPServers'] = [
        ['lsID' => 1, 'lsAdminGroup' => 'admins', 'lsUserGroup' => 'staff, techs'],
        ['lsID' => 2, 'lsAdminGroup' => '', 'lsUserGroup' => 'staff'],
    ];
    return $db;
};
$isWhole = static function ($db) {
    return array_values($db->tables['LDAPGroups'] ?? []) == [
        ['server' => 1, 'name' => 'admins'],
        ['server' => 1, 'name' => 'staff'],
        ['server' => 1, 'name' => 'techs'],
        ['server' => 2, 'name' => 'staff'],
    ]
    && array_values($db->tables['ldapGroupRoleAssoc'] ?? []) == [
        ['group' => 1, 'target' => 2],
        ['group' => 2, 'target' => 3],
        ['group' => 3, 'target' => 3],
        ['group' => 4, 'target' => 3],
    ];
};
$db = $fromColumns();
$check('' === $update() && $isWhole($db), 'every group of the server columns arrives');
$before = $db->tables;
$check('' === $update() && $before == $db->tables, 'and a second update copies nothing twice');

$errors = [
    'COUNT(`lgID`)' => ['the groups cannot be counted', 0],
    'FROM `LDAPServers`' => ['the servers cannot be read', 0],
    'INTO `LDAPGroups`' => ['the second group cannot be written', 1],
    'SELECT `lgID`' => ['the second group cannot be read', 1],
    'INTO `ldapGroupRoleAssoc`' => ['the second role link cannot be written', 1],
];
foreach ($errors as $sql => list($what, $worksFor)) {
    foreach ([false, true] as $failsEmpty) {
        $how = $what . ($failsEmpty ? ' (no rows)' : '');
        $db = $fromColumns();
        $db->failOn = $sql;
        $db->worksFor = $worksFor;
        $db->failsEmpty = $failsEmpty;
        $check('' !== $update() && [] === ($db->tables['LDAPGroups'] ?? []), "$how: the update stops and keeps no part");
        $db->failOn = '';
        $check('' === $update() && $isWhole($db), "$how: the next update copies every group");
        $before = $db->tables;
        $check('' === $update() && $before == $db->tables, "$how: and the one after it nothing");
    }
}
// Core gives no value for a setting that it could not read.
$db = $fromColumns();
\FOG\Base\FOGBase::$settings = [];
$db->error = 'gone away';
$copy = new ReflectionMethod(\FOG\Plugins\LDAP\Managers\LDAPManager::class, '_migrateFromServerColumns');
$copy->setAccessible(true);
$check('gone away' === $copy->invoke(new \FOG\Plugins\LDAP\Managers\LDAPManager()), 'the roles cannot be read: the update stops');

exit($failed ? 1 : 0);
