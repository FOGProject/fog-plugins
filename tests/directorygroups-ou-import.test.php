<?php
/**
 * Directory Groups does not put an old OU back on a host (fogproject#3688).
 *
 * The FOG 1.9 upgrade copies the OU of each host onto the host and keeps the
 * `ou` and `ouAssoc` tables. An admin can change the OU after that. So the
 * install imports a link only when the host's OU is the DN of that OU. Without
 * that rule the install writes the old DN back, and the computer can be moved
 * in the directory. An empty OU stays empty: an admin cleared it.
 *
 * The rule is SQL, so the cases need a real server. They run migrate() and
 * then moveToCoreGroups(), as the install does. They run twice: with the
 * charsets of an old database, and with two utf8mb4 collations that a plain
 * "=" cannot compare (error 1267).
 *
 * Without FOG_TEST_DSN the server cases are skipped, and only the statement is
 * checked.
 *
 * Usage: php tests/directorygroups-ou-import.test.php
 *        FOG_TEST_DSN='mysql:host=127.0.0.1;port=3306' \
 *            php tests/directorygroups-ou-import.test.php
 * FOG_TEST_USER (default root) and FOG_TEST_PASS (default empty).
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

namespace FOG\Items {
    /**
     * A core group, as far as moveToCoreGroups() uses one.
     */
    class Group
    {
        private static $_last = 100;
        private $_data = [];

        public function set($key, $value)
        {
            $this->_data[$key] = $value;
            return $this;
        }
        public function get($key)
        {
            return $this->_data[$key] ?? 0;
        }
        public function save()
        {
            $this->_data['id'] = ++self::$_last;
            return true;
        }
    }
}

namespace FOG\Managers {
    class GroupManager
    {
        public function exists($name, $id = 0)
        {
            return false;
        }
    }
}

namespace {
    $root = dirname(__DIR__);
    require_once __DIR__ . '/stubs/fog-stubs.php';
    require_once $root . '/directorygroups/src/Items/DirectoryGroups.php';
    require_once $root . '/directorygroups/src/Managers/DirectoryGroupsAssociationManager.php';
    require_once $root . '/directorygroups/src/Managers/DirectoryGroupsManager.php';

    use FOG\Plugins\DirectoryGroups\Managers\DirectoryGroupsManager as Manager;

    $fails = [];
    $checks = 0;
    $check = static function ($label, $ok) use (&$fails, &$checks) {
        $checks++;
        if (!$ok) {
            $fails[] = $label;
        }
    };

    /**
     * FOG's database handle, over PDO or over nothing.
     */
    class OUImportDatabase
    {
        public $error = false;
        public $sent = [];
        private $_pdo;
        private $_statement;
        private $_rows = [];

        public function __construct($pdo = null)
        {
            $this->_pdo = $pdo;
        }
        public function query($sql, $data = [], $binds = [])
        {
            $this->sent[] = $sql;
            $this->error = false;
            $this->_rows = [];
            if (!$this->_pdo) {
                // The two ou tables are there, and no domain.
                $this->_rows = [['c' => false !== strpos($sql, 'information_schema') ? 1 : 0]];
                if (false === strpos($sql, 'COUNT(')) {
                    $this->_rows = [];
                }
                return $this;
            }
            try {
                $this->_statement = $this->_pdo->prepare($sql);
                $this->_statement->execute($binds);
                if ($this->_statement->columnCount()) {
                    $this->_rows = $this->_statement->fetchAll(\PDO::FETCH_ASSOC);
                }
            } catch (\PDOException $e) {
                $this->error = $e->getMessage();
            }
            return $this;
        }
        public function fetch($type = '', $mode = '')
        {
            return $this;
        }
        public function get($field = '')
        {
            return '' === $field ? $this->_rows : ($this->_rows[0][$field] ?? null);
        }
    }

    // ------------------------------------------------- 1. the statement

    $db = new OUImportDatabase();
    \FOG\Base\FOGManagerController::$DB = $db;
    $check('migrate() runs with no server', true === Manager::migrate());
    $links = preg_grep('/^INSERT IGNORE INTO `directoryOUAssoc`/', $db->sent);
    $check(
        'the link import looks at the OU of the host',
        1 === count($links) && false !== strpos((string)reset($links), '`h`.`hostADOU`')
    );

    // --------------------------------------------------- 2. on a server

    $dsn = (string)getenv('FOG_TEST_DSN');
    if ('' !== $dsn) {
        $user = getenv('FOG_TEST_USER');
        $pass = getenv('FOG_TEST_PASS');
        $pdo = new \PDO(
            preg_replace('/;?dbname=[^;]*/i', '', $dsn),
            false === $user ? 'root' : $user,
            false === $pass ? '' : $pass,
            [\PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION]
        );
        $name = 'fog_dg_ou_import_' . getmypid();
        $pdo->exec("DROP DATABASE IF EXISTS `$name`");
        $pdo->exec("CREATE DATABASE `$name`");
        $pdo->exec("USE `$name`");
        register_shutdown_function(static function () use ($pdo, $name) {
            $pdo->exec("DROP DATABASE IF EXISTS `$name`");
        });

        $sales = 'OU=Sales,DC=lab,DC=local';
        $labs = 'OU=Labs,DC=lab,DC=local';
        $newer = 'OU=Newer,DC=lab,DC=local';
        // host => [OU before, its links, OU after, directory groups after]
        $cases = [
            1 => [$sales, [1], $sales, [1]],
            // The import writes the OU's own spelling on a host it links.
            2 => ['  ou=sales,dc=LAB,dc=local ', [1], $sales, [1]],
            3 => [$newer, [1], $newer, []],
            4 => [null, [1], null, []],
            5 => ['   ', [1], '   ', []],
            // Several links: only the one that matches, though it is not first.
            6 => [$labs, [1, 2], $labs, [2]],
            7 => [$newer, [1, 2], $newer, []],
            // An OU with no DN is not "the same" as a host with no OU.
            8 => ['', [3], '', []],
        ];
        $layouts = [
            // hosts, ou, the plugin's tables
            'old charsets' => ['utf8mb4 COLLATE utf8mb4_unicode_ci', 'latin1', 'utf8'],
            'mixed collations' => [
                'utf8mb4 COLLATE utf8mb4_unicode_ci',
                'utf8mb4 COLLATE utf8mb4_general_ci',
                'utf8mb4 COLLATE utf8mb4_general_ci'
            ],
        ];
        foreach ($layouts as $layout => list($hostSet, $ouSet, $pluginSet)) {
            foreach (['hosts', 'ou', 'ouAssoc', 'directoryOUs', 'directoryOUAssoc', 'directoryDomains', 'groupMembers'] as $table) {
                $pdo->exec("DROP TABLE IF EXISTS `$table`");
            }
            $pdo->exec("CREATE TABLE `hosts` (`hostID` INT PRIMARY KEY, `hostADOU` LONGTEXT NULL,"
                . " `hostADDomain` VARCHAR(255) NOT NULL DEFAULT '') DEFAULT CHARSET=$hostSet");
            $pdo->exec("CREATE TABLE `ou` (`ouID` INT PRIMARY KEY, `ouName` VARCHAR(255), `ouDesc` LONGTEXT,"
                . " `ouCreatedBy` VARCHAR(40), `ouCreatedTime` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,"
                . " `ouDN` VARCHAR(255)) DEFAULT CHARSET=$ouSet");
            // An old table can link a host to several OUs.
            $pdo->exec('CREATE TABLE `ouAssoc` (`oaID` INT PRIMARY KEY, `oaOUID` INT, `oaHostID` INT)');
            $pdo->exec("CREATE TABLE `directoryOUs` (`doID` INT PRIMARY KEY, `doName` VARCHAR(255) UNIQUE,"
                . " `doDesc` LONGTEXT, `doCreatedBy` VARCHAR(40), `doCreatedTime` TIMESTAMP NULL,"
                . " `doDN` VARCHAR(255), `doDomainID` INT NULL, `doGroupID` INT NULL)"
                . " DEFAULT CHARSET=$pluginSet");
            // As the plugin creates it: one directory group for a host.
            $pdo->exec('CREATE TABLE `directoryOUAssoc` (`doaID` INT PRIMARY KEY, `doaOUID` INT,'
                . ' `doaHostID` INT UNIQUE)');
            $pdo->exec('CREATE TABLE `directoryDomains` (`ddID` INT PRIMARY KEY, `ddName` VARCHAR(255))'
                . " DEFAULT CHARSET=$pluginSet");
            $pdo->exec('CREATE TABLE `groupMembers` (`gmHostID` INT, `gmGroupID` INT,'
                . ' UNIQUE (`gmHostID`, `gmGroupID`))');

            $pdo->exec("INSERT INTO `ou` (`ouID`, `ouName`, `ouDesc`, `ouCreatedBy`, `ouDN`) VALUES"
                . " (1, 'Sales', '', 'fog', '$sales'), (2, 'Labs', '', 'fog', '$labs'),"
                . " (3, 'No DN', '', 'fog', '')");
            $host = $pdo->prepare('INSERT INTO `hosts` (`hostID`, `hostADOU`) VALUES (?, ?)');
            $link = $pdo->prepare('INSERT INTO `ouAssoc` VALUES (?, ?, ?)');
            $linkID = 0;
            foreach ($cases as $id => $case) {
                $host->execute([$id, $case[0]]);
                foreach ($case[1] as $ouID) {
                    $link->execute([++$linkID, $ouID, $id]);
                }
            }
            $column = static function ($sql) use ($pdo) {
                return $pdo->query($sql)->fetchAll(\PDO::FETCH_KEY_PAIR);
            };
            $snapshot = static function () use ($pdo) {
                $out = [];
                foreach (['hosts', 'directoryOUs', 'directoryOUAssoc'] as $table) {
                    $out[$table] = $pdo->query("SELECT * FROM `$table` ORDER BY 1")->fetchAll(\PDO::FETCH_ASSOC);
                }
                return $out;
            };
            $db = new OUImportDatabase($pdo);
            \FOG\Base\FOGManagerController::$DB = $db;

            $res = Manager::migrate();
            $check("$layout: migrate() succeeds: " . var_export($res, true), true === $res);
            $first = $snapshot();
            $check("$layout: a second migrate() succeeds", true === Manager::migrate());
            $check("$layout: a second migrate() changes nothing", $first === $snapshot());
            $check("$layout: every OU is imported", 3 === count($first['directoryOUs']));

            $res = Manager::moveToCoreGroups();
            $check("$layout: moveToCoreGroups() succeeds: " . var_export($res, true), true === $res);
            $after = $column('SELECT `hostID`, `hostADOU` FROM `hosts`');
            $groups = $column('SELECT `doGroupID`, `doID` FROM `directoryOUs`');
            foreach ($cases as $id => list($before, , $ou, $want)) {
                $got = [];
                foreach ($pdo->query("SELECT `gmGroupID` FROM `groupMembers` WHERE `gmHostID` = $id") as $row) {
                    $got[] = (int)$groups[$row['gmGroupID']];
                }
                sort($got);
                $check(
                    "$layout: host $id with OU " . var_export($before, true) . ' ends with ' . var_export($after[$id], true),
                    $ou === $after[$id]
                );
                $check("$layout: host $id is in the directory groups " . json_encode($got), $want === $got);
            }
        }
    }

    if ($fails) {
        echo 'FAIL: ' . count($fails) . " of $checks checks failed.\n";
        foreach ($fails as $why) {
            echo "  - $why\n";
        }
        exit(1);
    }
    if ('' === $dsn) {
        echo "skip: FOG_TEST_DSN is not set, so the cases did not run on a server\n";
    }
    echo "directorygroups-ou-import: $checks checks passed\n";
}
