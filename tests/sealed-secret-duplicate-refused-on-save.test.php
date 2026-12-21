<?php
/**
 * Pushbullet, Slack and Windows Key refuse a duplicate secret in save().
 *
 * Core stores pToken, sToken and wkKey sealed (fogproject #3156), and drops
 * the UNIQUE index on each: a sealed value has a random IV, so an index can
 * not tell two equal secrets apart. Without the index, a REST create of a
 * second account with the same token would add a second row, and
 * notifications would go out twice. So the Item's save() refuses it. The
 * page and the REST create both end in save(), so both refuse it.
 *
 * Drives each Item's real save() against a fake database that holds stored
 * rows, and a stand-in for core's StoredSecret::open(). It pins, per Item:
 *
 *   - a token or key that another row holds is refused with DuplicateKey
 *     (core answers that as 409 resource.duplicate), and nothing is saved;
 *   - a new value saves;
 *   - the row being saved is left out, so re-saving an unchanged value works;
 *   - a stored value that does not open (reads '') is skipped, and an empty
 *     new value is not compared;
 *   - a Windows Key written in another spelling is still a duplicate.
 *
 * Usage: php tests/sealed-secret-duplicate-refused-on-save.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Util {
    /** Stand-in for core's StoredSecret: "sealed:" opens, "bad:" does not. */
    class StoredSecret
    {
        public static function open($value)
        {
            $value = (string)$value;
            if (0 === strpos($value, 'sealed:')) {
                return substr($value, 7);
            }
            return 0 === strpos($value, 'bad:') ? '' : $value;
        }
    }
}

namespace FOG\Exception {
    /** Stand-in for core's DuplicateKey. */
    class DuplicateKey extends \Exception
    {
        public $table;
        public function __construct($table = '', $key = '', array $columns = [], array $fields = [])
        {
            parent::__construct('Duplicate key');
            $this->table = $table;
        }
    }
}

namespace {
    $root = dirname(__DIR__);
    require $root . '/tests/stubs/fog-stubs.php';
    require $root . '/pushbullet/src/Items/Pushbullet.php';
    require $root . '/slack/src/Items/Slack.php';
    require $root . '/windowskey/src/Items/WindowsKey.php';

    /** A database that answers every query with the same rows. */
    class DupFakeDb
    {
        public $rows = [];
        public function query($sql)
        {
            return $this;
        }
        public function fetch()
        {
            return $this;
        }
        public function get()
        {
            return $this->rows;
        }
    }

    $failures = [];
    $checks = 0;
    $check = function ($name, $ok) use (&$failures, &$checks) {
        $checks++;
        if (!$ok) {
            $failures[] = $name;
        }
    };
    $saves = function ($item) {
        try {
            $item->save();
            return 'saved';
        } catch (\FOG\Exception\DuplicateKey $e) {
            return 'duplicate';
        }
    };

    $db = new DupFakeDb();
    \FOG\Base\FOGController::$DB = $db;

    // class, field, id column alias, stored rows, a new value, the value held.
    $cases = [
        [
            'FOG\Plugins\Pushbullet\Items\Pushbullet', 'token',
            [['i' => 1, 'v' => 'sealed:tok-A'], ['i' => 2, 'v' => 'bad:xx']],
            'tok-A', 'tok-NEW',
        ],
        [
            'FOG\Plugins\Slack\Items\Slack', 'token',
            [['i' => 1, 'v' => 'sealed:tok-A'], ['i' => 2, 'v' => 'bad:xx']],
            'tok-A', 'tok-NEW',
        ],
        [
            'FOG\Plugins\WindowsKey\Items\WindowsKey', 'key',
            [['id' => 1, 'v' => 'sealed:AAAAA-BBBBB-CCCCC-DDDDD-EEEEE'], ['id' => 2, 'v' => 'bad:xx']],
            'aaaaa-bbbbb-ccccc-ddddd-eeeee', 'FFFFF-BBBBB-CCCCC-DDDDD-EEEEE',
        ],
    ];
    foreach ($cases as [$class, $field, $rows, $held, $fresh]) {
        $short = substr($class, strrpos($class, '\\') + 1);
        $db->rows = $rows;

        $new = (new $class())->set($field, $held);
        $check("$short: a value another row holds is refused", 'duplicate' === $saves($new));

        $new = (new $class())->set($field, $fresh);
        $check("$short: a new value saves", 'saved' === $saves($new));

        $same = (new $class())->set('id', 1)->set($field, $held);
        $check("$short: the row being saved is left out", 'saved' === $saves($same));

        $other = (new $class())->set('id', 3)->set($field, $held);
        $check("$short: another row with the held value is refused", 'duplicate' === $saves($other));

        $empty = (new $class())->set($field, '');
        $check("$short: an empty value is not compared", 'saved' === $saves($empty));

        // Only an unreadable row exists: it must not match anything.
        $db->rows = [$rows[1]];
        $new = (new $class())->set($field, $held);
        $check("$short: a stored value that does not open is skipped", 'saved' === $saves($new));
        $db->rows = $rows;

        // A server that already holds a duplicate pair (REST creates after
        // the old index was dropped) can still edit either row.
        $idc = isset($rows[0]['id']) ? 'id' : 'i';
        $pair = [[$idc => 1, 'v' => 'sealed:' . $held], [$idc => 2, 'v' => 'sealed:' . $held]];
        $db->rows = $pair;
        $rename = (new $class())->set('id', 1)->set($field, $held)->set('name', 'renamed');
        $check("$short: an existing duplicate pair can still be renamed", 'saved' === $saves($rename));
        $rename = (new $class())->set('id', 2)->set($field, $held)->set('name', 'renamed');
        $check("$short: the second row of a duplicate pair can be renamed", 'saved' === $saves($rename));

        // Changing a key to the value another row holds is refused.
        $db->rows = [[$idc => 1, 'v' => 'sealed:' . $fresh], [$idc => 2, 'v' => 'sealed:' . $held]];
        $change = (new $class())->set('id', 1)->set($field, $held);
        $check("$short: changing a value to another row's value is refused", 'duplicate' === $saves($change));
        $db->rows = $rows;
    }

    // An older core has no DuplicateKey: the Items throw a plain exception.
    foreach (['pushbullet/src/Items/Pushbullet.php', 'slack/src/Items/Slack.php',
        'windowskey/src/Items/WindowsKey.php'] as $file) {
        $src = (string)file_get_contents($root . '/' . $file);
        $check(
            "$file: falls back to a plain exception without DuplicateKey",
            false !== strpos($src, "class_exists('\\FOG\\Exception\\DuplicateKey')")
            && 1 === preg_match('/throw new \\\\Exception\(/', $src)
        );
        $check(
            "$file: guards StoredSecret behind class_exists()",
            false !== strpos($src, "class_exists('\\FOG\\Util\\StoredSecret')")
        );
    }

    if ($failures) {
        fwrite(STDERR, 'FAIL: ' . count($failures) . " of $checks checks\n");
        foreach ($failures as $failure) {
            fwrite(STDERR, "  - $failure\n");
        }
        exit(1);
    }
    echo "PASS: $checks checks\n";
    exit(0);
}
