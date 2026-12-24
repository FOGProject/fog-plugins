<?php
/**
 * A sealed Windows key is opened before the list or the report reads it.
 *
 * On 1.9 a list row holds the sealed value. The list mask came out empty, and
 * the report showed the sealed text. The report now shows the list's mask,
 * because the edit page shows no full key either. A value that does not open
 * shows as empty.
 *
 * Usage: php tests/windowskey-sealed-key-is-opened.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Base {
    class FOGController
    {
    }
    class Hook
    {
        public function __construct()
        {
        }
        public function registerInstalled(array $events)
        {
        }
    }
}

namespace FOG\Util {
    class StoredSecret
    {
        public static function open($value)
        {
            if (0 !== strpos((string)$value, 'fogsec1:')) {
                return $value;
            }
            // Core fails closed.
            return 'fogsec1:lost' === $value ? '' : substr($value, 8);
        }
    }
}

namespace FOG\Auth {
    class Authorization
    {
        public static function can($perm)
        {
            return true;
        }
    }
}

namespace FOG\Router {
    class Route
    {
        public static function listem($class)
        {
        }
        public static function getData()
        {
            $key = 'ABCDE-FGHIJ-KLMNO-PQRST-UVWXY';
            return json_encode(['data' => [
                ['name' => 'sealed', 'key' => "fogsec1:$key"],
                ['name' => 'plain', 'key' => $key],
                ['name' => 'lost', 'key' => 'fogsec1:lost'],
            ]]);
        }
    }
}

namespace FOG\Pages {
    class ReportManagement
    {
        public function rows()
        {
            return $this->reportRows();
        }
    }
}

namespace {
    $root = dirname(__DIR__);
    require $root . '/windowskey/src/Items/WindowsKey.php';
    require $root . '/windowskey/src/Hooks/AddWindowskeyAPI.php';
    require $root . '/windowskey/src/Reports/WindowsKey_Report.php';

    use FOG\Plugins\WindowsKey\Items\WindowsKey;

    $failures = [];
    $checks = 0;
    $check = function ($name, $ok) use (&$failures, &$checks) {
        $checks++;
        if (!$ok) {
            $failures[] = $name;
        }
    };
    $key = 'ABCDE-FGHIJ-KLMNO-PQRST-UVWXY';
    $mask = str_repeat('•', 5) . '-UVWXY';

    $check('a sealed key is opened', $key === WindowsKey::decodeStoredKey("fogsec1:$key"));
    $check('a plain key is kept', $key === WindowsKey::decodeStoredKey($key));
    $check('a lost key is empty', '' === WindowsKey::decodeStoredKey('fogsec1:lost'));

    // The list mask reads the sealed column.
    $columns = [['db' => 'wkKey', 'dt' => 'key']];
    $classname = 'windowskey';
    (new \FOG\Plugins\WindowsKey\Hooks\AddWindowskeyAPI())
        ->customizeDT(['columns' => &$columns, 'classname' => &$classname]);
    $formatter = end($columns)['formatter'];
    $check('the list shows the last five', $mask === $formatter("fogsec1:$key", []));

    $rows = (new \FOG\Plugins\WindowsKey\Reports\WindowsKey_Report())->rows()['data'];
    $got = array_column($rows, 'key', 'name');
    $check('the report masks a sealed key', $mask === ($got['sealed'] ?? null));
    $check('the report masks a plain key', $mask === ($got['plain'] ?? null));
    $check('the report shows a lost key as empty', '' === ($got['lost'] ?? null));
    $check('the report holds no key and no sealed text', !preg_match('/FGHIJ|fogsec1/', json_encode($rows)));

    foreach ($failures as $failure) {
        fwrite(STDERR, "FAIL: $failure\n");
    }
    echo $checks . ' checks, ' . count($failures) . " failed\n";
    exit($failures ? 1 : 0);
}
