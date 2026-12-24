<?php
/**
 * The two storage lookups of the location forms.
 *
 * The scripts ask which group a node is in, and which nodes a group has. The
 * answers come from Route::getData(), which does not mask. So each method must
 * answer with the one field that the script reads, and nothing else: the whole
 * record of a node holds its password and its key.
 *
 * The scripts must name node=location, or core answers with another page.
 *
 * Usage: php tests/location-storage-lookup.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Router {
    class Route
    {
        private static $_data = [];

        public static function indiv($class, $id)
        {
            $rows = [
                'storagenode' => ['id' => 2, 'storagegroupID' => 1, 'user' => 'fog', 'pass' => 'CANARY-PASS', 'key' => 'CANARY-KEY'],
                'storagegroup' => ['id' => 1, 'name' => 'default', 'allnodes' => [2, 3]]
            ];
            self::$_data = $rows[$class];
        }

        public static function getData()
        {
            return json_encode(self::$_data);
        }
    }
}

namespace FOG\Base {
    class FOGPage
    {
    }
}

namespace {
    $root = dirname(__DIR__);

    if ('call' === ($argv[1] ?? '')) {
        require $root . '/location/src/Pages/LocationManagement.php';
        $class = 'FOG\Plugins\Location\Pages\LocationManagement';
        // The method ends the process, as in a request.
        (new \ReflectionClass($class))->newInstanceWithoutConstructor()->{$argv[2]}();
        exit(1);
    }

    $fails = 0;
    $n = 0;
    $check = static function ($label, $ok) use (&$fails, &$n) {
        $n++;
        if (!$ok) {
            $fails++;
            echo "FAIL: $label\n";
        }
    };
    foreach (['getStoragenode' => ['storagegroupID' => 1], 'getStoragegroup' => ['allnodes' => [2, 3]]] as $method => $want) {
        $out = (string)shell_exec(
            escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' call ' . $method . ' 2>&1'
        );
        $check("$method answers " . $out, $want === json_decode($out, true));
    }
    foreach (['add', 'edit', 'list'] as $script) {
        $source = file_get_contents("$root/location/js/fog.location.$script.js");
        foreach (['getStoragenode', 'getStoragegroup'] as $sub) {
            $check(
                "fog.location.$script.js asks the location page for $sub",
                false !== strpos($source, "index.php?node=location&sub=$sub'")
            );
        }
    }

    printf("%d checks, %d failed\n", $n, $fails);
    exit($fails ? 1 : 0);
}
