<?php
/**
 * The host gets the key of the edition that was picked (fogproject#3571).
 *
 * Several images can use one WIM file. The task of such an image names the
 * image that holds the file, here 7, and the person picked image 9. The hook
 * read the key of image 7, so a deploy of Windows Pro could give the host the
 * key of Windows Home.
 *
 * windowskey-host-key-reads-model.test.php covers a core with no editions.
 *
 * Usage: php tests/windowskey-host-key-of-an-edition.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Util {
    /** Enough of the core class to name the image that was picked. */
    class WimEdition
    {
        public static $picked = 9;
        public static function shownImage($Task)
        {
            return new \WkeObject(['id' => self::$picked]);
        }
    }
}

namespace {
    $root = dirname(__DIR__);

    require $root . '/tests/stubs/fog-stubs.php';
    require $root . '/windowskey/src/Items/WindowsKey.php';
    require $root . '/windowskey/src/Hooks/ChangeHostKey.php';

    use FOG\Plugins\WindowsKey\Hooks\ChangeHostKey;
    use FOG\Plugins\WindowsKey\Items\WindowsKey;
    use FOG\Router\Route;
    use FOG\Util\WimEdition;

    /** A task, an image or a host: it holds values and counts its saves. */
    class WkeObject
    {
        public $values;
        public $saved = 0;
        public function __construct(array $values = [])
        {
            $this->values = $values;
        }
        public function isDeploy()
        {
            return true;
        }
        public function getImage()
        {
            return new self(['id' => 7]);
        }
        public function get($key)
        {
            return $this->values[$key] ?? null;
        }
        public function set($key, $value)
        {
            $this->values[$key] = $value;
            return $this;
        }
        public function save()
        {
            $this->saved++;
            return $this;
        }
    }

    /** The hook, with the model handed in rather than read from a database. */
    class WkeHook extends ChangeHostKey
    {
        protected function loadKey($id)
        {
            return (new WindowsKey($id))->set('key', 'ABCDE-FGHIJ-KLMNO-PQRST-UVWXY');
        }
    }

    $failures = [];
    // Picked image => [the conditions of the key read, saves of the host].
    // 0 is an edition that is deleted: no key, and the host keeps its own.
    foreach ([9 => [[['imageID' => 9]], 1], 0 => [[], 0]] as $picked => $want) {
        WimEdition::$picked = $picked;
        Route::$ids = ['windowskeyassociation' => [5]];
        Route::$idsWhere = [];
        $host = new WkeObject();
        (new WkeHook())->changeHostProductKey(['Task' => new WkeObject(), 'Host' => $host]);
        $got = [Route::$idsWhere, $host->saved];
        if ($got !== $want) {
            $failures[] = "picked image $picked: got " . json_encode($got) . ', wants ' . json_encode($want);
        }
    }

    if ($failures) {
        fwrite(STDERR, "FAIL: windowskey-host-key-of-an-edition\n  " . implode("\n  ", $failures) . "\n");
        exit(1);
    }
    echo "PASS: windowskey-host-key-of-an-edition\n";
    exit(0);
}
