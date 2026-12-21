<?php
/**
 * Deploy completion hands the host the real windows key, read by the model.
 *
 * ChangeHostKey used to read the key with Route::getIds('windowskey', ...,
 * 'key'). Core refuses a sensitive field there, and on the web SAPI that
 * refusal exits 400 and ends deploy completion (fog-plugins#58). The hook
 * now reads the key through the WindowsKey model.
 *
 * The stub Route::getIds() returns nothing for 'windowskey', the way core's
 * refusal leaves the hook with no key. So the old line gives the host an
 * empty productKey, and this test fails on it.
 *
 * Drives the hook's real method, changeHostProductKey(), with a task, a host
 * and a model that stand in for the three FOG objects it touches.
 *
 * Usage: php tests/windowskey-host-key-reads-model.test.php
 * Exit status 0 = pass, 1 = fail.
 */

$root = dirname(__DIR__);

require $root . '/tests/stubs/fog-stubs.php';
require $root . '/windowskey/src/Items/WindowsKey.php';
require $root . '/windowskey/src/Hooks/ChangeHostKey.php';

use FOG\Plugins\WindowsKey\Hooks\ChangeHostKey;
use FOG\Plugins\WindowsKey\Items\WindowsKey;

/** A task that is a deploy of image 7. */
class WksTask
{
    public function isDeploy()
    {
        return true;
    }
    public function getImage()
    {
        return new class {
            public function get($key)
            {
                return 7;
            }
        };
    }
}

/** A host that records what it was given. */
class WksHost
{
    public $values = [];
    public $saved = 0;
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

/** A model whose sealed key does not open, as core's FOGController reports it. */
class WksUnreadableKey extends WindowsKey
{
    public function isSealedUnreadable($key)
    {
        return true;
    }
}

/** The hook, with the model handed in rather than read from a database. */
class WksHostKeyHook extends ChangeHostKey
{
    public $stored = '';
    public $unreadable = false;
    protected function loadKey($id)
    {
        $model = $this->unreadable ? new WksUnreadableKey($id) : new WindowsKey($id);
        return $model->set('key', $this->stored);
    }
}

$failures = [];
$plain = 'ABCDE-FGHIJ-KLMNO-PQRST-UVWXY';
$cases = [
    'plain key' => [$plain, $plain],
    'padded key' => ["  $plain \n", $plain],
    'base64 stored key' => [base64_encode($plain), $plain],
];
foreach ($cases as $label => [$stored, $want]) {
    \FOG\Router\Route::$ids = ['windowskeyassociation' => [5]];
    $hook = new WksHostKeyHook();
    $hook->stored = $stored;
    $host = new WksHost();
    $hook->changeHostProductKey(['Task' => new WksTask(), 'Host' => $host]);
    $got = $host->values['productKey'] ?? null;
    if ($got !== $want) {
        $failures[] = "$label: the host productKey is "
            . var_export($got, true) . ', wants ' . var_export($want, true);
    }
    if ($host->saved !== 1) {
        $failures[] = "$label: the host was saved {$host->saved} times";
    }
}

// A sealed key this server cannot open reads as '': the hook must not write
// that over the host's product key.
\FOG\Router\Route::$ids = ['windowskeyassociation' => [5]];
$hook = new WksHostKeyHook();
$hook->stored = 'fogsec1:' . str_repeat('a', 32) . '|' . str_repeat('b', 32);
$hook->unreadable = true;
$host = new WksHost();
$hook->changeHostProductKey(['Task' => new WksTask(), 'Host' => $host]);
if ($host->saved !== 0 || array_key_exists('productKey', $host->values)) {
    $failures[] = 'an unopenable sealed key erased the host productKey';
}

// Two keys on the image: the hook leaves the host alone.
\FOG\Router\Route::$ids = ['windowskeyassociation' => [5, 6]];
$hook = new WksHostKeyHook();
$hook->stored = $plain;
$host = new WksHost();
$hook->changeHostProductKey(['Task' => new WksTask(), 'Host' => $host]);
if ($host->saved !== 0) {
    $failures[] = 'the host was saved when the image has two keys';
}

if ($failures) {
    fwrite(
        STDERR,
        "FAIL: windowskey-host-key-reads-model\n  "
        . implode("\n  ", $failures) . "\n"
    );
    exit(1);
}
echo "PASS: windowskey-host-key-reads-model\n";
exit(0);
