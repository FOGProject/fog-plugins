<?php
/**
 * The location boot hook keeps the scheme of the boot and the node's web
 * root (#2892).
 *
 * bootItemSettings() rewrote the kernel, init, memdisk and memtest URLs to
 * the location's node with a hardcoded http:// and a hardcoded /fog, so an
 * https boot was downgraded to http for its kernel and init.
 *
 * Pinned here, against the real hook, with a Location double:
 *  - an https boot and a node core does not call eligible: values unchanged;
 *  - an https boot on a core with no httpsEligible() (older core): values unchanged;
 *  - an https boot and an eligible node: https URLs under the node's web root;
 *  - an http boot: http URLs under the node's web root, not a hardcoded /fog;
 *  - an empty web root adds no path segment.
 *
 * Usage: php tests/location-boot-keeps-scheme.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Plugins\Location\Items {
    /**
     * Location double: tftp on, one node by id.
     */
    class Location
    {
        /**
         * The node every location returns.
         *
         * @var object
         */
        public static $node;
        /**
         * Nothing to load.
         *
         * @param int $id the location id
         */
        public function __construct($id)
        {
        }
        /**
         * A field: tftp is on.
         *
         * @param string $key the field
         *
         * @return mixed
         */
        public function get($key)
        {
            return 'tftp' === $key ? 1 : '';
        }
        /**
         * The location's node.
         *
         * @return object
         */
        public function getStorageNode()
        {
            return self::$node;
        }
    }
}

namespace {
    $root = dirname(__DIR__);

    require $root . '/tests/stubs/fog-stubs.php';
    require $root . '/location/src/Hooks/LocationChangeItems.php';

    /**
     * Host or node double.
     */
    class BootSchemeThing
    {
        /**
         * Fields get() returns.
         *
         * @var array
         */
        public $fields = [];
        /**
         * Always valid.
         *
         * @return bool
         */
        public function isValid()
        {
            return true;
        }
        /**
         * A field.
         *
         * @param string $key the field
         *
         * @return mixed
         */
        public function get($key)
        {
            return $this->fields[$key] ?? '';
        }
    }

    $fails = [];
    $check = function ($label, $ok) use (&$fails) {
        echo ($ok ? 'ok   ' : 'FAIL ') . $label . "\n";
        if (!$ok) {
            $fails[] = $label;
        }
    };

    \FOG\Router\Route::$lists['locationassociation'] = [(object)['locationID' => 7]];
    $host = new BootSchemeThing();
    $node = new BootSchemeThing();
    $node->fields = ['ip' => '10.0.0.4', 'webroot' => '/fog/'];
    \FOG\Plugins\Location\Items\Location::$node = $node;
    $hook = new \FOG\Plugins\Location\Hooks\LocationChangeItems();

    /**
     * Runs the hook on fresh values and returns them.
     *
     * @param string $scheme the boot scheme
     *
     * @return array
     */
    $run = function ($scheme) use ($hook, $host) {
        \FOG\Base\Hook::$httpproto = $scheme;
        // core hands each value by reference, as processEvent() does
        $webserver = 'main';
        $memtest = 'memtest.bin';
        $memdisk = 'memdisk';
        $bzImage = 'bzImage';
        $initrd = 'init.xz';
        $imagefile = 'init.xz';
        $args = [
            'Host' => $host,
            'webserver' => &$webserver,
            'memtest' => &$memtest,
            'memdisk' => &$memdisk,
            'bzImage' => &$bzImage,
            'initrd' => &$initrd,
            'imagefile' => &$imagefile,
        ];
        $hook->bootItemSettings($args);
        return $args;
    };
    $same = function ($args) {
        return 'main' === $args['webserver']
            && 'memdisk' === $args['memdisk']
            && 'memtest.bin' === $args['memtest']
            && 'bzImage' === $args['bzImage']
            && 'init.xz' === $args['imagefile'];
    };

    if (($argv[1] ?? '') !== 'newcore') {
        // https, and core's class is missing (an older core): leave alone.
        $check(
            'precondition: core has no httpsEligible()',
            !method_exists('\FOG\Net\SiteBootFiles', 'httpsEligible')
        );
        $check('https on an older core leaves the values', $same($run('https')));

        // http still works with no core class.
        $r = $run('http');
        $check(
            'http boot uses http and the node web root',
            'http://10.0.0.4/fog/service/ipxe/bzImage' === $r['bzImage']
            && 'http://10.0.0.4/fog/service/ipxe/init.xz' === $r['imagefile']
            && 'http://10.0.0.4/fog/service/ipxe/memdisk' === $r['memdisk']
            && 'http://10.0.0.4/fog/service/ipxe/memtest.bin' === $r['memtest']
            && '10.0.0.4' === $r['webserver']
        );

        // A node whose web root is not /fog.
        $node->fields['webroot'] = 'imaging';
        $r = $run('http');
        $check(
            'http boot uses the node web root, not a hardcoded /fog',
            'http://10.0.0.4/imaging/service/ipxe/bzImage' === $r['bzImage']
        );

        // An empty web root adds no segment.
        $node->fields['webroot'] = '';
        $r = $run('http');
        $check(
            'an empty web root adds no path segment',
            'http://10.0.0.4/service/ipxe/bzImage' === $r['bzImage']
        );

        // A newer core is a different process: its class cannot be declared
        // once the stub autoloader has stood in for the missing one.
        $proc = proc_open(
            [PHP_BINARY, __FILE__, 'newcore'],
            [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes
        );
        echo stream_get_contents($pipes[1]), stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $rc = proc_close($proc);
        if (0 !== $rc) {
            $fails[] = 'newcore run';
        }
    } else {
        // Core's class, present: the node is not eligible, then eligible.
        eval('namespace FOG\Net; class SiteBootFiles {
            public static $eligible = false;
            public static $proxied = false;
            public static function httpsEligible($node) { return self::$eligible; }
            public static function isHttpsBoot() { return self::$proxied; }
            // Core shape: IPv6 bracketed, a dot-segment web root refused.
            public static function nodeBase($scheme, $host, $webroot) {
                $webroot = trim($webroot, "/");
                if (in_array("..", explode("/", $webroot), true)) { return null; }
                $host = false !== strpos($host, ":") ? "[$host]" : $host;
                return "$scheme://$host/" . ("" === $webroot ? "" : "$webroot/") . "service/ipxe/";
            }
        }');
        $node->fields['webroot'] = 'fog';
        \FOG\Net\SiteBootFiles::$eligible = false;
        $check('https with a non-eligible node leaves the values', $same($run('https')));

        \FOG\Net\SiteBootFiles::$eligible = true;
        $r = $run('https');
        $check(
            'https with an eligible node uses https and the node web root',
            'https://10.0.0.4/fog/service/ipxe/bzImage' === $r['bzImage']
            && 'https://10.0.0.4/fog/service/ipxe/init.xz' === $r['imagefile']
            && 'https://10.0.0.4/fog/service/ipxe/memdisk' === $r['memdisk']
            && 'https://10.0.0.4/fog/service/ipxe/memtest.bin' === $r['memtest']
            && '10.0.0.4' === $r['webserver']
        );
        $node->fields['webroot'] = '/imaging/';
        $r = $run('https');
        $check(
            'https uses the node web root, trimmed of slashes',
            'https://10.0.0.4/imaging/service/ipxe/bzImage' === $r['bzImage']
        );

        // TLS ended at a proxy: $httpproto is http, core still says https.
        \FOG\Net\SiteBootFiles::$eligible = false;
        \FOG\Net\SiteBootFiles::$proxied = true;
        $check('a proxied https boot with a non-eligible node leaves the values', $same($run('http')));
        \FOG\Net\SiteBootFiles::$proxied = false;

        // Core's builder: IPv6 bracketed, a web root that leaves the tree refused.
        $node->fields['webroot'] = 'fog';
        $node->fields['ip'] = 'fd00::4';
        $r = $run('http');
        $check(
            'an IPv6 node is bracketed in the URL',
            'http://[fd00::4]/fog/service/ipxe/bzImage' === $r['bzImage']
        );
        $node->fields['ip'] = '10.0.0.4';
        $node->fields['webroot'] = '../etc';
        $check('a web root with a dot segment leaves the values', $same($run('http')));
    }

    if ($fails) {
        echo 'FAIL (' . count($fails) . ")\n";
        exit(1);
    }
    echo "ok\n";
    exit(0);
}
