<?php
/**
 * Capone picks its storage node under the core's image deploy policy.
 *
 * Capone hands FOS a storage node directly in its imagelookup answer, so it
 * is a hand-off of its own. It used to pick with no image id, which under the
 * core's Require Verified policy (fogproject#2429) offered a node whose copy
 * of the image was never verified. CaponeTasking::nodeFor() now passes the
 * image id and checks the final node, so FOS is offered only a verified
 * copy, and an image with none is left out of the listing.
 *
 * Pinned here:
 *  - the pick is asked with the image id;
 *  - the node the core picks is the node Capone uses;
 *  - the final node goes through DeployPolicy::assertNodeVerified(), so a
 *    node a listener put in after the filter is checked too;
 *  - DeployRefused (no verified copy) leaves the image out: null, and the
 *    reason goes to the error log;
 *  - any other exception still reaches the caller, as before;
 *  - a core without the policy (a pick that takes no argument, and no
 *    DeployPolicy or DeployRefused class) works as before. That case runs in
 *    a separate PHP process, because this file declares both classes.
 *
 * CaponeTasking::__construct() reads filter_input(), which is null under CLI,
 * so the test drives the static nodeFor() the constructor calls instead. The
 * constructor's null guard on the node is therefore not driven here.
 *
 * Usage: php tests/capone-deploy-policy.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Exception {
    /**
     * The core's refusal, as fogproject declares it: a plain Exception.
     */
    class DeployRefused extends \Exception
    {
    }
}

namespace FOG\Util {
    /**
     * The core's policy hand-off check. It records each node it is asked
     * about, and refuses the node ids in $refuse.
     */
    class DeployPolicy
    {
        /** @var array the node ids asked about */
        public static $asked = [];
        /** @var array the node ids to refuse */
        public static $refuse = [];
        /**
         * Refuses a node whose copy is not verified.
         *
         * @param object $Image       the image
         * @param object $StorageNode the node FOS is handed
         *
         * @return void
         */
        public static function assertNodeVerified($Image, $StorageNode)
        {
            self::$asked[] = $StorageNode->id;
            if (in_array($StorageNode->id, self::$refuse, true)) {
                throw new \FOG\Exception\DeployRefused(
                    'Image win11 on node Node' . $StorageNode->id
                    . ' is not verified'
                );
            }
        }
    }
}

namespace {
    $root = dirname(__DIR__);

    require $root . '/tests/stubs/fog-stubs.php';
    require $root . '/capone/src/Util/CaponeTasking.php';

    /**
     * A storage group whose pick does what the test says, and records the
     * image id it was asked with.
     */
    class CaponeNodeGroup
    {
        /** @var array the arguments of each pick */
        public static $asked = [];
        /** @var callable what the pick does */
        private $_pick;
        /**
         * @param callable $pick what the pick does
         */
        public function __construct(callable $pick)
        {
            $this->_pick = $pick;
        }
        /**
         * The core's pick.
         *
         * @return object
         */
        public function getOptimalStorageNode()
        {
            self::$asked[] = func_get_args();
            return ($this->_pick)();
        }
    }

    /**
     * An image, id 42, in the given group.
     */
    class CaponeNodeImage
    {
        /** @var object the group */
        private $_group;
        /**
         * @param object $group the group
         */
        public function __construct($group)
        {
            $this->_group = $group;
        }
        /**
         * Read a field.
         *
         * @param string $key the field
         *
         * @return mixed
         */
        public function get($key)
        {
            return 'id' === $key ? '42' : null;
        }
        /**
         * The image's storage group.
         *
         * @return object
         */
        public function getStorageGroup()
        {
            return $this->_group;
        }
    }

    $failures = [];
    $checks = 0;

    /**
     * Record one check.
     *
     * @param bool   $ok   whether it held
     * @param string $what what was checked
     *
     * @return void
     */
    function check($ok, $what)
    {
        global $failures, $checks;
        $checks++;
        if (!$ok) {
            $failures[] = $what;
        }
    }

    /**
     * Runs nodeFor() on an image whose group pick does $pick.
     *
     * @param callable $pick what the pick does
     *
     * @return object|null
     */
    function nodeFor(callable $pick)
    {
        return \FOG\Plugins\Capone\Util\CaponeTasking::nodeFor(
            new CaponeNodeImage(new CaponeNodeGroup($pick))
        );
    }

    $log = tempnam(sys_get_temp_dir(), 'capone-log-');
    ini_set('error_log', $log);

    // A verified node: the core picks it, the hand-off check passes, and
    // Capone uses it.
    $verified = (object)['id' => 7];
    $got = nodeFor(function () use ($verified) {
        return $verified;
    });
    check(
        $got === $verified,
        'the node the core picks is the node Capone uses'
    );
    check(
        [[42]] === CaponeNodeGroup::$asked,
        'the pick is asked with the image id: got '
        . json_encode(CaponeNodeGroup::$asked)
    );
    check(
        [7] === \FOG\Util\DeployPolicy::$asked,
        'the final node goes through the hand-off check: got '
        . json_encode(\FOG\Util\DeployPolicy::$asked)
    );

    // Require Verified with no verified copy in the group: the pick refuses.
    $got = nodeFor(function () {
        throw new \FOG\Exception\DeployRefused(
            'Image win11 has no verified copy'
        );
    });
    check(null === $got, 'no verified copy: the image is left out (null)');
    check(
        false !== strpos(
            (string)file_get_contents($log),
            'FOG Capone: Image win11 has no verified copy'
        ),
        'no verified copy: the reason is in the error log'
    );

    // A node a listener put in after the filter, with no verified copy:
    // the hand-off check refuses it.
    \FOG\Util\DeployPolicy::$refuse = [9];
    $got = nodeFor(function () {
        return (object)['id' => 9];
    });
    check(null === $got, 'an unverified final node is left out (null)');
    \FOG\Util\DeployPolicy::$refuse = [];

    // Any other failure still reaches the caller, which echoes it as before.
    $thrown = null;
    try {
        nodeFor(function () {
            throw new \Exception('No nodes available');
        });
    } catch (\Exception $e) {
        $thrown = $e->getMessage();
    }
    check(
        'No nodes available' === $thrown,
        'another exception is not swallowed: got ' . var_export($thrown, true)
    );
    @unlink($log);

    // A core before the policy, in its own process: no DeployPolicy and no
    // DeployRefused class, and a pick that takes no argument. The extra
    // argument is ignored, and an exception still reaches the caller.
    $oldCore = <<<'PHP'
require $argv[1] . '/tests/stubs/fog-stubs.php';
require $argv[1] . '/capone/src/Util/CaponeTasking.php';
class OldGroup
{
    public $throw = false;
    public function getOptimalStorageNode()
    {
        if ($this->throw) {
            throw new \Exception('No nodes available');
        }
        return (object)['id' => 3];
    }
}
class OldImage
{
    public $group;
    public function get($key)
    {
        return 'id' === $key ? '42' : null;
    }
    public function getStorageGroup()
    {
        return $this->group;
    }
}
$Image = new OldImage();
$Image->group = new OldGroup();
$node = \FOG\Plugins\Capone\Util\CaponeTasking::nodeFor($Image);
echo is_object($node) ? $node->id : 'none', ' ';
$Image->group->throw = true;
try {
    \FOG\Plugins\Capone\Util\CaponeTasking::nodeFor($Image);
    echo 'swallowed';
} catch (\Exception $e) {
    echo $e->getMessage();
}
echo ' ', class_exists('FOG\Exception\DeployRefused', false) ? 'has' : 'no';
PHP;
    $out = shell_exec(
        escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg($oldCore)
        . ' ' . escapeshellarg($root) . ' 2>&1'
    );
    check(
        '3 No nodes available no' === trim((string)$out),
        'a core without the policy picks as before and rethrows: got '
        . var_export($out, true)
    );

    if ($failures) {
        foreach ($failures as $f) {
            fwrite(STDERR, "FAIL: $f\n");
        }
        exit(1);
    }
    echo "capone-deploy-policy: $checks checks passed\n";
    exit(0);
}
