<?php
/**
 * A value for many hosts is a mass edit, never a group push.
 *
 * The ou plugin, which Directory Groups is a port of, shipped a second hook
 * file whose only job was to set one value on every member of a group. ADR
 * 0038 decision 13 replaces it with a HOST_MASSEDIT_* contribution, and the
 * reason is not tidiness:
 *
 *   1. It was a COPY, not a grant. The hook read the membership at the
 *      instant the button was pressed and wrote a row per member, so a host
 *      added to the group afterward got nothing and a host removed kept what
 *      it had.
 *   2. It ALWAYS CLOBBERED. Every save ran a deletemass over every member
 *      before inserting, so there was no way to express "leave this host
 *      alone" -- the form had no such state to offer. Saving the tab to
 *      change one host's value wiped it from all of them.
 *
 * It is not a grant because an OU is single-valued per host. A grant is a SET
 * that several groups union into, and unioning two OUs means nothing.
 *
 * WHAT THIS DRIVES:
 *
 *   1. Directory Groups ships no group hook, and no hook writes an
 *      association across a group's membership. Adding one would restore
 *      both defects at once.
 *   2. The host hook registers BOTH mass-edit events. Registering only the
 *      field event ships a control that renders, submits, and silently does
 *      nothing.
 *   3. 'leave' writes nothing at all. This is the whole point of the
 *      three-state model, and the one state the old hook could not express.
 *   4. 'set' with an id that does not exist THROWS. Treating it as a clear
 *      would strip the value off every selected host, which is the old
 *      clobber arriving by a new route.
 *   5. 'clear' removes the selected hosts and adds nothing.
 *   6. The value control is rendered empty and named `value[<key>]`, and the
 *      plugin draws no action control of its own -- a two-state field in a
 *      mass edit is the defect the design exists to prevent.
 *
 * Usage: php tests/group-push-became-mass-edit.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Items {
    /**
     * Records what a mass edit does to a core group's hosts.
     */
    class Group
    {
        public static $calls = [];
        private $_id;

        public function __construct($id = 0)
        {
            $this->_id = (int)$id;
        }
        public function isValid()
        {
            return $this->_id > 0;
        }
        public function addHost($hostIDs)
        {
            self::$calls[] = ['add', $this->_id, $hostIDs];
            return $this;
        }
        public function removeHost($hostIDs)
        {
            self::$calls[] = ['remove', $this->_id, $hostIDs];
            return $this;
        }
        public function save()
        {
            return true;
        }
    }
}

namespace {
    $root = dirname(__DIR__);
    $fails = [];

    if (!function_exists('_')) {
        /**
         * Stand-in for gettext.
         *
         * @param string $s the string
         *
         * @return string
         */
        function _($s)
        {
            return $s;
        }
    }

    /**
     * Asserts a condition.
     *
     * @param string $label what is being checked
     * @param bool   $cond  the condition
     *
     * @return bool
     */
    function check($label, $cond)
    {
        global $fails;
        if (!$cond) {
            $fails[] = $label;
        }

        return (bool)$cond;
    }

    require_once __DIR__ . '/stubs/fog-stubs.php';

    // --------------------------------------------------- 1. no group push

    foreach (
        [
            'directorygroups/src/Hooks/AddDirectoryGroupsGroup.php',
            'directorygroups/js/fog.directorygroups.group.edit.js',
        ] as $rel
    ) {
        check("$rel is not shipped", !file_exists($root . '/' . $rel));
    }

    // No hook may write an association over a group's membership. The old hook
    // did it this way: resolve the members, then deletemass.
    foreach (glob($root . '/*/src/Hooks/*.php') as $file) {
        $code = preg_replace('#/\*.*?\*/#s', '', (string)file_get_contents($file));
        $code = (string)preg_replace('#//[^\n]*#', '', (string)$code);
        if (false === strpos($code, "get('hosts')")
            && false === strpos($code, "'groupassociation'")
        ) {
            continue;
        }
        check(
            basename($file) . ' does not deletemass over a group membership',
            false === strpos($code, 'deletemass')
        );
    }

    // ----------------------------------------------------- 2. both events

    require_once $root . '/directorygroups/src/Hooks/AddDirectoryGroupsHost.php';
    $hook = new \FOG\Plugins\DirectoryGroups\Hooks\AddDirectoryGroupsHost();
    $key = 'directorygroups';

    $events = array_column($hook->registered, 0);
    check('registers HOST_MASSEDIT_FIELDS', in_array('HOST_MASSEDIT_FIELDS', $events, true));
    check('registers HOST_MASSEDIT_APPLY', in_array('HOST_MASSEDIT_APPLY', $events, true));

    /**
     * The membership queries of the hook. The selection is in core group 21.
     */
    $db = new class {
        public $shared = ['n' => 0, 'd' => 0, 'v' => ''];
        private $_sql = '';

        public function query($sql, $data = [], $binds = [])
        {
            $this->_sql = $sql;
            return $this;
        }
        public function fetch($type = '', $all = '')
        {
            return $this;
        }
        public function get($field = '')
        {
            if (false !== strpos($this->_sql, 'COUNT(DISTINCT')) {
                return $this->shared[$field];
            }
            return [['g' => '21']];
        }
    };
    \FOG\Base\Hook::$DB = $db;

    // ------------------------------------------------- 3. the field it offers

    $hostIDs = [1, 2, 3];
    $render = static function () use ($hook, &$hostIDs) {
        $fields = [];
        $args = ['fields' => &$fields, 'hostIDs' => &$hostIDs];
        $hook->massEditFields($args);
        return $fields;
    };

    // SharedHostValues::hint() of the stub reads the info that the hook made.
    $fields = $render();
    if (check('contributes a field', isset($fields[$key]))) {
        $input = (string)$fields[$key]['input'];
        check("names its control value[$key]", false !== strpos($input, 'name="value[' . $key . ']"'));
        check('reports a mixed selection as (varies)', '(varies)' === $fields[$key]['hint']);
        check('does not draw its own action control', false === strpos($input, 'action['));
        check('renders its control with no value preselected', false === strpos($input, 'selected'));
    }

    // A uniform selection reports the NAME, not the raw id.
    $db->shared = ['n' => 3, 'd' => 1, 'v' => '7'];
    $fields = $render();
    check(
        'reports a uniform selection by name rather than by id',
        isset($fields[$key]) && 'StubName' === $fields[$key]['hint']
    );

    // ------------------------------------------------------- 4. applying it

    /**
     * Runs one apply and returns what it did to the core groups.
     *
     * @return array [calls, threw]
     */
    $apply = static function (array $action, array $hostIDs = [1, 2, 3], $missing = false) use ($hook, $key) {
        \FOG\Items\Group::$calls = [];
        \FOG\Base\Hook::$classes = [
            'DirectoryGroups' => static function ($id) use ($missing) {
                $item = new class ($id) extends \FOG\Base\StubItem {
                    public function get($field)
                    {
                        return 'groupID' === $field ? 11 : parent::get($field);
                    }
                };
                $item->valid = !$missing;
                return $item;
            },
        ];
        $actions = [$key => $action];
        $args = ['hostIDs' => &$hostIDs, 'actions' => &$actions];
        $threw = false;
        try {
            $hook->massEditApply($args);
        } catch (\Exception $e) {
            $threw = true;
        }
        \FOG\Base\Hook::$classes = [];

        return [\FOG\Items\Group::$calls, $threw];
    };

    // 'leave' writes NOTHING. The state the old hook could not express.
    list($calls, $threw) = $apply(['action' => 'leave', 'value' => '']);
    check('leave writes nothing', [] === $calls && !$threw);

    list($calls, $threw) = $apply(['action' => 'set', 'value' => '5']);
    check(
        'set adds the selection to the core group of the OU',
        [['add', 11, [1, 2, 3]]] === $calls && !$threw
    );

    // 'set' naming something that does not exist THROWS. Falling through to
    // the remove would clear the value on every selected host.
    list($calls, $threw) = $apply(['action' => 'set', 'value' => '99'], [1, 2, 3], true);
    check('set of a missing record throws', $threw);
    check('set of a missing record writes nothing', [] === $calls);

    list($calls, $threw) = $apply(['action' => 'clear', 'value' => '']);
    check('clear removes the selection and adds nothing', [['remove', 21, [1, 2, 3]]] === $calls && !$threw);

    // An empty selection is not an instruction to change every host.
    list($calls, $threw) = $apply(['action' => 'set', 'value' => '5'], []);
    check('writes nothing when the selection is empty', [] === $calls);

    if (count($fails)) {
        echo 'FAIL (' . count($fails) . "):\n";
        foreach ($fails as $why) {
            echo "  - $why\n";
        }
        exit(1);
    }

    echo "ok  group push became mass edit\n";
    exit(0);
}
