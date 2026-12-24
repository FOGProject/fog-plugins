<?php
/**
 * Just enough of FOG for a plugin's own classes to be loaded and called.
 *
 * The plugin classes worth testing hardest are the ones that decide
 * something -- a validation rule, a URL, a lookup -- and those decisions are
 * pure. What stops them being callable in a test is only that the class
 * bodies extend FOG base classes, so the file cannot even be parsed into
 * existence without them.
 *
 * These stubs exist so that stays the only obstacle. They are deliberately
 * NOT a reimplementation: get()/set() hold values, getSetting() reads a
 * fixture, and Schema records what it was asked for. Anything a test needs
 * beyond that is a sign the thing under test is not pure and should be
 * pinned by inspection instead.
 *
 * Declared in the SAME namespaces core declares them in --
 * FOG\Base\FOGController, FOG\Base\FOGManagerController, FOG\Items\Schema --
 * and deliberately NOT also under their bare global names.
 *
 * That is what makes the plugin tests a gate for the qualification sweep. A
 * plugin file still saying `extends FOGController` resolves nothing here and
 * fails to load, which is exactly what would happen on a real server once
 * fogproject retires the compatibility aliases (ADR 0013 §2). Adding a global
 * alias back would make these stubs kinder than production, and the test
 * suite would go green on code that cannot run.
 *
 * Requires no database, and no FOG checkout.
 *
 * PHP version 7.4+
 *
 * @category Tests
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Base {
    /**
     * Enough of FOGController for a model's class body to exist.
     */
    class FOGController
    {
        /**
         * The globalSettings fixture getSetting() reads.
         *
         * @var array
         */
        public static $settings = [];
        /**
         * The database handle. Null unless a test sets a fake.
         *
         * @var object|null
         */
        public static $DB;
        /**
         * The signed-in user. Null unless a test sets one.
         *
         * @var object|null
         */
        public static $FOGUser;
        /**
         * The values set on this object.
         *
         * @var array
         */
        protected $data = [];
        /**
         * Stored rows, by class then id. Empty unless a test sets one.
         *
         * @var array
         */
        public static $stored = [];
        /**
         * Loads a stored row, as core does for an id.
         *
         * @param mixed $id the id, or nothing for a new object
         */
        public function __construct($id = 0)
        {
            foreach (self::$stored[static::class][(int)$id] ?? [] as $key => $value) {
                $this->set($key, $value);
            }
        }
        /**
         * Whether the model declares a field. Core reads and writes no other.
         *
         * @param string $key the key
         *
         * @return bool
         */
        private function _knows($key)
        {
            $fields = $this->databaseFields ?? [];
            return !$fields
                || isset($fields[$key])
                || in_array($key, $this->additionalFields ?? [], true)
                // The stub's own, see assocAdded().
                || 'added' === $key;
        }
        /**
         * A row that was loaded has an id.
         *
         * @return bool
         */
        public function isValid()
        {
            return (int)$this->get('id') > 0;
        }
        /**
         * Read a value.
         *
         * @param string $key the key
         *
         * @return mixed
         */
        public function get($key)
        {
            return $this->_knows($key) ? $this->data[$key] ?? '' : false;
        }
        /**
         * Write a value.
         *
         * @param string $key   the key
         * @param mixed  $value the value
         *
         * @return self
         */
        public function set($key, $value)
        {
            if ($this->_knows($key)) {
                $this->data[$key] = $value;
            }
            return $this;
        }
        /**
         * Read a setting from the fixture.
         *
         * @param string $key the setting name
         *
         * @return mixed
         */
        public static function getSetting($key)
        {
            return self::$settings[$key] ?? '';
        }
        /**
         * FOGBase::aesdecrypt() returns its input when it holds no "|", which
         * is every plain key. That is the one behavior the stub keeps.
         *
         * @param string $encdata the stored value
         *
         * @return string
         */
        public static function aesdecrypt($encdata)
        {
            return $encdata;
        }
        /**
         * Every save() that reached core, as [class, values].
         *
         * @var array
         */
        public static $saved = [];
        /**
         * The id that save() gives a new row, as core does. 0 for none.
         *
         * @var int
         */
        public static $newId = 0;
        /**
         * Records the row. Nothing is stored: a test asserts on what save()
         * refuses, or on what was recorded.
         *
         * @return bool
         */
        public function save()
        {
            if (self::$newId && !$this->get('id')) {
                $this->data['id'] = self::$newId;
            }
            self::$saved[] = [static::class, $this->data];
            return true;
        }
        /**
         * Every destroy() that reached core, as [class, id].
         *
         * @var array
         */
        public static $destroyed = [];
        /**
         * Records the delete.
         *
         * @param string $key the key to destroy by
         *
         * @return self
         */
        public function destroy($key = 'id')
        {
            self::$destroyed[] = [static::class, $this->get($key)];
            return $this;
        }
        /**
         * Core groups a key in fives. The stub only has to give two spellings
         * of one key the same text.
         *
         * @param string $val the key
         *
         * @return string
         */
        public static function productKeyFormat($val)
        {
            return strtoupper(preg_replace('/[^A-Za-z0-9]/', '', (string)$val));
        }
        /**
         * Core reads the row again. The stub's row is already in hand.
         *
         * @return self
         */
        public function load()
        {
            return $this;
        }
        /**
         * Core's list of the links the next assocSetter() adds. A test sets
         * them as 'added'; the stub gives them back for the role link only.
         *
         * @param string $assocItem the association
         * @param string $alterItem the other end
         *
         * @return array
         */
        protected function assocAdded($assocItem, $alterItem = '')
        {
            return 'role' === $alterItem ? (array)($this->data['added'] ?? []) : [];
        }
        /**
         * Core's association setter. The stub has nothing to set.
         *
         * @return self
         */
        public function assocSetter()
        {
            return $this;
        }
    }
}

namespace FOG\Base {
    /**
     * Enough of FOGManagerController for a manager's class body to exist.
     */
    class FOGManagerController
    {
        /**
         * The database handle. Null unless a test sets a fake, so a manager
         * that queries without one fails loudly.
         *
         * @var object|null
         */
        public static $DB;
        /**
         * Every uninstall() call, as the table it would drop.
         *
         * @var array
         */
        public static $uninstalled = [];
        /**
         * Every insertBatch() call that reached core, as its values.
         *
         * @var array
         */
        public static $inserted = [];
        /**
         * The settings a test wants, by key.
         *
         * @var array
         */
        public static $settings = [];
        /**
         * Reads a setting.
         *
         * @param string $key the key
         *
         * @return string
         */
        public static function getSetting($key)
        {
            return self::$settings[$key] ?? '';
        }
        /**
         * Records the rows instead of storing them.
         *
         * @param array  $fields the fields
         * @param array  $values the rows
         * @param string $table  optional table override
         *
         * @return array
         */
        public function insertBatch($fields, $values, $table = null)
        {
            self::$inserted[] = $values;
            return [1, count($values)];
        }
        /**
         * Whether a row has the name. None has.
         *
         * @param string $name the name
         *
         * @return bool
         */
        public function exists($name)
        {
            return false;
        }
        /**
         * Records the drop instead of running one.
         *
         * @return bool
         */
        public function uninstall()
        {
            self::$uninstalled[] = $this->tablename ?? static::class;
            return true;
        }
        /**
         * Passes a createTable() call straight through.
         *
         * The real one (GH-1245) fills a default into every NOT NULL column that
         * has none, leaving the primary key, anything the model declares
         * required, and anything whose name ends in ID. It only ADDS -- a default
         * the caller passed explicitly always wins -- so a pass-through here
         * cannot mask an assertion about a default a manager sets deliberately,
         * which is what these tests check. Reimplementing the rule in the stub
         * would only give it somewhere to drift from.
         *
         * @return string
         */
        public function createTableSql(...$args)
        {
            // Qualified: this stub sits in FOG\Base and Schema is declared in
            // FOG\Items, so a bare name would resolve to FOG\Base\Schema and
            // find nothing. PHP falls back to the global namespace for
            // functions and constants, never for class names.
            return \FOG\Items\Schema::createTable(...$args);
        }
    }
}

namespace FOG\Items {
    /**
     * Captures what a manager asks for instead of building SQL.
     */
    class Schema
    {
        /**
         * The arguments of the last createTable() call.
         *
         * @var array
         */
        public static $lastCall = [];
        /**
         * What applyUpdates() reports as the error.
         *
         * @var string|null
         */
        public static $error = null;
        /**
         * Runs nothing and reports $error.
         *
         * @return array
         */
        public static function applyUpdates(...$args)
        {
            return ['applied' => 0, 'error' => self::$error];
        }
        /**
         * Records the call and returns a placeholder.
         *
         * @return string
         */
        public static function createTable(...$args)
        {
            self::$lastCall = $args;
            return 'CREATE TABLE ...';
        }
        /**
         * Core's statement.
         *
         * @param string $name the table
         *
         * @return string
         */
        public static function dropTable($name)
        {
            return sprintf('DROP TABLE IF EXISTS `%s`', $name);
        }
    }
}

namespace FOG\Base {
    /**
     * Enough of Hook for a hook's class body to exist and be driven.
     *
     * Hooks were unreachable from these tests until now: every one of them
     * extends this class, so none could be loaded at all, and everything a
     * hook decided had to be pinned by reading its source. That is the right
     * default for a hook whose job is to echo a form -- and the wrong one for
     * a hook that WRITES, where the branch taken decides whether rows survive.
     *
     * registerInstalled() records rather than registers, so a test can assert
     * which events a hook actually asked for.
     */
    class Hook
    {
        /**
         * Events this hook registered, as [event, method] pairs.
         *
         * @var array
         */
        public $registered = [];
        /**
         * What getClass() hands back, keyed by class name.
         *
         * @var array
         */
        public static $classes = [];
        /**
         * The scheme of the current boot, as core's FOGBase holds it.
         *
         * @var string
         */
        public static $httpproto = 'http';
        /**
         * Initialize.
         */
        public function __construct()
        {
        }
        /**
         * Records the registration.
         *
         * @param array $events the [event, method] pairs
         *
         * @return void
         */
        public function registerInstalled(array $events)
        {
            $this->registered = $events;
        }
        /**
         * Core adds one script for the page. The stub names it page.js.
         *
         * @param array $arguments the event's arguments
         * @param array $cases     the pages the plugin has a script for
         *
         * @return void
         */
        protected function injectPluginJS(&$arguments, array $cases)
        {
            $arguments['files'][] = 'page.js';
        }
        /**
         * Hands back a fixture, or a permissive default.
         *
         * @param string $class the class wanted
         * @param mixed  $id    optional id
         *
         * @return mixed
         */
        public static function getClass($class, $id = null)
        {
            if (isset(self::$classes[$class])) {
                $fixture = self::$classes[$class];

                return is_callable($fixture) ? $fixture($id) : $fixture;
            }

            return new StubItem($id);
        }
        /**
         * A no-op in tests; the real one throws on a bad token.
         *
         * @return void
         */
        public static function checkAuthAndCSRF()
        {
        }
    }
    /**
     * A stand-in that FORWARDS to whatever Hook::$classes has registered.
     *
     * Hook::getClass() above answers a name from that registry, and for a
     * long time that was the only way a plugin reached a collaborator -- so a
     * test could write `Hook::$classes['LocationAssociationManager'] =
     * $manager` and then assert on $manager->batches, because the plugin was
     * handed that very object.
     *
     * Plugins now write `new \FOG\Plugins\Location\Managers\
     * LocationAssociationManager()` (fogproject ADR 0043), which PHP resolves
     * for real and which cannot hand back somebody else's instance. So the
     * autoloader at the foot of this file materialises the missing class as a
     * subclass of THIS, whose every method forwards into the registered
     * fixture. The registry keeps working unchanged, and so does every test
     * that asserts on the object it registered.
     *
     * Unregistered, it is just a StubItem -- the permissive default
     * getClass() had.
     */
    class StubProxy extends StubItem
    {
        /**
         * The registered fixture, or null when there is none.
         *
         * @var StubItem|null
         */
        private $_target;
        /**
         * Resolves the fixture registered for this class's short name.
         *
         * @param mixed $id the id
         */
        public function __construct($id = null)
        {
            parent::__construct($id);
            $name = static::class;
            $short = substr($name, strrpos($name, '\\') + 1);
            $fixture = isset(Hook::$classes[$short])
                ? Hook::$classes[$short]
                : null;
            if (is_callable($fixture)) {
                $fixture = $fixture($id);
            }
            $this->_target = $fixture instanceof StubItem ? $fixture : null;
        }
        /**
         * Whether the record exists.
         *
         * @return bool
         */
        public function isValid()
        {
            return null === $this->_target
                ? parent::isValid()
                : $this->_target->isValid();
        }
        /**
         * Read a value.
         *
         * @param string $key the key
         *
         * @return mixed
         */
        public function get($key)
        {
            return null === $this->_target
                ? parent::get($key)
                : $this->_target->get($key);
        }
        /**
         * Records the batch against the fixture, so the test can see it.
         *
         * @param array $fields the columns
         * @param array $values the rows
         *
         * @return void
         */
        public function insertBatch($fields, $values)
        {
            if (null === $this->_target) {
                parent::insertBatch($fields, $values);
                return;
            }
            $this->_target->insertBatch($fields, $values);
        }
        /**
         * Returns a select box a form can render.
         *
         * @return string
         */
        public function buildSelectBox(...$args)
        {
            return null === $this->_target
                ? parent::buildSelectBox(...$args)
                : $this->_target->buildSelectBox(...$args);
        }
    }
    /**
     * A stand-in model that exists, has a name, and records writes.
     */
    class StubItem
    {
        /**
         * The id it was constructed with.
         *
         * @var mixed
         */
        public $id;
        /**
         * Whether isValid() answers true.
         *
         * @var bool
         */
        public $valid = true;
        /**
         * Every insertBatch() call made on it.
         *
         * @var array
         */
        public $batches = [];
        /**
         * Initialize.
         *
         * @param mixed $id the id
         */
        public function __construct($id = null)
        {
            $this->id = $id;
        }
        /**
         * Whether the record exists.
         *
         * @return bool
         */
        public function isValid()
        {
            return $this->valid;
        }
        /**
         * Read a value.
         *
         * @param string $key the key
         *
         * @return mixed
         */
        public function get($key)
        {
            return 'name' === $key ? 'StubName' : $this->id;
        }
        /**
         * Records the batch.
         *
         * @param array $fields the columns
         * @param array $values the rows
         *
         * @return void
         */
        public function insertBatch($fields, $values)
        {
            $this->batches[] = [$fields, $values];
        }
        /**
         * Returns a select box a form can render.
         *
         * @return string
         */
        public function buildSelectBox(...$args)
        {
            $name = $args[1] ?? '';

            return '<select name="' . $name . '"><option value=""></option>'
                . '</select>';
        }
    }
}

namespace FOG\Router {
    /**
     * Enough of Route to record a deletemass rather than perform one.
     */
    class Route
    {
        /**
         * Every deletemass() call, as [class, where].
         *
         * @var array
         */
        public static $deleted = [];
        /**
         * What queryParam() reads.
         *
         * @var array
         */
        public static $query = [];
        /**
         * Reads a query parameter of the routed request.
         *
         * @param string $name the parameter
         *
         * @return string|null
         */
        public static function queryParam($name)
        {
            return self::$query[$name] ?? null;
        }
        /**
         * Records the delete.
         *
         * @param string $class the class name
         * @param array  $where  the conditions
         *
         * @return void
         */
        public static function deletemass($class, $where)
        {
            self::$deleted[] = [$class, $where];
        }
        /**
         * Rows getList() returns, keyed by class name.
         *
         * @var array
         */
        public static $lists = [];
        /**
         * Returns the rows a test put in $lists for the class.
         *
         * @param string $class the class name
         * @param array  $where the conditions, ignored
         *
         * @return array
         */
        public static function getList($class, $where = [])
        {
            return self::$lists[$class] ?? [];
        }
        /**
         * Ids getIds() returns, keyed by class name.
         *
         * @var array
         */
        public static $ids = [];
        /**
         * The conditions of every getIds() call.
         *
         * @var array
         */
        public static $idsWhere = [];
        /**
         * Returns the ids a test put in $ids for the class.
         *
         * @param string $class the class name
         * @param array  $where the conditions, recorded in $idsWhere
         * @param string $field the field, ignored
         *
         * @return array
         */
        public static function getIds($class, $where = [], $field = 'id')
        {
            self::$idsWhere[] = $where;
            return self::$ids[$class] ?? [];
        }
    }
}

namespace FOG\Util {
    /**
     * Enough of SharedHostValues to feed a hint a fixed answer.
     */
    class SharedHostValues
    {
        /**
         * What forHostRows() returns, keyed by friendly key.
         *
         * @var array
         */
        public static $rows = [];
        /**
         * Returns the fixture.
         *
         * @return array
         */
        public static function forHostRows(...$args)
        {
            return self::$rows;
        }
        /**
         * Renders the info as text a test can assert on.
         *
         * @param array $info the info
         *
         * @return string
         */
        public static function hint($info)
        {
            if (empty($info['uniform'])) {
                return '(varies)';
            }

            return '' === (string)$info['value']
                ? '(empty on all)'
                : (string)$info['value'];
        }
    }

    // The autoloader below would make an empty StoredSecret, so
    // class_exists() would be true with no open(). The values in these tests
    // are unsealed, and core's open() returns such a value as it is. A test
    // that declares its own class keeps it.
    if (!class_exists(__NAMESPACE__ . '\\StoredSecret', false)) {
        class StoredSecret
        {
            public static function open($value)
            {
                return $value;
            }
        }
    }
}


namespace {
    /*
     * Materialise any FOG class a test did not declare itself.
     *
     * Scoped to the FOG\ prefix and registered last, so it can only answer a
     * name nothing else could: a plugin file the test require_once'd has
     * already declared its own classes and never reaches here. What reaches
     * here is the collaborator that file NAMES but the test never loaded,
     * which is exactly what Hook::getClass() used to cover.
     *
     * eval() rather than class_alias() because the proxy has to know its own
     * short name to find its fixture, and an alias reports the name of the
     * class it aliases, not the name it was reached by.
     */
    spl_autoload_register(
        function ($class) {
            if (0 !== strpos($class, 'FOG\\')) {
                return;
            }
            $cut = strrpos($class, '\\');
            eval(
                'namespace ' . substr($class, 0, $cut) . ';'
                . ' class ' . substr($class, $cut + 1)
                . ' extends \\FOG\\Base\\StubProxy {}'
            );
        }
    );
}
