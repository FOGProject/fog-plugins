<?php
/**
 * What the LDAP pages say about domains.
 *
 *   - the forms have the field when the table has the column, and only then;
 *   - the form and the list name the servers that nobody can use;
 *   - the answer of the save that gives a second server a domain says so, with
 *     those names and the number of accounts without a link;
 *   - no other save says it.
 *
 * Usage: php tests/ldap-domain-page.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Base {
    /** The parent of LDAPDatabase. */
    class FOGBase
    {
        public static $DB;
    }
}

namespace {
    $root = dirname(__DIR__);
    require $root . '/tests/stubs/fog-stubs.php';
    require $root . '/tests/stubs/page-stubs.php';

    /** The LDAPServers rows as id => [name, domain], and the accounts. */
    class DomainPageDb
    {
        public static $column = true;
        public static $rows = [];
        public static $unlinked = 0;
        private $_rows = [];
        public function query($sql, $data = [], $bind = [])
        {
            $this->_rows = [];
            if (false !== strpos($sql, "'lsdomain'")) {
                $this->_rows = [['n' => self::$column ? 1 : 0]];
            } elseif (false !== strpos($sql, '`lsDomain` AS `domain`')) {
                foreach (self::$rows as $id => list($name, $domain)) {
                    $this->_rows[] = ['id' => $id, 'name' => $name, 'domain' => $domain];
                }
            } elseif (false !== strpos($sql, "'ldapidentity'")) {
                $this->_rows = [['n' => 1]];
            } elseif (false !== strpos($sql, '`liID` IS NULL')) {
                $this->_rows = [['n' => self::$unlinked]];
            }
            return $this;
        }
        public function fetch($type = '', $how = '')
        {
            return $this;
        }
        public function get()
        {
            return $this->_rows;
        }
    }
    /** Core's hook manager: the listeners of an event. */
    class DomainPageHooks
    {
        public $listeners = [];
        public function register($event, $listener)
        {
            $this->listeners[$event][] = $listener;
            return $this;
        }
        public function processEvent($event, $arguments = [])
        {
            foreach ($this->listeners[$event] ?? [] as $listener) {
                $listener($arguments);
            }
        }
    }
    foreach (['Util/LDAPDatabase', 'Items/LDAP', 'Items/LDAPIdentity', 'Hooks/LDAPPluginHook', 'Pages/LDAPManagement'] as $file) {
        require "$root/ldap/src/$file.php";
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
    $reset = static function () {
        foreach (['LDAP' => '_hasDomains', 'LDAPIdentity' => '_installed'] as $class => $name) {
            $class = new ReflectionClass('FOG\Plugins\LDAP\Items\\' . $class);
            if ($class->hasProperty($name)) {
                $asked = $class->getProperty($name);
                $asked->setAccessible(true);
                $asked->setValue(null, null);
            }
        }
    };
    \FOG\Base\FOGController::$DB = \FOG\Base\FOGBase::$DB = new DomainPageDb();
    PageStubBase::$HookManager = new DomainPageHooks();
    \FOG\Base\FOGController::$settings = ['FOG_PLUGIN_LDAP_PORTS' => '389,636'];
    $class = 'FOG\Plugins\LDAP\Pages\LDAPManagement';
    $page = (new ReflectionClass($class))->newInstanceWithoutConstructor();
    $call = static function ($name, ...$args) use ($class, $page) {
        if (!method_exists($class, $name)) {
            return null;
        }
        $method = new ReflectionMethod($class, $name);
        $method->setAccessible(true);
        return $method->invoke($page, ...$args);
    };
    $shown = static function ($name) use ($call) {
        ob_start();
        $back = $call($name);
        return ob_get_clean() . (is_array($back) ? implode('', array_keys($back)) . implode('', $back) : '');
    };
    \FOG\Base\FOGController::$stored['FOG\Plugins\LDAP\Items\LDAP'] = [1 => ['id' => 1, 'name' => 'a', 'domain' => 'example.org']];

    foreach ([1 => true, 0 => false] as $has) {
        DomainPageDb::$column = (bool)$has;
        $reset();
        foreach (['_addFields' => 0, 'ldapGeneral' => 1] as $form => $id) {
            $page->obj = new \FOG\Plugins\LDAP\Items\LDAP($id);
            $html = $shown($form);
            $check("$form " . ($has ? 'has' : 'has not') . ' the field', $has === (false !== strpos($html, 'name="domain"')));
            $check("$form shows the stored domain", ($has && $id) === (false !== strpos($html, 'value="example.org"')));
        }
    }
    DomainPageDb::$column = true;
    $reset();
    $text = 'Nobody can sign in through these LDAP servers, because they have no domain and other servers do: old &lt;one&gt;, new.';
    foreach (
        [
            'two domains' => [true, ['a', 'example1'], ['b', 'example2'], ['old <one>', null], ['new', '']],
            'one domain' => [false, ['a', 'example1'], ['old <one>', null], ['new', null]],
            'a domain on each server' => [false, ['a', 'example1'], ['b', 'example2']]
        ] as $label => $rows
    ) {
        $says = array_shift($rows);
        DomainPageDb::$rows = array_combine(range(1, count($rows)), $rows);
        foreach (['ldapGeneral' => 'the form', '_showLeftOut' => 'the warning'] as $form => $where) {
            $html = $shown($form);
            $check("$label: $where " . ($says ? 'names the servers' : 'says nothing'), $says
                ? false !== strpos($html, $text)
                : false === strpos($html, 'Nobody can sign in'));
        }
    }
    $source = file_get_contents("$root/ldap/src/Pages/LDAPManagement.php");
    $check('the list shows the warning, and an AJAX request does not', 1 === preg_match(
        '/public function index\(\.\.\.\$args\)\s*\{[^}]*if \(!self::\$ajax && false !== self::\$showhtml\) \{\s*self::_showLeftOut\(\);\s*\}\s*parent::index\(/',
        $source
    ));

    // The answer of a save.
    $answer = static function (array $before, array $after, $unlinked, $works = true) use ($call) {
        DomainPageDb::$rows = $before;
        DomainPageDb::$unlinked = $unlinked;
        PageStubBase::$HookManager->listeners = [];
        $call('_saveAndTell', static function () use ($after, $works) {
            DomainPageDb::$rows = $after;
            return $works;
        }, 'LDAP_EDIT_SUCCESS');
        $msg = json_encode(['msg' => 'LDAP Server updated!', 'title' => 'T']);
        PageStubBase::$HookManager->processEvent('LDAP_EDIT_SUCCESS', ['msg' => &$msg]);
        return json_decode($msg, true);
    };
    $first = [1 => ['a', 'example1'], 2 => ['b', null], 3 => ['old', null]];
    $second = [2 => ['b', 'example2']] + $first;
    $check('the second domain: the whole message', [
        'msg' => 'LDAP Server updated! Two or more servers now have a domain, so people sign in with their name and the domain, '
            . 'for example kim@example.com. Nobody can sign in through these LDAP servers, because they have no domain and other '
            . 'servers do: old. LDAP accounts that are not linked to a directory yet: 4. Their owners must sign in with the domain, '
            . 'and FOG refuses them while another server can have the same name.',
        'title' => 'T'
    ] === $answer($first, $second, 4));
    $check('no account without a link: no number', false === strpos($answer($first, $second, 0)['msg'], 'not linked'));
    $plain = 'LDAP Server updated!';
    $check('the first domain says nothing', $plain === $answer([1 => ['a', null]], [1 => ['a', 'example1']], 4)['msg']);
    $check('a third domain says nothing', $plain === $answer($second, [3 => ['old', 'example3']] + $second, 4)['msg']);
    $check('a save that failed says nothing', $plain === $answer($first, $second, 4, false)['msg']);
    foreach (['LDAP_ADD_SUCCESS', 'LDAP_EDIT_SUCCESS'] as $event) {
        $check("the save of the page tells $event", 1 === substr_count($source, "}, '$event');"));
    }
    $check('both saves take the posted domain', 2 === preg_match_all('/self::_setDomain\(\$(?:LDAP|this->obj)\);/', $source));

    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
