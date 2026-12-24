<?php
/**
 * What the LDAP pages say about domains, and the tables behind them.
 *
 *   - the forms have the field when the table has the column, and only then;
 *   - the form says before the save what a domain on this server will do;
 *   - the form and the list name the servers that nobody can use;
 *   - the answer of the save that gives a second server a domain says so, with
 *     those names and the number of accounts without a link;
 *   - no other save says it;
 *   - the update of the plugin adds the column and the table of past links;
 *   - it adds the setting of the list on the sign-in form, and keeps the value
 *     that is there.
 *
 * Usage: php tests/ldap-domain-page.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Base {
    /** The parent of LDAPDatabase. */
    class FOGBase
    {
        public static $DB;
        public static $FOGUser;
    }
}

namespace FOG\Items {
    /** Core's mark that a server can have a domain. */
    class User
    {
        const SIGN_IN_KEEPS_ACCOUNT = true;
    }
}

namespace FOG\Db {
    class SchemaReconciler
    {
        public static $calls = [];
        public static $orphans = true;
        public static function sweepOrphans($group)
        {
            self::$calls[] = "sweep $group";
            return self::$orphans;
        }
        public static function applyConstraints($group)
        {
            self::$calls[] = "apply $group";
            return true;
        }
    }
}

namespace FOG\Managers {
    /** The settings, by name. */
    class SettingManager
    {
        public static $rows = [];
        public function exists($name, $id = 0, $field = 'name')
        {
            return isset(self::$rows[$name]);
        }
        public function insertBatch($fields, $values)
        {
            foreach ($values as $row) {
                self::$rows[$row[0]] = array_combine($fields, $row);
            }
        }
    }
}

namespace FOG\Plugins\LDAP\Pages {
    /** The posted form. */
    function filter_input($type, $name)
    {
        return $_POST[$name] ?? null;
    }
}

namespace {
    $root = dirname(__DIR__);
    require $root . '/tests/stubs/fog-stubs.php';
    require $root . '/tests/stubs/page-stubs.php';

    use FOG\Base\FOGController;
    use FOG\Base\FOGManagerController;
    use FOG\Db\SchemaReconciler;
    use FOG\Items\Schema;
    use FOG\Managers\SettingManager;
    use FOG\Plugins\LDAP\Items\LDAP;
    use FOG\Plugins\LDAP\Managers\LDAPManager;
    use FOG\Plugins\LDAP\Pages\LDAPManagement;

    /** The LDAPServers rows as id => [name, domain], and the accounts. */
    class DomainPageDb
    {
        public static $column = true;
        public static $rows = [];
        public static $unlinked = 0;
        public static $broken = false;
        public $error = false;
        private $_rows = [];
        public function query($sql, $data = [], $bind = [])
        {
            $this->_rows = [];
            $this->error = self::$broken ? 'refused' : false;
            if (self::$broken) {
                $this->_rows = false;
            } elseif (false !== strpos($sql, "'lsdomain'")) {
                $this->_rows = [['n' => self::$column ? 1 : 0]];
            } elseif (false !== strpos($sql, '`lsDomain` AS `domain`')) {
                $rows = self::$rows;
                // What the page saved. A new server gets the id 9.
                foreach (FOGController::$saved as list($class, $row)) {
                    $rows[$row['id'] ?? 9] = [$row['name'], $row['domain'] ?? null];
                }
                foreach ($rows as $id => list($name, $domain)) {
                    $this->_rows[] = ['id' => $id, 'name' => $name, 'domain' => $domain];
                }
            } elseif (false !== strpos($sql, 'information_schema')) {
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
    foreach (['Util/LDAPDatabase', 'Items/LDAP', 'Items/LDAPIdentity', 'Items/LDAPPastLink', 'Hooks/LDAPPluginHook', 'Pages/LDAPManagement'] as $file) {
        require "$root/ldap/src/$file.php";
    }
    foreach (glob("$root/ldap/src/Managers/*.php") as $file) {
        require $file;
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
        $asked = new ReflectionProperty(LDAP::class, '_hasDomains');
        $asked->setAccessible(true);
        $asked->setValue(null, null);
    };
    FOGController::$DB = FOGManagerController::$DB = \FOG\Base\FOGBase::$DB = new DomainPageDb();
    PageStubBase::$HookManager = new DomainPageHooks();
    FOGController::$settings = ['FOG_PLUGIN_LDAP_PORTS' => '389,636'];
    $page = (new ReflectionClass(LDAPManagement::class))->newInstanceWithoutConstructor();
    // What a form or the list shows.
    $shown = static function ($name) use ($page) {
        $method = new ReflectionMethod(LDAPManagement::class, $name);
        $method->setAccessible(true);
        ob_start();
        $back = $method->invoke($page);
        return ob_get_clean() . (is_array($back) ? implode('', array_keys($back)) . implode('', $back) : '');
    };
    $forms = ['_addFields' => 0, 'ldapGeneral' => 1];
    FOGController::$stored[LDAP::class] = [1 => ['id' => 1, 'name' => 'a', 'domain' => 'example.org']];

    foreach ([1 => true, 0 => false] as $has) {
        DomainPageDb::$column = (bool)$has;
        $reset();
        foreach ($forms as $form => $id) {
            $page->obj = new LDAP($id);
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
        foreach (['ldapGeneral' => 'the form', 'index' => 'the list'] as $form => $where) {
            $html = $shown($form);
            $check("$label: $where " . ($says ? 'names the servers' : 'says nothing'), $says
                ? false !== strpos($html, $text)
                : false === strpos($html, 'Nobody can sign in'));
        }
    }
    DomainPageDb::$rows = [1 => ['a', 'example1'], 2 => ['b', 'example2'], 3 => ['old', null]];
    foreach (['an AJAX request' => [true, true], 'a request that wants no HTML' => [false, false]] as $label => list($ajax, $wants)) {
        PageStubBase::$ajax = $ajax;
        PageStubBase::$showhtml = $wants;
        $check("the list: $label gets no warning", 'the list' === $shown('index'));
    }
    PageStubBase::$ajax = false;
    PageStubBase::$showhtml = true;

    /*
     * Before the save. Server 1 is the one on the form.
     */
    $people = 'LDAP accounts that are not linked to a directory entry yet: 4. These people must sign in with the '
        . 'domain. FOG refuses them if another LDAP server has, or may have, a person with the same username.';
    $effect = 'Another LDAP server has a domain. With a domain here too, people sign in with their name and the domain, for example kim@example.com.';
    DomainPageDb::$unlinked = 4;
    foreach (
        [
            'another server has a domain' => [
                [1 => ['a', null], 2 => ['b', 'example2'], 3 => ['old <one>', null]],
                ['ldapGeneral' => 'old &lt;one&gt;', '_addFields' => 'a, old &lt;one&gt;']
            ],
            'no server has a domain' => [[1 => ['a', null], 2 => ['b', null]], []],
            'only this server has a domain' => [[1 => ['a', 'example1'], 2 => ['b', null]], ['_addFields' => 'b']],
            'every other server has a domain' => [[1 => ['a', null], 2 => ['b', 'example2']], ['ldapGeneral' => '', '_addFields' => 'a']]
        ] as $label => list(DomainPageDb::$rows, $says)
    ) {
        foreach ($forms as $form => $id) {
            $page->obj = new LDAP($id);
            $html = $shown($form);
            $names = empty($says[$form]) ? '' : " Nobody can then sign in through these LDAP servers, because they have no domain: $says[$form].";
            $check("before the save, $label: $form", isset($says[$form])
                ? false !== strpos($html, ">$effect$names $people</div>")
                : false === strpos($html, 'With a domain here'));
        }
    }
    DomainPageDb::$rows = [1 => ['a', null], 2 => ['b', 'example2']];
    DomainPageDb::$unlinked = 0;
    $page->obj = new LDAP(0);
    $check('before the save: no number when each account has a link', false !== strpos($shown('_addFields'), ': a.</div>'));

    /*
     * The answer of a save.
     */
    $save = static function ($id, $domain, array $rows, $unlinked) use ($page) {
        DomainPageDb::$rows = $rows;
        DomainPageDb::$unlinked = $unlinked;
        PageStubBase::$HookManager->listeners = FOGController::$saved = [];
        FOGController::$stored[LDAP::class] = [$id => ['id' => $id, 'name' => $rows[$id][0] ?? '', 'domain' => $rows[$id][1] ?? null]];
        $page->obj = new LDAP($id);
        $GLOBALS['tab'] = 'ldap-general';
        $_POST = ['ldap' => $rows[$id][0] ?? 'new', 'address' => 'dc', 'port' => '389'];
        if (null !== $domain) {
            $_POST['domain'] = $domain;
        }
        $id ? $page->editPost() : $page->addPost();
        return $page->answer;
    };
    $first = [1 => ['a', 'example1'], 2 => ['b', null], 3 => ['old', null]];
    $second = [2 => ['b', 'example2']] + $first;
    $now = ' Two or more servers now have a domain, so people sign in with their name and the domain, for example kim@example.com. '
        . 'Nobody can sign in through these LDAP servers, because they have no domain and other servers do: ';
    $check('the second domain: the whole message', [
        'msg' => "LDAP Server updated!{$now}old. $people",
        'title' => 'LDAP Server Update Success'
    ] === $save(2, 'example2', $first, 4));
    $check('the page stores the posted domain', 'example2' === (FOGController::$saved[0][1]['domain'] ?? null));
    $added = $save(0, 'example9', $first, 4);
    $check('a new server with the second domain', false !== strpos($added['msg'] ?? '', "{$now}b, old. $people"));
    $check('the page stores the domain of a new server', 'example9' === (FOGController::$saved[0][1]['domain'] ?? null));
    $check('no account without a link: no number', false === strpos($save(2, 'example2', $first, 0)['msg'], 'LDAP accounts'));
    $plain = 'LDAP Server updated!';
    $check('the first domain says nothing', $plain === $save(1, 'example1', [1 => ['a', null]], 4)['msg']);
    $check('a third domain says nothing', $plain === $save(3, 'example3', $second, 4)['msg']);
    $check('a form without the field keeps the domain', $plain === $save(1, null, $first, 4)['msg'] && 'example1' === FOGController::$saved[0][1]['domain']);
    $failed = $save(2, 'example1', $first, 4);
    $check('a save that failed says only why', false !== strpos($failed['error'] ?? '', 'Another LDAP server has this domain') && !isset($failed['msg']));

    // No test here can run the script. Core puts the headers in the order of
    // the fields, and the domain must be the one that slice() leaves out.
    preg_match_all('/\{data: \'(\w+)\'/', file_get_contents("$root/ldap/js/fog.ldap.export.js"), $exported);
    $check('the export has the domain, as its last column', 'domain' === end($exported[1]));
    $check('the domain is the last field', 'domain' === array_key_last((new ReflectionClass(LDAP::class))->getDefaultProperties()['databaseFields']));

    /*
     * The update of the plugin.
     */
    $steps = (new LDAPManager())->schema();
    // Many servers have no domain, and two servers never have the same one.
    $column = strstr($steps[35], '`lsDomain`');
    $check('the step of the column', false === strpos($column, 'NOT NULL') && false !== strpos($column, 'UNIQUE'));
    $check('the step of the table', true === $steps[36]() && 'ldapPastLink' === Schema::$lastCall[0]);
    // Only the domain can be missing, and no row is refused as a duplicate.
    $columns = array_combine(Schema::$lastCall[2], Schema::$lastCall[4]);
    $check('the columns of the table', ['plDomain'] === array_keys(array_filter($columns)) && [] === Schema::$lastCall[6]);
    $past = (new ReflectionClass('FOG\Plugins\LDAP\Items\LDAPPastLink'))->getDefaultProperties();
    $check('the model has those columns', array_values($past['databaseFields']) === array_keys($columns) && ['externalID'] === $past['databaseFieldsNotInt']);
    $check('the step of the foreign key', true === $steps[37]() && ['sweep ldap', 'apply ldap'] === SchemaReconciler::$calls);
    DomainPageDb::$broken = true;
    $check('the step of the table reports an error', 'refused' === $steps[36]());
    DomainPageDb::$broken = false;
    SchemaReconciler::$orphans = 'refused';
    $check('the step of the foreign key reports an error', 'refused' === $steps[37]());
    $key = 'FOG_PLUGIN_LDAP_LOGIN_LIST';
    $check('the step of the setting', true === $steps[38]() && '1' === (SettingManager::$rows[$key]['value'] ?? null));
    // The uninstall removes the settings of this category.
    $check('the category of the setting', 'Plugin: LDAP' === SettingManager::$rows[$key]['category']);
    SettingManager::$rows[$key]['value'] = '0';
    $steps[38]();
    $check('the step keeps the value that is there', '0' === SettingManager::$rows[$key]['value']);
    (new LDAPManager())->uninstall();
    $check('the uninstall drops the table', in_array('ldapPastLink', FOGManagerController::$uninstalled, true));

    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
