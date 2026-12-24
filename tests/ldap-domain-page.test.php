<?php
/**
 * What the LDAP pages say about domains, and the tables behind them.
 *
 *   - the forms show the domain as text when the table has the column, and
 *     only then, and a posted domain is ignored;
 *   - a form without a domain says who sets it;
 *   - on FOG 1.8 only, the list has the button "Set the domains" for a user
 *     with full access, and its request refuses everybody else;
 *   - the answer of a save says which domains FOG set, and no other save does;
 *   - the update of the plugin adds the column and the table of past links.
 *
 * It runs as FOG 1.8 and as FOG 1.9, which has the list of domains.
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
    // One process holds one core, so FOG 1.9 runs in a child.
    if ('list-core' === ($argv[1] ?? '')) {
        class User
        {
            const SIGN_IN_KEEPS_ACCOUNT = true;
            const SIGN_IN_LOCAL = ':local';
        }
    } else {
        /** Core's mark that a server can have a domain. */
        class User
        {
            const SIGN_IN_KEEPS_ACCOUNT = true;
        }
    }
}

namespace FOG\Audit {
    class Audit
    {
        public static function record(array $row)
        {
        }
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
    $list = 'list-core' === ($argv[1] ?? '');
    $root = dirname(__DIR__);
    require $root . '/tests/stubs/fog-stubs.php';
    require $root . '/tests/stubs/page-stubs.php';

    use FOG\Auth\Authorization as PageAuthorization;
    use FOG\Base\FOGController;
    use FOG\Base\FOGManagerController;
    use FOG\Db\SchemaReconciler;
    use FOG\Items\Schema;
    use FOG\Managers\SettingManager;
    use FOG\Plugins\LDAP\Items\LDAP;
    use FOG\Plugins\LDAP\Managers\LDAPManager;
    use FOG\Plugins\LDAP\Pages\LDAPManagement;

    /** The LDAPServers rows as id => [name, domain, search base], and the accounts. */
    class DomainPageDb
    {
        public static $column = true;
        public static $rows = [];
        public static $broken = false;
        public static $refuse = false;
        public $error = false;
        public $errorCode = 0;
        private $_rows = [];
        public function transaction(callable $work)
        {
            $work();
        }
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
                // The new server that the page saved, see NewServer.
                foreach (FOGController::$saved as list($class, $row)) {
                    $rows += [$row['id'] => [$row['name'], null, $row['searchDN'] ?? '']];
                }
                foreach ($rows as $id => $row) {
                    $this->_rows[] = ['id' => $id, 'name' => $row[0], 'base' => $row[2] ?? '', 'domain' => $row[1]];
                }
            } elseif (0 === strpos($sql, 'UPDATE `LDAPServers`')) {
                if (self::$refuse) {
                    throw new \PDOException('SQLSTATE and a query');
                }
                foreach ($bind as $key => $domain) {
                    $id = (int)substr($key, 1);
                    self::$rows[$id] = [self::$rows[$id][0] ?? 'new', $domain];
                }
            } elseif (false !== strpos($sql, 'information_schema')) {
                $this->_rows = [['n' => 1]];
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
    PageStubBase::$buttons = true;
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
            $check("$form " . ($has ? 'has' : 'has not') . ' the domain', $has === (false !== strpos($html, 'id="domain"')));
            $check("$form has no input for it", false === strpos($html, 'name="domain"'));
            $says = $id ? 'example.org' : ($list ? 'FOG sets the domain from the search base when you save.' : 'None yet.');
            $check("$form shows the stored domain, or who sets it", $has === (false !== strpos($html, 'id="domain">' . $says . '</output>')) && $has === (false !== strpos($html, 'for="domain"')));
        }
    }
    FOGController::$stored[LDAP::class][1]['domain'] = '<b>';
    DomainPageDb::$column = true;
    $reset();
    $page->obj = new LDAP(1);
    $check('the domain is escaped', false !== strpos($shown('ldapGeneral'), 'id="domain">&lt;b&gt;</output>'));
    DomainPageDb::$rows = [1 => ['a', 'example1'], 2 => ['b', 'example2'], 3 => ['old', null]];
    foreach (['an AJAX request' => [true, true], 'a request that wants no HTML' => [false, false]] as $label => list($ajax, $wants)) {
        PageStubBase::$ajax = $ajax;
        PageStubBase::$showhtml = $wants;
        $check("the list: $label gets no button", 'the list' === $shown('index'));
    }
    PageStubBase::$ajax = false;
    PageStubBase::$showhtml = true;

    /*
     * What the form of a new server, the one of server 1 and the list say.
     */
    $hint = '"Set the domains" on the list of LDAP servers sets it.';
    $later = 'FOG sets the domain from the search base when you save.';
    // [the servers, the new form, the form, the list has the button]
    foreach (
        [
            'two servers, this one has no domain' => [[1 => ['a', null], 2 => ['b', 'example2']], 'None yet.', "None yet. $hint", true],
            'two servers, this one has a domain' => [[1 => ['a', 'example1'], 2 => ['b', null]], 'None yet.', 'example1', true],
            'every server has a domain' => [[1 => ['a', 'example1'], 2 => ['b', 'example2']], $later, 'example1', false],
            'the only server has no domain' => [[1 => ['a', null]], 'None yet.', 'None yet.', false]
        ] as $label => list(DomainPageDb::$rows, $new, $form, $button)
    ) {
        if ($list) {
            list($new, $form, $button) = [$later, 'example1' === $form ? $form : $later, false];
        } elseif ($button) {
            $new = "None yet. $hint";
        }
        $page->obj = new LDAP(0);
        $check("$label: the form of a new server", false !== strpos(html_entity_decode($shown('_addFields')), "id=\"domain\">$new</output>"));
        FOGController::$stored[LDAP::class] = [1 => ['id' => 1, 'name' => 'a', 'domain' => DomainPageDb::$rows[1][1]]];
        $page->obj = new LDAP(1);
        $check("$label: the form", false !== strpos(html_entity_decode($shown('ldapGeneral')), "id=\"domain\">$form</output>"));
        $html = $shown('index');
        $check("$label: the button of the list", $button === (false !== strpos($html, 'id="ldap-set-domains"')) && $button === (false !== strpos($html, 'alert-warning')));
        // The list closes before the row of the button, so it covers no text.
        $check("$label: the text", $button === (1 === preg_match('~each LDAP server\.<ul[^>]*><li>FOG cannot remove the domains again\.</li></ul><div class="clearfix"><button[^>]*float-end~', $html)));
        PageAuthorization::$full = false;
        $check("$label: no button without full access", false === strpos($shown('index'), 'ldap-set-domains'));
        PageAuthorization::$full = true;
    }
    $script = file_get_contents("$root/ldap/js/fog.ldap.list.js");
    $check('the script posts the button', false !== strpos($script, "$('#ldap-set-domains')") && false !== strpos($script, "'post', '../management/index.php?node=ldap&sub=setDomains'"));

    /*
     * The answer of a save.
     */
    // $base is the posted search base. The posted domain is always 'posted'.
    $save = static function ($id, $base, array $rows) use ($page) {
        DomainPageDb::$rows = $rows;
        PageStubBase::$HookManager->listeners = FOGController::$saved = [];
        FOGController::$stored[LDAP::class] = [$id => ['id' => $id, 'name' => $rows[$id][0] ?? '', 'domain' => $rows[$id][1] ?? null, 'searchDN' => $rows[$id][2] ?? '']];
        $page->obj = new LDAP($id);
        $GLOBALS['tab'] = 'ldap-general';
        $_POST = ['ldap' => $rows[$id][0] ?? 'new', 'address' => 'dc', 'port' => '389', 'searchDN' => $base, 'domain' => 'posted'];
        $id ? $page->editPost() : $page->addPost();
        return $page->answer;
    };
    FOGController::$newId = 9;
    $stored = static function () {
        return array_column(DomainPageDb::$rows, 1, 0);
    };
    $none = [1 => ['a', null, 'dc=a'], 2 => ['b', null, 'dc=b']];
    $first = [1 => ['a', 'example1', 'dc=a']] + $none;
    $second = [1 => $first[1], 2 => ['b', 'example2', 'dc=b']];
    $did = ' FOG set the domain of these LDAP servers: ';
    $said = static function (array $answer) {
        return substr($answer['msg'], strpos($answer['msg'], '!') + 1);
    };
    $check('a new server beside a domain', ($list ? "{$did}b (b), new (new)." : '') === $said($save(0, 'dc=new', $first)));
    $check('the page stores no posted domain', ['a' => 'example1', 'b' => $list ? 'b' : null] + ($list ? ['new' => 'new'] : []) === $stored() && !isset(FOGController::$saved[0][1]['domain']));
    $check('a new server beside two without a domain', ($list ? "{$did}a (a), b (b), new (new)." : '') === $said($save(0, 'dc=new', $none)));
    $check('the first server', ($list ? "{$did}new (new)." : '') === $said($save(0, 'dc=new', [])));
    $check('a third server', "{$did}new (new)." === $said($save(0, 'dc=new', $second)));
    $plain = 'LDAP Server updated!';
    $check('an edit without another domain says nothing', $plain === $save(1, 'ou=x,dc=a', $second)['msg'] && 'example1' === FOGController::$saved[0][1]['domain']);
    $check('an edit with another domain says so', "$plain{$did}a (c)." === $save(1, 'dc=c', $second)['msg'] && 'c' === FOGController::$saved[0][1]['domain']);
    DomainPageDb::$refuse = true;
    $late = ' FOG could not set the domain of every LDAP server now.';
    $check('a new server whose domain failed is stored, and the answer has no query', $late === $said($save(0, 'dc=new', $second)));
    DomainPageDb::$refuse = false;

    /*
     * The button.
     */
    $press = static function (array $rows) use ($page) {
        DomainPageDb::$rows = $rows;
        PageStubBase::$HookManager->listeners = FOGController::$saved = [];
        $page->setDomainsPost();
        return $page->answer;
    };
    $every = 'Every LDAP server has a domain.';
    $check('the button sets the domains', [
        'msg' => "$every{$did}a (a), b (b).", 'title' => 'Set the Domains Success'
    ] === $press($none) && ['a' => 'a', 'b' => 'b'] === $stored());
    $check('a second click changes nothing', $every === $press($second)['msg'] && ['a' => 'example1', 'b' => 'example2'] === $stored());
    PageAuthorization::$full = false;
    $failed = $press($none);
    $check('without full access: 403', isset($failed['error']) && [403, false] === $page->failure && ['a' => null, 'b' => null] === $stored());
    PageAuthorization::$full = true;
    DomainPageDb::$refuse = true;
    $failed = $press($none);
    DomainPageDb::$refuse = false;
    $check('an error of the database is a server fault', 'The database did not store the change. Try again.' === $failed['error'] && [0, true] === $page->failure);
    PageAuthorization::$admin = false;
    $failed = $press($none);
    PageAuthorization::$admin = true;
    $list || $check('a refusal says why', false !== strpos($failed['error'] ?? '', 'no administrator could sign in') && [409, false] === $page->failure && ['a' => null, 'b' => null] === $stored());
    // Core runs fooPost() only when the page has a public method foo() too.
    // Without one it shows the list, and the button does nothing.
    foreach (glob("$root/ldap/js/*.js") as $file) {
        preg_match_all("/'post',\s*'[^']*[?&]node=ldap&sub=(\w+)/", file_get_contents($file), $subs);
        foreach ($subs[1] as $sub) {
            $check("core finds sub=$sub of " . basename($file), is_callable([$page, $sub]) && is_callable([$page, $sub . 'Post'])
                && !(new ReflectionMethod($page, $sub))->isStatic());
            $posted[] = $sub;
        }
    }
    $check('the button is one of them', in_array('setDomains', $posted ?? [], true));
    $page->setDomains();
    $check('a GET goes to the list', ['../management/index.php?node=ldap&sub=list', 302] === PageStubBase::$redirect);
    FOGController::$newId = 0;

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
    // tests/ldap-derived-domain.test.php runs the last step.
    $check('the last step', 38 === array_key_last($steps));
    $key = 'FOG_PLUGIN_LDAP_KERBEROS_REDIRECT';
    (new LDAPManager())->seedSettings();
    $check('a setting is seeded', '0' === (SettingManager::$rows[$key]['value'] ?? null));
    $check('no setting hides the list of domains', !isset(SettingManager::$rows['FOG_PLUGIN_LDAP_LOGIN_LIST']));
    // The uninstall removes the settings of this category.
    $check('the category of the setting', 'Plugin: LDAP' === SettingManager::$rows[$key]['category']);
    SettingManager::$rows[$key]['value'] = '1';
    (new LDAPManager())->seedSettings();
    $check('the seed keeps the value that is there', '1' === SettingManager::$rows[$key]['value']);
    (new LDAPManager())->uninstall();
    $check('the uninstall drops the table', in_array('ldapPastLink', FOGManagerController::$uninstalled, true));

    if (!$list) {
        exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' list-core 2>&1', $out, $status);
        $check('the same on FOG 1.9: ' . implode("\n", $out), 0 === $status);
    }

    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
