<?php
/**
 * What the LDAP pages say about domains, and the tables behind them.
 *
 *   - the forms show the domain as text when the table has the column, and
 *     only then, and a posted domain is ignored;
 *   - a form without a domain says what the domains will do;
 *   - the form and the list name the servers that nobody can use;
 *   - the list has the button "Set the domains" for a user with full access,
 *     and its request refuses everybody else;
 *   - the answer of a save says which domains FOG set, and what changes for
 *     the people when sign-in with a domain starts;
 *   - no other save says it;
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

    /** The LDAPServers rows as id => [name, domain, search base, realm], and the accounts. */
    class DomainPageDb
    {
        public static $column = true;
        public static $rows = [];
        public static $unlinked = 0;
        /** The LDAP accounts, and the accounts of the links. */
        public static $accounts = [];
        public static $links = [];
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
                    $this->_rows[] = ['id' => $id, 'name' => $row[0], 'base' => $row[2] ?? '', 'domain' => $row[1], 'kerberos' => isset($row[3]) ? '1' : '0', 'realms' => $row[3] ?? ''];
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
            } elseif (false !== strpos($sql, '`liID` IS NULL')) {
                $this->_rows = [['n' => self::$unlinked]];
            } elseif (false !== strpos($sql, 'SELECT `uId` AS `id` FROM `users`')) {
                foreach (self::$accounts as $user) {
                    $this->_rows[] = ['id' => $user];
                }
            } elseif (false !== strpos($sql, 'AS `user` FROM `ldapIdentity`')) {
                foreach (self::$links as $user) {
                    $this->_rows[] = ['server' => 1, 'user' => $user];
                }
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
            $says = $id ? 'example.org' : 'FOG sets the domain from the search base when you save.';
            $check("$form shows the stored domain, or who sets it", $has === (false !== strpos($html, 'id="domain">' . $says . '</output>')) && $has === (false !== strpos($html, 'for="domain"')));
        }
    }
    FOGController::$stored[LDAP::class][1]['domain'] = '<b>';
    DomainPageDb::$column = true;
    $reset();
    $page->obj = new LDAP(1);
    $check('the domain is escaped', false !== strpos($shown('ldapGeneral'), 'id="domain">&lt;b&gt;</output>'));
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
        $check("the list: $label gets no warning and no button", 'the list' === $shown('index'));
    }
    PageStubBase::$ajax = false;
    PageStubBase::$showhtml = true;

    /*
     * What the domains will do, on the form of server 1, of a new server and
     * on the list.
     */
    $people = 'LDAP accounts that are not linked to a directory entry yet: 4. With two or more domains these people must '
        . 'sign in with the domain. FOG refuses them if another LDAP server has, or may have, a person with the same username.';
    $effect = $list
        ? 'When every LDAP server has a domain, people choose their domain on the Directory sign-in page.'
        : 'When two or more LDAP servers have a domain, people sign in with their name and the domain, for example kim@example.com.';
    $hint = '"Set the domains" on the list of LDAP servers sets it.';
    $forGood = 'FOG cannot remove the domains again.';
    DomainPageDb::$unlinked = 4;
    foreach (
        [
            'two servers, this one has no domain' => [[1 => ['a', null], 2 => ['b', 'example2']], true, true],
            'two servers, this one has a domain' => [[1 => ['a', 'example1'], 2 => ['b', null]], false, true],
            'every server has a domain' => [[1 => ['a', 'example1'], 2 => ['b', 'example2']], false, false],
            'the only server has no domain' => [[1 => ['a', null]], true, $list],
            'no server' => [[], null, false]
        ] as $label => list(DomainPageDb::$rows, $none, $button)
    ) {
        $page->obj = new LDAP(0);
        $check("$label: the form of a new server", false !== strpos($shown('_addFields'), ">$effect $people</div>"));
        if (null !== $none) {
            FOGController::$stored[LDAP::class] = [1 => ['id' => 1, 'name' => 'a', 'domain' => DomainPageDb::$rows[1][1]]];
            $page->obj = new LDAP(1);
            $html = html_entity_decode($shown('ldapGeneral'));
            $check("$label: the form", $none === (false !== strpos($html, 'id="domain">None yet.')) && $none === (false !== strpos($html, ">$effect $people</div>")));
            $check("$label: the form names the button", ($none && $button) === (false !== strpos($html, $hint)));
        }
        $html = $shown('index');
        $check("$label: the button of the list", $button === (false !== strpos($html, 'id="ldap-set-domains"')) && $button === (false !== strpos($html, $effect . (count(DomainPageDb::$rows) > 1 ? " $people" : '') . " $forGood<button")));
        PageAuthorization::$full = false;
        $check("$label: no button without full access", false === strpos($shown('index'), 'ldap-set-domains'));
        PageAuthorization::$full = true;
    }
    DomainPageDb::$rows = [1 => ['a', null], 2 => ['b', 'example2']];
    DomainPageDb::$unlinked = 0;

    // Only the sentences that apply stand beside the button.
    $bases = 'The search bases of b and a are the same, or one is inside the other. ';
    $realms = 'b and a share a Kerberos realm: CORP. With a domain on both, Kerberos sign-in stops for it. ';
    $copy = 'If b is a copy of the same directory, add its address to a instead. ';
    $other = 'iPXE, the API and FOS then need the name with the domain for an LDAP account that is linked to no server, or to more than one. ';
    foreach (
        [
            'nothing' => [['dc=a'], ['dc=b'], 0, [], [], ''],
            'a copy' => [['dc=a'], ['ou=x,dc=a'], 0, [], [], $bases . $copy],
            'a shared realm' => [['dc=a', 'CORP'], ['dc=b', 'CORP'], 0, [], [], $realms . $copy],
            'accounts without a link' => [['dc=a'], ['dc=b'], 4, [], [], "$people "],
            'an account with one link' => [['dc=a'], ['dc=b'], 0, [3], [3], ''],
            'an account with no link now' => [['dc=a'], ['dc=b'], 0, [3], [], $other],
            'an account with two links' => [['dc=a'], ['dc=b'], 0, [3], [3, 3], $other],
            'everything' => [['dc=a', 'CORP'], ['dc=a', 'CORP'], 4, [3], [], $bases . $realms . $copy . "$people $other"]
        ] as $label => list($a, $b, DomainPageDb::$unlinked, DomainPageDb::$accounts, DomainPageDb::$links, $says)
    ) {
        DomainPageDb::$rows = [1 => ['a', null, $a[0], $a[1] ?? null], 2 => ['b', null, $b[0], $b[1] ?? null]];
        $check("the button warns of $label", false !== strpos($shown('index'), "$effect $says$forGood<button"));
    }
    DomainPageDb::$accounts = DomainPageDb::$links = [];
    DomainPageDb::$unlinked = 0;
    DomainPageDb::$rows = [1 => ['a', null], 2 => ['b', 'example2']];
    $page->obj = new LDAP(0);
    $check('no number when each account has a link', false !== strpos($shown('_addFields'), ">$effect</div>"));
    $script = file_get_contents("$root/ldap/js/fog.ldap.list.js");
    $check('the script posts the button', false !== strpos($script, "$('#ldap-set-domains')") && false !== strpos($script, "'post', '../management/index.php?node=ldap&sub=setDomains'"));

    /*
     * The answer of a save.
     */
    // $base is the posted search base. The posted domain is always 'posted'.
    $save = static function ($id, $base, array $rows, $unlinked) use ($page) {
        DomainPageDb::$rows = $rows;
        DomainPageDb::$unlinked = $unlinked;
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
    $not = ' FOG set no domain for this LDAP server.';
    $button = ' "Set the domains" on the list of LDAP servers sets one for every server. '
        . 'People then type the domain to sign in, for example kim@example.com.';
    // The list needs a domain on the only server, or two. Typed domains need two.
    $two = $list ? '' : ' Two or more servers now have a domain, so people sign in with their name and the domain, for example kim@example.com.';
    $one = $list ? ' People choose their domain on the Directory sign-in page.' : '';
    $answer = $save(0, 'dc=new', $first, 4);
    $check('a new server beside a domain, and accounts without a link', "$not $people" . ($list ? '' : $button) === substr($answer['msg'], strpos($answer['msg'], '!') + 1) && ['a' => 'example1', 'b' => null] === $stored());
    $answer = $save(0, 'dc=new', $first, 0);
    $check('a new server beside a domain', ($list ? "{$did}b (b), new (new).$one" : $not . $button) === substr($answer['msg'], strpos($answer['msg'], '!') + 1));
    $check('the page stores no posted domain', ['a' => 'example1', 'b' => $list ? 'b' : null] + ($list ? ['new' => 'new'] : []) === $stored() && !isset(FOGController::$saved[0][1]['domain']));
    $answer = $save(0, 'dc=new', $none, 0);
    $check('a new server beside two without a domain', 0 < strpos($answer['msg'] ?? '', $list ? "!{$did}a (a), b (b), new (new).$one" : "!$not$button"));
    $check('and no other text while people sign in as before', $list || false === strpos($answer['msg'], 'Two or more'));
    $answer = $save(0, 'dc=new', [], 4);
    $check('the first server', "{$did}new (new).$one" === substr($answer['msg'], strpos($answer['msg'], '!') + 1));
    $answer = $save(0, 'dc=new', $second, 4);
    $check('a third server says only what FOG did', "{$did}new (new)." === substr($answer['msg'], strpos($answer['msg'], '!') + 1));
    $check('no account without a link: no number', false === strpos($save(0, 'dc=new', $first, 0)['msg'], 'LDAP accounts'));
    $plain = 'LDAP Server updated!';
    $check('an edit without another domain says nothing', $plain === $save(1, 'ou=x,dc=a', $second, 4)['msg'] && 'example1' === FOGController::$saved[0][1]['domain']);
    $check('an edit with another domain says so', "$plain{$did}a (c)." === $save(1, 'dc=c', $second, 4)['msg'] && 'c' === FOGController::$saved[0][1]['domain']);
    DomainPageDb::$refuse = true;
    $failed = $save(0, 'dc=new', $second, 4);
    DomainPageDb::$refuse = false;
    $check('a save that failed says only why, without the query', 'The database did not store the change. Try again.' === ($failed['error'] ?? '') && !isset($failed['msg']));

    /*
     * The button.
     */
    $press = static function (array $rows) use ($page) {
        DomainPageDb::$rows = $rows;
        DomainPageDb::$unlinked = 4;
        PageStubBase::$HookManager->listeners = FOGController::$saved = [];
        $page->setDomainsPost();
        return $page->answer;
    };
    $every = 'Every LDAP server has a domain.';
    $check('the button sets the domains', [
        'msg' => "$every{$did}a (a), b (b)." . ($list ? $one : $two) . " $people", 'title' => 'Set the Domains Success'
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
    $check('a refusal says why', false !== strpos($failed['error'] ?? '', 'no administrator could sign in') && [409, false] === $page->failure && ['a' => null, 'b' => null] === $stored());
    // Core sends a GET of sub=setDomains to the list, because only this
    // method exists.
    $check('a GET has no method', !method_exists(LDAPManagement::class, 'setDomains'));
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
