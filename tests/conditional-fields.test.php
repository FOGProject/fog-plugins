<?php
/**
 * The conditional fields of the plugin forms (fogproject#3385).
 *
 * One plugin release runs on a core with FOGPage::fieldWhen() (FOG 1.9) and
 * on a core without it (FOG 1.8). Each core renders in its own process:
 *
 *   - without fieldWhen(), each form is byte for byte the form of before the
 *     rules (tests/fixtures/conditional-fields-without-rule.json);
 *   - with fieldWhen(), each field has its rules, and nothing else changes;
 *   - with FOG_CORE set to a fogproject checkout that has the rule, the same
 *     forms render through core's own helpers and fieldWhen().
 *
 * Usage: php tests/conditional-fields.test.php
 *        FOG_CORE=/path/to/fogproject php tests/conditional-fields.test.php
 * CF_UPDATE=1 writes the fixture again. Do that only for a change of a form
 * that a core without the rule must also show.
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Managers {
    // Both storage lists, with core's buildSelectBox() signature.
    class StorageGroupManager
    {
        public function buildSelectBox(
            $matchID = '',
            $elementName = '',
            $orderBy = 'name',
            $filter = '',
            $template = false,
            $useKey = 'id',
            $elementId = '',
            $extra = ''
        ) {
            return '<select class="form-control" name="storagegroup" id="storagegroup"' . $extra . '>'
                . '<option value="">- Please select an option -</option><option value="1"'
                . (1 == $matchID ? ' selected' : '') . '>default</option></select>';
        }
    }

    class StorageNodeManager
    {
        public function buildSelectBox($matchID = '')
        {
            return '<select class="form-control" name="storagenode" id="storagenode">'
                . '<option value="">- Please select an option -</option><option value="2"'
                . (2 == $matchID ? ' selected' : '') . '>node</option></select>';
        }
    }
}

namespace {
    $root = dirname(__DIR__);

    /**
     * The stored object of an edit page.
     */
    class StoredObject
    {
        private $_values;

        public function __construct(array $values = [])
        {
            $this->_values = $values;
        }

        public function get($key)
        {
            return $this->_values[$key] ?? '';
        }
    }

    /**
     * Renders each form on the core that $mode names.
     *
     * @param string $mode plain, rule or core
     * @param string $root the plugin tree
     *
     * @return array the markup by form name
     */
    function renderForms($mode, $root)
    {
        $_SERVER['HTTP_HOST'] = 'fog.example';
        $_SERVER['SERVER_NAME'] = 'fog.example';
        $settings = [
            'FOG_PLUGIN_LDAP_PORTS' => '389,636',
            'FOG_PLUGIN_LDAP_NESTED_DEPTH' => '10',
            'FOG_WEB_ROOT' => '/fog/'
        ];
        if ('core' === $mode) {
            require getenv('FOG_CORE') . '/tests/lib/fog-test-harness.php';
            FogTestHarness::boot('plugin-conditional-fields');
            $db = FogTestHarness::fakeDb();
            $db->responder = function ($sql, $params) use ($settings) {
                if (false === strpos($sql, 'globalSettings')) {
                    return null;
                }
                foreach ((array)$params as $param) {
                    if (isset($settings[$param])) {
                        return ['settingKey' => $param, 'settingValue' => $settings[$param]];
                    }
                }
                return null;
            };
            // A core test must print a verdict. The parent does the checks.
            FogTestHarness::markVerdict();
        } else {
            if ('rule' === $mode) {
                define('FOG_STUB_RULE', true);
            }
            require $root . '/tests/stubs/fog-stubs.php';
            require $root . '/tests/stubs/page-stubs.php';
            \FOG\Base\FOGController::$settings = $settings;
            \PageStubBase::$HookManager = new class {
                public function processEvent($event, $arguments = [])
                {
                }
            };
        }
        require $root . '/ldap/src/Items/LDAP.php';
        require $root . '/ldap/src/Pages/LDAPManagement.php';
        require $root . '/oidc/src/Items/OIDC.php';
        require $root . '/oidc/src/Pages/OIDCManagement.php';
        require $root . '/directorygroups/src/Pages/DirectoryDomainManagement.php';
        if ('core' === $mode) {
            // Core finds an installed plugin's model by itself. Here the
            // manager needs the short name.
            require $root . '/location/src/Items/Location.php';
            class_alias('FOG\Plugins\Location\Items\Location', 'Location');
        }
        require $root . '/location/src/Managers/LocationManager.php';
        require $root . '/location/src/Pages/LocationManagement.php';

        $page = static function ($class, array $stored) {
            $page = (new \ReflectionClass($class))->newInstanceWithoutConstructor();
            $obj = new \ReflectionProperty($class, 'obj');
            // PHP 7.4 and 8.0 need setAccessible(). PHP 8.5 warns about it.
            if (PHP_VERSION_ID < 80100) {
                $obj->setAccessible(true);
            }
            // LDAP::kerberosMissing() takes an LDAP, as the real page holds.
            $double = 'FOG\Plugins\LDAP\Pages\LDAPManagement' !== $class
                ? new StoredObject($stored)
                : new class ($stored) extends \FOG\Plugins\LDAP\Items\LDAP {
                    private $_values;
                    public function __construct(array $values = [])
                    {
                        $this->_values = $values;
                    }
                    public function get($key = '')
                    {
                        return $this->_values[$key] ?? '';
                    }
                };
            $obj->setValue($page, $double);
            return $page;
        };
        $call = static function ($object, $method, ...$args) {
            $method = new \ReflectionMethod($object, $method);
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            ob_start();
            $return = $method->invoke($object, ...$args);
            $out = ob_get_clean();
            if (is_array($return)) {
                $class = get_class($object);
                $return = $class::formFields($return);
            }
            return $out . $return;
        };
        $ldap = 'FOG\Plugins\LDAP\Pages\LDAPManagement';
        $oidc = 'FOG\Plugins\OIDC\Pages\OIDCManagement';
        $domain = 'FOG\Plugins\DirectoryGroups\Pages\DirectoryDomainManagement';
        $location = 'FOG\Plugins\Location\Pages\LocationManagement';
        $server = [
            'id' => 1, 'name' => 'dc', 'address' => 'dc.example', 'port' => 636,
            'searchDN' => 'dc=example', 'isLdaps' => 1, 'useGroupMatch' => 1,
            'nestedGroups' => 'expand', 'nestedDepth' => 5, 'tlsVerify' => 'hard',
            'tlsCaCert' => '/etc/ca.pem', 'bindDN' => 'cn=svc', 'kerberos' => 1,
            'kerberosRealms' => 'A.EXAMPLE', 'displayNameOn' => 1, 'displayNameAttr' => 'displayName'
        ];
        $domainRow = ['id' => 1, 'name' => 'a.example', 'uri' => 'ldaps://dc', 'bindDN' => 'cn=svc', 'joinUser' => 'join'];

        // Stored rows that have Kerberos on with a gap. The server saves them.
        $noRealm = ['kerberosRealms' => ' , '] + $server;
        $noBind = ['bindDN' => ''] + $server;
        // With Kerberos off, an empty field is not a gap.
        $off = ['kerberos' => 0, 'kerberosRealms' => '', 'bindDN' => ''] + $server;

        return [
            'ldap-edit-no-realm' => $call($page($ldap, $noRealm), 'ldapGeneral'),
            'ldap-edit-no-binddn' => $call($page($ldap, $noBind), 'ldapGeneral'),
            'ldap-edit-kerberos-off' => $call($page($ldap, $off), 'ldapGeneral'),
            'ldap-add' => $call($page($ldap, []), '_addFields'),
            'ldap-edit' => $call($page($ldap, $server), 'ldapGeneral'),
            'ldap-edit-password' => $call($page($ldap, ['bindPwd' => 'secret'] + $server), 'ldapGeneral'),
            'oidc-edit' => $call($page($oidc, ['id' => 1, 'name' => 'idp']), 'oidcGeneral'),
            'oidc-edit-on' => $call($page($oidc, ['id' => 1, 'name' => 'idp', 'enabled' => '1', 'singleLogout' => '1', 'autoRedirect' => '1']), 'oidcGeneral'),
            'domain-add' => $call($page($domain, []), '_fields', [], false),
            'domain-edit' => $call($page($domain, $domainRow), 'directorydomainGeneral'),
            'domain-edit-passwords' => $call($page($domain, ['bindPwd' => 'secret', 'joinPwd' => 'secret'] + $domainRow), 'directorydomainGeneral'),
            'location-add' => $call($page($location, []), '_addFields'),
            'location-edit' => $call($page($location, ['id' => 1, 'name' => 'site', 'storagegroupID' => 1, 'storagenodeID' => 2]), 'locationGeneral')
        ];
    }

    /**
     * The rules of each field of a form that has one.
     *
     * @param string $html the form
     *
     * @return array rules by field id, then by kind
     */
    function rulesOf($html)
    {
        $out = [];
        preg_match_all('/<(?:input|select|textarea)\b(?:[^>\']|\'[^\']*\')*>/', $html, $tags);
        foreach ($tags[0] as $tag) {
            if (!preg_match('/\sid="([^"]*)"/', $tag, $id)) {
                continue;
            }
            preg_match_all("/data-(show|require|enable)-when='([^']*)'/", $tag, $rules, PREG_SET_ORDER);
            foreach ($rules as $rule) {
                $out[$id[1]][$rule[1]] = json_decode($rule[2], true);
            }
        }
        return $out;
    }

    if ('render' === ($argv[1] ?? '')) {
        echo json_encode(renderForms($argv[2], $root));
        exit(0);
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
    $render = static function ($mode) use ($check) {
        $out = [];
        exec(
            escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' render ' . $mode . ' 2>&1',
            $out,
            $status
        );
        $forms = json_decode((string)end($out), true);
        // A warning of the plugin code prints before the JSON. Real core also
        // warns about the server directories that a test box does not have.
        $clean = 'core' === $mode || 1 === count($out);
        $check("the $mode core renders the forms: " . substr(implode("\n", $out), 0, 600), 0 === $status && is_array($forms) && $clean);
        return (array)$forms;
    };
    $strip = static function ($html) {
        return preg_replace("/ +data-(?:show|require|enable)-when='[^']*'/", '', $html);
    };
    // One space before an attribute, or two: core's helpers add their own.
    $squeeze = static function ($html) {
        return preg_replace('/(?<=["a-z]) +(?=\/?>)/', '', $html);
    };

    $plain = $render('plain');
    $fixture = $root . '/tests/fixtures/conditional-fields-without-rule.json';
    if (getenv('CF_UPDATE')) {
        file_put_contents($fixture, json_encode($plain, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");
        echo "wrote $fixture\n";
    }
    $before = json_decode((string)@file_get_contents($fixture), true);
    $check('the fixture holds each form', is_array($before) && array_keys($before) === array_keys($plain));
    foreach ($plain as $name => $html) {
        $check("$name: without fieldWhen() the form is the form of before", ($before[$name] ?? null) === $html);
    }

    $set = ['not' => ['']];
    $checked = ['checked'];
    $match = ['groupmatch' => $checked];
    $kerberos = ['kerberos' => $checked];
    $display = ['displayNameOn' => $checked];
    $bind = ['bindDN' => $set];
    $ldapRules = [
        'tlsVerify' => ['show' => ['isLDAPs' => $checked]],
        'tlsCaCert' => ['show' => [['isLDAPs' => $checked], ['tlsCaCert' => $set]]],
        'grpSearchDN' => ['show' => $match],
        'groupNameAttr' => ['show' => $match, 'require' => $match],
        'grpMemberAttr' => ['show' => $match, 'require' => $match],
        'nestedGroups' => ['show' => [$match, ['nestedGroups' => ['chain']]]],
        'nestedDepth' => ['show' => [$match + ['nestedGroups' => ['expand']], ['nestedDepth' => $set]]],
        'kerberosRealms' => ['show' => [$kerberos, ['kerberosRealms' => $set]], 'require' => $kerberos],
        'bindDN' => ['require' => $kerberos],
        'bindPwd' => ['show' => $bind],
        'displayNameAttr' => ['show' => $display, 'require' => $display]
    ];
    $oidcRules = [
        'singleLogout' => ['show' => ['enabled' => $checked]],
        'autoRedirect' => ['show' => ['enabled' => $checked]],
        'postLogoutUri' => ['show' => ['enabled' => $checked, 'singleLogout' => $checked]]
    ];
    $domainRules = [
        'bindPwd' => ['show' => $bind],
        'joinUser' => ['require' => ['joinPwd' => $set]]
    ];
    $locationRules = [
        'storagegroup' => ['show' => ['storagenode' => ['']], 'require' => ['storagenode' => ['']]]
    ];
    $noRealmRules = $ldapRules;
    unset($noRealmRules['kerberosRealms']['require']);
    $noBindRules = $ldapRules;
    unset($noBindRules['bindDN']);
    $want = [
        'ldap-edit-no-realm' => $noRealmRules,
        'ldap-edit-no-binddn' => $noBindRules,
        'ldap-edit-kerberos-off' => $ldapRules,
        'ldap-add' => $ldapRules,
        'ldap-edit' => $ldapRules,
        'ldap-edit-password' => $ldapRules,
        'oidc-edit' => $oidcRules,
        'oidc-edit-on' => $oidcRules,
        'domain-add' => $domainRules,
        'domain-edit' => $domainRules,
        'domain-edit-passwords' => $domainRules,
        'location-add' => $locationRules,
        'location-edit' => $locationRules
    ];
    $sorted = static function (array $rules) {
        ksort($rules);
        return $rules;
    };

    // These two edit forms hold a record with a Bind DN and no stored
    // password. It works today, so the form must save it: the browser must not
    // require a password, from the markup or from a rule.
    $noPassword = static function (array $forms, $core) use ($check) {
        foreach (['ldap-edit' => ['bindPwd'], 'domain-edit' => ['bindPwd', 'joinPwd']] as $name => $ids) {
            foreach ($ids as $id) {
                $found = preg_match('/<input\b(?:[^>\']|\'[^\']*\')*\sid="' . $id . '"(?:[^>\']|\'[^\']*\')*>/', $forms[$name] ?? '', $tag);
                $check(
                    "$name$core: a record with no stored $id is valid",
                    1 === $found && 0 === preg_match('/\srequired\b|data-require-when/', $tag[0])
                );
            }
        }
    };

    $ruled = $render('rule');
    $noPassword($ruled, '');
    foreach ($want as $name => $rules) {
        $got = rulesOf($ruled[$name] ?? '');
        $check("$name: the rules " . json_encode($got), $sorted($got) === $sorted($rules));
        $check(
            "$name: the rules are the only change",
            $squeeze($strip($ruled[$name] ?? '')) === $squeeze($plain[$name] ?? null)
        );
    }

    // The scripts. FOG 1.9 loads the rule, and then the rule owns the row.
    foreach (['add', 'edit', 'list'] as $script) {
        $source = file_get_contents("$root/ldap/js/fog.ldap.$script.js");
        $check(
            "fog.ldap.$script.js leaves the display name row to the rule",
            1 === preg_match('/function toggleDisplayNameAttr\(\) \{\s*(\/\/[^\n]*\s*)*if \(window\.FogConditionalFields\) \{\s*return;/', $source)
        );
    }
    // The template picker runs in node. The CI workflow does not set node up:
    // it uses the node of the runner image. A box with no node checks the text.
    $script = "$root/ldap/js/fog.ldap.template.js";
    if ('' === trim((string)shell_exec('command -v node'))) {
        echo "skip: node is not present, so the template picker is only searched as text\n";
        $check(
            'the template picker fires change on each field it fills',
            false !== strpos(file_get_contents($script), "val(template[field]).trigger('change')")
        );
    } else {
        $pick = static function ($choice) use ($root, $script) {
            $command = 'node ' . escapeshellarg("$root/tests/stubs/run-template-picker.js")
                . ' ' . escapeshellarg($script) . ' ' . escapeshellarg($choice);
            return json_decode((string)shell_exec($command . ' 2>&1'), true);
        };
        $filled = [];
        foreach (['userNameAttr' => 'sAMAccountName', 'groupNameAttr' => 'name', 'grpMemberAttr' => 'member'] as $id => $value) {
            $filled[] = [$id, 'val', $value];
            $filled[] = [$id, 'trigger', 'change'];
        }
        $check('the template picker fills each field and then fires change on it', $filled === $pick('ad'));
        $check('a choice with no template changes no field', [] === $pick(''));
    }

    // A blank password on the edit page keeps the stored one, hidden or not.
    $source = file_get_contents("$root/ldap/src/Pages/LDAPManagement.php");
    $check('a blank bind password is not stored', 1 === preg_match("/if \('' !== \\\$bindPwd\) \{\s*\\\$this->obj->set\('bindPwd'/", $source));
    $source = file_get_contents("$root/directorygroups/src/Pages/DirectoryDomainManagement.php");
    foreach (['bindPwd', 'joinPwd'] as $key) {
        $check("a blank $key is not stored", 1 === preg_match("/if \('' === \\\$in\['$key'\]\) \{\s*unset\(\\\$in\['$key'\]\);/", $source));
    }

    // Core's own helpers and fieldWhen().
    $core = (string)getenv('FOG_CORE');
    if ('' === $core) {
        echo "skip: FOG_CORE is not set, so core's own helpers are not used\n";
    } else {
        $real = $render('core');
        $noPassword($real, ' on core');
        foreach ($want as $name => $rules) {
            $got = rulesOf($real[$name] ?? '');
            $check("$name on core: the rules " . json_encode($got), $sorted($got) === $sorted($rules));
        }
    }

    printf("%d checks, %d failed\n", $n, $fails);
    exit($fails ? 1 : 0);
}
