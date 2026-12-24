<?php
/**
 * What a plugin hands out holds no secret (fogproject#3612).
 *
 * Core's emitter strips the secrets of a nested record only when core's own
 * embed() noted the class of that record. A plugin cannot call embed(), and a
 * report sends listem() rows with no emitter at all. So a plugin must strip
 * the rows of the LDAP report, in the grid and in the CSV.
 *
 * The test also reads the source of each plugin, so that a new embed of a
 * record with secrets does not ship without a strip. No plugin embeds one
 * now, so sample sources prove that the scan finds an embed and a missing
 * strip.
 *
 * With FOG_CORE set to a fogproject checkout, the same reads run through core's
 * own getter, with canary values in a fake database.
 *
 * Usage: php tests/plugin-output-strips-secrets.test.php
 *        FOG_CORE=/path/to/fogproject php tests/plugin-output-strips-secrets.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace {
    $root = dirname(__DIR__);

    /**
     * Each secret value in the test has this word.
     */
    const CANARY = 'CANARY';

    /**
     * The reads through core's own getter and emitter rules.
     *
     * @param string $root the plugin tree
     *
     * @return array what each read hands out, by name
     */
    function coreReads($root)
    {
        require getenv('FOG_CORE') . '/tests/lib/fog-test-harness.php';
        FogTestHarness::boot('plugin-output-strips-secrets');
        FogTestHarness::fakeDb();
        FogTestHarness::markVerdict();
        $manager = new \ReflectionProperty(\FOG\Base\FOGBase::class, 'HookManager');
        if (PHP_VERSION_ID < 80100) {
            $manager->setAccessible(true);
        }

        // The LDAP report, with the plugin's own declaration of its secret.
        require $root . '/ldap/src/Items/LDAP.php';
        require $root . '/ldap/src/Managers/LDAPManager.php';
        require $root . '/ldap/src/Hooks/AddLDAPAPI.php';
        require $root . '/ldap/src/Reports/LDAP_Report.php';
        class_alias('FOG\Plugins\LDAP\Items\LDAP', 'LDAP');
        class_alias('FOG\Plugins\LDAP\Managers\LDAPManager', 'LDAPManager');
        $ldapHook = (new \ReflectionClass('FOG\Plugins\LDAP\Hooks\AddLDAPAPI'))->newInstanceWithoutConstructor();
        $ldapHook->node = 'ldap';
        $manager->getValue()->register('API_SENSITIVE_FIELDS', [$ldapHook, 'declareSensitiveFields']);
        $report = (new \ReflectionClass('FOG\Plugins\LDAP\Reports\LDAP_Report'))->newInstanceWithoutConstructor();
        $method = new \ReflectionMethod($report, 'reportRows');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $rows = $method->invoke($report);
        // The CSV takes the columns that the request names and the rows have.
        $csv = \FOG\Pages\ReportManagement::pickExportColumns(
            array_keys((array)($rows['data'][0] ?? [])),
            ['name', 'bindDN', 'bindPwd'],
            []
        );

        // The control. The fake database fills each column of a list row with
        // the column name, so lsBindPwd stands for the password here.
        \FOG\Router\Route::listem('ldap');
        $listed = \FOG\Router\Route::getData();

        return [
            'raw-report' => $listed,
            'report' => $rows,
            'csv' => $csv[0]
        ];
    }

    if ('core-reads' === ($argv[1] ?? '')) {
        echo "\n", json_encode(coreReads($root)), "\n";
        exit(0);
    }
}

namespace FOG\Router {
    if ('' === (string)getenv('FOG_CORE') || 'core-reads' !== ($GLOBALS['argv'][1] ?? '')) {
        /**
         * Core's router, as far as the plugin code calls it.
         */
        class Route
        {
            const SECRETS = [
                'ldap' => ['bindPwd']
            ];
            private static $_data;

            public static function stripSensitive($classname, $data, $alwaysOnly = false)
            {
                if (is_array($data)) {
                    foreach (self::SECRETS[$classname] ?? [] as $field) {
                        unset($data[$field]);
                    }
                }
                return $data;
            }

            public static function stripSensitivePayload($data)
            {
                foreach ($data['data'] as $i => $row) {
                    $data['data'][$i] = self::stripSensitive($data['_lang'], $row);
                }
                return $data;
            }

            public static function listem($class)
            {
                self::$_data = [
                    '_lang' => $class,
                    'data' => [['id' => 1, 'name' => 'dc', 'bindDN' => 'cn=svc', 'bindPwd' => CANARY . '-bind']]
                ];
            }

            public static function getData()
            {
                return json_encode(self::$_data);
            }
        }
    }
}

namespace FOG\Pages {
    if ('core-reads' !== ($GLOBALS['argv'][1] ?? '')) {
        class ReportManagement
        {
        }
    }
}

namespace {
    $fails = 0;
    $n = 0;
    $check = static function ($label, $ok) use (&$fails, &$n) {
        $n++;
        if (!$ok) {
            $fails++;
            echo "FAIL: $label\n";
        }
    };
    $clean = static function ($data) {
        return is_array($data) && false === strpos(json_encode($data), CANARY);
    };

    require $root . '/ldap/src/Reports/LDAP_Report.php';

    $report = (new \ReflectionClass('FOG\Plugins\LDAP\Reports\LDAP_Report'))->newInstanceWithoutConstructor();
    $method = new \ReflectionMethod($report, 'reportRows');
    if (PHP_VERSION_ID < 80100) {
        $method->setAccessible(true);
    }
    $payload = $method->invoke($report);
    $check('the LDAP report has its columns', 'cn=svc' === ($payload['data'][0]['bindDN'] ?? null));
    $check('the LDAP report rows hold no bind password', $clean($payload) && !array_key_exists('bindPwd', $payload['data'][0]));

    // Each report that lists a class with a declared secret strips it. The
    // Windows key report shows the key on purpose, and a key is all it has.
    $secretClasses = [];
    foreach (glob("$root/*/src/Hooks/*API.php") as $file) {
        // 'always' is the secret tier. 'fields' also names server-owned fields.
        preg_match_all("/\['always'\]\[(\\\$this->node|'\w+')\]/", file_get_contents($file), $found);
        foreach ($found[1] as $name) {
            $secretClasses[] = '$this->node' === $name ? basename(dirname($file, 3)) : trim($name, "'");
        }
    }
    foreach (glob("$root/*/src/Reports/*.php") as $file) {
        $source = file_get_contents($file);
        preg_match_all("/Route::listem\('(\w+)'/", $source, $listed);
        foreach (array_intersect($listed[1], $secretClasses) as $class) {
            $check(
                basename($file) . " strips the $class rows",
                'windowskey' === $class || false !== strpos($source, 'stripSensitivePayload(')
            );
        }
    }
    $check('the scan finds the classes with secrets', in_array('ldap', $secretClasses, true) && in_array('directorydomain', $secretClasses, true));

    // Each embed of a core record with secrets is inside a strip of the same
    // class, or is stripped on the next lines.
    // Each embed in a source, as [class, stripped].
    $embeds = static function ($source) {
        $out = [];
        preg_match_all("/Route::(?:getter|indiv)\(\s*'(host|storagenode|user|task)'/", $source, $found, PREG_OFFSET_CAPTURE);
        foreach ($found[0] as $i => list($text, $at)) {
            $class = $found[1][$i][0];
            $near = substr($source, max(0, $at - 120), 360);
            $out[] = [$class, 1 === preg_match("/stripSensitive\(\s*'$class'/", $near)];
        }
        return $out;
    };
    foreach (glob("$root/*/src/*/*.php") as $file) {
        foreach ($embeds(file_get_contents($file)) as list($class, $stripped)) {
            $check(basename($file) . " strips the $class that it embeds", $stripped);
        }
    }
    $check(
        'the scan passes an embed with a strip',
        [['storagenode', true]] === $embeds("\$n = Route::stripSensitive('storagenode', Route::getter('storagenode', \$o), true);")
    );
    $check(
        'the scan fails an embed with no strip',
        [['host', false]] === $embeds("\$data['host'] = Route::getter(\n    'host', \$o);")
    );

    if ('' === (string)getenv('FOG_CORE')) {
        echo "skip: FOG_CORE is not set, so core's own list is not used\n";
    } else {
        $out = [];
        $errors = tempnam(sys_get_temp_dir(), 'corereads');
        exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' core-reads 2>' . escapeshellarg($errors), $out, $status);
        $reads = json_decode((string)end($out), true);
        $check('core renders the reads', 0 === $status && is_array($reads));
        if (0 !== $status || !is_array($reads)) {
            echo "child exit $status, stderr:\n", file_get_contents($errors);
        }
        unlink($errors);
        $reads = (array)$reads;
        $check('listem() on core does give the bind password', false !== strpos($reads['raw-report'] ?? '', 'lsBindPwd-1'));
        $check('the LDAP report on core has its rows', 'lsBindDN-1' === ($reads['report']['data'][0]['bindDN'] ?? null));
        $check('the LDAP report on core gives no bind password', false === strpos(json_encode($reads['report'] ?? null), 'lsBindPwd'));
        $check('the CSV on core takes no bind password column', ['name', 'bindDN'] === ($reads['csv'] ?? null));
        $check('the report on core holds no secret', $clean($reads['report'] ?? null));
    }

    printf("%d checks, %d failed\n", $n, $fails);
    exit($fails ? 1 : 0);
}
