<?php
/**
 * Every plugin Item that stores a secret declares it in $sealedFields.
 *
 * Core (fogproject #3156) seals and opens the fields an Item lists in
 * `protected $sealedFields`. A plugin never seals or opens itself, and an
 * older core ignores the property, so the value stays plain there. This pins,
 * by reading the source:
 *
 *   - each of the seven Items declares exactly the friendly names below;
 *   - each name is a key of the Item's own $databaseFields (a name core
 *     cannot find would seal nothing);
 *   - no plugin calls a seal or open function of its own;
 *   - each sealed field of any Item in the repo is declared through
 *     API_SENSITIVE_FIELDS too, so no API answer holds it.
 *
 * Static source check: no FOG checkout and no database. The matching
 * createSql() column types are pinned in tests/sealed-columns-widened.test.php.
 *
 * Usage: php tests/stored-secret-fields-declared.test.php
 * Exit status 0 = pass, 1 = fail.
 */

$root = dirname(__DIR__);
$failures = [];
$checks = 0;

$expected = [
    'ldap/src/Items/LDAP.php' => ['bindPwd'],
    'directorygroups/src/Items/DirectoryDomain.php' => ['bindPwd', 'joinPwd'],
    'oidc/src/Items/OIDC.php' => ['clientSecret'],
    'ntfy/src/Items/Ntfy.php' => ['credentials'],
    'pushbullet/src/Items/Pushbullet.php' => ['token'],
    'slack/src/Items/Slack.php' => ['token'],
    'windowskey/src/Items/WindowsKey.php' => ['key'],
];

/**
 * The quoted names inside the array literal that follows $property.
 *
 * @param string $src      The file source.
 * @param string $property The property name, without the dollar sign.
 * @param bool   $keys     True to read the array keys (name => value),
 *                         false to read every quoted name.
 *
 * @return array|null Null when the property is absent.
 */
function arrayKeysOf($src, $property, $keys)
{
    if (!preg_match(
        '/protected\s+\$' . $property . '\s*=\s*\[(.*?)\];/s',
        $src,
        $m
    )) {
        return null;
    }
    $pattern = $keys
        ? '/[\'"]([A-Za-z0-9_]+)[\'"]\s*=>/'
        : '/[\'"]([A-Za-z0-9_]+)[\'"]/';
    preg_match_all($pattern, $m[1], $names);
    return $names[1];
}

foreach ($expected as $file => $want) {
    $checks++;
    $src = @file_get_contents($root . '/' . $file);
    if (false === $src) {
        $failures[] = "$file cannot be read";
        continue;
    }
    $got = arrayKeysOf($src, 'sealedFields', false);
    if (null === $got) {
        $failures[] = "$file does not declare \$sealedFields";
        continue;
    }
    sort($got);
    $sorted = $want;
    sort($sorted);
    if ($got !== $sorted) {
        $failures[] = "$file seals [" . implode(', ', $got) . '], wants ['
            . implode(', ', $sorted) . ']';
    }
    $fields = arrayKeysOf($src, 'databaseFields', true) ?? [];
    foreach ($want as $name) {
        $checks++;
        if (!in_array($name, $fields, true)) {
            $failures[] = "$file seals '$name', which is not in \$databaseFields";
        }
    }
}

// Sealing protects the database. The API opens a field to read it, so the
// plugin must also say that the field never leaves in an answer. Every Item is
// read here, not only the list above, so a new plugin cannot forget it.
foreach (glob($root . '/*/src/Items/*.php') as $file) {
    $sealed = arrayKeysOf(file_get_contents($file), 'sealedFields', false);
    if (!$sealed) {
        continue;
    }
    $hooks = '';
    foreach (glob(dirname($file, 2) . '/Hooks/*.php') as $hook) {
        $hooks .= file_get_contents($hook);
    }
    foreach ($sealed as $name) {
        $checks++;
        if (false === strpos($hooks, "'API_SENSITIVE_FIELDS'")
            || !preg_match("/\\\$arguments\['always'\]\[[^\]]+\]\[\] = '" . $name . "';/", $hooks)
        ) {
            $failures[] = substr($file, strlen($root) + 1)
                . " seals '$name' and no hook declares it in API_SENSITIVE_FIELDS";
        }
    }
}

// No plugin seals or opens a value on its own: core does both. The one
// exception is StoredSecret::open() in a page's duplicate check, which has
// to compare opened values (tests/sealed-secret-duplicate-checks-open.test.php).
foreach (new RecursiveIteratorIterator(
    new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS)
) as $fileInfo) {
    $path = $fileInfo->getPathname();
    if ('php' !== $fileInfo->getExtension()
        || false !== strpos($path, '/tests/')
        || false !== strpos($path, '/.git/')
    ) {
        continue;
    }
    $checks++;
    if (preg_match('/StoredSecret\s*::\s*(?!open\()/', file_get_contents($path))) {
        $failures[] = substr($path, strlen($root) + 1)
            . ' seals or opens by itself; core does that';
    }
}

if ($failures) {
    fwrite(STDERR, "FAIL: " . count($failures) . " of $checks checks\n");
    foreach ($failures as $failure) {
        fwrite(STDERR, "  - $failure\n");
    }
    exit(1);
}
echo "PASS: $checks checks\n";
exit(0);
