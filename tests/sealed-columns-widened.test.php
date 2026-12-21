<?php
/**
 * A fresh install creates every sealed column as TEXT, and no plugin has a
 * widen step.
 *
 * A sealed value (`fogsec1:` plus the encrypted text) is longer than the
 * password typed. createSql() declares each sealed column as TEXT, and the
 * token column of Pushbullet and Slack is in no UNIQUE key (a sealed value
 * differs on every save). An install that is older than this change is
 * widened by core's sweep (StoredSecret::widen(), run by every schema deploy
 * and every plugin installdb()), which also drops those indexes. A plugin
 * step would be skipped on an older core and recorded as done, so no plugin
 * carries one.
 *
 * Static source check: no FOG checkout and no database. It pins, per Manager:
 *
 *   - no widen step or widen call;
 *   - createSql() types each sealed column as TEXT, and keys no token.
 *
 * Usage: php tests/sealed-columns-widened.test.php
 * Exit status 0 = pass, 1 = fail.
 */

$root = dirname(__DIR__);
$failures = [];
$checks = 0;

// Manager file => [table, sealed columns, drops the unique index].
$expected = [
    'ldap/src/Managers/LDAPManager.php' => ['LDAPServers', ['lsBindPwd'], false],
    'directorygroups/src/Managers/DirectoryGroupsManager.php' => [
        'directoryDomains', ['ddBindPwd', 'ddJoinPwd'], false
    ],
    'oidc/src/Managers/OIDCManager.php' => ['OIDCProviders', ['opClientSecret'], false],
    'ntfy/src/Managers/NtfyManager.php' => ['ntfy', ['nCredentials'], false],
    'pushbullet/src/Managers/PushbulletManager.php' => ['pushbullet', ['pToken'], true],
    'slack/src/Managers/SlackManager.php' => ['slack', ['sToken'], true],
    'windowskey/src/Managers/WindowsKeyManager.php' => ['windowsKeys', ['wkKey'], false],
];

foreach ($expected as $file => [$table, $columns, $dropUnique]) {
    $src = @file_get_contents($root . '/' . $file);
    if (false === $src) {
        $failures[] = "$file cannot be read";
        continue;
    }
    // No plugin changes its own schema for sealing: core's sweep does it.
    $checks++;
    if (false !== stripos($src, 'widenToText')) {
        $failures[] = "$file calls or defines a widen step (core's sweep widens)";
    }
}

/*
 * createSql() gives a fresh install the final schema: each sealed column is
 * a TEXT type, and the token column of Pushbullet and Slack is in no key.
 * The steps above are then no-ops on a fresh install.
 */

/**
 * The top-level array literals of createSql(), in order, comments removed.
 * For createTableSql() that is: fields, types, nulls, defaults, keys.
 *
 * @param string $src The Manager source.
 *
 * @return array|null Null when createSql() is not found.
 */
function createSqlArrays($src)
{
    if (!preg_match('/function createSql\(\)\s*\{/', $src, $m, PREG_OFFSET_CAPTURE)) {
        return null;
    }
    $code = '';
    foreach (token_get_all('<?php ' . substr($src, $m[0][1])) as $token) {
        if (is_array($token)) {
            if (in_array($token[0], [T_COMMENT, T_DOC_COMMENT], true)) {
                continue;
            }
            $token = $token[1];
        }
        $code .= $token;
    }
    $arrays = [];
    $depth = 0;
    $curly = 0;
    $start = 0;
    for ($i = 0, $n = strlen($code); $i < $n; $i++) {
        $c = $code[$i];
        if ('{' === $c) {
            $curly++;
        } elseif ('}' === $c && 0 === --$curly) {
            break;
        } elseif ('[' === $c && 0 === $depth++) {
            $start = $i + 1;
        } elseif (']' === $c && 0 === --$depth) {
            $arrays[] = substr($code, $start, $i - $start);
        }
    }
    return $arrays;
}

/**
 * The top-level elements of an array body, quotes kept.
 *
 * @param string $body The text between the brackets.
 *
 * @return array
 */
function elementsOf($body)
{
    $out = [];
    $depth = 0;
    $quote = '';
    $cur = '';
    for ($i = 0, $n = strlen($body); $i < $n; $i++) {
        $c = $body[$i];
        if ('' !== $quote) {
            $quote = $c === $quote ? '' : $quote;
        } elseif ("'" === $c || '"' === $c) {
            $quote = $c;
        } elseif ('[' === $c) {
            $depth++;
        } elseif (']' === $c) {
            $depth--;
        } elseif (',' === $c && 0 === $depth) {
            $out[] = trim($cur);
            $cur = '';
            continue;
        }
        $cur .= $c;
    }
    if ('' !== trim($cur)) {
        $out[] = trim($cur);
    }
    return $out;
}

// The createSql() of the directory domain table lives in its own Manager.
$createFile = [
    'directorygroups/src/Managers/DirectoryGroupsManager.php'
        => 'directorygroups/src/Managers/DirectoryDomainManager.php',
];
foreach ($expected as $stepFile => [$table, $columns, $dropUnique]) {
    $file = $createFile[$stepFile] ?? $stepFile;
    $src = @file_get_contents($root . '/' . $file);
    $arrays = false === $src ? null : createSqlArrays($src);
    $checks++;
    if (null === $arrays || count($arrays) < 5) {
        $failures[] = "$file: cannot read the arrays of createSql()";
        continue;
    }
    $fields = array_map(
        function ($f) {
            return trim($f, '\'"');
        },
        elementsOf($arrays[0])
    );
    $types = elementsOf($arrays[1]);
    $keys = $arrays[4];
    foreach ($columns as $column) {
        $checks++;
        $at = array_search($column, $fields, true);
        if (false === $at) {
            // Not in createSql(): a step adds it, and core's sweep widens it.
            $steps = (string)file_get_contents($root . '/' . $stepFile);
            if (false === strpos($steps, "ADD COLUMN `$column`")) {
                $failures[] = "$file: createSql() has no column $column, and"
                    . ' no step adds it';
            }
            continue;
        }
        if (!preg_match('/^[\'"](tiny|medium|long)?text[\'"]$/i', $types[$at] ?? '')) {
            $failures[] = "$file: createSql() types $column as "
                . ($types[$at] ?? '(none)') . ', wants a TEXT type';
        }
        if ($dropUnique) {
            $checks++;
            if (false !== strpos($keys, "'$column'")) {
                $failures[] = "$file: createSql() still keys $column";
            }
        }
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
