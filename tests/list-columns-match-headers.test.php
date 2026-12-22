<?php
/**
 * A list script has as many columns as its page has table headers.
 *
 * DataTables stops with "Incorrect column count" when they differ, and the
 * list stays empty. The task state and task type list scripts were swapped:
 * two columns against three headers, and the other way round.
 *
 * Every `<plugin>/js/fog.<node>.list.js` is paired with the page class in
 * `<plugin>/src/Pages` whose $node is that node. The columns are the entries
 * of the script's `columns: [...]`. The headers are the entries of the first
 * `$this->headerData = [...]` in the page.
 *
 * Usage: php tests/list-columns-match-headers.test.php
 * Exit status 0 = pass, 1 = fail.
 */

$root = dirname(__DIR__);
$failures = [];
$compared = 0;

/**
 * Count the top-level entries of the bracketed list that opens at $open.
 *
 * Skips strings and comments, so a bracket or a comma inside one does not
 * count. A comma after the last entry adds none.
 *
 * @param string $text the source, PHP or JavaScript
 * @param int    $open the offset of the opening bracket
 *
 * @return int -1 when the list does not close
 */
function countEntries($text, $open)
{
    $depth = 0;
    $count = 0;
    $pending = false;
    $token = '#\G(?://[^\n]*|/\*.*?\*/|\'(?:\\\\.|[^\'\\\\])*\''
        . '|"(?:\\\\.|[^"\\\\])*"|.)#s';
    for ($at = $open; preg_match($token, $text, $m, 0, $at); $at += strlen($m[0])) {
        $part = $m[0];
        if (0 === strpos($part, '//') || 0 === strpos($part, '/*')) {
            continue;
        }
        if (false !== strpos('[({', $part)) {
            $pending = $pending || $depth > 0;
            $depth++;
        } elseif (false !== strpos('])}', $part)) {
            if (0 === --$depth) {
                return $count + ($pending ? 1 : 0);
            }
        } elseif (',' === $part && 1 === $depth) {
            $count++;
            $pending = false;
        } elseif ('' !== trim($part)) {
            $pending = true;
        }
    }
    return -1;
}

foreach ([
    '[]' => 0,
    "[_('A'), _('B, C'),]" => 2,
    "[{data: 'a'}, /* {data: 'x'}, */ {data: 'b', r: [1, 2]}] , 3" => 2,
] as $sample => $want) {
    if ($want !== countEntries($sample, 0)) {
        $failures[] = "countEntries() reads $sample as " . countEntries($sample, 0);
    }
}

$scripts = glob($root . '/*/js/fog.*.list.js');
foreach ($scripts as $script) {
    $name = substr($script, strlen($root) + 1);
    $plugin = strstr($name, '/', true);
    $node = substr(basename($script), 4, -8);

    $js = (string)file_get_contents($script);
    if (!preg_match('/\bcolumns\s*:\s*(?=\[)/', $js, $m, PREG_OFFSET_CAPTURE)) {
        $failures[] = "$name: no columns list";
        continue;
    }
    $columns = countEntries($js, $m[0][1] + strlen($m[0][0]));

    $headers = null;
    foreach (glob("$root/$plugin/src/Pages/*.php") as $page) {
        $php = (string)file_get_contents($page);
        if (!preg_match('/public \$node = \'' . preg_quote($node, '/') . '\';/', $php)) {
            continue;
        }
        if (preg_match('/\$this->headerData = (?=\[)/', $php, $m, PREG_OFFSET_CAPTURE)) {
            $headers = countEntries($php, $m[0][1] + strlen($m[0][0]));
        }
        break;
    }
    if (null === $headers) {
        $failures[] = "$name: no page of node '$node' with headerData";
        continue;
    }
    $compared++;
    if ($columns < 1 || $columns !== $headers) {
        $failures[] = "$name: $columns columns, but "
            . basename($page) . " has $headers headers";
    }
}

// Every plugin that has a list has a list script. A glob that stops matching
// must not pass.
if ($compared < 18) {
    $failures[] = "compared $compared list scripts, expected at least 18";
}

if ($failures) {
    echo "FAIL: list-columns-match-headers\n";
    foreach ($failures as $f) {
        echo "  $f\n";
    }
    exit(1);
}
echo "PASS: list-columns-match-headers ($compared lists)\n";
