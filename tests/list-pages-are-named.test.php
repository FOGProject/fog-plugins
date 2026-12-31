<?php
/**
 * Every node a plugin lists has its own "List All ..." and "Create New ..."
 * label.
 *
 * Without them core builds both from the node name, and core titles the list
 * page with the first: "List All Oidcs", "List All Windowskeys". A node is
 * listed when its menu hook adds it to the search pages.
 *
 * The Delete selected button of a list counts its rows by the node name,
 * "Delete 2 windowskeys", unless the list script gives a noun (#108).
 *
 * Usage: php tests/list-pages-are-named.test.php
 * Exit status 0 = pass, 1 = fail.
 */

$fails = [];
$listed = 0;
foreach ((array)glob(dirname(__DIR__) . '/*/src/Hooks/*.php') as $file) {
    $src = (string)file_get_contents($file);
    $nodes = substr_count($src, "['searchPages'][] =");
    if ($nodes < 1) {
        continue;
    }
    $listed += $nodes;
    $name = substr($file, strlen(dirname(__DIR__)) + 1);
    if (false === strpos($src, "['SUB_MENULINK_DATA', 'menuUpdate']")) {
        $fails[] = "$name does not register menuUpdate()";
    }
    foreach (['list' => 'List All ', 'add' => 'Create New '] as $entry => $phrase) {
        $found = preg_match_all(
            "/\\['menu'\\]\\['$entry'\\] = _\\('$phrase\\w/",
            $src
        );
        if ($found !== $nodes) {
            $fails[] = "$name lists $nodes node(s) and names $found '$entry' label(s)";
        }
    }
}
if ($listed < 1) {
    $fails[] = 'no plugin hook adds a search page: this test reads the wrong place';
}
$scripts = (array)glob(dirname(__DIR__) . '/*/js/fog.*.list.js');
foreach ($scripts as $script) {
    $js = (string)file_get_contents($script);
    if (false !== strpos($js, '$.registerListPage(')
        && !preg_match('/\bnoun: \'\w/', $js)
    ) {
        $fails[] = basename($script) . ' gives the delete button no noun';
    }
}
if (count($scripts) < 15) {
    $fails[] = 'found ' . count($scripts) . ' list scripts, expected at least 15';
}
foreach ($fails as $fail) {
    echo "FAIL: $fail\n";
}
if (!count($fails)) {
    echo "ok  $listed listed plugin nodes are named\n";
}
exit(count($fails) ? 1 : 0);
