<?php
/**
 * Every plugin class compiles against the real FOG classes.
 *
 * PHP stops the whole site when a plugin class has a method that does not fit
 * the one of its core parent, for example a static add(). The stand-ins of the
 * other tests cannot show it: they hold only the core methods that a test
 * needs.
 *
 * Needs FOG_CORE, a fogproject checkout. Without it, the test is skipped.
 *
 * Usage: FOG_CORE=/path/to/fogproject php tests/plugin-classes-load-on-core.test.php
 */
$root = dirname(__DIR__);
$core = (string)getenv('FOG_CORE');
if ('' === $core) {
    echo "skip: FOG_CORE is not set\n";
    exit(0);
}
$src = $core . '/packages/web/src/';
if (!is_file($src . 'Base/FOGController.php')) {
    echo "FAIL: FOG_CORE is not a fogproject checkout\n";
    exit(1);
}
/**
 * The PHP files of the plugins, as [class => file].
 *
 * @param string $root the repository
 *
 * @return array
 */
function pluginClasses($root)
{
    $classes = [];
    foreach (glob($root . '/*/src', GLOB_ONLYDIR) as $dir) {
        $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS));
        foreach ($files as $file) {
            if ('php' !== $file->getExtension()) {
                continue;
            }
            $text = file_get_contents($file->getPathname());
            if (preg_match('/^namespace\s+([^;]+);/m', $text, $space)
                && preg_match('/^(?:abstract\s+|final\s+)?(?:class|interface|trait)\s+(\w+)/m', $text, $name)
            ) {
                $classes[$space[1] . '\\' . $name[1]] = $file->getPathname();
            }
        }
    }
    ksort($classes);
    return $classes;
}
$classes = pluginClasses($root);
spl_autoload_register(static function ($class) use ($classes, $src) {
    $file = $classes[$class] ?? (0 === strpos($class, 'FOG\\') ? $src . str_replace('\\', '/', substr($class, 4)) . '.php' : '');
    if ('' !== $file && is_file($file)) {
        require_once $file;
    }
});
if (isset($argv[1])) {
    // One class for each process: a class that does not fit ends PHP.
    exit(class_exists($argv[1]) || interface_exists($argv[1]) || trait_exists($argv[1]) ? 0 : 1);
}
$fails = [];
foreach (array_keys($classes) as $class) {
    $out = [];
    exec(escapeshellarg(PHP_BINARY) . ' -d display_errors=1 ' . escapeshellarg(__FILE__) . ' ' . escapeshellarg($class) . ' 2>&1', $out, $code);
    if (0 !== $code) {
        $fails[] = $class . ': ' . trim(implode(' ', $out));
    }
}
if (count($classes) < 100) {
    $fails[] = 'only ' . count($classes) . ' plugin classes found, so the search is broken';
}
echo count($classes) . ' classes, ' . count($fails) . " failed\n";
foreach ($fails as $fail) {
    echo 'FAIL: ' . $fail . "\n";
}
exit($fails ? 1 : 0);
