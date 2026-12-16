<?php
/**
 * The Location retirement notice shows on FOG 1.8 and not before (#2892,
 * #2962).
 *
 * Phases 1 to 3 of #2892 are 1.8 code. On 1.6 and 1.7 the notice would say
 * that scopes do Location's job when they do not, so it must not render.
 * Pinned through the two pages' real entry points, index() and edit():
 *  - on 1.8 the callout shows above the list and above the edit tabs;
 *  - the button to the helper shows only to a user who can change settings;
 *  - on 1.7, or on 1.8 code with no NetworkScopes class, nothing shows;
 *  - the list's AJAX data request stays pure JSON.
 *
 * Usage: php tests/location-deprecation-notice.test.php
 * Exit status 0 = pass, 1 = fail.
 */

// The page needs FOGPage. The fake answers index() and tabFields() with
// markers, so the output is the notice plus a marker.
namespace FOG\Base {
    class FOGPage
    {
        public static $ajax = false;
        public static $showhtml = true;
        public $obj;
        public $name = '';
        public function __construct($name = '')
        {
        }
        public function index(...$args)
        {
            echo 'GRID';
        }
        public static function tabFields($tabData, $obj = -1)
        {
            return 'TABS';
        }
    }
}

namespace {
    $root = dirname(__DIR__);
    require $root . '/tests/stubs/fog-stubs.php';
    require $root . '/tests/stubs/scope-stubs.php';
    require $root . '/location/src/Util/ScopeMigration.php';
    require $root . '/location/src/Pages/LocationManagement.php';

    use FOG\Plugins\Location\Util\ScopeMigration;

    $fails = [];
    $check = function ($label, $ok) use (&$fails) {
        echo ($ok ? 'ok   ' : 'FAIL ') . $label . "\n";
        if (!$ok) {
            $fails[] = $label;
        }
    };

    // The pure gate, by version.
    $url = '../management/index.php?node=location&sub=migrate';
    foreach ([
        ['1.8.0-beta.202', true, true],
        ['1.8.0-alpha.1', true, true],
        ['1.8.0', true, true],
        ['1.7.3', true, false],
        ['1.7.2-rc.9', true, false],
        ['1.6.0', true, false],
        ['1.8.0-beta.202', false, false],
    ] as $case) {
        $html = ScopeMigration::notice(true, $url, $case[0], $case[1]);
        $check(
            'version ' . $case[0] . ($case[1] ? '' : ' without scopes')
            . ($case[2] ? ' shows the notice' : ' shows nothing'),
            $case[2] ? false !== strpos($html, 'Location is retired in FOG 1.8')
                : '' === $html
        );
    }
    // #2962: the helper now pins what it does not move, so the notice no
    // longer tells the admin to keep a host in a location as its pin.
    $notice = ScopeMigration::notice(true, $url, '1.8.0', true);
    $check('the notice says retired, not deprecated', false === strpos($notice, 'deprecated in FOG'));
    $check('the notice no longer says to keep a host in a location', false === strpos($notice, 'Keep a host in a location only'));
    $check(
        'the notice says the helper moves or pins each host',
        false !== strpos($notice, 'The helper moves each host to its new scope, or pins it to its site when no new scope covers it.')
    );
    $check('the notice keeps its id for selectors', false !== strpos($notice, 'id="location-deprecated"'));
    $with = ScopeMigration::notice(true, $url, '1.8.0', true);
    $without = ScopeMigration::notice(false, $url, '1.8.0', true);
    $check('the helper button shows to a user who can change settings', false !== strpos($with, 'sub=migrate'));
    $check('the helper button is hidden from a user who cannot', false === strpos($without, 'sub=migrate'));
    $check('the text stays for a user who cannot', false !== strpos($without, 'ignores every scope'));
    $check('the notice links to the docs', false !== strpos($with, 'docs.fogproject.org/management/web/location'));

    // The real pages. FOG_VERSION is 1.8 for this process.
    define('FOG_VERSION', '1.8.0-beta.202');
    $page = new \FOG\Plugins\Location\Pages\LocationManagement();
    ob_start();
    $page->index();
    $list = ob_get_clean();
    $check('on 1.8 the list page shows the notice above the grid', 0 === strpos($list, '<div class="alert alert-warning" id="location-deprecated">') && 'GRID' === substr($list, -4));

    \FOG\Base\FOGPage::$ajax = true;
    ob_start();
    $page->index();
    $data = ob_get_clean();
    $check('the AJAX list request has no notice', 'GRID' === $data);
    \FOG\Base\FOGPage::$ajax = false;

    $page->obj = new \FOG\Base\StubItem(3);
    ob_start();
    $page->edit();
    $edit = ob_get_clean();
    $check('on 1.8 the edit page shows the notice above the tabs', false !== strpos($edit, 'id="location-deprecated"') && 'TABS' === substr($edit, -4));

    if ($fails) {
        echo 'FAIL (' . count($fails) . ")\n";
        exit(1);
    }
    echo "ok\n";
    exit(0);
}
