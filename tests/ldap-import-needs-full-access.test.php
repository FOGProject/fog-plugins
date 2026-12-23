<?php
/**
 * An LDAP import without full access is refused with the real reason.
 *
 * The plugin's menu hides Import from a user without full access, and core's
 * importPost() answers "This page has no import." for a page whose menu has
 * none. LDAPManagement::importPost() refuses first, through
 * Authorization::assertPermission(), which writes the audit row.
 *
 * The edit page also links to the form for a new LDAP group, for a user who
 * may create one.
 *
 * Usage: php tests/ldap-import-needs-full-access.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Base {
    /** Stand-in for core's page. jsonSend() exits there, so it throws here. */
    class FOGPage
    {
        public static $calls = [];
        public static $DB;
        public $obj;
        public $node = 'ldap';
        public static function checkAuthAndCSRF()
        {
            self::$calls[] = 'csrf';
        }
        protected static function jsonSend($code, $body)
        {
            self::$calls[] = [$code, json_decode($body, true)];
            throw new \RuntimeException('sent');
        }
        public function importPost()
        {
            self::$calls[] = 'imported';
        }
        public static function makeButton($id, $text, $class = '', $props = '')
        {
            return '';
        }
        public static function __callStatic($name, $args)
        {
            return '';
        }
    }
}

namespace FOG\Auth {
    /** Stand-in for core: the user's rights, and the refusals it audits. */
    class Authorization
    {
        public static $perms = [];
        public static $denied = [];
        public static function can($perm)
        {
            return (bool)array_intersect(['*', $perm], self::$perms);
        }
        public static function assertPermission($perm, $message = '')
        {
            if (!self::can($perm)) {
                self::$denied[] = $perm;
                throw new \Exception($message, 403);
            }
        }
    }
}

namespace FOG\Router {
    class HTTPResponseCodes
    {
        const HTTP_FORBIDDEN = 403;
    }
}

namespace {
    use FOG\Auth\Authorization;
    use FOG\Base\FOGPage;

    class Initiator
    {
        public static function e($value)
        {
            return htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8', false);
        }
    }

    $root = dirname(__DIR__);
    require $root . '/tests/stubs/fog-stubs.php';
    require $root . '/ldap/src/Items/LDAP.php';
    require $root . '/ldap/src/Pages/LDAPManagement.php';

    $fails = 0;
    $n = 0;
    $check = static function ($label, $ok) use (&$fails, &$n) {
        $n++;
        if (!$ok) {
            $fails++;
            echo "FAIL: $label\n";
        }
    };
    $class = 'FOG\Plugins\LDAP\Pages\LDAPManagement';
    $page = (new ReflectionClass($class))->newInstanceWithoutConstructor();
    $import = static function (array $perms) use ($page) {
        Authorization::$perms = $perms;
        Authorization::$denied = [];
        FOGPage::$calls = [];
        try {
            $page->importPost();
        } catch (\RuntimeException $e) {
            // The answer was sent.
        }
        return FOGPage::$calls;
    };

    $calls = $import(['ldap.view', 'ldap.create']);
    $check('without full access nothing is imported', !in_array('imported', $calls, true));
    $check('the CSRF check comes first', 'csrf' === ($calls[0] ?? ''));
    $check(
        'the answer is 403 with the real reason: ' . json_encode($calls),
        [403, [
            'error' => 'Only a user with full access can add an LDAP server or change more than its name and description.',
            'title' => 'Import Failed'
        ]] === ($calls[1] ?? null)
    );
    $check('the refusal goes to the audit log', ['*'] === Authorization::$denied);
    $calls = $import(['*']);
    $check('full access reaches the import of core', 'imported' === end($calls));
    $check('full access is refused nothing', [] === Authorization::$denied);

    // The Create New LDAP Group link of the edit page.
    $source = file_get_contents($root . '/ldap/src/Pages/LDAPManagement.php');
    $from = strpos($source, "        \$buttons = self::makeButton(\n            'general-send'");
    $to = strpos($source, "        self::\$HookManager->processEvent(\n            'LDAP_GENERAL_FIELDS'");
    $check('the buttons of the edit page are found', false !== $from && $from < $to);
    $draw = \Closure::bind(
        eval('return static function () {' . substr($source, $from, $to - $from) . 'return $buttons; };'),
        null,
        $class
    );
    foreach (
        [
            'ldap.edit' => false,
            'ldap.create' => false,
            'ldapgroup.create' => true,
            '*' => true
        ] as $perm => $want
    ) {
        Authorization::$perms = [$perm];
        $check("$perm: Create New LDAP Group", $want === (false !== strpos($draw(), 'node=ldapgroup&sub=add')));
    }

    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
