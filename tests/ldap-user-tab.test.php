<?php
/**
 * The Directory Links tab of a user: the links, and the links that were
 * removed.
 *
 * Runs the real AddLDAPUserTab, LDAPDeleteMassItems, LDAPIdentity and
 * LDAPPastLink on the stand-ins of tests/stubs/ldap-sign-in.php:
 *
 *   - the tab shows a past link, also when its server is gone;
 *   - each button names what it removes and what the dialog says;
 *   - removing a past link releases the account;
 *   - only full access, and only on the page of the account.
 *
 * Usage: php tests/ldap-user-tab.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Base {
    /** The page helpers that the tab calls. */
    class FOGPage
    {
        public static function makeButton($id, $text, $class, $props = '')
        {
            return "<button id=\"$id\" class=\"$class\" $props>$text</button>";
        }
        public static function makeModal($id, $header, $body, $footer)
        {
            return "<div id=\"$id\">$header$body$footer</div>";
        }
        public static function makeTabUpdateURL($tab, $id)
        {
            return "tab=$tab&id=$id";
        }
    }
}

namespace FOG\Router {
    class HTTPResponseCodes
    {
        const HTTP_BAD_REQUEST = 400;
    }
}

namespace FOG\Plugins\LDAP\Hooks {
    /** The posted form. */
    function filter_input($type, $name, $filter = 0)
    {
        return $_POST[$name] ?? null;
    }
}

namespace {
    class Initiator
    {
        public static function e($value)
        {
            return htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8', false);
        }
    }
    require __DIR__ . '/stubs/ldap-sign-in.php';
    require dirname(__DIR__) . '/ldap/src/Hooks/LDAPDeleteMassItems.php';
    require dirname(__DIR__) . '/ldap/src/Hooks/AddLDAPUserTab.php';

    use FOG\Audit\Audit;
    use FOG\Plugins\LDAP\Hooks\AddLDAPUserTab;
    use FOG\Plugins\LDAP\Hooks\LDAPDeleteMassItems;
    use FOG\Plugins\LDAP\Hooks\LDAPPluginHook;
    use FOG\Plugins\LDAP\Items\LDAPPastLink;
    use FOG\Router\Route;

    $fails = 0;
    $n = 0;
    $check = static function ($label, $ok) use (&$fails, &$n) {
        $n++;
        if (!$ok) {
            $fails++;
            echo "FAIL: $label\n";
        }
    };
    $id = static function ($digit) {
        return 'uuid:' . str_repeat($digit, 8) . '-0000-4000-8000-000000000000';
    };
    list($one, $two) = [$id('1'), $id('2')];
    // A server at dc<number> that has kim with this ID.
    $dc = static function ($number, $domain, $external) use ($server) {
        $of = $server;
        $of['row'] = ['name' => "server$number", 'address' => "dc$number", 'domain' => $domain, 'bindDN' => 'cn=svc', 'bindPwd' => 'svc'] + $of['row'];
        $of['passwords'] = ['cn=svc' => 'svc', 'uid=kim' => 'secret'];
        $of['names'] = ['kim' => ['uid=kim']];
        $of['ids'] = ['uid=kim' => ['entryuuid' => ['count' => 1, substr($external, 5)]]];
        return $of;
    };
    $deleteHook = (new ReflectionClass(LDAPDeleteMassItems::class))->newInstanceWithoutConstructor();
    $page = (new ReflectionClass(AddLDAPUserTab::class))->newInstanceWithoutConstructor();
    $given = static function (array $dcs) {
        $GLOBALS['servers'] = $dcs;
        $row = ['authsource' => 'ldap', 'password' => 'x', 'display' => '', 'roles' => ['1'], 'usergroups' => [], 'api' => '0'];
        TableUser::$rows = [3 => ['id' => 3, 'name' => 'kim'] + $row, 4 => ['id' => 4, 'name' => 'lee'] + $row];
        TableDb::$links = TableDb::$pasts = Audit::$rows = [];
        newRequest();
    };
    // The HTML of the tab, or null when there is none.
    $shown = static function ($userId = 3) use ($page) {
        $tabs = [];
        $page->injectTabData(['obj' => new TableUser($userId), 'pluginsTabData' => &$tabs]);
        if (!$tabs) {
            return null;
        }
        ob_start();
        $tabs[0]['generator']();
        return ob_get_clean();
    };
    // Posts the form of the dialog. The result is the error, or ''.
    $code = 0;
    $post = static function (array $data, $userId = 3) use ($page, &$code) {
        $_POST = $data;
        $msg = '';
        $code = 0;
        $page->editSuccess(['User' => new TableUser($userId), 'msg' => &$msg, 'code' => &$code]);
        return json_decode($msg, true)['error'] ?? ('' === $msg ? 'no answer' : '');
    };
    $signIn = static function ($name) {
        $GLOBALS['errorLog'] = $GLOBALS['serverLog'] = [];
        $user = $authenticated = null;
        (new LDAPPluginHook())->checkAddUser(
            ['username' => $name, 'password' => 'secret', 'user' => &$user, 'authenticated' => &$authenticated]
        );
        return $authenticated ? (int)$user->get('id') : 0;
    };
    // The buttons as [key, id, text].
    $buttons = static function ($html) {
        preg_match_all('/data-key="(\w+)" data-id="(\d+)" data-text="(\w+)"/', (string)$html, $all, PREG_SET_ORDER);
        return array_map(static function ($one) {
            return [$one[1], (int)$one[2], $one[3]];
        }, $all);
    };
    $node = 'user';
    $tab = AddLDAPUserTab::TAB;
    $admins = [99];
    $before = $groupCodes = [];

    $given([]);
    $check('an account that never had a link has no tab', null === $shown());

    // What a button says depends on the server of the link.
    foreach (
        [
            'the server has a domain' => [[1 => $dc(1, 'example1', $one)], 'reserved'],
            'no server has a domain' => [[1 => $dc(1, null, $one)], 'open'],
            'one other server has a domain' => [[1 => $dc(1, null, $one), 2 => $dc(2, 'example2', $two)], 'open'],
            'two other servers have a domain' => [
                [1 => $dc(1, null, $one), 2 => $dc(2, 'example2', $two), 3 => $dc(3, 'example3', $two)], 'closed'
            ]
        ] as $label => list($dcs, $text)
    ) {
        $given($dcs);
        TableDb::link(1, $one, 3, 'kim');
        $html = $shown();
        $check("a link, $label", [['linkid', TableDb::$links[0]['id'], $text]] === $buttons($html));
        $check("a link, $label: the dialog has the text", false !== strpos($html, "<div class=\"ldap-link-text d-none\" data-text=\"$text\">"));
        $check("a link, $label: no past link", false === strpos($html, 'Past link,'));
    }

    // The server is deleted, so nothing has its name.
    $given([1 => $dc(1, 'example1', $one), 2 => $dc(2, 'example2', $two)]);
    TableDb::link(1, $one, 3, 'kim');
    Route::deletemass('ldap', ['id' => [1]]);
    $html = $shown();
    $check('the server is gone: the tab shows the past link', [['pastid', TableDb::$pasts[0]['id'], 'past']] === $buttons($html));
    foreach (['Past link, domain example1', 'The LDAP server or the link was removed.', "<td class=\"text-break\">$one</td>", '<td class="text-break">kim</td>', '2026-12-24 10:00:00', 'data-text="past"><p>This releases the account.'] as $each) {
        $check("the server is gone: the tab has $each", false !== strpos($html, $each));
    }
    $check('another account has no tab', null === $shown(4));

    // Release it.
    $check('before the release kim of example2 gets another account', 3 !== $signIn('kim'));
    $given([2 => $dc(2, 'example2', $two)]);
    TableDb::past(3, $one, 'example1', 'kim');
    TableDb::past(4, $one, 'example4', 'lee');
    list($hers, $other) = array_column(TableDb::$pasts, 'id');
    $notFull = true;
    $check('without full access there is no tab', null === $shown());
    $check('without full access: refused', '' !== $post(['removelink' => '1', 'pastid' => $hers]) && 403 === $code && 2 === count(TableDb::$pasts));
    $check('without full access the page says nothing about the links', '' !== $post(['removelink' => '1', 'linkid' => 999]) && 403 === $code);
    $thrown = 0;
    try {
        LDAPPastLink::release(new TableUser(3), $hers);
    } catch (Exception $e) {
        $thrown = $e->getCode();
    }
    $check('without full access the release itself refuses', 403 === $thrown && 2 === count(TableDb::$pasts));
    $notFull = false;
    $check('the past link of another account: refused', false !== strpos($post(['removelink' => '1', 'pastid' => $other]), 'no longer exists') && 400 === $code && 2 === count(TableDb::$pasts));
    $check('nothing selected: refused', '' !== $post(['pastid' => $hers]) && 2 === count(TableDb::$pasts));
    $pastsFail = 'DELETE';
    $check('the database refuses: refused', false !== strpos($post(['removelink' => '1', 'pastid' => $hers]), 'could not be removed') && [] === Audit::$rows);
    unset($pastsFail);
    $check('released', '' === $post(['removelink' => '1', 'pastid' => (string)$hers]) && [$other] === array_column(TableDb::$pasts, 'id'));
    $row = Audit::$rows[0] ?? [];
    $check('the audit log says it', 'ldap.pastlink.removed' === ($row['type'] ?? '') && 3 === $row['subjectID']
        && ['domain' => 'example1', 'name' => 'kim', 'id' => $one] === json_decode($row['text'], true));
    $check('the next person with the name gets the account', 3 === $signIn('kim'));

    // A link, and then the past link that it leaves.
    $given([1 => $dc(1, 'example1', $one), 2 => $dc(2, 'example2', $two)]);
    TableDb::link(1, $one, 3, 'kim');
    $check('the link of another account: refused', false !== strpos($post(['removelink' => '1', 'linkid' => TableDb::$links[0]['id']], 4), 'no longer exists'));
    $check('the link is removed', '' === $post(['removelink' => '1', 'linkid' => TableDb::$links[0]['id']]) && [] === TableDb::$links);
    $check('the tab shows what it leaves', [['pastid', TableDb::$pasts[0]['id'], 'past']] === $buttons($shown()));
    $check('that is removed too, and the tab goes', '' === $post(['removelink' => '1', 'pastid' => TableDb::$pasts[0]['id']]) && null === $shown());
    // Nobody at server 1 has the name now, so it is certain.
    $servers[1]['names'] = [];
    $check('then kim of the other domain gets the account', 3 === $signIn('kim@example2'));

    // A link and a past link.
    TableDb::past(3, $one, null, 'kim');
    $html = $shown();
    $check('both are in the table', ['linkid', 'pastid'] === array_column($buttons($html), 0) && false !== strpos($html, 'Past link, no domain'));

    // A directory chooses the ID.
    TableDb::past(3, '"><b>id', '"><b>domain', '"><b>name');
    $html = $shown();
    $check('the values are escaped', false === strpos($html, '<b>') && 3 === substr_count($html, '&quot;&gt;&lt;b&gt;'));

    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
