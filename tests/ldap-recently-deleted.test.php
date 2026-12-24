<?php
/**
 * A restore from Recently Deleted keeps each account for its person.
 *
 * Runs the real LDAPRecycleBin, LDAPDeleteMassItems, LDAPIdentity,
 * LDAPPastLink and LDAPPluginHook on the stand-ins of
 * tests/stubs/ldap-sign-in.php. $delete and $restore do what core does with
 * the links (RecycleBin::changeGeneric(), RowSnapshot::captureRoot(),
 * _identityLinks() and _moveLinks() in FOG 1.9), in core's order:
 *
 *   - the copy has the row and its links, and then the listener adds data;
 *   - a link comes back when the other side is the same and has no other
 *     link. When the other side is deleted too, the link moves to its entry;
 *   - then the listener runs, only when the entry has data, in the same
 *     transaction.
 *
 * Usage: php tests/ldap-recently-deleted.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace {
    require __DIR__ . '/stubs/ldap-sign-in.php';
    require dirname(__DIR__) . '/ldap/src/Hooks/LDAPRecycleBin.php';

    use FOG\Base\FOGBase;
    use FOG\Plugins\LDAP\Hooks\LDAPRecycleBin;
    use FOG\Plugins\LDAP\Items\LDAPPastLink;
    use FOG\Plugins\LDAP\Util\LDAPDatabase;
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
    list($one, $two, $three, $new) = [$id('1'), $id('2'), $id('3'), $id('4')];
    $hook = (new ReflectionClass(LDAPRecycleBin::class))->newInstanceWithoutConstructor();
    $held = new ReflectionProperty(LDAPDatabase::class, '_held');
    $held->setAccessible(true);

    /*
     * Core. $bin is the table of the entries.
     */
    $bin = [];
    // What proves that the other side of a link is the same one.
    $proof = static function ($type, array $row) {
        return 'user' === $type ? $row['name'] . '|' . $row['authsource'] : $row['row']['address'];
    };
    $rowOf = static function ($type, $id) {
        return ('user' === $type ? TableUser::$rows : $GLOBALS['servers'])[$id] ?? null;
    };
    $state = static function () {
        return [TableUser::$rows, TableDb::$links, TableDb::$pasts, $GLOBALS['servers'], $GLOBALS['bin']];
    };
    // Runs the work in a transaction. The result is the refusal, or ''.
    $inCore = static function (callable $work) {
        list(, , , $servers, $bin) = $GLOBALS['state']();
        try {
            FOGBase::$DB->transaction($work);
        } catch (Exception $e) {
            list($GLOBALS['servers'], $GLOBALS['bin']) = [$servers, $bin];
            return $e->getMessage();
        } finally {
            $GLOBALS['restoring'] = false;
        }
        return '';
    };
    $delete = static function ($type, $id) use ($inCore, $hook, $proof, $rowOf) {
        return $inCore(static function () use ($type, $id, $hook, $proof, $rowOf) {
            $other = 'user' === $type ? 'ldap' : 'user';
            $entry = ['row' => $rowOf($type, $id), 'links' => [], 'saved' => []];
            foreach (TableDb::$links as $link) {
                if ($id === $link['user' === $type ? 'user' : 'server']) {
                    $theirs = $link['user' === $type ? 'server' : 'user'];
                    $entry['links'][] = $link;
                    $entry['saved'][$theirs] = $proof($other, $rowOf($other, $theirs));
                }
            }
            $extra = [];
            $hook->capture(['type' => $type, 'id' => $id, 'extra' => &$extra]);
            // The entry is stored as text.
            $entry['extra'] = json_decode(json_encode($extra), true);
            Route::deletemass($type, ['id' => [$id]]);
            $GLOBALS['bin'][$type][$id] = $entry;
        });
    };
    $restore = static function ($type, $id) use ($inCore, $hook, $proof, $rowOf) {
        return $inCore(static function () use ($type, $id, $hook, $proof, $rowOf) {
            global $bin;
            $GLOBALS['restoring'] = true;
            $entry = $bin[$type][$id];
            $isUser = 'user' === $type;
            $other = $isUser ? 'ldap' : 'user';
            $ready = [];
            foreach ($entry['links'] as $link) {
                $theirs = $link[$isUser ? 'server' : 'user'];
                $saved = $entry['saved'][$theirs];
                $live = $rowOf($other, $theirs);
                if ($live && $saved === $proof($other, $live)) {
                    foreach (TableDb::$links as $row) {
                        if ($row['server'] === $link['server'] && ($row['user'] === $link['user'] || $row['external'] === $link['external'])) {
                            continue 2;
                        }
                    }
                    $ready[] = $link;
                } elseif (isset($bin[$other][$theirs]) && $saved === $proof($other, $bin[$other][$theirs]['row'])) {
                    $bin[$other][$theirs]['links'][] = $link;
                    $bin[$other][$theirs]['saved'][$id] = $proof($type, $entry['row']);
                }
            }
            if ($isUser) {
                TableUser::$rows[$id] = $entry['row'];
            } else {
                $GLOBALS['servers'][$id] = $entry['row'];
            }
            foreach ($ready as $link) {
                TableDb::link($link['server'], $link['external'], $link['user'], $link['name']);
            }
            if ($entry['extra']) {
                $handled = [];
                $hook->restore(['type' => $type, 'id' => $id, 'extra' => $entry['extra'], 'handled' => &$handled]);
                if (array_diff(array_keys($entry['extra']), $handled)) {
                    throw new Exception('A plugin is unavailable to restore saved data.');
                }
            }
            unset($bin[$type][$id]);
        });
    };

    // Account 3 is kim, and 9 is a local administrator.
    $given = static function (array $dcs, array ...$rows) use ($held) {
        $GLOBALS['servers'] = $dcs;
        $row = ['authsource' => 'ldap', 'password' => 'x', 'display' => '', 'roles' => ['1'], 'usergroups' => [], 'api' => '0'];
        TableUser::$rows = [3 => ['id' => 3, 'name' => 'kim'] + $row, 9 => ['id' => 9, 'name' => 'loc', 'authsource' => ''] + $row];
        TableDb::$links = TableDb::$pasts = $GLOBALS['bin'] = [];
        foreach ($rows as $link) {
            TableDb::link(...$link);
        }
        FOGBase::$FOGUser = new TableUser(9);
        $GLOBALS['admins'] = [9];
        $held->setValue(null, false);
        newRequest();
    };
    $links = static function () {
        $rows = array_map(static function ($row) {
            return [$row['server'], $row['external'], $row['user']];
        }, TableDb::$links);
        sort($rows);
        return $rows;
    };
    $pasts = static function () {
        return array_map(static function ($row) {
            return [$row['user'], $row['external'], $row['domain']];
        }, TableDb::$pasts);
    };
    $named = static function ($userId) {
        return TableUser::$rows[$userId]['name'] ?? null;
    };
    // An administrator releases the account of kim.
    $release = static function () {
        foreach (LDAPPastLink::forUser(3) as $row) {
            LDAPPastLink::release(new TableUser(3), $row['id']);
        }
    };
    $before = $groupCodes = [];
    $kim = [1, $one, 3];
    $mine = [[3, $one, 'example1']];
    $two2 = [1 => $dc(1, 'example1', ['kim' => $one]), 2 => $dc(2, 'example2', ['kim' => $two])];
    $all = $two2 + [3 => $dc(3, 'example3', [])];

    // With one domain left, and with two.
    foreach (['one domain stays' => $two2, 'two domains stay' => $all] as $label => $dcs) {
        $given($dcs, $kim);
        $delete('ldap', 1);
        $delete('user', 3);
        $check("$label: the account and its past link are gone", !isset(TableUser::$rows[3]) && [] === $pasts());
        $check("$label: the account comes back", '' === $restore('user', 3) && [] === $bin['user'] && $mine === $pasts() && '2026-12-24 10:00:00' === TableDb::$pasts[0]['createdTime']);
        $check("$label: kim of another domain gets an own account", 'kim@example2' === $named($signIn('kim@example2')) && $mine === $pasts());

        $given($dcs, $kim);
        $delete('user', 3);
        $delete('ldap', 1);
        $check("$label, account first: reserved", '' === $restore('user', 3) && $mine === $pasts() && [] === $links() && 'now' === TableDb::$pasts[0]['createdTime']);
        $check("$label, account first: kim of another domain", 'kim@example2' === $named($signIn('kim@example2')));

        // Released, and somebody else has the account now.
        $given($dcs, $kim);
        $delete('ldap', 1);
        $release();
        $check("$label, released: kim of another domain gets the account", 3 === $signIn('kim@example2'));
        $check("$label, released: the old link does not come back", '' === $restore('ldap', 1) && [[2, $two, 3]] === $links() && [] === $pasts());
        $check("$label, released: the first kim gets an own account", !in_array($signIn('kim@example1'), [0, 3], true) && 3 === $signIn('kim@example2'));

        // The same, and the old link waits in the entry of the account.
        $given($dcs, $kim);
        $delete('ldap', 1);
        $release();
        $signIn('kim@example2');
        $delete('user', 3);
        $check("$label, released, both deleted: the server first", '' === $restore('ldap', 1) && 2 === count($bin['user'][3]['links']));
        $check("$label, released, both deleted: only the new owner", '' === $restore('user', 3) && [[2, $two, 3]] === $links() && [] === $pasts());

        // Released, and nobody took the account before it was deleted.
        foreach ([['ldap', 'user'], ['user', 'ldap']] as $in) {
            $given($dcs, $kim);
            $delete('ldap', 1);
            $release();
            $delete('user', 3);
            $texts = [$restore($in[0], 'ldap' === $in[0] ? 1 : 3), $restore($in[1], 'ldap' === $in[1] ? 1 : 3)];
            $check("$label, released and unclaimed: restored " . implode(', ', $in), ['', ''] === $texts && isset(TableUser::$rows[3]) && [] === $links() && [] === $pasts());
        }

        // Nothing in between.
        $given($dcs, $kim);
        TableUser::$rows[4] = ['id' => 4, 'name' => 'lee'] + TableUser::$rows[3];
        TableDb::link(1, $new, 4);
        $delete('ldap', 1);
        $check("$label: two accounts are reserved", 2 === count($pasts()));
        $check("$label: the server comes back with every link", '' === $restore('ldap', 1) && [$kim, [1, $new, 4]] === $links() && [] === $pasts() && 3 === $signIn('kim@example1'));

        // Both deleted, in either order, and restored in either order.
        foreach ([['user', 'ldap'], ['ldap', 'user']] as $out) {
            foreach ([['user', 'ldap'], ['ldap', 'user']] as $in) {
                $given($dcs, $kim);
                $ids = ['user' => 3, 'ldap' => 1];
                foreach ($out as $type) {
                    $delete($type, $ids[$type]);
                }
                $texts = [];
                foreach ($in as $type) {
                    $texts[] = $restore($type, $ids[$type]);
                }
                $check(
                    "$label: deleted " . implode(', ', $out) . ' and restored ' . implode(', ', $in),
                    ['', ''] === $texts && [$kim] === $links() && [] === $pasts() && 3 === $signIn('kim@example1')
                );
            }
        }
    }

    // The account got the past link of another server, which stays.
    $given($all, $kim, [2, $two, 3]);
    $delete('ldap', 1);
    $delete('ldap', 2);
    $restore('ldap', 1);
    $check('two servers deleted, one restored', [$kim] === $links() && [[3, $two, 'example2']] === $pasts());

    // The same ID in another domain is another entry.
    $given($all, $kim);
    $delete('ldap', 1);
    TableDb::$pasts[0]['domain'] = 'example3';
    $check('a past link of another domain does not count', '' === $restore('ldap', 1) && [] === $links() && 1 === count($pasts()));
    $given($all, $kim);
    $delete('ldap', 1);
    TableDb::$pasts[0]['external'] = $new;
    $check('a past link of another ID does not count', '' === $restore('ldap', 1) && [] === $links() && 1 === count($pasts()));

    // Core did not put a link of the account back.
    $given($all, $kim, [2, $two, 3]);
    $delete('user', 3);
    $servers[1]['row']['address'] = 'other';
    $check('the server has another address now', '' === $restore('user', 3) && [[2, $two, 3]] === $links() && $mine === $pasts());
    $given($all, $kim);
    $delete('user', 3);
    $servers[1]['row']['domain'] = 'example9';
    $check('the server has another domain now', '' === $restore('user', 3) && [$kim] === $links() && [] === $pasts());
    // The restored server is the only one with a domain.
    $given([1 => $two2[1], 2 => $dc(2, null, ['kim' => $two])], $kim);
    $delete('ldap', 1);
    $release();
    $signIn('kim');
    $check('the only domain comes back, and the account is released', '' === $restore('ldap', 1) && [[2, $two, 3]] === $links());
    // Core puts the past links back too, once it has their foreign key.
    $given($all);
    TableDb::past(3, $one, 'example1');
    $delete('user', 3);
    TableDb::past(3, $one, 'example1');
    $check('no past link is there twice', '' === $restore('user', 3) && $mine === $pasts());

    // A server without a domain, while two others have one.
    $bare = [4 => $dc(4, null, ['kim' => $three])];
    $given($all + $bare, [4, $three, 3]);
    $delete('ldap', 4);
    $check('a server without a domain comes back', '' === $restore('ldap', 4) && [[4, $three, 3]] === $links() && [] === $pasts());
    $delete('ldap', 4);
    $release();
    // Server 1 has nobody with the name, so it is certain who kim is.
    $servers[1]['names'] = [];
    $signIn('kim@example2');
    $check('a server without a domain, and the account is released', '' === $restore('ldap', 4) && [[2, $two, 3]] === $links());

    /*
     * No domain: core decides.
     */
    $plain = [1 => $dc(1, null, ['kim' => $one]), 2 => $dc(2, null, ['kim' => $two])];
    $given($plain, $kim);
    $delete('ldap', 1);
    $check('no domain: the name decides', 3 === $signIn('kim') && [[2, $two, 3]] === $links());
    $check('no domain: core puts the link back', '' === $restore('ldap', 1) && [$kim, [2, $two, 3]] === $links());
    $given($plain, $kim);
    $delete('ldap', 1);
    $check('no domain: nothing in between', '' === $restore('ldap', 1) && [$kim] === $links() && [] === $pasts());
    $given($plain, $kim);
    $delete('ldap', 1);
    $release();
    $signIn('kim');
    $delete('user', 3);
    $restore('ldap', 1);
    $check('no domain: core puts both links of the account back', '' === $restore('user', 3) && [$kim, [2, $two, 3]] === $links());
    $given($plain, $kim);
    $delete('user', 3);
    $check('no domain: the account comes back', '' === $restore('user', 3) && [$kim] === $links() && [] === $pasts());

    /*
     * The domains after a restore would lock everybody out.
     */
    $lockout = [1 => $dc(1, 'example1', []), 4 => $dc(4, null, ['kim' => $three])];
    $given($lockout, [4, $three, 3]);
    $delete('ldap', 1);
    $servers[2] = $two2[2];
    $admins = [3];
    $was = $state();
    $text = $restore('ldap', 1);
    $check("a restore that locks every administrator out: $text", false !== strpos($text, 'no administrator could sign in to FOG any more') && $was === $state());
    FOGBase::$FOGUser = new TableUser(3);
    $check('a restore that locks out who restores', false !== strpos($restore('ldap', 1), 'you could not sign in to FOG any more') && $was === $state());
    // Another request stores the second domain while this one waits.
    $given($lockout, [4, $three, 3]);
    $delete('ldap', 1);
    $held->setValue(null, false);
    $admins = [3];
    $servers[2] = $dc(2, null, []);
    $onLock = static function () {
        $GLOBALS['servers'][2]['row']['domain'] = 'example2';
    };
    $check('another request stores a domain at the same time', false !== strpos($restore('ldap', 1), 'no administrator could sign in'));
    unset($onLock);
    // The link that lets the administrator in is of the first owner.
    $given($all, $kim);
    $delete('ldap', 1);
    $release();
    $admins = [3];
    $check('a link that goes again lets nobody in', false !== strpos($restore('ldap', 1), 'no administrator could sign in') && !isset($servers[1]));

    /*
     * It stops in the middle.
     */
    $given($all, $kim, [1, $new, 9]);
    $delete('ldap', 1);
    TableDb::$pasts = array_slice(TableDb::$pasts, 0, 1);
    $was = $state();
    $pastsFail = 'DELETE';
    $check('a restore of the server fails', '' !== $restore('ldap', 1) && $was === $state());
    $pastsFail = 'SELECT';
    $check('the past links cannot be read: the server stays deleted', '' !== $restore('ldap', 1) && $was === $state());
    unset($pastsFail);
    $given($all, $kim);
    $delete('ldap', 1);
    $delete('user', 3);
    $was = $state();
    $pastsFail = 'INSERT';
    $check('a restore of the account fails', '' !== $restore('user', 3) && $was === $state());
    unset($pastsFail);
    $given($all, $kim);
    TableDb::past(3, $two, 'example2');
    $was = $state();
    $pastsFail = 'SELECT';
    $check('what a restore needs cannot be saved: the account stays', '' !== $delete('user', 3) && $was === $state());
    unset($pastsFail);

    /*
     * What the entry has.
     */
    $given($all, $kim);
    $delete('user', 9);
    $delete('ldap', 1);
    $delete('user', 3);
    $check('a user without LDAP data adds nothing', [] === $bin['user'][9]['extra']);
    $check('and comes back', '' === $restore('user', 9) && isset(TableUser::$rows[9]));
    $check('a server adds its domain', ['ldap' => ['domain' => 'example1']] === $bin['ldap'][1]['extra']);
    $check('a user adds the past links, and no secret', ['ldap'] === array_keys($bin['user'][3]['extra']) && ['pasts'] === array_keys($bin['user'][3]['extra']['ldap'])
        && ['id', 'user', 'external', 'domain', 'name', 'createdTime'] === array_keys($bin['user'][3]['extra']['ldap']['pasts'][0]));
    // Entries from before this version have no data.
    $bin['user'][3]['extra'] = $bin['ldap'][1]['extra'] = [];
    $check('an old entry of a user comes back', '' === $restore('user', 3) && isset(TableUser::$rows[3]));
    $check('an old entry of a server comes back', '' === $restore('ldap', 1) && isset($servers[1]));
    $extra = [];
    $hook->capture(['type' => 'host', 'id' => 3, 'extra' => &$extra]);
    $handled = [];
    $hook->restore(['type' => 'host', 'id' => 3, 'extra' => ['ldap' => []], 'handled' => &$handled]);
    $check('another type is not for this plugin', [] === $extra && [] === $handled);
    // The update that makes the table of the links did not run.
    $given($all);
    $hook->restore(['type' => 'user', 'id' => 3, 'extra' => ['other' => 'data'], 'handled' => &$handled]);
    $check('the data of another plugin is not for this one', [] === $handled);
    $noTable = true;
    newRequest();
    $text = '';
    try {
        $hook->capture(['type' => 'user', 'id' => 3, 'extra' => &$extra]);
    } catch (Exception $e) {
        $text = $e->getMessage();
    }
    $check("no table of links: nothing to add: $text", [] === $extra && '' === $text);

    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
