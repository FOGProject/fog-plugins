<?php
/**
 * The windowskey list grid shows a server-built masked key, never the key.
 *
 * Core strips every tier 1 and tier 2 field from a web list grid, and
 * windowskey.key is tier 2, so the grid reads `keymasked` instead. This
 * pins four things against the real hook:
 *
 *   - maskKey(): a valid 25-character key gives "•••••-ABCDE". Anything
 *     else (short, wrong shape, garbage bytes) gives the bullets only, and
 *     an empty key gives ''.
 *   - the real `key` column is flagged noorder (an ordering oracle).
 *   - the column customizeDT() adds is flagged nosearch and noorder. Its db
 *     column is the real key and core flags nosearch by `dt` name only, so
 *     without the flags a column search would LIKE-match the real key.
 *   - the column's own formatter returns the mask, from a stored value.
 *
 * The arguments carry references, the way HookManager::processEvent() passes
 * them, so a write the hook makes to a copy fails here as it would in FOG.
 *
 * A grid-level test through core's FOGPage::index() is not here: it needs a
 * FOG checkout, a database and the plugin installed, and this repository
 * runs without any of them.
 *
 * Usage: php tests/windowskey-list-masks-key.test.php
 * Exit status 0 = pass, 1 = fail.
 */

$root = dirname(__DIR__);

require $root . '/tests/stubs/fog-stubs.php';
require $root . '/windowskey/src/Items/WindowsKey.php';
require $root . '/windowskey/src/Hooks/AddWindowskeyAPI.php';

$failures = [];
$bullets = str_repeat('•', 5);
$hook = '\FOG\Plugins\WindowsKey\Hooks\AddWindowskeyAPI';

// The mask shows the last five characters only for a valid 25-character key.
$cases = [
    'normal key' => ['ABCDE-FGHIJ-KLMNO-PQRST-UVWXY', $bullets . '-UVWXY'],
    'lower case key' => ['abcde-fghij-klmno-pqrst-uvwxy', $bullets . '-uvwxy'],
    'digits key' => ['12345-67890-12345-67890-12345', $bullets . '-12345'],
    'five characters' => ['ABCDE', $bullets],
    'three characters' => ['ABC', $bullets],
    'six characters' => ['ABCDEF', $bullets],
    'no hyphens' => ['ABCDEFGHIJKLMNOPQRSTUVWXY', $bullets],
    'four groups' => ['ABCDE-FGHIJ-KLMNO-PQRST', $bullets],
    'six groups' => ['ABCDE-FGHIJ-KLMNO-PQRST-UVWXY-ZZZZZ', $bullets],
    'garbage that is UTF-8' => ['some garbage text here, not a key', $bullets],
    'garbage bytes' => ["\xff\xfe\x80\x81\x82\x83\x84\x85", $bullets],
    'newline tail' => ["ABCDE-FGHIJ-KLMNO-PQRST-UVWXY\n", $bullets],
    'empty key' => ['', ''],
];
foreach ($cases as $label => [$in, $want]) {
    $got = $hook::maskKey($in);
    if ($got !== $want) {
        $failures[] = "maskKey() for a $label gives '$got', wants '$want'";
    }
    if ($in !== '' && $got === $in) {
        $failures[] = "maskKey() for a $label returns the whole value";
    }
}
if ($hook::maskKey(null) !== '') {
    $failures[] = 'maskKey(null) is not an empty string';
}

$h = new $hook();
if (!in_array(['CUSTOMIZE_DT_COLUMNS', 'customizeDT'], $h->registered, true)) {
    $failures[] = 'the hook does not register CUSTOMIZE_DT_COLUMNS';
}

$columns = [
    ['db' => 'wkID', 'dt' => 'DT_RowId'],
    ['db' => 'wkName', 'dt' => 'name'],
    ['db' => 'wkKey', 'dt' => 'key', 'nosearch' => true],
];
$classname = 'windowskey';
$h->customizeDT(['columns' => &$columns, 'classname' => &$classname]);

$masked = null;
$realKey = null;
foreach ($columns as $column) {
    if (($column['dt'] ?? '') === 'keymasked') {
        $masked = $column;
    }
    if (($column['dt'] ?? '') === 'key') {
        $realKey = $column;
    }
}
// The real key column is not orderable: a sort on it is an ordering oracle.
if (null === $realKey || empty($realKey['noorder'])) {
    $failures[] = 'the real key column is not flagged noorder';
}
if (null === $masked) {
    $failures[] = 'no keymasked column was added';
} else {
    if (empty($masked['nosearch'])) {
        $failures[] = 'keymasked is not flagged nosearch';
    }
    if (empty($masked['noorder'])) {
        $failures[] = 'keymasked is not flagged noorder';
    }
    if (($masked['db'] ?? '') !== 'wkKey') {
        $failures[] = 'keymasked does not read the key column';
    }
    $out = $masked['formatter']('ABCDE-FGHIJ-KLMNO-PQRST-UVWXY', []);
    if ($out !== $bullets . '-UVWXY') {
        $failures[] = "the keymasked formatter gives '$out'";
    }
    if ($masked['formatter']('ABC', []) !== $bullets) {
        $failures[] = 'the keymasked formatter reveals a short key';
    }
    // An undecodable blob and garbage that passes UTF-8 show bullets only.
    $blob = "\xff\xfe\x80\x81\x82\x83\x84\x85\x86";
    if ($masked['formatter']($blob, []) !== $bullets) {
        $failures[] = 'the keymasked formatter shows bytes of an undecodable blob';
    }
    $text = 'Not a product key at all';
    if ($masked['formatter']($text, []) !== $bullets) {
        $failures[] = 'the keymasked formatter shows bytes of garbage text';
    }
    // A base64 stored key decodes first, then masks.
    $b64 = base64_encode('ABCDE-FGHIJ-KLMNO-PQRST-UVWXY');
    if ($masked['formatter']($b64, []) !== $bullets . '-UVWXY') {
        $failures[] = 'the keymasked formatter does not decode a base64 key';
    }
}

// decodeStoredKey() must never hand core's aesdecrypt() a value it cannot
// decrypt: core echoes an error and exits there, which would end a deploy
// completion or a whole grid response. This subclass throws where core exits.
$decoder = new class extends \FOG\Plugins\WindowsKey\Items\WindowsKey {
    public function __construct()
    {
    }
    public static function aesdecrypt($encdata)
    {
        if (false === strpos($encdata, '|')) {
            return $encdata;
        }
        $data = explode('|', $encdata);
        // As core: no key part means it returns '' and never decrypts.
        if (empty($data[2])) {
            return '';
        }
        $iv = pack('H*', $data[0]);
        if (16 !== strlen($iv) || 0 !== strlen(pack('H*', $data[1])) % 16) {
            throw new \RuntimeException('core aesdecrypt would exit here');
        }
        return 'ABCDE-FGHIJ-KLMNO-PQRST-UVWXY';
    }
};
foreach (['00|01|02', 'zz|yy|zz', '0011|2233|4455', 'a|b|c|d'] as $blob) {
    try {
        $got = $decoder::decodeStoredKey($blob);
        if ('' !== $got) {
            $failures[] = "decodeStoredKey('$blob') gives '$got', wants ''";
        }
    } catch (\RuntimeException $e) {
        $failures[] = "decodeStoredKey('$blob') reached aesdecrypt on a value core cannot decrypt";
    }
}
$cipher = str_repeat('0', 32) . '|' . str_repeat('1', 32) . '|' . str_repeat('2', 32);
if ('ABCDE-FGHIJ-KLMNO-PQRST-UVWXY' !== $decoder::decodeStoredKey($cipher)) {
    $failures[] = 'decodeStoredKey() does not decrypt a well-formed encrypted value';
}
// A plain key that is also valid base64 decoding to valid UTF-8 (a review
// found 24 in 200,000 random keys) must come back as itself.
$plain = 'FCYMQ-XY6GT-8YCBJ-BX39W-XHMKV';
if ($plain !== $decoder::decodeStoredKey($plain)) {
    $failures[] = "decodeStoredKey('$plain') does not return the plain key";
}
// The same for a key stored without hyphens.
$bare = 'FCYMQXY6GT8YCBJBX39WXHMKV';
if ($bare !== $decoder::decodeStoredKey($bare)) {
    $failures[] = "decodeStoredKey('$bare') does not return the plain key";
}
// Base64 of a key, as older rows hold it, still decodes (fog-plugins#61).
if ($plain !== $decoder::decodeStoredKey(base64_encode($plain))) {
    $failures[] = 'decodeStoredKey() does not decode base64 of a key';
}
// A value that is not base64 comes back as typed. A lenient base64_decode()
// read "admin" as three bytes of valid UTF-8 (fog-plugins#61).
if ('admin' !== $decoder::decodeStoredKey('admin')) {
    $failures[] = "decodeStoredKey('admin') does not return 'admin'";
}

// Another class's grid is left alone.
$other = [['db' => 'x', 'dt' => 'key']];
$classname = 'slack';
$h->customizeDT(['columns' => &$other, 'classname' => &$classname]);
if (count($other) !== 1) {
    $failures[] = 'a column was added to another class\'s grid';
}

if ($failures) {
    fwrite(
        STDERR,
        "FAIL: windowskey-list-masks-key\n  "
        . implode("\n  ", $failures) . "\n"
    );
    exit(1);
}
echo "PASS: windowskey-list-masks-key\n";
exit(0);
