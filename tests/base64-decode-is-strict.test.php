<?php
/**
 * Plugin code decodes base64 strictly, or through core's decoder.
 *
 * A one-argument base64_decode() skips every character outside the base64
 * alphabet and decodes the rest, so it reads almost any text as base64. The
 * LDAP plugin read a plain bind password such as "admin" as three bytes of
 * valid UTF-8 and bound with them (fog-plugins#61). Core's
 * \FOG\Agent\DirectoryPlacement::decodeStored() decodes strictly, with a
 * round trip, and is in every core since 1.6.0.
 *
 * Gate: every base64_decode() call in plugin source passes `true` as its own
 * second argument. Token-based on purpose: a regex cannot tell the decode's
 * own arguments from a later `, true)` on the same line, as in
 * `json_decode(base64_decode($x), true)`, and it reads comments as code.
 *
 * Usage: php tests/base64-decode-is-strict.test.php
 * Exit status 0 = pass, 1 = fail.
 */

$root = dirname(__DIR__);
chdir($root);

/*
 * Below this and the scan is not scanning -- a bad file filter or a broken
 * tokenizer loop would otherwise report a clean pass over nothing.
 */
const MIN_FILES = 100;

$files = array_values(array_filter(
    explode("\n", (string) shell_exec('git ls-files "*.php"')),
    function ($f) {
        return '' !== $f && 0 !== strpos($f, 'tests/') && is_readable($f);
    }
));

/**
 * The index of the next token that is not whitespace or a comment.
 *
 * @param array $tokens the token stream
 * @param int   $i      the index to start after
 * @param int   $step   1 to look forward, -1 to look back
 *
 * @return int -1 when there is none
 */
function significant(array $tokens, $i, $step)
{
    for ($i += $step; $i >= 0 && $i < count($tokens); $i += $step) {
        if (!is_array($tokens[$i])
            || !in_array($tokens[$i][0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)
        ) {
            return $i;
        }
    }
    return -1;
}

$failures = [];
$scanned = 0;
$calls = 0;

foreach ($files as $file) {
    $src = file_get_contents($file);
    $scanned++;
    if (false === stripos($src, 'base64_decode')) {
        continue;
    }
    $tokens = token_get_all($src);
    foreach ($tokens as $i => $token) {
        // Passed as a callable ('base64_decode'), it can only run lenient.
        if (is_array($token) && T_CONSTANT_ENCAPSED_STRING === $token[0]
            && 'base64_decode' === strtolower(trim($token[1], '\'"\\'))
        ) {
            $failures[] = $file . ':' . $token[2]
                . ' passes base64_decode as a callable, which is never strict';
            continue;
        }
        if (!is_array($token)
            || 'base64_decode' !== strtolower(ltrim($token[1], '\\'))
        ) {
            continue;
        }
        // A call to the PHP function: not a method, not a declaration.
        $prev = significant($tokens, $i, -1);
        // `use function base64_decode as b64;` would hide every lenient call
        // behind the alias, so the import itself is refused.
        $before = $prev >= 0 ? significant($tokens, $prev, -1) : -1;
        if ($prev >= 0 && is_array($tokens[$prev]) && T_FUNCTION === $tokens[$prev][0]
            && $before >= 0 && is_array($tokens[$before]) && T_USE === $tokens[$before][0]
        ) {
            $failures[] = $file . ':' . $token[2]
                . ' imports base64_decode; call it by name, with true';
            continue;
        }
        if ($prev >= 0 && is_array($tokens[$prev])
            && in_array($tokens[$prev][0], [T_FUNCTION, T_OBJECT_OPERATOR, T_DOUBLE_COLON], true)
        ) {
            continue;
        }
        $open = significant($tokens, $i, 1);
        if ($open < 0 || '(' !== $tokens[$open]) {
            continue;
        }
        $calls++;
        // Split the call's own arguments at its top-level commas.
        $args = [''];
        $depth = 0;
        for ($j = $open; $j < count($tokens); $j++) {
            $text = is_array($tokens[$j]) ? $tokens[$j][1] : $tokens[$j];
            // "${" and "#[" open a level that a plain "}" or "]" closes.
            if (in_array($text, ['(', '[', '{', '${', '#['], true)) {
                $depth++;
                if (1 === $depth) {
                    continue;
                }
            } elseif (in_array($text, [')', ']', '}'], true)) {
                $depth--;
                if (0 === $depth) {
                    break;
                }
            } elseif (',' === $text && 1 === $depth) {
                $args[] = '';
                continue;
            }
            $args[count($args) - 1] .= $text;
        }
        if (!isset($args[1]) || 'true' !== strtolower(trim($args[1]))) {
            $failures[] = $file . ':' . $token[2]
                . ' calls base64_decode() without strict mode';
        }
    }
}

if ($scanned < MIN_FILES) {
    $failures[] = "scanned $scanned files, expected at least " . MIN_FILES;
}

if ($failures) {
    echo "FAIL: base64-decode-is-strict\n";
    foreach ($failures as $f) {
        echo "  $f\n";
    }
    exit(1);
}
echo "PASS: base64-decode-is-strict ($scanned files, $calls calls)\n";
