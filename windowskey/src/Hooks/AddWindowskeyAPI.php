<?php
/**
 * Injects windows key stuff into the api system.
 *
 * PHP version 5
 *
 * @category AddWindowskeyAPI
 * @package  FOGProject
 * @author   Fernando Gietz <fernando.gietz@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\WindowsKey\Hooks;

/**
 * Injects windows key stuff into the api system.
 *
 * @category AddWindowskeyAPI
 * @package  FOGProject
 * @author   Fernando Gietz <fernando.gietz@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class AddWindowskeyAPI extends \FOG\Base\Hook
{
    /**
     * The name of the hook.
     *
     * @var string
     */
    public $name = 'AddWindowskeyAPI';
    /**
     * The hooks description.
     *
     * @var string
     */
    public $description = 'Add windows key stuff into the api system.';
    /**
     * For posterity.
     *
     * @var bool
     */
    public $active = true;
    /**
     * The node the plugin works on.
     *
     * @var string
     */
    public $node = 'windowskey';
    /**
     * Initialize object.
     *
     * @return void
     */
    public function __construct()
    {
        parent::__construct();
        $this->registerInstalled([
            ['API_VALID_CLASSES', 'injectAPIElements'],
            ['API_CLASS_POLICY', 'declareClassPolicy'],
            ['API_SENSITIVE_FIELDS', 'declareSensitiveFields'],
            ['CUSTOMIZE_DT_COLUMNS', 'customizeDT'],
        ]);
    }
    /**
     * Adds the masked key column the list grid shows.
     *
     * Core strips every tier 1 and tier 2 field from a web list grid, and
     * `key` is tier 2, so the grid can no longer read it. The grid reads
     * `keymasked` instead: a value built here, on the server, from the last
     * five characters of the key. The full key appears only on the key's
     * own edit page, under its existing permission.
     *
     * The real `key` column stays in the list. WindowsKey_Report reads it
     * through the same listem() call, and core's grid emitter is what strips
     * it from the page.
     *
     * REST lists carry `keymasked` too, because listem() fires this event
     * there. It is not secret. REST filter and sort reject it.
     *
     * 'nosearch' and 'noorder' are set by hand. Core flags those by `dt`
     * name only, and `keymasked` is not a declared secret. Its `db` is the
     * real key, so without the flags a column search would LIKE-match the
     * real key and a sort would order by it. Either one is an oracle on a
     * value the response never shows.
     *
     * @param mixed $arguments The arguments to modify.
     *
     * @return void
     */
    public function customizeDT($arguments)
    {
        if ($arguments['classname'] != $this->node) {
            return;
        }
        foreach ($arguments['columns'] as $index => $column) {
            if (($column['dt'] ?? '') !== 'key') {
                continue;
            }
            // The real key column must not be orderable: a sort on it is an
            // ordering oracle on a value the response never shows. Core gets
            // the same fix in #2792; this is belt and braces for a core
            // without it.
            $arguments['columns'][$index]['noorder'] = true;
            $arguments['columns'][] = [
                'db' => $column['db'],
                'dt' => 'keymasked',
                'nosearch' => true,
                'noorder' => true,
                'formatter' => function ($d, $row) {
                    $plain = \FOG\Plugins\WindowsKey\Items\WindowsKey::decodeStoredKey(
                        $d
                    );
                    // A stored blob that decodes to nothing is not an empty
                    // key: show the bullets, as for any other non-key.
                    if ($plain === '' && (string)$d !== '') {
                        return str_repeat('•', 5);
                    }
                    return static::maskKey($plain);
                }
            ];
            return;
        }
    }
    /**
     * Masks a decoded key for the list grid.
     *
     * A valid product key (five groups of five letters or digits, joined by
     * hyphens, any case) returns five bullets, a hyphen and the last five
     * characters. Anything else returns the bullets only, so bytes that are
     * not a real key are never shown. An empty key returns ''.
     *
     * @param mixed $key The decoded key.
     *
     * @return string
     */
    public static function maskKey($key)
    {
        $key = (string)$key;
        if ($key === '') {
            return '';
        }
        $bullets = str_repeat('•', 5);
        if (!preg_match('/^[A-Z0-9]{5}(-[A-Z0-9]{5}){4}\z/i', $key)) {
            return $bullets;
        }
        return $bullets . '-' . substr($key, -5);
    }
    /**
     * Classifies this plugin's two pattern-matching columns.
     *
     * windowskey.key is a Windows product key, which is the same kind of
     * thing as core's host.productKey -- so it goes in the same tier core
     * puts that one in: 'always', which the API strips from every payload,
     * a direct single-entity GET included. It used to be in the ordinary
     * tier, which a single GET keeps, so any windowskey.view holder could
     * read one key at a time. Core moved host.productKey to 'always' for
     * the same reason (GHSA-q38j-qx5x-w25v). The edit page is unaffected: it
     * reads the model directly. The list grid at ?node=windowskey&sub=list
     * is stripped too, so it shows customizeDT()'s `keymasked` column.
     *
     * windowskeyassociation.windowskeyID is the opposite case. It matches
     * Redaction::CREDENTIAL_PATTERN only because the word "key" is in the
     * plugin's name -- it is a foreign key to the windowskey row, an integer
     * id, and redacting it would blank the association's only meaningful
     * column in the audit trail while protecting nothing. Hence the 'exempt'
     * bucket, which exists so a plugin can say this about its own model:
     * core must not name a plugin's class, because the bundled plugins are a
     * fetched artifact and a core entry for one breaks on any tree that has
     * not fetched them.
     *
     * @param mixed $arguments The tier maps to modify.
     *
     * @return void
     */
    public function declareSensitiveFields($arguments)
    {
        $arguments['always'][$this->node][] = 'key';
        $arguments['exempt']['windowskeyassociation'][] = 'windowskeyID';
    }
    /**
     * Declares the v2 name of the field whose words run together.
     *
     * @param mixed $arguments The arguments to modify.
     *
     * @return void
     */
    public function declareClassPolicy($arguments)
    {
        $arguments['policies']['windowskeyassociation'] = [
            'v2Fields' => ['windowskeyID' => 'windowsKeyId']
        ];
    }
    /**
     * This function injects site elements for
     * api access.
     *
     * @param mixed $arguments The arguments to modify.
     *
     * @return void
     */
    public function injectAPIElements($arguments)
    {
        array_push(
            $arguments['validClasses'],
            $this->node,
            'windowskeyassociation'
        );
    }
}
