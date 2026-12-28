<?php
/**
 * Injects ldap stuff into the api system.
 *
 * PHP version 5
 *
 * @category AddLDAPAPI
 * @package  FOGProject
 * @author   Fernando Gietz <fernando.gietz@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\LDAP\Hooks;

use FOG\Plugins\LDAP\Items\LDAPGroup;

/**
 * Injects LDAP stuff into the api system.
 *
 * @category AddLDAPAPI
 * @package  FOGProject
 * @author   Fernando Gietz <fernando.gietz@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class AddLDAPAPI extends \FOG\Base\Hook
{
    /**
     * Add LDAP API
     *
     * @var string
     */
    public $name = 'AddLDAPAPI';
    /**
     * The description.
     *
     * @var string
     */
    public $description = 'Add LDAP stuff into the api system.';
    /**
     * For posterity.
     *
     * @var bool
     */
    public $active = true;
    /**
     * The node to work with.
     *
     * @var string
     */
    public $node = 'ldap';
    /**
     * Initialize object.
     *
     * @return void
     */
    public function __construct()
    {
        parent::__construct();
        // API_MASSDATA_MAPPING/adjustMassData is no longer registered. It
        // hid every LDAP user from User Management, which made sense while
        // an LDAP user was an unmanageable shadow row, but they now hold
        // real roles an admin needs to be able to see and change. Hiding
        // them also meant the accounts with the most access on an install
        // were the only ones absent from the user list.
        //
        // It carried a latent bug too: it appended " WHERE ..." to ttlstr
        // unconditionally, so stacking it with another plugin that filters
        // the same list (the site plugin) produced two WHERE clauses in one
        // statement.
        $this->registerInstalled([
            ['API_VALID_CLASSES', 'injectAPIElements'],
            ['API_CLASS_POLICY', 'declareClassPolicy'],
            ['API_SENSITIVE_FIELDS', 'declareSensitiveFields'],
            ['CUSTOMIZE_DT_COLUMNS', 'customizeDT'],
            ['LDAP_EXPORT_ITEMS', 'stripBindPassword'],
        ]);
    }
    /**
     * Declares the bind password as a secret the API must never emit.
     *
     * The 'always' tier rather than the ordinary one: that tier is stripped
     * from a direct single-entity GET as well as from lists. Host.ADPass
     * sits in the ordinary tier because fog-client genuinely reads it back
     * to join a domain; nothing reads bindPwd back -- only the web tier
     * binds with it, and it does so through the ORM -- so it has no reason
     * to leave the server at all.
     *
     * This lived in Route::$sensitiveAlwaysFields as a hardcoded 'ldap' key
     * until API_SENSITIVE_FIELDS existed, because a plugin had no way to
     * declare its own secrets. Core no longer names this plugin anywhere.
     *
     * @param mixed $arguments The tier maps to modify.
     *
     * @return void
     */
    public function declareSensitiveFields($arguments)
    {
        $arguments['always'][$this->node][] = 'bindPwd';
    }
    /**
     * Keeps the bind password out of the LDAP export.
     *
     * The directory service account credential is stored in cleartext, and
     * only the web tier ever binds with it -- declareSensitiveFields() above
     * already strips it from API payloads and the LDAP report omits it for
     * the same reason. The CSV export is the one bulk surface that still
     * carried it.
     *
     * The cost is that an exported server re-imports unable to bind and the
     * password has to be re-entered; handing the credential out in a
     * downloadable file to get that convenience is the worse trade.
     *
     * FOGPage::export() builds its header row from these same columns, so
     * removing the column here removes the <th> too and the table keeps a
     * column for every header.
     *
     * Refs https://github.com/FOGProject/fogproject/issues/882
     *
     * @param mixed $arguments The arguments to modify.
     *
     * @return void
     */
    public function stripBindPassword($arguments)
    {
        $arguments['columns'] = array_values(
            array_filter(
                $arguments['columns'],
                function ($column) {
                    return 'bindPwd' !== $column['dt'];
                }
            )
        );
    }
    /**
     * Adds the owning server column to the LDAP group list.
     *
     * The list JSON is built from the table's own columns, so a group row
     * carries lgServerID and no server name. Route only knows how to turn
     * a handful of core id columns into a link, and lgServerID is not one
     * of them -- without this the datatable asks for a column the payload
     * never had and every visit to the list opens a DataTables warning
     * alert.
     *
     * Done through this hook rather than by adding a case to Route so a
     * plugin concern stays in the plugin. A 'serverID' case in core would
     * also be a global claim on a very generic column name; any future
     * entity with its own serverID would inherit a link to an LDAP server.
     *
     * Refs https://github.com/FOGProject/fogproject/issues/882
     *
     * @param mixed $arguments The arguments to modify.
     *
     * @return void
     */
    public function customizeDT($arguments)
    {
        if ($arguments['classname'] != 'ldapgroup') {
            return;
        }
        $arguments['columns'][] = [
            'db' => 'lgServerID',
            'dt' => 'ldapserver',
            'formatter' => function ($d, $row) {
                return LDAPGroup::serverLinkCell($d);
            }
        ];
    }
    /**
     * Declares the policy of the REST classes that match no permission node,
     * and what /api/v2 calls the server: its path, its run-together field and
     * the values of its search scope.
     *
     * 'ldapusergrant' is the ledger of what this plugin granted to each
     * LDAP user. Only this plugin writes it, at sign in. It is a REST class
     * so DELETEMASS_API can name it as a removeItems target, not so a caller
     * can write it: a row there decides which roles an LDAP account holds,
     * so write access to it is an escalation path. So it is admin-only, and
     * read and delete only. An older core ignores this event. The class then
     * stays admin-only, logs the "not mapped" warning on every request, and
     * keeps its create and update routes.
     *
     * 'ldapidentity' says which directory entry owns an account, so it has
     * the same policy for the same reasons. So has 'ldappastlink', which says
     * which one owned it.
     *
     * @param mixed $arguments The arguments to modify.
     *
     * @return void
     * @see https://github.com/FOGProject/fog-plugins/issues/56
     */
    public function declareClassPolicy($arguments)
    {
        $arguments['policies']['ldapusergrant'] = [
            'adminOnly' => true,
            'readDeleteOnly' => true
        ];
        $arguments['policies']['ldapidentity'] = [
            'adminOnly' => true,
            'readDeleteOnly' => true
        ];
        $arguments['policies']['ldappastlink'] = [
            'adminOnly' => true,
            'readDeleteOnly' => true
        ];
        $arguments['policies']['ldap'] = [
            'v2Path' => 'ldap-servers',
            'v2Fields' => [
                'allowapi' => 'allowApi',
                'userNamAttr' => 'userNameAttr',
                'grpNamAttr' => 'groupNameAttr',
                'grpMemberAttr' => 'groupMemberAttr',
                'grpSearchDN' => 'groupSearchDn'
            ],
            // Newer than the freeze of v2, so a PUT may leave it out.
            'v2Added' => ['otherHosts'],
            // LDAP::_searchMethod() reads any other text as the base.
            'v2Values' => [
                'searchScope' => [
                    'base' => ['0', ''],
                    'one-level' => ['1'],
                    'subtree' => ['2']
                ]
            ]
        ];
        $arguments['policies']['ldapgrouproleassociation'] = [
            'v2Fields' => ['ldapgroupID' => 'ldapGroupId']
        ];
        $arguments['policies']['ldapgroupusergroupassociation'] = [
            'v2Fields' => ['ldapgroupID' => 'ldapGroupId']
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
            'ldapgroup',
            'ldapgrouproleassociation',
            'ldapgroupusergroupassociation',
            'ldapusergrant',
            'ldapidentity',
            'ldappastlink'
        );
    }
}
