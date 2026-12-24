<?php
/**
 * Gives the domains of the LDAP servers to the sign-in form.
 *
 * PHP version 7.4+
 *
 * @category AddLDAPLoginList
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\LDAP\Hooks;

use FOG\Plugins\LDAP\Items\LDAP;
use FOG\Plugins\LDAP\Util\LDAPKerberos;

/**
 * Gives the domains of the LDAP servers to the sign-in form.
 *
 * @category AddLDAPLoginList
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class AddLDAPLoginList extends \FOG\Base\Hook
{
    /**
     * The setting that shows the list.
     *
     * @var string
     */
    const LIST_SETTING = 'FOG_PLUGIN_LDAP_LOGIN_LIST';
    /**
     * The name of this hook.
     *
     * @var string
     */
    public $name = 'AddLDAPLoginList';
    /**
     * The description.
     *
     * @var string
     */
    public $description = 'Add the list of domains to the sign-in form.';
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
        // FOG 1.8 never fires this event, so nothing changes there.
        $this->registerInstalled([
            ['LOGIN_PAGE_DOMAINS', 'loginDomains'],
            ['NEEDSTOBECHECKBOX', 'addCheckbox']
        ]);
    }
    /**
     * FOG Settings shows the plugin's on/off settings as a switch.
     *
     * @param mixed $arguments the settings to add to
     *
     * @return void
     */
    public function addCheckbox($arguments)
    {
        $arguments['needstobecheckbox'][self::LIST_SETTING] = true;
        $arguments['needstobecheckbox'][LDAPKerberos::REDIRECT_SETTING] = true;
    }
    /**
     * Adds the domains when a person has two or more to choose from.
     *
     * Everybody who can open the sign-in page sees them, so the setting must
     * be there and on: before the update of the plugin there is no list.
     *
     * @param mixed $arguments the domains to add to
     *
     * @return void
     */
    public function loginDomains($arguments)
    {
        try {
            if ('1' !== trim((string)self::getSetting(self::LIST_SETTING))) {
                return;
            }
            $domains = LDAP::domains();
        } catch (\Exception $e) {
            error_log('FOG LDAP: no list of domains on the sign-in form: ' . $e->getMessage());
            return;
        }
        if (count($domains) < 2) {
            return;
        }
        foreach ($domains as $domain) {
            $arguments['domains'][] = $domain;
        }
    }
}
