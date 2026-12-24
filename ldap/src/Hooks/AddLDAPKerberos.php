<?php
/**
 * Registers Kerberos sign-in: its route, its login button and its redirect.
 *
 * PHP version 7.4+
 *
 * @category AddLDAPKerberos
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\LDAP\Hooks;

use FOG\Plugins\LDAP\Util\LDAPKerberos;

/**
 * Registers Kerberos sign-in: its route, its login button and its redirect.
 *
 * @category AddLDAPKerberos
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class AddLDAPKerberos extends \FOG\Base\Hook
{
    /**
     * The name of this hook.
     *
     * @var string
     */
    public $name = 'AddLDAPKerberos';
    /**
     * The description.
     *
     * @var string
     */
    public $description = 'Add the Kerberos sign-in route and login button.';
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
        $this->registerInstalled([
            ['API_PLUGIN_ROUTES', 'routes'],
            ['LOGIN_PAGE_PROVIDERS', 'loginButtons'],
            ['LOGIN_PAGE_REDIRECT', 'loginRedirect'],
            ['USER_LOGGING_OUT', 'logout'],
            ['NEEDSTOBECHECKBOX', 'addCheckbox']
        ]);
    }
    /**
     * FOG Settings shows the setting of the redirect as a switch.
     *
     * @param mixed $arguments the settings to add to
     *
     * @return void
     */
    public function addCheckbox($arguments)
    {
        $arguments['needstobecheckbox'][LDAPKerberos::REDIRECT_SETTING] = true;
    }
    /**
     * Declares the sign-in endpoint.
     *
     * 'public', which is the accurate declaration rather than a convenient
     * one: it exists to be used by somebody who has no session yet, so there
     * is no permission it could be gated on. What stands in for one is the
     * gate in LDAPKerberos::principalFromServer(): without the web server's
     * proof of a Negotiate sign-in the route signs nobody in.
     *
     * @param mixed $arguments The routes to add to.
     *
     * @return void
     */
    public function routes($arguments)
    {
        $arguments['routes'][] = [
            'name' => 'ldapKerberos',
            'method' => 'GET',
            'path' => '/ext/ldap/kerberos',
            'handler' => [LDAPKerberos::class, 'signIn'],
            'auth' => 'public'
        ];
    }
    /**
     * Puts a button on the login form when a server accepts Kerberos.
     *
     * @param mixed $arguments The provider buttons to add to.
     *
     * @return void
     */
    public function loginButtons($arguments)
    {
        if (!LDAPKerberos::enabled()) {
            return;
        }
        $arguments['providers'][] = [
            'label' => _('Sign in with Kerberos'),
            'url' => LDAPKerberos::startPath(),
            'icon' => 'fas fa-ticket-alt'
        ];
    }
    /**
     * Sends the login page straight to Kerberos sign-in, when asked to.
     *
     * Core offers LOGIN_PAGE_REDIRECT only when FOG_LOCAL_LOGIN is
     * undefined, so management/login.php never reaches this method and the
     * local form stays reachable whatever this does. Only one provider can
     * own the redirect: if another plugin already set it, it keeps it. A core
     * that takes 'conflict' then redirects nobody and says so on the page.
     *
     * @param mixed $arguments where to send the browser instead
     *
     * @return void
     */
    public function loginRedirect($arguments)
    {
        if (!LDAPKerberos::redirectWanted()) {
            return;
        }
        if ('' !== (string)$arguments['redirect']) {
            $conflict = array_key_exists('conflict', $arguments);
            error_log(
                'FOG LDAP Kerberos: another provider already redirects the'
                . ' login page, and two providers want the redirect; '
                . ($conflict ? 'FOG redirects nobody' : 'leaving the first one in place')
            );
            if ($conflict) {
                $arguments['conflict'] = true;
            }
            return;
        }
        $arguments['redirect'] = LDAPKerberos::startUrl();
    }
    /**
     * Sends a signing-out user to the login form when the redirect is on.
     *
     * Without this, core's default landing page (management/index.php)
     * bounces a person who just signed out straight back into Kerberos
     * sign-in, and "Log out" leaves them logged in.
     *
     * @param mixed $arguments where to send the browser instead
     *
     * @return void
     */
    public function logout($arguments)
    {
        if (!LDAPKerberos::redirectWanted()) {
            return;
        }
        if ('' !== (string)$arguments['redirect']) {
            return;
        }
        $arguments['redirect'] = LDAPKerberos::localLoginUrl();
    }
}
