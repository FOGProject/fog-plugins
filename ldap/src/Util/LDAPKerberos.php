<?php
/**
 * Kerberos (SPNEGO) sign-in for the LDAP plugin.
 *
 * PHP version 7.4+
 *
 * @category LDAPKerberos
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\LDAP\Util;

use FOG\Plugins\LDAP\Hooks\LDAPPluginHook;

/**
 * Kerberos (SPNEGO) sign-in for the LDAP plugin.
 *
 * One entry point, reached as a public plugin API route, and the web server
 * (Apache mod_auth_gssapi) protects that ONE URL. FOG never sees a ticket:
 * the web server has already verified it, and hands over the principal as
 * REMOTE_USER. That makes REMOTE_USER the whole trust boundary, so
 * principalFromServer() accepts it only under conditions a browser cannot
 * forge, and everything after it is the same directory lookup and the same
 * group-to-role mapping the password sign-in uses.
 *
 * No match, no session. A principal whose realm no server lists, whose
 * name no directory vouches for, or whose account belongs to another
 * provider, ends on the login page with one generic message.
 *
 * @category LDAPKerberos
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class LDAPKerberos extends \FOG\Base\FOGBase
{
    /**
     * Stamped on the session so an audit can tell this sign-in from a
     * password one, as OIDC does with its own source.
     *
     * @var string
     */
    const AUTH_SOURCE = 'kerberos';
    /**
     * The setting that sends the login page straight here.
     *
     * @var string
     */
    const REDIRECT_SETTING = 'FOG_PLUGIN_LDAP_KERBEROS_REDIRECT';
    /**
     * Reads the principal out of the server variables, or refuses.
     *
     * The trust gate, and deliberately a pure function of the array it is
     * handed so a test can pin every refusal. Each one is an input that
     * leaves a sign-in that still LOOKS fine to its sender:
     *
     *   AUTH_TYPE       must be exactly Negotiate. With Basic fallback on,
     *                   a client can type any REMOTE_USER the server will
     *                   take a password for; with nothing, there was no
     *                   authentication at all.
     *   PHP_AUTH_USER   must be absent. PHP fills it only from a client
     *                   Authorization: Basic or Digest header, and SPNEGO
     *                   never sets it. A front end that copies the client's
     *                   Basic user into REMOTE_USER (nginx
     *                   `REMOTE_USER $remote_user`) is refused here.
     *   REMOTE_USER     and only that. Never REDIRECT_REMOTE_USER (an
     *                   internal redirect can carry it from another
     *                   request), never an HTTP_* header (a client sets
     *                   those), never getenv().
     *   principal shape user@REALM, split on the LAST @ so a user name that
     *                   contains one cannot move the realm.
     *
     * @param array $server the server variables ($_SERVER)
     *
     * @throws \Exception naming the reason, for the error log
     * @return array ['user' => string, 'realm' => string]
     */
    public static function principalFromServer(array $server)
    {
        if (!isset($server['AUTH_TYPE'])
            || 'Negotiate' !== $server['AUTH_TYPE']
        ) {
            throw new \Exception(
                'AUTH_TYPE is not Negotiate; Kerberos is not protecting this URL'
            );
        }
        if (array_key_exists('PHP_AUTH_USER', $server)) {
            throw new \Exception(
                'PHP_AUTH_USER is set; a client sent Basic or Digest credentials'
            );
        }
        $principal = $server['REMOTE_USER'] ?? '';
        if (!is_string($principal) || '' === $principal) {
            throw new \Exception('REMOTE_USER is empty');
        }
        $at = strrpos($principal, '@');
        if (false === $at) {
            throw new \Exception(
                'REMOTE_USER has no realm; set GssapiLocalName Off'
            );
        }
        $user = substr($principal, 0, $at);
        $realm = substr($principal, $at + 1);
        if ('' === $user || '' === $realm) {
            throw new \Exception('REMOTE_USER has an empty user or realm');
        }
        return ['user' => $user, 'realm' => $realm];
    }
    /**
     * Signs the person in from the Kerberos principal the web server proved.
     *
     * @return void
     */
    public static function signIn()
    {
        self::_session();
        try {
            $principal = self::principalFromServer($_SERVER);
            $user = $principal['user'];
            $realm = $principal['realm'];

            // Only servers that answer for this realm may vouch for the
            // person. Rows are re-read through the model, so a server
            // switched off a moment ago is not asked.
            $allowed = [];
            foreach (\FOG\Router\Route::getList('ldap') as $row) {
                $LDAP = new \FOG\Plugins\LDAP\Items\LDAP($row->id);
                if ($LDAP->acceptsRealm($realm)) {
                    $allowed[(int)$LDAP->get('id')] = true;
                }
            }
            if (empty($allowed)) {
                throw new \Exception(
                    sprintf('no LDAP server accepts the realm %s', $realm)
                );
            }

            // The one server with a domain that accepts the realm. Without
            // exactly one, each server that accepts it is asked.
            $domains = \FOG\Plugins\LDAP\Items\LDAP::domains();
            $theirs = array_values(array_intersect_key($domains, $allowed));
            $domain = count($domains) > 1 && 1 === count($theirs) ? $theirs[0] : null;

            $foreign = false;
            $account = LDAPPluginHook::provisionFromDirectory(
                $user,
                function ($LDAP, $user) use ($allowed) {
                    if (!isset($allowed[(int)$LDAP->get('id')])) {
                        return null;
                    }
                    return [
                        'matched' => $LDAP->kerberosLookup($user),
                        'display' => static function () use ($LDAP, $user) {
                            return $LDAP->kerberosDisplayName($user);
                        },
                        'refusal' => static function ($otherName) use ($LDAP) {
                            return $LDAP->otherNameRefusal($otherName);
                        },
                        'lists' => static function ($address) use ($LDAP) {
                            return $LDAP->listsController($address);
                        }
                    ];
                },
                $foreign,
                $domain
            );
            if (null === $account) {
                throw new \Exception(
                    $foreign
                    ? sprintf('%s cannot use the FOG account that has this name', $user)
                    : sprintf('no directory sign-in for %s', $user)
                );
            }
        } catch (\Exception $e) {
            // One generic message for every refusal: the page is reachable
            // by anybody, so it must not say which check refused. The
            // reason goes to the error log instead.
            error_log('FOG LDAP Kerberos: ' . $e->getMessage());
            self::_fail(_('Kerberos sign-in did not complete'));
        }
        try {
            /*
             * An identity already in this session must not decide the new
             * one. User::establishSession() prefers the boot-time $FOGUser
             * whenever it is valid, so somebody signed in as one account who
             * completes a Kerberos sign-in as another would silently keep
             * the first. Both halves have to go: emptying $_SESSION alone
             * leaves the static, which was populated from it at boot and is
             * what establishSession() actually reads.
             */
            self::_session();
            $_SESSION = [];
            // A new id: whoever knew the old one must not get this session.
            session_regenerate_id(true);
            self::$FOGUser = new \FOG\Items\User(0);

            // Provenance, not decoration: an audit has to be able to tell
            // this session from a password one.
            $account->establishSession(self::AUTH_SOURCE);

            self::_redirect(self::webrootBase() . 'management/index.php');
        } catch (\Exception $e) {
            // establishSession() throws for an API-only account and for the
            // role network gate; its message is for the person, not a leak.
            self::_fail($e->getMessage());
        }
    }
    /**
     * Whether any LDAP server has Kerberos sign-in switched on.
     *
     * @return bool
     */
    public static function enabled()
    {
        return count(
            (array)\FOG\Router\Route::getIds('ldap', ['kerberos' => [1]])
        ) > 0;
    }
    /**
     * The URL that begins a Kerberos sign-in.
     *
     * Site-absolute, which is what the login-page button takes.
     *
     * @return string
     */
    public static function startPath()
    {
        return self::webrootBase() . 'ext/ldap/kerberos';
    }
    /**
     * The same URL, absolute.
     *
     * Core's LOGIN_PAGE_REDIRECT seam refuses anything that is not an
     * absolute http(s) URL, and this plugin's own start URL is https only.
     *
     * @return string
     */
    public static function startUrl()
    {
        return self::absoluteUrl('ext/ldap/kerberos');
    }
    /**
     * The ordinary login page, absolute.
     *
     * @return string
     */
    public static function localLoginUrl()
    {
        return self::absoluteUrl('management/login.php');
    }
    /**
     * Whether the login page is set to go straight to Kerberos sign-in.
     *
     * Needs both the setting and a server that has Kerberos on, so a
     * setting left on after the last server was switched off does not
     * redirect anybody to a route that signs nobody in.
     *
     * @return bool
     */
    public static function redirectWanted()
    {
        return '1' === trim((string)self::getSetting(self::REDIRECT_SETTING))
            && self::enabled();
    }
    /**
     * An absolute https URL for a path inside this FOG install.
     *
     * The host is FOG_WEB_HOST, or the host of the request when it is
     * exactly a saved other address. See _host().
     *
     * @param string $path a path relative to the webroot
     *
     * @return string
     */
    public static function absoluteUrl($path)
    {
        return sprintf(
            'https://%s%s',
            self::_host(),
            rtrim(self::webrootBase(), '/') . '/' . ltrim((string)$path, '/')
        );
    }
    /**
     * The host for the URLs of this request.
     *
     * The browser chooses the Host header, so it counts only when it is
     * exactly one of the saved addresses. In every other case it is
     * FOG_WEB_HOST, in its own spelling.
     *
     * Copied from the OIDC plugin, for the reason on webrootBase().
     *
     * @return string
     */
    private static function _host()
    {
        $main = trim((string)self::getSetting('FOG_WEB_HOST'), '/');
        $asked = strtolower((string)self::$httphost);
        if ('' === $asked
            || $asked === strtolower($main)
            || !in_array($asked, self::_otherHosts(), true)
        ) {
            return $main;
        }
        return $asked;
    }
    /**
     * The other addresses of every server that has Kerberos sign-in on.
     *
     * All of them together, because one sign-in URL serves every server. A
     * list that cannot be read is empty, also before the update of the plugin
     * adds the column: the login page must show in both cases.
     *
     * @return array the addresses, in lower case as LDAP::save() stores them
     */
    private static function _otherHosts()
    {
        $hosts = [];
        try {
            $rows = LDAPDatabase::readRows(
                'SELECT `lsOtherHosts` AS `hosts` FROM `LDAPServers` WHERE `lsKerberos` = 1',
                []
            );
            foreach ($rows as $row) {
                $hosts = array_merge($hosts, explode("\n", (string)$row['hosts']));
            }
        } catch (\Throwable $e) {
            return [];
        }
        return $hosts;
    }
    /**
     * The configured webroot, with a leading and a trailing slash.
     *
     * Derived exactly the way the OIDC plugin and Route's constructor derive
     * it, and NOT via FOGPage::webrootPath(), which answers 'fog' when the
     * setting is empty while the router anchors its paths at ''. Copied
     * rather than called so this plugin does not depend on the OIDC plugin
     * being installed.
     *
     * @return string
     */
    public static function webrootBase()
    {
        $root = trim((string)self::getSetting('FOG_WEB_ROOT'), '/');
        return '/' . ('' === $root ? '' : $root . '/');
    }
    /**
     * Starts (or resumes) the session this sign-in needs.
     *
     * A route under /ext/ gets no session of its own, and a visitor who has
     * not signed in yet carries no cookie, so core's session gate correctly
     * declines to make one. That gate exists to stop BROWSER-LESS callers.
     * This handler runs in a real browser, which is the case the gate is not
     * about, so it asks for one explicitly.
     *
     * @return void
     */
    private static function _session()
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            session_start();
        }
    }
    /**
     * Sends the browser somewhere and stops.
     *
     * @param string $url where to go
     *
     * @return void
     */
    private static function _redirect($url)
    {
        // The buffer commons/base.inc.php opened holds nothing this response
        // wants; a redirect with a body attached is only a chance for
        // something to render instead of following it.
        while (ob_get_level() > 0) {
            ob_end_clean();
        }
        header('Location: ' . $url, true, 302);
        exit;
    }
    /**
     * Abandons the sign-in and says why on the login page.
     *
     * The message goes through the flash queue rather than being printed
     * here, so the person lands back on the login form with the explanation
     * attached -- an error page at /ext/ldap/kerberos is a dead end.
     *
     * @param string $message what went wrong
     *
     * @return void
     */
    private static function _fail($message)
    {
        self::_session();
        self::setMessage($message, _('Sign-in failed'), 'error');
        /*
         * login.php, not index.php. With automatic redirect on,
         * index.php sends the visitor straight back to Kerberos sign-in,
         * which is an infinite redirect for a browser that has no ticket,
         * and an unreadable flash message even when it has one, because
         * nothing renders between the two hops. login.php always renders
         * FOG's own form (fogproject#1175), so the explanation is attached
         * to a page that stays put.
         */
        self::_redirect(self::webrootBase() . 'management/login.php');
    }
}
