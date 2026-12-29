<?php
/**
 * An OpenID Connect identity provider FOG can sign users in with.
 *
 * PHP version 7.4+
 *
 * @category OIDC
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\OIDC\Items;

use FOG\Plugins\OIDC\Util\OIDCDatabase;

/**
 * An OpenID Connect identity provider FOG can sign users in with.
 *
 * @category OIDC
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class OIDC extends \FOG\Base\FOGController
{
    /**
     * Stamped on users.uAuthSource for accounts this plugin owns, and passed
     * to User::establishSession() as the session's provenance.
     *
     * Two different questions, one answer: uAuthSource says which provider
     * owns the ACCOUNT, the session stamp says what proved THIS request.
     * They agree for an ordinary OIDC login and are allowed to differ --
     * that is why core keeps them apart.
     *
     * @var string
     */
    const AUTH_SOURCE = 'oidc';
    /**
     * The callback path, relative to FOG's webroot.
     *
     * Under /ext/ because that is the mount point core reserves for plugin
     * routes: core mints new top-level API paths from its own class list, so
     * a path that is free today is not guaranteed free tomorrow.
     *
     * @var string
     */
    const CALLBACK_PATH = '/ext/oidc/callback';
    /**
     * The scope every provider must be asked for.
     *
     * Without it the provider runs a plain OAuth 2 authorization and returns
     * no ID token, so there is nothing to verify and nobody to identify.
     *
     * @var string
     */
    const REQUIRED_SCOPE = 'openid';
    /**
     * The providers table.
     *
     * @var string
     */
    protected $databaseTable = 'OIDCProviders';
    /**
     * Only full access may add a row, so a restore from Recently Deleted
     * needs it too. FOG 1.9 reads this.
     *
     * @var bool
     */
    protected $restoreNeedsAll = true;
    /**
     * The provider table fields and common names.
     *
     * @var array
     */
    protected $databaseFields = [
        'id' => 'opID',
        'name' => 'opName',
        'description' => 'opDesc',
        'createdBy' => 'opCreatedBy',
        'createdTime' => 'opCreatedTime',
        // The issuer identifier, which is also the discovery base: the
        // endpoints are read from the discovery document (see
        // OIDCFlow::_discover()) rather than stored, so they cannot drift from what the provider
        // currently publishes.
        'issuer' => 'opIssuer',
        'clientId' => 'opClientID',
        'clientSecret' => 'opClientSecret',
        'scopes' => 'opScopes',
        // Which claim names the FOG account. Configurable because providers
        // disagree: Entra ID and Keycloak populate preferred_username, some
        // deployments only have email.
        'userClaim' => 'opUserClaim',
        // Which claim carries group membership, for the role mapping.
        'groupClaim' => 'opGroupClaim',
        'enabled' => 'opEnabled',
        // Create a FOG account for a directory user who has none. Ships off,
        // and stays off unless an admin turns it on -- see the note on the
        // column in OIDCManager::createSql().
        'jitProvision' => 'opJITProvision',
        'allowapi' => 'opAllowAPI',
        // Signing out of FOG also ends the session at the provider (#15).
        // Off by default: it is only the right answer where FOG is the only
        // application behind that provider. See the note on the column in
        // OIDCManager::createSql().
        'singleLogout' => 'opSingleLogout',
        // Send the login page straight to this provider instead of showing
        // FOG's own form (#17). Off by default; see the note on the column
        // in OIDCManager::createSql() for why this one in particular.
        'autoRedirect' => 'opAutoRedirect',
        'icon' => 'opIcon',
        // The other host names that people open this server with, one per
        // line. See absoluteUrl(). Last, because an import file without a
        // header row is read by position.
        'otherHosts' => 'opOtherHosts'
    ];
    /**
     * The fields core stores sealed.
     *
     * Core seals these on save and opens them on read; the plugin never
     * does. An older core ignores the property, so the value stays plain.
     *
     * @var array
     */
    protected $sealedFields = ['clientSecret'];
    /**
     * The required fields.
     *
     * @var array
     */
    protected $databaseFieldsRequired = [
        'name',
        'issuer',
        'clientId'
    ];
    /**
     * clientId ends in "id" without being a foreign key.
     *
     * FOGController::save() reads a key ending in "id" as an integer id
     * unless the model says otherwise. A client id is a string the provider
     * chooses -- "fog-web", or a GUID on Entra -- so without this every
     * create failed with "Required database field is empty: clientId" about
     * a field that was filled in. Needs fogproject#1153.
     *
     * @var array
     */
    protected $databaseFieldsNotInt = [
        'clientId'
    ];
    /**
     * Refuses a new OIDC row, or a changed one, without full access.
     *
     * The provider says who a person is and which groups they are in, and
     * FOG believes it. So whoever controls one controls what its users hold.
     * Only the name and the description are free: a list of the harmless
     * fields would miss the next field that is not.
     *
     * A provider that the last administrator signs in with cannot be disabled.
     *
     * The core bulk edit asks this before its transaction.
     *
     * @throws \Exception code 403 when the caller does not hold full access,
     *                    409 when no administrator could sign in afterward,
     *                    and when the database cannot answer
     *
     * @return void
     */
    public function assertAssignable()
    {
        $id = (int)$this->get('id');
        // Not isValid(): a row with an empty required field is still used at
        // sign-in. A row that cannot be read compares as changed.
        $stored = new self($id);
        $changed = $id < 1;
        foreach (array_diff(array_keys($this->databaseFields), ['id', 'name', 'description']) as $key) {
            // Off is stored as '0', '' or null.
            $changed = $changed
                || ((string)$stored->get($key) ?: '') !== ((string)$this->get($key) ?: '');
        }
        if (!$changed) {
            return;
        }
        $refusal = _('Only a user with full access can add an OpenID Connect provider or change more than its name and description.');
        if (method_exists('\FOG\Auth\Authorization', 'assertPermission')) {
            // Also writes the refusal to the audit log.
            \FOG\Auth\Authorization::assertPermission('*', $refusal);
        } elseif (!\FOG\Auth\Authorization::can('*')) {
            // FOG 1.6 has can() only.
            throw new \Exception($refusal, 403);
        }
        if ($id > 0 && '1' !== (string)$this->get('enabled')) {
            // Not $stored: core gives an empty one for a failed read too.
            $rows = OIDCDatabase::readRows(
                'SELECT `opEnabled` AS `enabled` FROM `OIDCProviders` WHERE `opID` = :id',
                ['id' => $id]
            );
            if ('1' === (string)($rows[0]['enabled'] ?? '')) {
                OIDCIdentity::assertAdminRemains('oiProviderID', [$id]);
            }
        }
    }
    /**
     * Whether core keeps API access off when an administrator turned it off.
     * On an older FOG each sign-in writes the setting of the provider over it.
     *
     * @return bool
     */
    public static function keepsApiOff()
    {
        return defined(\FOG\Items\User::class . '::SIGN_IN_KEEPS_API_OFF');
    }
    /**
     * Validate before storing.
     *
     * Every rule here is enforced in the model rather than on the management
     * page because the page is not the only writer: the REST API reaches
     * these same columns, and a provider row with an http:// issuer or a
     * scope list missing openid is a broken login for everybody, not just
     * for the admin who typed it.
     *
     * @throws Exception
     * @return bool
     */
    public function save()
    {
        // Whitespace only. The issuer is compared exactly with the discovery
        // document and the ID token (OIDC Discovery 4.3, Core 3.1.3.7), so a
        // trailing slash is part of it: Authentik's issuer ends in one.
        // _discover() drops a trailing slash only to build the discovery URL.
        $this->set('issuer', trim((string)$this->get('issuer')));
        self::assertValidIssuer($this->get('issuer'));

        $this->set('clientId', trim((string)$this->get('clientId')));
        if ('' === $this->get('clientId')) {
            throw new \Exception(_('A client ID is required'));
        }

        $this->set('scopes', self::normalizeScopes($this->get('scopes')));
        $this->set(
            'userClaim',
            self::assertValidClaim(
                $this->get('userClaim'),
                _('user claim')
            )
        );
        // The group claim is optional: a provider that publishes no groups is
        // usable, it just cannot grant anything beyond the default mapping.
        if ('' !== trim((string)$this->get('groupClaim'))) {
            $this->set(
                'groupClaim',
                self::assertValidClaim(
                    $this->get('groupClaim'),
                    _('group claim')
                )
            );
        }

        // Set only for a change. Core writes each field that was set, and the
        // table has no such column until schema step 12 has run.
        $hosts = self::normalizeHosts($this->get('otherHosts'));
        if ($hosts !== (string)$this->get('otherHosts')) {
            $this->set('otherHosts', $hosts);
        }

        // Last, so it compares the values that are stored.
        $this->assertAssignable();
        return parent::save();
    }
    /**
     * Deletes the provider, unless the last administrator signs in with it.
     *
     * The page deletes through here. REST and the list page delete through
     * OIDCDeleteMassItems.
     *
     * @param string $key the key to destroy by
     *
     * @throws \Exception code 409 when no administrator could sign in afterward
     * @return bool|object
     */
    public function destroy($key = 'id')
    {
        OIDCIdentity::assertAdminRemains('oiProviderID', [$this->get('id')]);
        return parent::destroy($key);
    }
    /**
     * Throws unless the issuer is one this plugin can safely talk to.
     *
     * Public static because the management page validates a POST before any
     * object exists, and because the model calls it for every other writer.
     *
     * https:// only, and that is not a preference. Everything OIDC relies on
     * -- the discovery document that names the token endpoint, the JWKS that
     * the ID token signature is checked against, and the token exchange that
     * carries the client secret -- is fetched over this URL. On http:// an
     * attacker on the path substitutes their own signing keys and mints a
     * token for any account they like, and every signature check still
     * passes because they chose the key.
     *
     * A query string or fragment is refused because the discovery URL is
     * built by appending a path; "https://idp/realm?x=1" would produce
     * "https://idp/realm?x=1/.well-known/openid-configuration", which is not
     * a request anyone intended.
     *
     * @param string $issuer the issuer identifier to check
     *
     * @throws Exception
     * @return void
     */
    public static function assertValidIssuer($issuer)
    {
        $issuer = trim((string)$issuer);
        if ('' === $issuer) {
            throw new \Exception(_('An issuer URL is required'));
        }
        if (strlen($issuer) > 255) {
            // The column is VARCHAR(255); a truncated issuer points nowhere
            // and its discovery fetch fails with no obvious cause.
            throw new \Exception(_('The issuer URL is too long'));
        }
        $parts = parse_url($issuer);
        if (false === $parts || !isset($parts['scheme'], $parts['host'])) {
            throw new \Exception(_('The issuer must be a full URL'));
        }
        if ('https' !== strtolower($parts['scheme'])) {
            throw new \Exception(
                _('The issuer URL must use https')
            );
        }
        if (isset($parts['query']) || isset($parts['fragment'])) {
            throw new \Exception(
                _('The issuer URL must not carry a query string or fragment')
            );
        }
    }
    /**
     * Reduce a claim name to something safe to put in a lookup.
     *
     * Claim names are ordinary JSON object keys, so this is deliberately
     * permissive about their shape and strict about their length: what it
     * exists to refuse is an empty value (which would silently match no
     * claim and deny every login with no explanation) and the kind of value
     * that only arrives by accident, such as a whole JSON pointer path.
     *
     * @param string $claim the claim name as supplied
     * @param string $label what to call it in the error message
     *
     * @throws Exception
     * @return string the trimmed claim name
     */
    public static function assertValidClaim($claim, $label)
    {
        $claim = trim((string)$claim);
        if (!preg_match('#^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,63}$#', $claim)) {
            throw new \Exception(
                sprintf(_('Enter a valid %s name'), $label)
            );
        }
        return $claim;
    }
    /**
     * Normalise a scope list, guaranteeing 'openid' is in it.
     *
     * Added rather than rejected: a scope list without openid is not a
     * decision anyone makes on purpose, it is a typo or a paste, and the
     * failure it produces (a login that completes at the provider and comes
     * back with no ID token) does not look like a scope problem.
     *
     * @param string $scopes the scope list as supplied
     *
     * @return string
     */
    public static function normalizeScopes($scopes)
    {
        $scopes = preg_split('#\s+#', trim((string)$scopes), -1, PREG_SPLIT_NO_EMPTY);
        $scopes = array_values(array_unique((array)$scopes));
        if (!in_array(self::REQUIRED_SCOPE, $scopes, true)) {
            array_unshift($scopes, self::REQUIRED_SCOPE);
        }
        return implode(' ', $scopes);
    }
    /**
     * Normalize the list of other addresses: lower case, one per line, no
     * duplicates.
     *
     * Each one is a DNS name, an IPv4 address or an IPv6 address in brackets,
     * with an optional port. Anything else is refused: absoluteUrl() puts a
     * saved value into the URLs that the browser and the provider get.
     *
     * @param string $hosts the list as supplied, by line or by comma
     *
     * @throws \Exception
     * @return string
     */
    public static function normalizeHosts($hosts)
    {
        if (null !== $hosts && !is_scalar($hosts)) {
            // A JSON list from the API. A cast would store the word "array".
            throw new \Exception(
                _('Enter the other addresses of this server as text, one per line')
            );
        }
        $out = [];
        foreach (preg_split('#[\r\n,]+#', (string)$hosts) as $host) {
            $host = trim($host);
            if ('' === $host) {
                continue;
            }
            if (!self::_isHost(strtolower($host))) {
                throw new \Exception(
                    sprintf(
                        _('This is not a host name or an IP address with an optional port: %s'),
                        $host
                    )
                );
            }
            $out[strtolower($host)] = strtolower($host);
        }
        $out = implode("\n", $out);
        if (strlen($out) > 255) {
            // The column is VARCHAR(255). A cut name is another name.
            throw new \Exception(
                sprintf(
                    _('The list of other addresses is too long: %s'),
                    str_replace("\n", ', ', $out)
                )
            );
        }
        return $out;
    }
    /**
     * Whether a value has the form of a host with an optional port.
     *
     * @param string $value the value, in lower case
     *
     * @return bool
     */
    private static function _isHost($value)
    {
        if (!preg_match('#^(\[[0-9a-f:.]+\]|[a-z0-9.-]+)(?::([1-9][0-9]{0,4}))?$#D', $value, $match)
            || (int)($match[2] ?? 0) > 65535
        ) {
            return false;
        }
        $host = $match[1];
        if ('[' === $host[0]) {
            return false !== filter_var(substr($host, 1, -1), FILTER_VALIDATE_IP, FILTER_FLAG_IPV6);
        }
        // A browser reads a name that ends in a number as an IPv4 address.
        if (preg_match('#(^|\.)[0-9]+$#D', $host)) {
            return false !== filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4);
        }
        $label = '(?!-)[a-z0-9-]{1,63}(?<!-)';
        return strlen($host) <= 253
            && 1 === preg_match("#^$label(\.$label)*$#D", $host);
    }
    /**
     * The redirect URI this server presents to a provider.
     *
     * Never the Host header as sent, on purpose. The value has to be
     * registered at the provider ahead of time and has to match byte for
     * byte, so it is FOG_WEB_HOST or a saved other address that an admin can
     * copy from the management page. See absoluteUrl().
     *
     * https because the callback carries the authorization code.
     *
     * @param OIDC $provider the provider that gets it
     *
     * @return string
     */
    public static function redirectUri(self $provider)
    {
        return self::absoluteUrl(self::CALLBACK_PATH, self::_hostsOf($provider));
    }
    /**
     * Where a provider sends the browser after ending its own session.
     *
     * FOG's ordinary login page, which is the whole point of having ended
     * the provider session: with forced redirect on (#17) that page sends
     * the browser back to the provider, the provider now has no session,
     * and it asks who you are. Signing out and then signing in as somebody
     * else is one continuous journey rather than a dead end.
     *
     * There is no loop here BECAUSE single logout ran. That is the
     * distinction against the two places that do point at login.php:
     *
     *   OIDCFlow::_fail()               -- the provider refused, so
     *                                      bouncing back to it is a loop
     *   OIDCLogout, single logout off   -- the SSO session is still alive,
     *                                      so index.php signs you back in
     *
     * This URL has to be registered at the provider as a post-logout
     * redirect URI, the same way the callback does. Providers that follow
     * the spec refuse an unregistered one and show their own error page
     * instead of coming back, so the management page prints it next to the
     * setting rather than leaving an admin to work out why logout ends
     * somewhere unexpected.
     *
     * @param OIDC $provider the provider that gets it
     *
     * @return string
     */
    public static function postLogoutUri(self $provider)
    {
        return self::absoluteUrl('management/index.php', self::_hostsOf($provider));
    }
    /**
     * The login page no provider setting can redirect away from.
     *
     * fogproject#1175. Core offers the LOGIN_PAGE_REDIRECT hook only when
     * FOG_LOCAL_LOGIN is undefined, and management/login.php defines it --
     * so on that URL this plugin is never asked where to send anybody, and
     * a provider that is unreachable or misconfigured cannot take the page
     * down with it.
     *
     * Used for the two landings that must NOT bounce back to a provider,
     * and printed beside the forced-redirect setting so the admin turning
     * it on is told the way back before they need it.
     *
     * No provider gets this URL, so it stays on an address that any enabled
     * provider lists. If the lists cannot be read, it is on FOG_WEB_HOST.
     *
     * @return string
     */
    public static function localLoginUrl()
    {
        $hosts = [];
        try {
            // '1' and not 1: on a table from before schema step 8 the column
            // is an ENUM, and a number there is the position of a member.
            $rows = OIDCDatabase::readRows(
                "SELECT `opOtherHosts` AS `hosts` FROM `OIDCProviders` WHERE `opEnabled` = '1'",
                []
            );
            foreach ($rows as $row) {
                $hosts = array_merge($hosts, explode("\n", (string)$row['hosts']));
            }
        } catch (\Throwable $e) {
            $hosts = [];
        }
        return self::absoluteUrl('management/login.php', $hosts);
    }
    /**
     * The URL that begins a sign-in with one provider.
     *
     * Absolute, because core's LOGIN_PAGE_REDIRECT seam refuses anything
     * that is not an absolute http(s) URL -- what a hook left in a variable
     * is not a good enough answer for a Location header. The login-page
     * button uses buttonUrl().
     *
     * @param OIDC $provider the provider
     *
     * @return string
     */
    public static function startUrl(self $provider)
    {
        return self::absoluteUrl(self::_startPath($provider), self::_hostsOf($provider));
    }
    /**
     * The URL of a provider's button on the login page.
     *
     * Relative when the sign-in stays on the address that the person has
     * open. On any other address it is startUrl(): the provider sends the
     * browser back to FOG_WEB_HOST, and the session cookie of the start has
     * to be there.
     *
     * @param OIDC $provider the provider
     *
     * @return string
     */
    public static function buttonUrl(self $provider)
    {
        $asked = strtolower((string)self::$httphost);
        if ('' !== $asked
            && $asked !== strtolower(self::_host(self::_hostsOf($provider)))
        ) {
            return self::startUrl($provider);
        }
        return self::webrootBase() . self::_startPath($provider);
    }
    /**
     * The path that begins a sign-in, relative to the webroot.
     *
     * @param OIDC $provider the provider
     *
     * @return string
     */
    private static function _startPath(self $provider)
    {
        return sprintf('ext/oidc/start?provider=%d', (int)$provider->get('id'));
    }
    /**
     * The other addresses that the URLs for a provider may use.
     *
     * Its own only: each URL must be registered at this provider, and its
     * page shows no name of another one. A disabled provider has none.
     *
     * @param OIDC $provider the provider
     *
     * @return array
     */
    private static function _hostsOf(self $provider)
    {
        return '1' === (string)$provider->get('enabled')
            ? explode("\n", (string)$provider->get('otherHosts'))
            : [];
    }
    /**
     * An absolute https URL for a path inside this FOG install.
     *
     * The host is FOG_WEB_HOST, or the host of the request when it is
     * exactly one of the saved addresses given (see _host()). The session
     * cookie belongs to the name that the person opened, so a sign-in has to
     * come back to it.
     *
     * @param string $path  a path relative to the webroot
     * @param array  $hosts the saved addresses that the URL may use
     *
     * @return string
     */
    public static function absoluteUrl($path, array $hosts)
    {
        return self::_urlAt(self::_host($hosts), $path);
    }
    /**
     * The URLs of a path to register at a provider: the one for FOG_WEB_HOST
     * first, and then one for each other address.
     *
     * The same list whichever address the request came in on.
     *
     * @param string $path       a path relative to the webroot
     * @param string $otherHosts the saved other addresses, one per line
     *
     * @return array
     */
    public static function urlsToRegister($path, $otherHosts)
    {
        $main = self::_webHost();
        $urls = [self::_urlAt($main, $path)];
        foreach (array_filter(explode("\n", (string)$otherHosts)) as $host) {
            if ($host !== strtolower($main)) {
                $urls[] = self::_urlAt($host, $path);
            }
        }
        return $urls;
    }
    /**
     * FOG_WEB_HOST, as the URLs use it.
     *
     * @return string
     */
    private static function _webHost()
    {
        return trim((string)self::getSetting('FOG_WEB_HOST'), '/');
    }
    /**
     * The host for the URLs of this request.
     *
     * The browser chooses the Host header, so it counts only when it is
     * exactly one of the saved addresses. In every other case it is
     * FOG_WEB_HOST, in its own spelling.
     *
     * @param array $hosts the saved addresses, in lower case
     *
     * @return string
     */
    private static function _host(array $hosts)
    {
        $main = self::_webHost();
        $asked = strtolower((string)self::$httphost);
        if ('' === $asked
            || $asked === strtolower($main)
            || !in_array($asked, $hosts, true)
        ) {
            return $main;
        }
        return $asked;
    }
    /**
     * An absolute https URL for a path inside this FOG install, on one host.
     *
     * @param string $host the host, with its port if it has one
     * @param string $path a path relative to the webroot
     *
     * @return string
     */
    private static function _urlAt($host, $path)
    {
        return sprintf(
            'https://%s%s',
            $host,
            rtrim(self::webrootBase(), '/') . '/' . ltrim((string)$path, '/')
        );
    }
    /**
     * The configured webroot, with a leading and a trailing slash.
     *
     * Derived exactly the way Route's constructor derives its router base
     * (GH-529), and NOT via FOGPage::webrootPath(), which is the obvious
     * choice and is wrong here: webrootPath() answers 'fog' when the setting
     * is empty, while the router anchors its paths at '' -- so on an install
     * served from the document root every URL this plugin built would point
     * one directory too deep, and the callback registered at the provider
     * would never be reached.
     *
     * Read from the setting rather than from Route::webrootbase(), because
     * that value is only filled in once a Route has been constructed and the
     * login page is rendered without one.
     *
     * @return string
     */
    public static function webrootBase()
    {
        $root = trim((string)self::getSetting('FOG_WEB_ROOT'), '/');
        return '/' . ('' === $root ? '' : $root . '/');
    }
}
