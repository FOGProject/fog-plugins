<?php
/**
 * LDAP Authentication plugin
 *
 * PHP version 5
 *
 * @category LDAP
 * @package  FOGProject
 * @author   Fernando Gietz <nah@nah.com>
 * @author   george1421 <nah@nah.com>
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\LDAP\Items;

use FOG\Plugins\LDAP\Util\LDAPDatabase;

/**
 * LDAP Authentication plugin
 *
 * @category LDAP
 * @package  FOGProject
 * @author   Fernando Gietz <nah@nah.com>
 * @author   george1421 <nah@nah.com>
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class LDAP extends \FOG\Base\FOGController
{
    /**
     * The matching rule that makes a member= test transitive.
     *
     * LDAP_MATCHING_RULE_IN_CHAIN. Active Directory only, and it only means
     * anything against a DN value -- see _getMatchedGroups().
     *
     * @var string
     */
    const CHAIN_MATCHING_RULE = '1.2.840.113556.1.4.1941';
    /**
     * The rootDSE supportedCapabilities OID that says the rule above works.
     *
     * LDAP_CAP_ACTIVE_DIRECTORY_OID. Measured to discriminate correctly:
     * Samba AD advertises it, OpenLDAP and ldap.forumsys.com advertise no
     * capabilities at all.
     *
     * @var string
     */
    const CHAIN_CAPABILITY = '1.2.840.113556.1.4.800';
    /**
     * The legal lsTlsVerify values, and the authority on them.
     *
     * The model owns this list rather than the management page because save()
     * enforces it for every writer, and because it has to stay in step with
     * the column's ENUM. The page's label map is presentation only and keys
     * off these values.
     *
     * Refs https://github.com/FOGProject/fogproject/issues/893
     *
     * @var array
     */
    const TLS_VERIFY_LEVELS = ['inherit', 'hard', 'never'];
    /**
     * Ldap connection itself
     *
     * @var resource
     */
    private static $_ldapconn;
    /**
     * The ldap table
     *
     * @var string
     */
    protected $databaseTable = 'LDAPServers';
    /**
     * Only full access may add a row, so a restore from Recently Deleted
     * needs it too. FOG 1.9 reads this.
     *
     * @var bool
     */
    protected $restoreNeedsAll = true;
    /**
     * The LDAP table fields and common names
     *
     * @var array
     */
    protected $databaseFields = [
        'id' => 'lsID',
        'name' => 'lsName',
        'description' => 'lsDesc',
        'createdBy' => 'lsCreatedBy',
        'createdTime' => 'lsCreatedTime',
        'address' => 'lsAddress',
        'port' => 'lsPort',
        'searchDN' => 'lsUserSearchDN',
        'userNamAttr' => 'lsUserNamAttr',
        'grpNamAttr' => 'lsGroupNamAttr',
        'grpMemberAttr' => 'lsGrpMemberAttr',
        // lsAdminGroup/lsUserGroup are deliberately absent. The two group
        // buckets were replaced by per-group LDAPGroups mappings, so nothing
        // can write them any more and mapping them here only exposed dead
        // values through the export, the report and the API. The COLUMNS stay
        // (see LDAPManager::createSql): migrateGroupMappings() still folds
        // them into LDAPGroups on the first install after the upgrade, and it
        // reads them with raw SQL rather than through this map.
        'searchScope' => 'lsSearchScope',
        'bindDN' => 'lsBindDN',
        'bindPwd' => 'lsBindPwd',
        'grpSearchDN' => 'lsGrpSearchDN',
        'useGroupMatch' => 'lsUseGroupMatch',
        'displayNameOn' => 'lsDisplayNameEnabled',
        'displayNameAttr' => 'lsDisplayNameAttr',
        'isLdaps' => 'lsIsLDAPs',
        'allowapi' => 'lsAllowAPI',
        // Nested/transitive group membership (#884). Per server rather than
        // global: whether nesting works and what it costs is a property of
        // the directory, and one install can have an AD and an OpenLDAP
        // configured at the same time.
        //
        // 'off' keeps today's direct-only resolution. Nothing reads either
        // of these yet -- the strategies land in their own stories.
        'nestedGroups' => 'lsNestedGroups',
        // 0 means "inherit FOG_PLUGIN_LDAP_NESTED_DEPTH".
        'nestedDepth' => 'lsNestedDepth',
        // LDAPS certificate verification, per server (#893). 'inherit' means
        // leave ldap.conf's TLS_REQCERT alone, which is what the plugin has
        // always done; 'hard' and 'never' override it for this server only.
        'tlsVerify' => 'lsTlsVerify',
        // A CA file (or directory) to trust for this server. Empty means use
        // whatever the system already trusts.
        'tlsCaCert' => 'lsTlsCaCert',
        // Kerberos (SPNEGO) sign-in (#3155), per server: this directory
        // answers for the Kerberos realms listed in kerberosRealms
        // (comma-separated, stored upper case). A realm no server lists
        // signs nobody in.
        'kerberos' => 'lsKerberos',
        'kerberosRealms' => 'lsKerberosRealms',
        // The constructor takes it out while the column is missing.
        'domain' => 'lsDomain'
    ];
    /**
     * The longest domain. FOG usernames have 50 characters at most, so this
     * leaves room for a username, the @ and the domain.
     */
    const DOMAIN_LENGTH = 29;
    /**
     * Whether the column of the domain exists, once it was asked.
     *
     * @var bool|null
     */
    private static $_hasDomains = null;
    /**
     * See domainNotes().
     *
     * @var array
     */
    private static $_domainNotes = [];
    /**
     * The display name the last kerberosLookup() read, if it read one.
     *
     * kerberosLookup() writes it from the same search that finds the user,
     * so a Kerberos sign-in costs one search per server, not two.
     * kerberosDisplayName() reads it, and so must be called AFTER
     * kerberosLookup() on the same object; called first, it returns the
     * plain user name.
     *
     * @var string|null
     */
    private $_kerberosDisplay = null;
    /**
     * The DN of the one entry that the last sign-in was for, or null.
     *
     * @var string|null
     */
    private $_signedInDN = null;
    /**
     * The external ID of the entry that the last sign-in was for, or ''.
     *
     * @var string
     */
    private $_signedInID = '';
    /**
     * Whether the person proved the password of an entry of this server.
     *
     * @var bool
     */
    private $_passwordProved = false;
    /**
     * Why the last sign-in was refused for its name alone, or ''.
     *
     * @var string
     */
    private $_nameRefusal = '';
    /**
     * Whether the last sign-in proved that the person is in no mapped group.
     *
     * @var bool
     */
    private $_inNoGroup = false;
    /**
     * Whether every search for the groups of the person came to its end.
     *
     * @var bool
     */
    private $_searchesDone = false;
    /**
     * Whether the directory stopped answering during those searches.
     *
     * @var bool
     */
    private $_stalled = false;
    /**
     * Whether the last sign-in got a definite result here. See answered().
     *
     * @var bool
     */
    private $_answered = false;
    /**
     * The address in use, or the last one that was.
     *
     * @var string|null
     */
    private $_address = null;
    /**
     * The only address that this sign-in may still use: the one that got the
     * password of the person, or where a Kerberos sign-in found the person.
     *
     * @var string|null
     */
    private $_onlyAddress = null;
    /**
     * The kind of this directory, once the root entry was asked.
     *
     * @var string|null
     */
    private $_idKind = null;
    /**
     * Whether the root entry could not be read, so $_idKind is a guess.
     *
     * @var bool
     */
    private $_rootUnread = false;
    /**
     * The attribute that holds the external ID, by the kind of directory.
     *
     * One attribute for each kind, because a directory can also have the
     * attribute of another kind and let a user write it. These ones only the
     * server writes: objectGUID is systemOnly in Active Directory, GUID is
     * DS_READ_ONLY_ATTR in eDirectory, and nsUniqueId in 389 Directory Server
     * (FreeIPA too) and entryUUID (RFC 4530) are NO-USER-MODIFICATION.
     *
     * The kind is also the prefix of a stored ID, so IDs of two kinds are
     * never the same.
     *
     * @var array
     */
    const ID_ATTRIBUTES = [
        'ad' => 'objectGUID',
        'edir' => 'GUID',
        'ds' => 'nsUniqueId',
        'uuid' => 'entryUUID'
    ];
    /**
     * supportedCapabilities of Active Directory and of its LDS.
     *
     * @var array
     */
    const AD_CAPABILITIES = [self::CHAIN_CAPABILITY, '1.2.840.113556.1.4.1851'];
    /**
     * How long, in seconds, to wait for a server that did not accept the
     * person. The same as the connect timeout.
     *
     * @var int
     */
    const LOOKUP_TIMEOUT = 3;
    /**
     * The answers to an anonymous request that say that a server does not
     * permit it: operationsError (Active Directory), strongerAuthRequired,
     * noSuchObject, inappropriateAuthentication, invalidCredentials,
     * insufficientAccessRights, unwillingToPerform.
     *
     * @var array
     */
    const NOT_PERMITTED = [1, 8, 32, 48, 49, 50, 53];
    /**
     * The LDAP result when a server has more entries than it may give.
     */
    const SIZE_LIMIT = 4;
    /**
     * The LDAP results when a server did not answer: cannot contact it (-1)
     * and timeout (-5).
     *
     * @var array
     */
    const NO_ANSWER = [-1, -5];
    /**
     * The LDAP results that go to the next address, before the password of
     * the person was sent: no answer, busy and unavailable.
     *
     * @var array
     */
    const NEXT_ADDRESS = [...self::NO_ANSWER, 51, 52];
    /**
     * The LDAP results of a bind that refuse the person: noSuchObject and
     * invalidCredentials.
     *
     * @var array
     */
    const REFUSED = [32, 49];
    /**
     * The LDAP result for a bind name that is not a DN (invalidDNSyntax).
     */
    const NOT_A_DN = 34;
    /**
     * The fields core stores sealed.
     *
     * Core seals these on save and opens them on read; the plugin never
     * does. An older core ignores the property, so the value stays plain.
     *
     * @var array
     */
    protected $sealedFields = ['bindPwd'];
    /**
     * The required fields
     *
     * @var array
     */
    protected $databaseFieldsRequired = [
        'name',
        'address',
        'port',
        'searchDN',
        //'userNamAttr',
        //'grpNamAttr',
        //'grpMemberAttr',
        'searchScope',
        'useGroupMatch',
        // 'grpSearchDN',
        /**
         * I think it's fine these are not "required"
         * What if you want admin group to only be done by
         * a particular ldap server?
         *
         * Same for a "user group" why should we require both?
         */
        // 'adminGroup',
        // 'userGroup',
    ];
    /**
     * The configured TLS verification level, resolved once per request.
     *
     * @var int|null
     */
    private static $_tlsBaseline;
    /**
     * The client library's own default when nothing configures TLS_REQCERT.
     *
     * Measured against OpenLDAP with no TLS_REQCERT line anywhere: a fresh
     * process reports 2 (demand). Used as the fallback rather than guessing,
     * and it is at the strict end, so an unparseable configuration cannot
     * quietly turn verification off.
     *
     * @var int
     */
    const TLS_REQCERT_DEFAULT = 2;
    /**
     * TLS_REQCERT keyword to LDAP_OPT_X_TLS_* level.
     *
     * @var array
     */
    const TLS_REQCERT_KEYWORDS = [
        'never' => 0,
        'hard' => 1,
        'demand' => 2,
        'allow' => 3,
        'try' => 4
    ];
    /**
     * The verification level 'inherit' should mean, from configuration.
     *
     * Read from configuration, NOT from the live client state, and that
     * distinction is the whole point.
     *
     * This used to ask a throwaway ldap_connect() handle what the level was,
     * on the reasoning that a connection is the only thing ldap_get_option()
     * will answer for. That works in a one-shot process and is wrong under
     * php-fpm, because these options are process-global and a worker serves
     * thousands of requests. Measured: fresh worker reads 2 (demand, correct
     * from ldap.conf); after one request for a server set to 'never' the same
     * read returns 0; after a 'hard' server it returns 1. So 'inherit' did
     * not mean "what ldap.conf says", it meant "whatever the previous request
     * in this worker happened to leave set" -- and a server on 'inherit'
     * could silently end up with verification disabled because an unrelated
     * server set to 'never' was processed first. That is the same leak #893
     * exists to close, one level down.
     *
     * Resolution order matches the client's own: the LDAPTLS_REQCERT
     * environment variable wins, then TLS_REQCERT from the ldap.conf that
     * LDAPCONF names or the distro ships, then the library default.
     *
     * Known gap, accepted: per-user files ($LDAPRC, ~/.ldaprc) are not
     * consulted. They are read relative to the web server user's home, which
     * is not an administered location on any supported deployment, and
     * guessing at it would be less predictable than ignoring it.
     *
     * Refs https://github.com/FOGProject/fogproject/issues/893
     *
     * @return int
     */
    private static function _tlsBaseline()
    {
        if (null !== self::$_tlsBaseline) {
            return self::$_tlsBaseline;
        }
        $keywords = self::TLS_REQCERT_KEYWORDS;

        $env = strtolower(trim((string)getenv('LDAPTLS_REQCERT')));
        if ('' !== $env && isset($keywords[$env])) {
            self::$_tlsBaseline = $keywords[$env];
            return self::$_tlsBaseline;
        }

        $files = [];
        $ldapconf = trim((string)getenv('LDAPCONF'));
        if ('' !== $ldapconf) {
            // LDAPCONF replaces the system file rather than adding to it.
            $files[] = $ldapconf;
        } else {
            $files[] = '/etc/openldap/ldap.conf';
            $files[] = '/etc/ldap/ldap.conf';
        }
        foreach ($files as $file) {
            if (!is_readable($file)) {
                continue;
            }
            $lines = @file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
            foreach ((array)$lines as $line) {
                $line = trim($line);
                // Comments are '#' at the start; directives are
                // "KEYWORD value" and the keyword is case-insensitive.
                if ('' === $line || '#' === $line[0]) {
                    continue;
                }
                $parts = preg_split('/\s+/', $line, 2);
                if (count($parts) < 2
                    || 0 !== strcasecmp('TLS_REQCERT', $parts[0])
                ) {
                    continue;
                }
                $value = strtolower(trim($parts[1]));
                if (isset($keywords[$value])) {
                    self::$_tlsBaseline = $keywords[$value];
                    return self::$_tlsBaseline;
                }
            }
        }

        self::$_tlsBaseline = self::TLS_REQCERT_DEFAULT;
        return self::$_tlsBaseline;
    }
    /**
     * Applies this server's LDAPS certificate settings before connecting.
     *
     * Must be called immediately before every ldap_connect(), and must set
     * the options *unconditionally* rather than only when this server asks
     * for something unusual. Both options are process-global and authLDAP()
     * walks every configured server in one request, so leaving a previous
     * server's value in place would let one server's relaxed verification
     * silently apply to the next one -- measured: after setting the global to
     * HARD, the following connection reads HARD.
     *
     * Setting them on the connection handle instead does not work. The
     * OpenLDAP client reads these at handle-creation time, so a
     * post-connect set is accepted and then ignored, which is the trap that
     * made this look like an unreachable server rather than a TLS failure.
     *
     * Refs https://github.com/FOGProject/fogproject/issues/893
     *
     * @param string $verify  inherit, hard or never
     * @param string $caCert  a CA file/directory to trust, or empty
     *
     * @return void
     */
    private static function _applyTlsOptions($verify, $caCert)
    {
        switch ((string)$verify) {
            case 'never':
                $level = LDAP_OPT_X_TLS_NEVER;
                break;
            case 'hard':
                $level = LDAP_OPT_X_TLS_HARD;
                break;
            default:
                $level = self::_tlsBaseline();
        }
        @ldap_set_option(null, LDAP_OPT_X_TLS_REQUIRE_CERT, $level);
        /**
         * The CA path, unlike the level above, is set ONLY when this server
         * names one, and deliberately so.
         *
         * ldap_get_option() reports nothing for CACERTFILE, so there is no
         * baseline to restore and '' is the only available reset -- but
         * ldap.conf may legitimately carry a TLS_CACERT, and blanking it on
         * every connect would break installs that rely on it. Breaking a
         * working configuration is worse than the alternative.
         *
         * The alternative, accepted knowingly: a CA named by one server stays
         * set for a later server in the same request that names none. That
         * leak only ever *adds* a trusted issuer the admin configured
         * elsewhere in this same install -- it cannot disable verification,
         * because the level above is always set explicitly. Naming a CA on
         * each server that needs one avoids it entirely.
         *
         * That "only ever adds an issuer" claim holds only because of the
         * readability check below. An unreadable path does not add an issuer,
         * it stops the client connecting at all -- and being process-global,
         * it does so for the rest of the worker's life, not just this request.
         * Skipping those is what keeps the leak benign.
         */
        $caCert = trim((string)$caCert);
        if ('' === $caCert) {
            return;
        }
        /**
         * Only set a path the client can actually read, and log rather than
         * set when it cannot.
         *
         * Setting an unreadable CACERTFILE has no upside and one large
         * downside: it does not merely fail verification, it makes the next
         * ldap_connect() return false outright -- at every level, 'never'
         * included -- and because the option is process-global it keeps doing
         * so for every later LDAPS connect in that php-fpm worker, long after
         * the request that set it. Measured while testing #893: a worker that
         * had once seen a bad path reported "We cannot connect" for a server
         * whose stored settings were perfectly fine.
         *
         * Skipping it instead leaves whatever the system already trusts in
         * place, so a genuinely untrusted certificate fails as "unable to get
         * local issuer certificate" -- which names the actual problem -- and
         * one server's misconfiguration cannot take the others down with it.
         */
        if (!is_readable($caCert)) {
            error_log(
                sprintf(
                    '%s %s() %s. %s: %s',
                    _('Plugin'),
                    __METHOD__,
                    _(
                        'The configured LDAPS CA path cannot be read by the '
                        . 'web server, so it is being ignored and the system '
                        . 'trust store used instead; verification against a '
                        . 'private CA will fail until the path is readable'
                    ),
                    _('CA Path'),
                    $caCert
                )
            );
            return;
        }
        @ldap_set_option(null, LDAP_OPT_X_TLS_CACERTFILE, $caCert);
    }
    /**
     * Refuses a new LDAP row, or a changed one, without full access.
     *
     * The server says who a person is and which groups they are in, and
     * FOG believes it. So whoever controls one controls what its users hold.
     * Only the name and the description are free: a list of the harmless
     * fields would miss the next field that is not.
     *
     * The core bulk edit asks this before its transaction.
     *
     * @throws \Exception code 403 when the caller does not hold full access
     *
     * @return void
     */
    public function assertAssignable()
    {
        $id = (int)$this->get('id');
        // Not isValid(): a row with an empty required field is still used at
        // sign-in. A row that cannot be read compares as changed.
        $stored = new self($id);
        // Two spellings of one value: a blank level or strategy is the
        // default, and the page stores the realms trimmed, in upper case.
        $stored->set('tlsVerify', trim((string)$stored->get('tlsVerify')) ?: 'inherit');
        $stored->set('nestedGroups', trim((string)$stored->get('nestedGroups')) ?: 'off');
        // save() does not fill in a blank strategy, so a blank one is off too.
        if ('off' === $stored->get('nestedGroups') && '' === trim((string)$this->get('nestedGroups'))) {
            $stored->set('nestedGroups', $this->get('nestedGroups'));
        }
        $realms = $this->get('kerberosRealms');
        $spelling = static function ($list) {
            return array_values(array_filter(array_map('trim', explode(',', strtoupper((string)$list))), 'strlen'));
        };
        if ($spelling($realms) === $spelling($stored->get('kerberosRealms'))) {
            $stored->set('kerberosRealms', $realms);
        }
        // save() stores the list of addresses without blanks and duplicates.
        if (self::addresses($this->get('address')) === self::addresses($stored->get('address'))) {
            $stored->set('address', $this->get('address'));
        }
        $changed = $id < 1;
        // save() ignores a domain that a caller sets.
        foreach (array_diff(array_keys($this->databaseFields), ['id', 'name', 'description', 'domain']) as $key) {
            // Off is stored as '0', '' or null.
            $changed = $changed
                || ((string)$stored->get($key) ?: '') !== ((string)$this->get($key) ?: '');
        }
        if (!$changed) {
            return;
        }
        $refusal = _('Only a user with full access can add an LDAP server or change more than its name and description.');
        if (method_exists('\FOG\Auth\Authorization', 'assertPermission')) {
            // Also writes the refusal to the audit log.
            \FOG\Auth\Authorization::assertPermission('*', $refusal);
        } elseif (!\FOG\Auth\Authorization::can('*')) {
            // FOG 1.6 has can() only.
            throw new \Exception($refusal, 403);
        }
    }
    /**
     * Stores the server, refusing a chain strategy the directory cannot do.
     *
     * The guard lives here rather than in the add/edit post handlers because
     * the REST API reaches this table without going through them: a
     * PUT /fog/ldap/<id>/edit carrying {"nestedGroups":"chain"} was verified
     * to store chain against an OpenLDAP server, where the matching rule
     * matches nothing and every nested sign-in silently fails. Validating on
     * the way into the row covers every writer rather than the one that
     * remembered to ask -- the same reasoning as RolePermission::save().
     *
     * Refs https://github.com/FOGProject/fogproject/issues/884
     *
     * @throws Exception
     * @return bool
     */
    public function save()
    {
        self::$_domainNotes = [];
        /**
         * ORDER IS LOAD-BEARING. The cheap local checks run before
         * _assertChainSupported(), because that one opens a connection --
         * and _applyTlsOptions() sets the TLS options **process-globally**
         * before it does. Probing first meant a save carrying a bad CA path
         * pushed that path into the worker's global CACERTFILE and only then
         * got rejected, so the refusal still broke every later LDAPS connect
         * handled by that php-fpm worker. Measured: the six-account
         * regression came back interleaved, passing on fresh workers and
         * failing with "We cannot connect" on the ones a rejected save had
         * already touched. Validate, then probe.
         */
        $this->_assertTlsVerifyValid();
        // Trim before validating and storing: a trailing space alone makes the
        // path unreadable, and an unreadable CA path takes the whole directory
        // offline (see assertValidCaCertPath()).
        $this->set('tlsCaCert', trim((string)$this->get('tlsCaCert')));
        self::assertValidCaCertPath($this->get('tlsCaCert'));
        $this->_assertAddressesValid();
        $row = $this->_keepStoredDomain();
        // Before the probe below, which connects to the new address.
        $this->assertAssignable();
        $moved = $row && $this->_moveDomain($row);
        $this->_assertKerberosUsable();
        $this->_assertChainSupported();
        if ($moved || !isset($this->databaseFields['domain'])) {
            return parent::save();
        }
        return $row || !self::keepsAccount() ? $this->_saveWithoutDomain() : $this->_create();
    }
    /**
     * Takes the domain out of the fields while its column is missing.
     *
     * The files of a new release arrive before an administrator runs the
     * update of the plugin. Core names every field when it reads a row, and
     * that administrator must be able to sign in. A list of core leaves out
     * a missing column itself.
     *
     * @param mixed $data the id or the values
     */
    public function __construct($data = '')
    {
        try {
            $has = self::hasDomains();
        } catch (\Throwable $e) {
            // Without an answer there is no domain here. A sign-in asks
            // domains(), and that one throws.
            $has = false;
        }
        if (!$has) {
            unset($this->databaseFields['domain']);
        }
        parent::__construct($data);
    }
    /**
     * Whether the column of the domain exists.
     *
     * @throws \Exception when the database cannot answer
     * @return bool
     */
    public static function hasDomains()
    {
        if (null === self::$_hasDomains) {
            $rows = LDAPDatabase::readRows(
                'SELECT COUNT(*) AS `n` FROM `information_schema`.`COLUMNS` '
                . 'WHERE `TABLE_SCHEMA` = DATABASE() '
                . "AND LOWER(`TABLE_NAME`) = 'ldapservers' "
                . "AND LOWER(`COLUMN_NAME`) = 'lsdomain'",
                []
            );
            self::$_hasDomains = (int)($rows[0]['n'] ?? 0) > 0;
        }
        return self::$_hasDomains;
    }
    /**
     * The domains, by server. Servers without one are not in the list.
     *
     * With two or more, a person signs in at the server of one domain only.
     *
     * @param bool $lock whether to lock the rows, which also reads what
     *                   another request stored since this transaction began
     *
     * @throws \Exception when the database cannot answer
     * @return array domain in lower case, by server id
     */
    public static function domains($lock = false)
    {
        return self::_withDomain(self::_domainRows($lock));
    }
    /**
     * The domains for the list on the Directory sign-in page.
     *
     * None while only one of several servers has a domain. With a list the
     * people of the other servers could not sign in, and without one every
     * server is asked.
     *
     * @throws \Exception when the database cannot answer
     * @return array as domains()
     */
    public static function listedDomains()
    {
        $rows = self::_domainRows();
        $domains = self::_withDomain($rows);
        return 1 === count($domains) && count($rows) > 1 ? [] : $domains;
    }
    /**
     * The names of the servers that no person can use to sign in, because
     * two or more others have a domain.
     *
     * @throws \Exception when the database cannot answer
     * @return array
     */
    public static function leftOut()
    {
        $rows = self::_domainRows();
        return count(self::_withDomain($rows)) < 2
            ? []
            : array_column(self::_withoutDomain($rows), 'name');
    }
    /**
     * Whether "Set the domains" has something to do.
     *
     * Without the list on the sign-in form a domain on the only server
     * changes nothing.
     *
     * @throws \Exception when the database cannot answer
     * @return bool
     */
    public static function canSetDomains()
    {
        $rows = self::keepsAccount() ? self::_domainRows() : [];
        return count($rows) >= (self::hasSignInList() ? 1 : 2) && [] !== self::_withoutDomain($rows);
    }
    /**
     * Every server with its domain and its search base.
     *
     * @param bool $lock as for domains()
     *
     * @throws \Exception when the database cannot answer
     * @return array rows of id, name, base, kerberos, realms and domain, which
     *               is '' for none
     */
    private static function _domainRows($lock = false)
    {
        $rows = !self::hasDomains() ? [] : LDAPDatabase::readRows(
            'SELECT `lsID` AS `id`, `lsName` AS `name`, `lsUserSearchDN` AS `base`, `lsKerberos` AS `kerberos`, '
            . '`lsKerberosRealms` AS `realms`, `lsDomain` AS `domain` FROM `LDAPServers` ORDER BY `lsID`' . ($lock ? ' LOCK IN SHARE MODE' : ''),
            []
        );
        return array_map(static function ($row) {
            return ['id' => (int)$row['id'], 'domain' => strtolower(trim((string)$row['domain']))] + $row;
        }, $rows);
    }
    /**
     * The domains of the servers that have one.
     *
     * @param array $rows rows of _domainRows()
     *
     * @return array the domains, by server id
     */
    private static function _withDomain(array $rows)
    {
        return array_filter(array_column($rows, 'domain', 'id'), 'strlen');
    }
    /**
     * The servers that have no domain.
     *
     * @param array $rows rows of _domainRows()
     *
     * @return array
     */
    private static function _withoutDomain(array $rows)
    {
        return array_values(array_filter($rows, static function ($row) {
            return '' === $row['domain'];
        }));
    }
    /**
     * Whether core keeps the account that a sign-in found. An older FOG
     * looks for the account by the typed name again, and renames it.
     *
     * @return bool
     */
    public static function keepsAccount()
    {
        return defined(\FOG\Items\User::class . '::SIGN_IN_KEEPS_ACCOUNT');
    }
    /**
     * Whether core has the list of domains on the sign-in form. Without it
     * people type the domain.
     *
     * @return bool
     */
    public static function hasSignInList()
    {
        return defined(\FOG\Items\User::class . '::SIGN_IN_LOCAL');
    }
    /**
     * What the last save() or setDomains() did with the domains.
     *
     * @return array sentences
     */
    public static function domainNotes()
    {
        return self::$_domainNotes;
    }
    /**
     * The name that this server knows a person by.
     *
     * userPrincipalName and mail hold a whole address. A name that has an @
     * is one already.
     *
     * @param string $name   the username without the domain of the server
     * @param string $domain the domain of the server
     *
     * @return string
     */
    public function nameInDomain($name, $domain)
    {
        return false === strpos($name, '@')
            && in_array(strtolower((string)$this->get('userNamAttr')), ['userprincipalname', 'mail'], true)
            ? $name . '@' . $domain
            : $name;
    }
    /**
     * Puts the stored domain back. FOG sets the domain, and no caller does.
     *
     * @throws \Exception when the database cannot answer
     * @return array|null the stored row of _domainRows(), or null for a new
     *                    server and while the column is missing
     */
    private function _keepStoredDomain()
    {
        if (!isset($this->databaseFields['domain'])) {
            return null;
        }
        $row = array_column(self::_domainRows(), null, 'id')[(int)$this->get('id')] ?? null;
        // NULL, because the unique key allows only one blank text.
        $this->set('domain', ($row['domain'] ?? '') ?: null);
        return $row;
    }
    /**
     * Saves everything but the domain. A new server has none then.
     *
     * @return mixed what core returns
     */
    private function _saveWithoutDomain()
    {
        $column = $this->databaseFields['domain'];
        unset($this->databaseFields['domain']);
        try {
            return parent::save();
        } finally {
            $this->databaseFields['domain'] = $column;
        }
    }
    /**
     * Stores a new server, and gives it a domain in the same transaction.
     *
     * @throws \Exception when nothing was stored
     * @return mixed what core returns
     */
    private function _create()
    {
        try {
            // Before the domains are read, so that no other request sets one.
            LDAPDatabase::holdAdminLock();
        } catch (\Exception $e) {
            self::_noteRefusal($e);
            return $this->_saveWithoutDomain();
        }
        $saved = false;
        LDAPDatabase::inTransaction(function () use (&$saved) {
            $saved = $this->_saveWithoutDomain();
            if ($saved) {
                $id = (int)$this->get('id');
                $this->set('domain', self::_giveDomains($id)[$id] ?? null);
            }
        });
        return $saved;
    }
    /**
     * Gives a domain to every server that has none. The caller checks who
     * asks.
     *
     * @param bool $byItself whether no administrator asked for it. Then
     *                       nothing changes that can take a sign-in away
     *
     * @throws \Exception when it is refused or fails. Then nothing changed
     * @return bool false when the domains were held back. domainNotes() says
     *              why
     */
    public static function setDomains($byItself = false)
    {
        self::$_domainNotes = [];
        // The step that adds the column can have run in this request.
        self::$_hasDomains = null;
        if (!self::keepsAccount() || !self::hasDomains()) {
            return true;
        }
        LDAPDatabase::holdAdminLock();
        LDAPDatabase::inTransaction(static function () use ($byItself) {
            self::_giveDomains(0, $byItself);
        });
        return [] === self::_withoutDomain(self::_domainRows());
    }
    /**
     * What an administrator has to know before "Set the domains".
     *
     * @throws \Exception when the database cannot answer
     * @return array sentences
     */
    public static function domainWarnings()
    {
        $rows = self::_domainRows();
        $text = [];
        if (count($rows) > 1) {
            $text = array_column(self::_pairs($rows), 'text');
            $text[] = LDAPIdentity::withoutLinkText();
            $text[] = LDAPIdentity::needsDomain()
                ? _('iPXE, the API and FOS then need the name with the domain for an LDAP account that is linked to no server, or to more than one.')
                : '';
        }
        $text[] = _('FOG cannot remove the domains again.');
        return array_values(array_filter($text, 'strlen'));
    }
    /**
     * Gives a domain to the servers that have none. Call it in a transaction,
     * under the administrator lock.
     *
     * A new server is stored whatever happens to its domain, so only without
     * one does a refusal throw.
     *
     * @param int  $new      the new server, or 0
     * @param bool $byItself as for setDomains(). A new server is always so
     *
     * @throws \Exception when it is refused or fails
     * @return array the domains after it, by server id
     */
    private static function _giveDomains($new = 0, $byItself = false)
    {
        $rows = self::_domainRows(true);
        $before = self::_withDomain($rows);
        $set = [];
        foreach (self::_withoutDomain($rows) as $row) {
            // Without the list people type the domain, so FOG sets none for
            // the other servers then.
            if (!$new || $row['id'] === $new || self::hasSignInList()) {
                $set[$row['id']] = self::_freeDomain($row, $before + $set);
            }
        }
        $set = array_filter($set, 'strlen');
        $pairs = self::_pairs($rows);
        if ($set && ($new || $byItself) && count($rows) > 1) {
            try {
                $set = self::_heldBack($new, $rows, $set, $pairs);
            } catch (\Exception $e) {
                if (!$new) {
                    throw $e;
                }
                self::_noteRefusal($e);
                return $before;
            }
        }
        if (!$set) {
            return $before;
        }
        try {
            LDAPIdentity::assertDomainsLetIn($before + $set);
        } catch (\Exception $e) {
            if (!$new) {
                throw $e;
            }
            // With two domains already, one for the new server shuts nobody
            // out. A check that failed says nothing, so then there is none.
            $keep = 409 === $e->getCode() && count($before) > 1 ? array_intersect_key($set, [$new => true]) : [];
            if ($keep !== $set) {
                self::_noteRefusal($e);
            }
            $set = $keep;
            if (!$set) {
                return $before;
            }
        }
        $names = array_column($rows, 'name', 'id');
        try {
            self::_storeDomains($set, $names);
        } catch (\PDOException $e) {
            // The unique key refused the statement, and the new server stays.
            if (!$new || \FOG\Plugins\LDAP\Hooks\LDAPPluginHook::TAKEN !== (int)self::$DB->errorCode) {
                throw $e;
            }
            self::_noteRefusal(new \Exception(_('Another LDAP server got the same domain at the same time.'), 409));
            return $before;
        }
        self::_noteDomains($set, $names, $pairs);
        return $before + $set;
    }
    /**
     * The domains that FOG may set by itself, of those that it could set.
     *
     * With two or more domains a person signs in at one server only. That can
     * take a sign-in away from copies of one directory, from servers that
     * share a Kerberos realm and from accounts without a link. So an
     * administrator turns it on, after reading the effect.
     *
     * @param int   $new   the new server, or 0
     * @param array $rows  the rows of _domainRows(), two or more
     * @param array $set   the domains that are missing, by server id
     * @param array $pairs the result of _pairs()
     *
     * @throws \Exception when the database cannot answer
     * @return array the part of $set that is left
     */
    private static function _heldBack($new, array $rows, array $set, array $pairs)
    {
        $domains = count(self::_withDomain($rows));
        $why = array_column($pairs, 'text');
        $why[] = $unlinked = LDAPIdentity::withoutLinkText();
        // Without the list nobody expects to type a domain.
        $why[] = $new && $domains < 2 && !self::hasSignInList()
            ? _('"Set the domains" on the list of LDAP servers sets one for every server. People then type the domain to sign in, for example kim@example.com.')
            : '';
        $why = array_values(array_filter($why, 'strlen'));
        if (!$why) {
            return $set;
        }
        $isCopy = [] !== array_filter($pairs, static function ($pair) use ($new) {
            return in_array($new, $pair['ids'], true);
        });
        // Domains are on already, so its own takes nothing away.
        $alone = $domains > 1 && !$isCopy && ('' === $unlinked || $domains === count($rows) - 1);
        $left = $alone ? array_intersect_key($set, [$new => true]) : [];
        if ($left !== $set) {
            $lead = $new ? _('FOG set no domain for this LDAP server.') : _('FOG set no domains.');
            self::$_domainNotes[] = $left ? _('FOG did not set every domain.') : $lead;
            self::$_domainNotes = array_merge(self::$_domainNotes, $why);
        }
        return $left;
    }
    /**
     * Stores domains in one statement, so all of them or none.
     *
     * @param array $set   the domains, by server id
     * @param array $names the names of the servers, by id
     *
     * @throws \PDOException when the database refuses it
     * @return void
     */
    private static function _storeDomains(array $set, array $names)
    {
        $when = '';
        $binds = [];
        foreach ($set as $id => $domain) {
            $when .= ' WHEN ' . (int)$id . ' THEN :d' . (int)$id;
            $binds['d' . (int)$id] = $domain;
        }
        self::$DB->query(
            'UPDATE `LDAPServers` SET `lsDomain` = CASE `lsID`' . $when . ' END '
            . 'WHERE `lsID` IN (' . implode(',', array_map('intval', array_keys($set))) . ')',
            [],
            $binds
        );
        // Core writes such a row for a save of a server, and this is none.
        foreach ($set as $id => $domain) {
            \FOG\Audit\Audit::record([
                'type' => 'ldap.domain.set',
                'subjectType' => 'ldap',
                'subjectID' => (int)$id,
                'subjectLabel' => (string)$names[$id],
                'renderable' => 1,
                'text' => json_encode(['domain' => $domain])
            ]);
        }
    }
    /**
     * Gives this server another domain when its search base names another one.
     *
     * A server without a domain gets none here: that could shut out the
     * people of the other servers without one.
     *
     * @param array $row the stored row of _domainRows()
     *
     * @throws \Exception when the change would lock out the administrators or
     *                    the person who saves
     * @return bool whether the domain changed
     */
    private function _moveDomain(array $row)
    {
        $base = (string)$this->get('searchDN');
        if ('' === $row['domain'] || !self::keepsAccount()
            || self::_domainOf($base) === self::_domainOf($row['base'])
        ) {
            return false;
        }
        // Another request can give a domain to another server. So read them
        // under the lock, which stays until this save is done.
        LDAPDatabase::holdAdminLock();
        $id = $row['id'];
        $others = array_filter(self::_domainRows(), static function ($other) use ($id) {
            return $other['id'] !== $id && '' !== $other['domain'];
        });
        $row = ['base' => $base, 'name' => (string)$this->get('name')] + $row;
        $domain = self::_freeDomain($row, array_column($others, 'domain'));
        $set = array_filter([$id => $domain], 'strlen');
        LDAPIdentity::assertDomainsLetIn($set + array_column($others, 'domain', 'id'));
        $this->set('domain', $domain ?: null);
        $row = ['kerberos' => $this->get('kerberos'), 'realms' => $this->get('kerberosRealms')] + $row;
        self::_noteDomains($set, [$id => $row['name']], self::_pairs(array_merge($others, [$row])));
        return true;
    }
    /**
     * The domain that a search base names: its dc= parts, or else its last o=
     * part, or else its last part.
     *
     * @param string $base  the search base
     * @param bool   $front whether to put the first part in front
     *
     * @return string '' for none
     */
    private static function _domainOf($base, $front = false)
    {
        $parts = array_merge(...(self::_parseDN($base) ?: [[]]));
        $values = [];
        foreach ($parts as list($attribute, $value)) {
            $values[$attribute][] = $value;
        }
        $last = $parts ? end($parts)[1] : '';
        $domain = isset($values['dc']) ? implode('.', $values['dc']) : (isset($values['o']) ? end($values['o']) : $last);
        return self::_asDomain(($front && $parts ? $parts[0][1] . '.' : '') . $domain);
    }
    /**
     * Text in the form of a domain: labels of a-z, 0-9 and single hyphens,
     * with dots between them. Of a longer one only the first label is left.
     *
     * @param string $text the text
     *
     * @return string '' when nothing is left
     */
    private static function _asDomain($text)
    {
        $labels = array_filter(array_map(static function ($label) {
            return trim(preg_replace('/[^a-z0-9]+/', '-', strtolower($label)), '-');
        }, explode('.', $text)), 'strlen');
        $domain = implode('.', $labels);
        return strlen($domain) > self::DOMAIN_LENGTH ? rtrim(substr(reset($labels), 0, self::DOMAIN_LENGTH), '-') : $domain;
    }
    /**
     * A domain for a server that no other server has: from its search base,
     * with the first part of the base in front, from its name, or from its
     * name and its id.
     *
     * @param array $row   a row of _domainRows()
     * @param array $taken the domains of the other servers
     *
     * @return string '' for none
     */
    private static function _freeDomain(array $row, array $taken)
    {
        $name = self::_asDomain((string)$row['name']);
        $end = '-' . $row['id'];
        $free = array_diff(
            [
                self::_domainOf($row['base']),
                self::_domainOf($row['base'], true),
                $name,
                ltrim(rtrim(substr($name, 0, self::DOMAIN_LENGTH - strlen($end)), '.-') . $end, '-')
            ],
            $taken,
            ['']
        );
        return (string)reset($free);
    }
    /**
     * The servers that can have the same people: copies of one directory, by
     * their search bases, and servers that share a Kerberos realm.
     *
     * @param array $rows rows of _domainRows()
     *
     * @return array rows of ids, the later server first, and text
     */
    private static function _pairs(array $rows)
    {
        $pairs = $seen = [];
        foreach ($rows as $row) {
            foreach ($seen as $other) {
                $text = [];
                if (self::_isInside($row['base'], $other['base']) || self::_isInside($other['base'], $row['base'])) {
                    $text[] = sprintf(
                        /* translators: %1$s and %2$s are the names of LDAP servers */
                        _('The search bases of %1$s and %2$s are the same, or one is inside the other.'),
                        $row['name'],
                        $other['name']
                    );
                }
                $realms = array_intersect(self::_realmsOf($row), self::_realmsOf($other));
                if ($realms) {
                    $text[] = sprintf(
                        /* translators: %1$s and %2$s are the names of LDAP servers, %3$s is a list of realms */
                        _('%1$s and %2$s share a Kerberos realm: %3$s. With a domain on both, Kerberos sign-in stops for it.'),
                        $row['name'],
                        $other['name'],
                        implode(', ', $realms)
                    );
                }
                if ($text) {
                    $text[] = sprintf(
                        /* translators: %1$s and %2$s are the names of LDAP servers */
                        _('If %1$s is a copy of the same directory, add its address to %2$s instead.'),
                        $row['name'],
                        $other['name']
                    );
                    $pairs[] = ['ids' => [$row['id'], $other['id']], 'text' => implode(' ', $text)];
                }
            }
            $seen[] = $row;
        }
        return $pairs;
    }
    /**
     * Whether a search base is the same as another one, or a part of it.
     *
     * @param string $base  the search base
     * @param string $outer the other one
     *
     * @return bool
     */
    private static function _isInside($base, $outer)
    {
        $parts = self::_parseDN($base);
        $end = self::_parseDN($outer);
        return $parts && $end
            ? array_slice($parts, -count($end)) === $end
            // Text that is not a DN has no parts to compare.
            : '' !== trim((string)$base) && self::_fold(trim((string)$base)) === self::_fold(trim((string)$outer));
    }
    /**
     * The realms that a server signs people in for.
     *
     * @param array $row a row of _domainRows()
     *
     * @return array
     */
    private static function _realmsOf(array $row)
    {
        return '1' !== (string)$row['kerberos']
            ? []
            : array_filter(array_map('trim', explode(',', strtoupper((string)$row['realms']))), 'strlen');
    }
    /**
     * Notes which domains FOG set.
     *
     * @param array $set   the domains, by server id
     * @param array $names the names of the servers, by id
     * @param array $pairs the result of _pairs()
     *
     * @return void
     */
    private static function _noteDomains(array $set, array $names, array $pairs)
    {
        $list = [];
        foreach ($set as $id => $domain) {
            $list[] = $names[$id] . ' (' . $domain . ')';
        }
        if ($list) {
            /* translators: %s is a list of server names, each with its domain */
            self::$_domainNotes[] = sprintf(_('FOG set the domain of these LDAP servers: %s.'), implode(', ', $list));
        }
        foreach ($pairs as $pair) {
            if (array_intersect($pair['ids'], array_keys($set))) {
                self::$_domainNotes[] = $pair['text'];
            }
        }
    }
    /**
     * Notes why a stored server got no domain, or the others did not.
     *
     * @param \Exception $e the refusal. Without the code 409 the check failed
     *
     * @return void
     */
    private static function _noteRefusal(\Exception $e)
    {
        self::$_domainNotes[] = _('FOG did not set every domain.') . ' '
            . (409 === $e->getCode() ? $e->getMessage() : _('The check for administrators failed.'));
    }
    /**
     * Stores the clean list of addresses, and refuses one that cannot work.
     *
     * @throws \Exception
     * @return void
     */
    private function _assertAddressesValid()
    {
        $addresses = self::addresses($this->get('address'));
        if (!$addresses) {
            throw new \Exception(_('An LDAP server needs at least one address'));
        }
        foreach ($addresses as $address) {
            // ldap: without a slash is a scheme too.
            if (preg_match('#[\s/]|^ldap[si]?:#i', $address)) {
                throw new \Exception(
                    sprintf(
                        /* translators: %s is the rejected address */
                        _('"%s" is not a host name or an IP address'),
                        $address
                    )
                );
            }
        }
        $list = implode(',', $addresses);
        // The column is VARCHAR(255); a list that is cut has a wrong address.
        if (strlen($list) > 255) {
            throw new \Exception(
                _('The list of LDAP server addresses must be 255 characters or fewer')
            );
        }
        $this->set('address', $list);
    }
    /**
     * What a server with Kerberos sign-in on still lacks.
     *
     * An empty realm list accepts nothing, so "on" would be a switch that
     * does nothing. The bind account is needed because Kerberos has no user
     * password to bind with (kerberosLookup()). The bind password is not
     * checked: an export leaves it out, so its import would be refused.
     *
     * @param LDAP $server the server to look at
     *
     * @return array the messages, by the field that is empty
     */
    public static function kerberosMissing(self $server)
    {
        $missing = [];
        if (1 !== (int)$server->get('kerberos')) {
            return $missing;
        }
        if ('' === trim((string)$server->get('kerberosRealms'), ", \t\r\n")) {
            $missing['kerberosRealms'] = _('Kerberos sign-in needs at least one realm');
        }
        if ('' === trim((string)$server->get('bindDN'))) {
            $missing['bindDN'] = _('Kerberos sign-in needs a bind account');
        }
        return $missing;
    }
    /**
     * Refuses a save that leaves Kerberos sign-in on without what it needs.
     *
     * A server that is stored like that already can still be saved, so its
     * other fields stay editable. Only a gap that this save makes is refused.
     *
     * @throws \Exception
     * @return void
     */
    private function _assertKerberosUsable()
    {
        $missing = self::kerberosMissing($this);
        if (count($missing) < 1) {
            return;
        }
        $new = array_diff_key(
            $missing,
            self::kerberosMissing(new self((int)$this->get('id')))
        );
        if (count($new) > 0) {
            throw new \Exception(reset($new));
        }
    }
    /**
     * Throws if a CA certificate path is one we know cannot work.
     *
     * The single authority on the rule: LDAP::save() calls it so every writer
     * is covered, and the management page calls it too so the message lands on
     * the form next to the field the admin just typed in. Public static
     * because the page validates a POST before any object exists.
     *
     * This matters more than it looks. An unreadable CACERTFILE does not
     * merely fail verification -- it makes the following ldap_connect()
     * return false outright, **at every verification level including
     * 'never'**. Measured: storing a relative path on the AD fixture dropped
     * that server out of authentication completely, and the only symptom was
     * users quietly losing the roles it granted. One unvalidated REST write
     * could take a directory offline.
     *
     * Absolute only, because this path is read inside the web server process:
     * a relative path resolves against php-fpm's working directory, which
     * differs between the Apache and nginx deployments and which an admin
     * cannot see. Length-capped because the column is VARCHAR(255) and a
     * truncated path points at nothing.
     *
     * Readability is deliberately NOT checked here. php-fpm may run as a
     * different user than the one that placed the file (GH-849), and admins
     * configure a server before its certificate is in place -- the same
     * reasoning that lets an unverifiable chain strategy save.
     * _applyTlsOptions() logs that case at connect time.
     *
     * Refs https://github.com/FOGProject/fogproject/issues/893
     *
     * @param string $caCert the path to check; empty is always valid
     *
     * @throws Exception
     * @return void
     */
    public static function assertValidCaCertPath($caCert)
    {
        $caCert = trim((string)$caCert);
        if ('' === $caCert) {
            return;
        }
        if ('/' !== $caCert[0]) {
            throw new \Exception(
                _('The CA certificate path must be absolute')
            );
        }
        if (strlen($caCert) > 255) {
            throw new \Exception(
                _('The CA certificate path is too long (255 characters max)')
            );
        }
    }
    /**
     * Throws if tlsVerify is not one of the levels the column allows.
     *
     * Here rather than only in the management page's _tlsFromPost() for the
     * same reason _assertChainSupported() is: the REST API reaches this table
     * without going through the form. A PUT carrying {"tlsVerify":"garbage"}
     * lands on a non-strict MySQL as '', which reads back as the column
     * default -- silently relaxing verification on a server an admin had
     * deliberately set to 'hard'. Validating on the way into the row covers
     * every writer rather than the one that remembered to ask.
     *
     * Blank is normalised rather than refused. It is what a pre-#893 row or an
     * earlier non-strict write leaves behind, and throwing on it would make an
     * existing row impossible to save at all -- including impossible to fix.
     * Normalising to 'inherit' matches the column default, so nothing changes
     * behaviour; it only stops '' propagating.
     *
     * Refs https://github.com/FOGProject/fogproject/issues/893
     *
     * @throws Exception
     * @return void
     */
    private function _assertTlsVerifyValid()
    {
        $verify = trim((string)$this->get('tlsVerify'));
        if ('' === $verify) {
            $this->set('tlsVerify', 'inherit');
            return;
        }
        if (!in_array($verify, self::TLS_VERIFY_LEVELS, true)) {
            throw new \Exception(
                sprintf(
                    /* translators: %s is the rejected value */
                    _('Invalid certificate verification level: %s'),
                    $verify
                )
            );
        }
    }
    /**
     * Throws if this server is set to chain but the directory cannot chain.
     *
     * Only a *successful* rootDSE read that lacks the capability is treated
     * as a refusal. If the directory could not be read at all -- down, wrong
     * port, TLS refused -- absence is not proven, so the save proceeds with
     * a log line: admins routinely configure a server before it is
     * reachable, and blocking that would make the plugin unconfigurable for
     * a transient reason.
     *
     * @throws Exception
     * @return void
     */
    private function _assertChainSupported()
    {
        if ('chain' !== (string)$this->get('nestedGroups')) {
            return;
        }
        $supported = self::supportsChain(
            $this->get('address'),
            $this->get('port'),
            $this->get('isLdaps'),
            $this->get('tlsVerify'),
            $this->get('tlsCaCert')
        );
        if (false === $supported) {
            throw new \Exception(
                _(
                    'This directory does not advertise support for nested '
                    . 'group chaining, so the chain strategy would match '
                    . 'nothing. Use the expand strategy instead.'
                )
            );
        }
        if (null === $supported) {
            error_log(
                sprintf(
                    '%s %s() %s. %s: %s',
                    _('Plugin'),
                    __METHOD__,
                    _(
                        'Could not read the directory to confirm it supports '
                        . 'nested group chaining, saving the chain strategy '
                        . 'unverified'
                    ),
                    _('LDAP Server'),
                    $this->get('name')
                )
            );
        }
    }
    /**
     * Asks a directory whether it implements the chain matching rule.
     *
     * Every address that answers must support it.
     *
     * @param string $list    the addresses, with commas
     * @param int    $port    the port to reach them on
     * @param bool   $isLdaps whether that port speaks ldaps
     * @param string $verify  this server's tls verification level
     * @param string $caCert  this server's tls CA path
     *
     * @return bool|null true supported, false not, null when an address did
     *                   not say
     */
    public static function supportsChain(
        $list,
        $port,
        $isLdaps,
        $verify = 'inherit',
        $caCert = ''
    ) {
        $supported = [];
        foreach (self::addresses($list) as $address) {
            $supported[] = $answer = self::_addressSupportsChain($address, $port, $isLdaps, $verify, $caCert);
            if (false === $answer) {
                return false;
            }
        }
        return $supported && !in_array(null, $supported, true) ? true : null;
    }
    /**
     * Asks one address whether it implements the chain matching rule.
     *
     * Reads rootDSE **anonymously** -- no bind. Active Directory allows that
     * by design (it is how a client discovers the domain), and it means the
     * answer does not depend on the bind credentials being correct yet, nor
     * on Samba's default refusal of a simple bind over plaintext. Verified
     * against the AD fixture over plain LDAP with no bind at all.
     *
     * Static, and using the raw ldap_* functions rather than this class's
     * __call() wrapper, so probing cannot disturb self::$_ldapconn -- the
     * page needs an answer while validating a POST, before any server object
     * exists to hold a connection.
     *
     * @param string $address the directory address
     * @param int    $port    the port to reach it on
     * @param bool   $isLdaps whether that port speaks ldaps
     * @param string $verify  this server's tls verification level
     * @param string $caCert  this server's tls CA path
     *
     * @return bool|null true supported, false not, null undeterminable
     */
    private static function _addressSupportsChain(
        $address,
        $port,
        $isLdaps,
        $verify,
        $caCert
    ) {
        $uri = sprintf(
            'ldap%s://%s:%d',
            ($isLdaps ? 's' : ''),
            $address,
            (int)$port
        );
        /**
         * The probe has to trust the certificate on the same terms the real
         * sign-in will, or a server perfectly reachable over LDAPS answers
         * "undeterminable" and its chain setting goes in unverified.
         */
        self::_applyTlsOptions($verify, $caCert);
        $conn = @ldap_connect($uri);
        if (!$conn) {
            return null;
        }
        @ldap_set_option($conn, LDAP_OPT_PROTOCOL_VERSION, 3);
        @ldap_set_option($conn, LDAP_OPT_REFERRALS, 0);
        /**
         * Bounded so an unreachable directory cannot hang the save.
         */
        @ldap_set_option($conn, LDAP_OPT_NETWORK_TIMEOUT, 3);
        // And one that accepts the connection and never answers.
        @ldap_set_option($conn, LDAP_OPT_TIMEOUT, 10);
        $result = @ldap_read(
            $conn,
            '',
            '(objectclass=*)',
            ['supportedCapabilities']
        );
        if (false === $result) {
            @ldap_unbind($conn);
            return null;
        }
        $entries = (array)@ldap_get_entries($conn, $result);
        @ldap_unbind($conn);
        if (empty($entries['count'])) {
            return null;
        }
        $caps = (array)($entries[0]['supportedcapabilities'] ?? []);
        unset($caps['count']);
        return in_array(self::CHAIN_CAPABILITY, $caps);
    }
    /**
     * Magic function to enable ldap_ function calls using
     * an object oriented call structure
     *
     * @param string $function the function to call (only the back half).
     * @param array  $args     the functions required arguments
     *
     * @throws Exception
     * @return function return
     */
    public function __call($function, $args)
    {
        $func = $function;
        $function = 'ldap_'.$func;
        if (!function_exists($function)) {
            throw new \Exception(
                sprintf(
                    '%s %s',
                    _('Function does not exist'),
                    $function
                )
            );
        }
        $nonresourcefuncs = [
            '8859_to_t61',
            'connect',
            'dn2ufn',
            'err2str',
            'escape',
            'explode_dn',
            't61_to_8859',
        ];
        if (!in_array($func, $nonresourcefuncs)) {
            array_unshift($args, self::$_ldapconn);
        }
        return $function(...$args);
    }
    /**
     * Binds, and refuses a name or a password with a null byte. PHP throws for
     * it, and a stored password that cannot be decrypted can have one.
     *
     * @param string $dn   the name to bind with
     * @param string $pass the password
     *
     * @return bool
     */
    public function bind($dn, $pass)
    {
        return false === strpos($dn . $pass, "\0") && $this->__call('bind', [$dn, $pass]);
    }
    /**
     * Perform unbind and return boolean
     *
     * Assuming true in all error cases.
     */
    public function unbind()
    {
        if (self::$_ldapconn) {
            try {
                return @ldap_unbind(self::$_ldapconn);
            } catch (\TypeError $e) {
                // The message only: the trace can hold a password.
                error_log($e->getMessage());
            } catch (\Throwable $e) {
                error_log($e->getMessage());
            } finally {
                // Clear the handle whatever happened, so the guard above
                // means "there is a connection to close" rather than "one
                // was opened at some point".
                //
                // Before PHP 8 this was self-correcting: ldap_unbind closed
                // a resource and the stale value was merely useless. Under
                // PHP 8.1+ the handle is an \LDAP\Connection object that
                // stays truthy after closing, so a second unbind() walked
                // straight past the guard into ldap_unbind on a closed
                // connection -- which throws Error, is not suppressed by @,
                // and landed in the catch below as a full print_r dump of
                // the exception. That is ~50 log lines per LDAP sign in,
                // because getDisplayName() opens with a defensive unbind().
                self::$_ldapconn = null;
            }
        }
        return true;
    }
    /**
     * The addresses of a server entry, in the order that they are asked.
     *
     * More than one address is for copies of one directory.
     *
     * @param string $list the addresses, with commas
     *
     * @return array without blanks and duplicates
     */
    public static function addresses($list)
    {
        $addresses = [];
        foreach (explode(',', (string)$list) as $address) {
            $address = trim($address);
            if ('' !== $address) {
                $addresses += [strtolower($address) => $address];
            }
        }
        return array_values($addresses);
    }
    /**
     * Connects to the addresses in order, until one gives an answer.
     *
     * Once the password of the person was sent to an address, no other
     * address is asked: a second one counts as a second wrong password, and a
     * proxy asks for approval on a phone again.
     *
     * @param callable $ask    asks the address that is connected. It receives
     *                         the server URL, and gives null to go on to the
     *                         next address
     * @param bool     $pinned false only when $ask never sends the password
     *                         of the person
     *
     * @return mixed what $ask gave, or false when no address answered
     */
    private function _walk(callable $ask, $pinned = true)
    {
        if (!$this->_isPortAllowed()) {
            return false;
        }
        foreach (self::addresses($this->get('address')) as $address) {
            if ($pinned && null !== $this->_onlyAddress && $address !== $this->_onlyAddress) {
                continue;
            }
            @$this->unbind();
            if ($address !== $this->_address) {
                // What the root entry of another address said does not count.
                $this->_idKind = null;
                $this->_rootUnread = false;
                $this->_address = $address;
            }
            $server = $this->_ldapUp($address);
            $result = $server && $this->_openConnection($server) ? $ask($server) : null;
            if (null !== $result) {
                return $result;
            }
        }
        return false;
    }
    /**
     * Whether the entry has several addresses and none is fixed yet. So it is
     * true at the last address too.
     *
     * @return bool
     */
    private function _mayMoveOn()
    {
        return null === $this->_onlyAddress && count(self::addresses($this->get('address'))) > 1;
    }
    /**
     * Keeps the rest of this sign-in on the address in use, with the time
     * limit for a proxy that waits for a phone.
     *
     * @return void
     */
    private function _stayHere()
    {
        $this->_onlyAddress = $this->_address;
        $this->set_option(LDAP_OPT_TIMEOUT, 60);
    }
    /**
     * Binds with the password of the person. Every bind with it comes here,
     * so that the password goes to one address only.
     *
     * @param string $dn   the name to bind with
     * @param string $pass the password of the person
     *
     * @return bool
     */
    private function _bindAsPerson($dn, $pass)
    {
        $this->_stayHere();
        return @$this->bind($dn, $pass);
    }
    /**
     * What _walk() does after a step before the password failed.
     *
     * @param int $code the LDAP result of that step
     *
     * @return bool|null null for a result of NEXT_ADDRESS. false for every
     *                   other result, which stops
     */
    private function _nextOrStop($code)
    {
        return '' === $this->_nameRefusal && in_array($code, self::NEXT_ADDRESS, true) ? null : false;
    }
    /**
     * Whether an address does not answer, for a sign-in with no bind account.
     *
     * TLS starts with the first request. That would be the bind of the
     * person, and then a TLS error looks like a password that got no answer.
     * So the root entry is read before it. A refusal is an answer too, but
     * not busy or unavailable.
     *
     * @param string $server the server URL, for the log
     *
     * @return bool true only when the entry has several addresses and none is
     *              fixed yet
     */
    private function _isSilent($server)
    {
        return $this->_mayMoveOn() && !$this->_rootEntry() && $this->_noAnswer($server, self::NEXT_ADDRESS);
    }
    /**
     * Whether the settings permit the port of this server. If not, it logs
     * that, and it counts as a definite answer.
     *
     * @return bool
     */
    private function _isPortAllowed()
    {
        $port = $this->get('port');
        if (in_array($port, explode(',', self::getSetting('FOG_PLUGIN_LDAP_PORTS')))) {
            return true;
        }
        // Like a server that is down: the other servers are still asked.
        error_log(
            sprintf(
                '%s %s() %s: the port %s is not in the setting %s, so FOG does not ask this server',
                _('Plugin'),
                __METHOD__,
                $this->get('name'),
                $port,
                'FOG_PLUGIN_LDAP_PORTS'
            )
        );
        // An administrator chose this, so it is no outage.
        $this->_answered = true;
        return false;
    }
    /**
     * Tests if one address is up and available
     *
     * @param string $address the address
     *
     * @return bool|string the server URL, or false when it is down
     */
    private function _ldapUp($address)
    {
        $ldap = 'ldap';
        $ldaps = $this->get('isLdaps');
        $port = $this->get('port');
        $sock = @pfsockopen(
            $address,
            (int)$port,
            $errno,
            $errstr,
            3
        );
        if ($sock === false) {
            return false;
        }
        fclose($sock);
        return sprintf(
            '%s%s://%s:%s',
            $ldap,
            (
                $ldaps ?
                's' :
                ''
            ),
            $address,
            $port
        );
    }
    /**
     * Parses the DN
     *
     * @param string $dn the DN to parse
     *
     * @return array
     */
    private function _ldapParseDn($dn)
    {
        /**
         * Explode the DN into it's sub components.
         */
        $parser = $this->explode_dn($dn, 0);
        /**
         * Initialize our out array.
         */
        $out = [];
        /**
         * Loop the parsed information so we get
         * the values in a mroe usable and joinable form.
         */
        foreach ((array)$parser as $key => $value) {
            if (false !== strstr($value, '=')) {
                list(
                    $prefix,
                    $data
                ) = explode('=', $value);
                $prefix = strtoupper($prefix);
                $data = preg_replace_callback(
                    "/\\\([0-9A-Fa-f]{2})/",
                    function ($matches) {
                        foreach ((array)$matches as $match) {
                            return chr(hexdec($match));
                        }
                    },
                    $data
                );
                if (isset($current_prefix)
                    && $prefix == $current_prefix
                ) {
                    $out[$prefix][] = $data;
                } else {
                    $current_prefix = $prefix;
                    $out[$prefix][] = $data;
                }
            }
        }
        return $out;
    }
    /**
     * Checks and sets the display name based on the displayName
     *
     * @return string
     */
    public function getDisplayName($user, $pass)
    {
        // With no attribute to ask for, the user name stands in, as with
        // display names off.
        if (!$this->get('displayNameOn')
            || '' === trim((string)$this->get('displayNameAttr'))
        ) {
            return trim($user);
        }
        /**
         * Ensure any trailing bindings are removed
         */
        @$this->unbind();

        /**
         * Trim the values just in case somebody is trying
         * to break in by using spaces -- prefent dos attack I imagine.
         */
        $user = trim($user);
        $pass = trim($pass);
        /**
         * User and/or Pass is empty
         *
         * @return string
         */
        if (empty($user)) {
            error_log(_('Username was blank'));
            return $user;
        }
        if (empty($pass)) {
            return $user;
        }
        $method = __METHOD__;
        /**
         * Server is not reachable. False, so that the caller keeps the
         * name it has.
         *
         * @return bool
         */
        return $this->_walk(function ($server) use ($method, $user, $pass) {
            return $this->_displayNameAt($method, $server, $user, $pass);
        });
    }
    /**
     * Reads the display name at the address that _walk() connected to.
     *
     * @param string $method the name of the caller, for the log
     * @param string $server the server URL, for the log
     * @param string $user   the username
     * @param string $pass   the password of the person
     *
     * @return string|bool|null as getDisplayName(). null to go on to the
     *                          next address
     */
    private function _displayNameAt($method, $server, $user, $pass)
    {
        /**
         * Test the username for funky characters and return
         * immediately if found.
         */
        $test = preg_match(
            \FOG\Items\User::PATTERN,
            $user
        );
        if (!$test) {
            return false;
        }
        /**
         * If, after character checking, the user is empty
         *
         * @return bool
         */
        if (empty($user)) {
            return false;
        }
        /**
         * Setup bind dn and password
         */
        $bindDN = $this->get('bindDN');
        /**
         * The bind password.
         */
        $bindPass = $this->get('bindPwd');
        /**
         * Set up our search/group information
         */
        $searchDN = $this->get('searchDN');
        /**
         * Parse our user search DN
         */
        $parsedDN = $this->_ldapParseDn($searchDN);
        /**
         * The user name attribute in use (e.g. uid=)
         */
        $usrNamAttr = strtolower($this->get('userNamAttr'));
        /**
         * The display name Attribute
         */
        $displayNameAttr = strtolower(trim($this->get('displayNameAttr')));
        /**
         * If binddn is set run through it.
         * Of course we don't need to do this if the
         * use group match isn't set.  We do still need
         * to run the main parsing checks.
         */
        if (!empty($bindDN)) {
            // Core's strict decoder (in every core since 1.6.0): it trims,
            // decrypts, and takes base64 only when it round-trips. The lenient
            // base64_decode() turned a plain password such as "admin" into
            // bytes the admin never typed (fog-plugins#61).
            $bindPass = \FOG\Agent\DirectoryPlacement::decodeStored($bindPass);
            /**
             * If no bind password return immediately
             */
            if (empty($bindPass)) {
                error_log(
                    sprintf(
                        '%s %s() %s %s!',
                        _('Plugin'),
                        $method,
                        _('Using the group match function'),
                        _('but bind password is not set')
                    )
                );
                return false;
            }
            /**
             * Make our bindDN/pass connection
             */
            $bind = @$this->bind($bindDN, $bindPass);
            /**
             * If we cannot bind go on to the next address, or stop
             */
            if (!$bind) {
                $code = $this->_bindResult();
                error_log(
                    sprintf(
                        '%s %s() %s %s',
                        _('Plugin'),
                        $method,
                        _('Cannot bind to the LDAP server'),
                        $server
                    )
                );
                return $this->_nextOrStop($code);
            }
            /**
             * Get our results
             */
            $entries = $this->_findUser(
                $user,
                ['dn'],
                _('Search results returned false')
            );
            /**
             * There is not exactly one entry, or no answer
             */
            if (false === $entries) {
                return $this->_nextOrStop($this->errno());
            }
            /**
             * Pull out the user dn
             */
            $userDN = $entries[0]['dn'];
            /**
             * Rebind as the user
             */
            $bind = $this->_bindAsPerson($userDN, $pass);
            /**
             * If user unable to bind return immediately
             */
            if (!$bind) {
                error_log(
                    sprintf(
                        '%s %s() %s. %s: %s',
                        _('Plugin'),
                        $method,
                        _('User was not authorized by the LDAP server'),
                        _('User DN'),
                        $userDN
                    )
                );
                return false;
            }
        } elseif ($this->_isSilent($server)) {
            return null;
        } else {
            /**
             * Parse the search dn
             */
            $parsedDN = $this->_ldapParseDn($searchDN);
            /**
             * Combine to get the Domain in information.
             */
            $userDomain = implode('.', (array)($parsedDN['DC'] ?? []));
            /**
             * Setup a multitude of ways to bind
             */
            $userDN = sprintf(
                '%s=%s,%s',
                $usrNamAttr,
                $user,
                $searchDN
            );
            // A name with an @, such as a userPrincipalName, has its domain.
            $userDN1 = false !== strpos($user, '@') ? $user : sprintf(
                '%s@%s',
                $user,
                $userDomain
            );
            $userDN2 = sprintf(
                '%s\%s',
                $userDomain,
                $user
            );
            /**
             * If our ways here don't work, return immediately
             */
            if (!$this->_bindAsPerson($userDN, $pass)) {
                // No other format for a server that did not answer: each
                // one waits again.
                if ($this->_noAnswer($server)) {
                    return false;
                }
                $userDN = $userDN1;
            }
            if (!$this->_bindAsPerson($userDN, $pass)) {
                if ($this->_noAnswer($server)) {
                    return false;
                }
                $userDN = $userDN2;
            }
            if (!$this->_bindAsPerson($userDN, $pass)) {
                error_log(
                    sprintf(
                        '%s %s() %s.',
                        _('Plugin'),
                        $method,
                        _('All methods of binding have failed')
                    )
                );
                @$this->unbind();
                return false;
            }
        }
        $entries = $this->_findUser(
            $user,
            [$displayNameAttr],
            _('Search DN did not return any results')
        );
        if (false === $entries) {
            @$this->unbind();
            return false;
        }
        // An entry can have no value for the attribute.
        return $entries[0][$displayNameAttr][0] ?? trim($user);
    }
    /**
     * Removes the server and the group mappings scoped to it.
     *
     * Mappings are per-server by design, so a mapping whose server is gone
     * can never be read again. Deleting them keeps the table from
     * accumulating rows nothing can reach, and stops a later server that
     * happens to reuse this auto-increment id from inheriting them.
     *
     * Refs https://github.com/FOGProject/fogproject/issues/882
     *
     * A core with one delete path (fogproject#3158) deletes the server by
     * id through Route::deletemass(). LDAPDeleteMassItems then removes the
     * groups and their mappings inside that delete, so Recently Deleted
     * keeps a copy of them. Removing them here first would delete them
     * before the copy is made. An older core deletes the row directly, so
     * this method keeps doing the cleanup there.
     *
     * @param string $key the key to destroy on
     *
     * @return bool
     */
    public function destroy($key = 'id')
    {
        // key() maps a column name, such as lsID, to 'id', as core does.
        $deferKey = $key ?: 'id';
        if ('id' === $this->key($deferKey)
            && method_exists(\FOG\Base\FOGController::class, 'destroysThroughDeleteMass')
            && \FOG\Base\FOGController::destroysThroughDeleteMass('ldap')
        ) {
            return parent::destroy($key);
        }
        $id = (int)$this->get('id');
        if ($id > 0) {
            // Before the groups go, because a refusal must change nothing.
            if (LDAPIdentity::isInstalled()) {
                LDAPIdentity::assertAdminRemains('liServerID', [$id]);
                // A server that gets the id later must not have these links.
                // LDAPDeleteMassItems keeps them as past links, or refuses.
                LDAPPastLink::ofServers([$id]);
                \FOG\Router\Route::deletemass('ldapidentity', ['serverID' => $id]);
            }
            /**
             * Destroyed one at a time rather than with a mass delete, so
             * each group also takes its role and user group associations
             * with it -- LDAPGroup::destroy() is what knows about those.
             */
            $groupIds = (array)\FOG\Router\Route::getIds(
                'ldapgroup',
                ['serverID' => $id],
                'id'
            );
            foreach ($groupIds as $groupId) {
                (new \FOG\Plugins\LDAP\Items\LDAPGroup((int)$groupId))->destroy();
            }
        }
        return parent::destroy($key);
    }
    /**
     * Authenticates the user against this server.
     *
     * @param string $user the username to authenticate
     * @param string $pass the password to authenticate with
     *
     * @return array|bool the matched mapped group names, or false when the
     *                    server grants this user nothing. An empty array
     *                    means the credential bound but group matching is
     *                    off, so there was nothing to match against.
     */
    public function authLDAP($user, $pass)
    {
        $this->_signedInDN = null;
        $this->_signedInID = '';
        $this->_passwordProved = false;
        $this->_nameRefusal = '';
        $this->_inNoGroup = false;
        $this->_answered = false;
        $this->_onlyAddress = null;
        /**
         * Ensure any trailing bindings are removed
         */
        @$this->unbind();
        /**
         * Trim the values just incase somebody is trying
         * to break in by using spaces -- prevent dos attack I imagine.
         */
        $user = trim($user);
        $pass = trim($pass);
        /**
         * User and/or Pass is empty
         *
         * @return bool
         */
        if (empty($user)
            || empty($pass)
        ) {
            return false;
        }
        $method = __METHOD__;
        return $this->_walk(function ($server) use ($method, $user, $pass) {
            return $this->_authAt($method, $server, $user, $pass);
        });
    }
    /**
     * Authenticates the user at the address that _walk() connected to.
     *
     * @param string $method the name of the caller, for the log
     * @param string $server the server URL, for the log
     * @param string $user   the username to authenticate
     * @param string $pass   the password to authenticate with
     *
     * @return array|bool|null as authLDAP(). null to go on to the next
     *                         address
     */
    private function _authAt($method, $server, $user, $pass)
    {
        /**
         * Test the username for funky characters and return
         * immediately if found.
         */
        $test = preg_match(
            \FOG\Items\User::PATTERN,
            $user
        );
        if (!$test) {
            return false;
        }
        /**
         * If, after character checking, the user is empty
         *
         * @return bool
         */
        if (empty($user)) {
            return false;
        }
        /**
         * Sets our default accessLevel to 0.
         * 0 = fail
         * 1 = mobile
         * 2 = admin
         */
        $accessLevel = 0;
        /**
         * Flag to tell if we use ldap groups or not
         */
        $useGroupMatch = $this->get('useGroupMatch');
        /**
         * Setup bind dn and password
         */
        $bindDN = $this->get('bindDN');
        /**
         * The bind password, decoded once here. Both bind blocks below used
         * to decode it again, so with group matching on the second decode
         * ran on an already plain value and could mangle a password that
         * happens to look like base64.
         */
        $bindPass = \FOG\Agent\DirectoryPlacement::decodeStored(
            $this->get('bindPwd')
        );
        /**
         * The user name attribute in use (e.g. uid=)
         */
        $usrNamAttr = strtolower($this->get('userNamAttr'));
        /**
         * The group name attribute in use (e.g. name=)
         */
        $grpNamAttr = strtolower($this->get('grpNamAttr'));
        /**
         * The group member attribute in use (e.g. memberOf=)
         */
        $grpMemAttr = strtolower($this->get('grpMemberAttr'));
        /**
         * Set up our search/group information
         */
        $searchDN = $this->get('searchDN');
        /**
         * Parse our user search DN
         */
        $parsedDN = $this->_ldapParseDn($searchDN);
        /**
         * Whether the block below reads the user's DN back from the
         * directory. When it does, $userDN already holds the canonical DN
         * and the identical lookup further down is a wasted round trip --
         * slapd's own log shows two identical
         * (&(|(objectcategory=person)(objectclass=person))(uid=x)) queries
         * for a single sign-in, and on a remote directory a round trip is
         * ~35ms.
         *
         * On the else path there is no bind account, so the DN is
         * *constructed* (uid=user,searchDN, or user@domain, or domain\user)
         * rather than read back, and the guess that happened to bind is not
         * necessarily the canonical DN, so that path still has to look it up.
         */
        $userDNFromSearch = !empty($bindDN);
        /**
         * With a bind account the entry is found first, whether or not group
         * matching is on. A bind name built from the username is only a
         * guess: it does not find a person in a lower OU, or by another
         * attribute than the one in the DN.
         */
        if ($userDNFromSearch) {
            /**
             * If no bind password return immediately
             */
            if (empty($bindPass)) {
                error_log(
                    sprintf(
                        '%s %s() %s %s!',
                        _('Plugin'),
                        $method,
                        _('Using the group match function'),
                        _('but bind password is not set')
                    )
                );
                return false;
            }
            /**
             * Make our bindDN/pass connection
             */
            $bind = @$this->bind($bindDN, $bindPass);
            /**
             * If we cannot bind, _nextOrStop() says what comes next
             */
            if (!$bind) {
                $code = $this->_bindResult();
                error_log(
                    sprintf(
                        '%s %s() %s %s',
                        _('Plugin'),
                        $method,
                        _('Cannot bind to the LDAP server'),
                        $server
                    )
                );
                return $this->_nextOrStop($code);
            }
            /**
             * Get our results: the user's DN, read with the bind account
             */
            $entries = $this->_findUser(
                $user,
                ['dn', $this->_idAttribute()],
                _('Search results returned false')
            );
            /**
             * There is not exactly one entry, or no answer
             */
            if (false === $entries) {
                return $this->_nextOrStop($this->errno());
            }
            /**
             * Pull out the user dn
             */
            $userDN = $entries[0]['dn'];
            /**
             * Rebind as the user
             */
            $bind = $this->_bindAsPerson($userDN, $pass);
            /**
             * If user unable to bind return immediately
             */
            if (!$bind) {
                $this->_answered = self::_isRefusal([$this->_bindResult()]);
                error_log(
                    sprintf(
                        '%s %s() %s. %s: %s',
                        _('Plugin'),
                        $method,
                        _('User was not authorized by the LDAP server'),
                        _('User DN'),
                        $userDN
                    )
                );
                return false;
            }
        } elseif ($this->_isSilent($server)) {
            return null;
        } else {
            /**
             * Parse the search dn
             */
            $parsedDN = $this->_ldapParseDn($searchDN);
            /**
             * Combine to get the Domain in information.
             */
            $userDomain = implode('.', (array)($parsedDN['DC'] ?? []));
            /**
             * Setup a multitude of ways to bind
             */
            $userDN = sprintf(
                '%s=%s,%s',
                $usrNamAttr,
                $user,
                $searchDN
            );
            // A name with an @, such as a userPrincipalName, has its domain.
            $userDN1 = false !== strpos($user, '@') ? $user : sprintf(
                '%s@%s',
                $user,
                $userDomain
            );
            $userDN2 = sprintf(
                '%s\%s',
                $userDomain,
                $user
            );
            /**
             * If our ways here don't work, return immediately
             */
            $codes = [];
            if (!$this->_bindAsPerson($userDN, $pass)) {
                $codes[] = $this->_bindResult();
                // No other format for a server that did not answer: each
                // one waits again.
                if ($this->_noAnswer($server)) {
                    return false;
                }
                $userDN = $userDN1;
            }
            // The DN when it worked, or else a name that is not a DN.
            $boundAs = $userDN;
            if (!$this->_bindAsPerson($userDN, $pass)) {
                $codes[] = $this->_bindResult();
                if ($this->_noAnswer($server)) {
                    return false;
                }
                $userDN = $userDN2;
            }
            if (!$this->_bindAsPerson($userDN, $pass)) {
                $codes[] = $this->_bindResult();
                $this->_answered = self::_isRefusal($codes);
                error_log(
                    sprintf(
                        '%s %s() %s.',
                        _('Plugin'),
                        $method,
                        _('All methods of binding have failed')
                    )
                );
                @$this->unbind();
                return false;
            }
        }
        /**
         * If binddn is set run through it.
         * Of course we don't need to do this if the
         * use group match isn't set.  We do still need
         * to run the main parsing checks.
         */
        if (!empty($bindDN)) {
            /**
             * If no bind password return immediately
             */
            if (empty($bindPass)) {
                error_log(
                    sprintf(
                        '%s %s() %s %s!',
                        _('Plugin'),
                        $method,
                        _('Using the group match function'),
                        _('but bind password is not set')
                    )
                );
                return false;
            }
            /**
             * Make our bindDN/pass connection
             */
            $bind = @$this->bind($bindDN, $bindPass);
            /**
             * If we cannot bind return immediately
             */
            if (!$bind) {
                error_log(
                    sprintf(
                        '%s %s() %s %s',
                        _('Plugin'),
                        $method,
                        _('Cannot bind to the LDAP server'),
                        $server
                    )
                );
                return false;
            }
        }
        /**
         * Skipped when the bind-DN path above already read this exact
         * answer back from the directory; see $userDNFromSearch.
         */
        if (!$userDNFromSearch) {
            $entries = $this->_findUser(
                $user,
                ['dn', $this->_idAttribute()],
                _('Search DN did not return any results')
            );
            if (false === $entries) {
                @$this->unbind();
                return false;
            }
            /**
             * Pull out the user dn
             */
            $userDN = $entries[0]['dn'];
            /**
             * The password must be the password of the entry that the search
             * found. The bind above proves that only when it used this DN.
             */
            if (0 !== strcasecmp($boundAs, $userDN)
                && !$this->_bindAsPerson($userDN, $pass)
            ) {
                $this->_answered = self::_isRefusal([$this->_bindResult()]);
                error_log(
                    sprintf(
                        '%s %s() %s. %s: %s',
                        _('Plugin'),
                        $method,
                        _('User was not authorized by the LDAP server'),
                        _('User DN'),
                        $userDN
                    )
                );
                @$this->unbind();
                return false;
            }
        }
        $this->_signedInDN = $userDN;
        $this->_signedInID = $this->_externalID($entries[0]);
        $this->_passwordProved = true;
        /**
         * The bind above already proved the identity. What is left is the
         * group question, which both sign-in paths answer the same way.
         */
        return $this->_groupsFor(
            $useGroupMatch,
            $grpNamAttr,
            $grpMemAttr,
            $userDN,
            $user
        );
    }
    /**
     * Opens the connection to one address and sets its options.
     *
     * _walk() calls it for every sign-in and lookup: TLS options first, then
     * the handle, then LDAPv3, no referrals and the time limits. It sends
     * nothing: the first request connects, and starts TLS.
     *
     * @param string $server the ldap(s)://host:port URL from _ldapUp()
     *
     * @return bool false when no handle could be created
     */
    private function _openConnection($server)
    {
        /**
         * Immediately before the connect, never after: the OpenLDAP client
         * reads the TLS options when the handle is created (#893).
         */
        self::_applyTlsOptions(
            $this->get('tlsVerify'),
            $this->get('tlsCaCert')
        );
        self::$_ldapconn = ldap_connect($server);
        /**
         * If we can't connect return immediately
         */
        if (!self::$_ldapconn) {
            error_log(
                sprintf(
                    '%s %s() %s %s',
                    _('Plugin'),
                    __METHOD__,
                    _('We cannot connect to LDAP server'),
                    $server
                )
            );
            return false;
        }
        /**
         * Sets the ldap options we need
         */
        $this->set_option(
            LDAP_OPT_PROTOCOL_VERSION,
            3
        );
        $this->set_option(
            LDAP_OPT_REFERRALS,
            0
        );
        $this->_setTimeouts();
        return true;
    }
    /**
     * Ends a connect or a call that the directory does not answer. Without
     * this a silent directory hangs the sign-in page. A timeout is a failed
     * bind or search.
     *
     * The call limit is 60 seconds on purpose. Some sites put an LDAP proxy
     * (Duo and similar) in front of the directory. It answers the bind only
     * after the person approves on a phone, so a short limit locks them out.
     *
     * While the entry has several addresses and none is fixed yet it is 10
     * seconds, so that the web server does not end the request first. No
     * password of a person was sent then. _stayHere() sets the 60 seconds
     * before that.
     *
     * Set it before the first bind.
     *
     * @return void
     */
    private function _setTimeouts()
    {
        $this->set_option(
            LDAP_OPT_NETWORK_TIMEOUT,
            10
        );
        $this->set_option(
            LDAP_OPT_TIMEOUT,
            $this->_mayMoveOn() ? 10 : 60
        );
    }
    /**
     * Whether the request that just failed got no answer. It logs that, and
     * closes the connection.
     *
     * @param string $server the server URL, for the log
     * @param array  $codes  the LDAP results that count as no answer
     *
     * @return bool false for a wrong password and every other answer
     */
    private function _noAnswer($server, array $codes = self::NO_ANSWER)
    {
        if (!in_array($this->errno(), $codes, true)) {
            return false;
        }
        error_log(
            sprintf(
                '%s %s() %s: %s (%d)',
                _('Plugin'),
                __METHOD__,
                _('The LDAP server did not answer'),
                $server,
                $this->errno()
            )
        );
        @$this->unbind();
        return true;
    }
    /**
     * The LDAP result of the bind that just failed.
     *
     * Active Directory also gives invalidCredentials when it could not check
     * the password, because no logon server answered (sub-code 51f). That
     * says nothing about the person, so here it is a result of NO_ANSWER.
     *
     * Call it before any other LDAP call, which can replace the message.
     * Never log the message.
     *
     * @return int
     */
    private function _bindResult()
    {
        $message = '';
        try {
            @ldap_get_option(self::$_ldapconn, LDAP_OPT_DIAGNOSTIC_MESSAGE, $message);
        } catch (\Throwable $e) {
            // Without the message the result counts as it is.
            $message = '';
        }
        return 1 === preg_match('/\bdata\s+51f\b/i', (string)$message)
            ? self::NO_ANSWER[0]
            : $this->errno();
    }
    /**
     * Whether the binds that failed say that the server refused the person.
     *
     * Without a bind account FOG tries three formats of the name, and some
     * servers answer NOT_A_DN for a format that is not a DN.
     *
     * @param array $codes the _bindResult() of each bind
     *
     * @return bool false also when one of them is another error
     */
    private static function _isRefusal(array $codes)
    {
        return array_intersect($codes, self::REFUSED)
            && !array_diff($codes, self::REFUSED, [self::NOT_A_DN]);
    }
    /**
     * Searches this server's user base for one person by name.
     *
     * Uses whichever bind the connection currently holds. Logs and returns
     * false when there is not exactly one entry, or when the search did not
     * finish. When nothing matched, the caller names the message.
     *
     * @param string $user        the (already validated) user name
     * @param array  $attr        the attributes to read
     * @param string $failMessage what to log when nothing matched
     *
     * @return array|false the one entry, as get_entries() gives it
     */
    private function _findUser($user, array $attr, $failMessage)
    {
        $searchDN = $this->get('searchDN');
        /**
         * Set our filter to return our object
         */
        $filter = $this->_userFilter($user);
        $result = $this->_result($searchDN, $filter, $attr);
        if ($result === false) {
            // Without an error the search ran, and nobody has the name.
            $this->_answered = 0 === $this->errno();
            error_log(
                sprintf(
                    '%s %s() %s. %s: %s; %s: %s',
                    _('Plugin'),
                    __METHOD__,
                    $failMessage,
                    _('Search DN'),
                    $searchDN,
                    _('Filter'),
                    $filter
                )
            );
            return false;
        }
        // A search that stopped early also gives entries.
        $code = $this->errno();
        $entries = $this->get_entries($result);
        if (self::SIZE_LIMIT === $code || (int)($entries['count'] ?? 0) > 1) {
            $this->_nameRefusal = $this->severalEntries($user);
            error_log(
                sprintf('%s %s() %s', _('Plugin'), __METHOD__, $this->_nameRefusal)
            );
            return false;
        }
        if (0 !== $code || 1 !== (int)($entries['count'] ?? 0)) {
            error_log(
                sprintf(
                    '%s %s() %s: the search did not finish for the name %s, LDAP error %d',
                    _('Plugin'),
                    __METHOD__,
                    $this->get('name'),
                    $user,
                    $code
                )
            );
            return false;
        }
        return $entries;
    }
    /**
     * The reason when a name has more than one entry here. Then it is not
     * known which entry is the person.
     *
     * @param string $name the name
     *
     * @return string
     */
    public function severalEntries($name)
    {
        return sprintf(
            '%s: the directory has more than one entry for the name %s',
            $this->get('name'),
            $name
        );
    }
    /**
     * Why the last sign-in was refused for its name alone.
     *
     * @return string '' when the name was not the reason
     */
    public function nameRefusal()
    {
        return $this->_nameRefusal;
    }
    /**
     * The filter that finds one person by name.
     *
     * @param string $user the user name
     *
     * @return string
     */
    private function _userFilter($user)
    {
        return sprintf(
            '(&(|(objectcategory=person)(objectclass=person))(%s=%s))',
            strtolower($this->get('userNamAttr')),
            $this->escape((string)$user, '', LDAP_ESCAPE_FILTER)
        );
    }
    /**
     * The external ID of the entry that authLDAP() or kerberosLookup() just
     * accepted.
     *
     * @return string '' when the directory gave none
     */
    public function signedInID()
    {
        return $this->_signedInID;
    }
    /**
     * The DN of the entry that the last sign-in was for.
     *
     * @return string '' when it was refused
     */
    public function signedInDN()
    {
        return (string)$this->_signedInDN;
    }
    /**
     * Whether authLDAP() proved the password of an entry here. It can still
     * return false, when no mapped group matches.
     *
     * @return bool
     */
    public function passwordProved()
    {
        return $this->_passwordProved;
    }
    /**
     * Whether the last authLDAP() or kerberosLookup() got a definite result:
     * the server refused the password, it has no such entry, or the group
     * search finished. A port that the settings exclude is definite too.
     *
     * False in every other case. Then nobody knows what the server says about
     * the person.
     *
     * @return bool
     */
    public function answered()
    {
        return $this->_answered;
    }
    /**
     * The attribute that holds the external ID on this server.
     *
     * The root entry says what kind of directory it is. A server that does
     * not say it gets entryUUID, which no user can write on any server.
     *
     * @return string
     */
    private function _idAttribute()
    {
        if (null === $this->_idKind) {
            $this->_idKind = 'uuid';
            // The second time is for a read that failed once.
            $root = $this->_rootEntry() ?: $this->_rootEntry();
            $this->_rootUnread = !$root;
            $version = (string)($root['vendorversion'][0] ?? '');
            if (array_intersect(self::AD_CAPABILITIES, $root['supportedcapabilities'] ?? [])) {
                $this->_idKind = 'ad';
            } elseif (false !== stripos($version, 'eDirectory')) {
                $this->_idKind = 'edir';
            } elseif (preg_match('/^(389|Red Hat)-Directory\//', $version)) {
                $this->_idKind = 'ds';
            }
        }
        return self::ID_ATTRIBUTES[$this->_idKind];
    }
    /**
     * Reads the root entry of the server.
     *
     * @return array empty when the server does not give it
     */
    private function _rootEntry()
    {
        $result = @$this->read(
            '',
            '(objectClass=*)',
            ['supportedCapabilities', 'vendorVersion'],
            0,
            0,
            self::LOOKUP_TIMEOUT
        );
        return $result ? ($this->get_entries($result)[0] ?? []) : [];
    }
    /**
     * Whether the root entry could not be read. Then FOG does not know which
     * attribute holds the external ID.
     *
     * @return bool
     */
    public function rootUnread()
    {
        return $this->_rootUnread;
    }
    /**
     * Reads the external ID of an entry, in one spelling, with its kind.
     *
     * @param array $entry one entry of ldap_get_entries()
     *
     * @return string '' when the entry has no value that is an ID
     */
    private function _externalID(array $entry)
    {
        $values = $entry[strtolower($this->_idAttribute())] ?? null;
        $id = is_array($values) && 1 === (int)($values['count'] ?? 0) ? (string)$values[0] : '';
        if (in_array($this->_idKind, ['ad', 'edir'], true)) {
            if (16 !== strlen($id)) {
                return '';
            }
            if ('ad' === $this->_idKind) {
                // Active Directory stores the first three parts with the
                // last byte first.
                $id = strrev(substr($id, 0, 4)) . strrev(substr($id, 4, 2))
                    . strrev(substr($id, 6, 2)) . substr($id, 8);
            }
            $id = vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($id), 4));
        }
        $id = strtolower($id);
        // A UUID, or the four parts of nsUniqueId. Not all zeros.
        return 1 === preg_match('/^(?![0-]+$)[0-9a-f]{8}-[0-9a-f-]{26,27}$/D', $id)
            ? $this->_idKind . ':' . $id
            : '';
    }
    /**
     * The entries that have a username here, for a person whom another server
     * accepted.
     *
     * With the bind account, or anonymously when it has no name or password.
     *
     * @param string $name the username
     *
     * @throws \Exception with the reason when the server did not answer
     * @return array|null rows of dn and external. null when the server does
     *                    not say it to FOG, and never will without a bind
     *                    account
     */
    public function entriesFor($name)
    {
        $bindDN = '' === (string)$this->get('bindPwd') ? '' : (string)$this->get('bindDN');
        $bindPass = '' === $bindDN
            ? ''
            : \FOG\Agent\DirectoryPlacement::decodeStored($this->get('bindPwd'));
        @$this->unbind();
        try {
            // Without a password a server can accept the bind as anonymous.
            if ('' !== $bindDN && (empty($bindPass) || false !== strpos($bindDN . $bindPass, "\0"))) {
                throw new \Exception('the bind account cannot be read');
            }
            $failed = 'the server is down';
            $notPermitted = false;
            // Never with the person's password, so each address may be asked.
            $entries = $this->_walk(function () use ($bindDN, $bindPass, $name, &$failed, &$notPermitted) {
                $this->set_option(LDAP_OPT_NETWORK_TIMEOUT, self::LOOKUP_TIMEOUT);
                $this->set_option(LDAP_OPT_TIMEOUT, self::LOOKUP_TIMEOUT);
                $entries = false;
                $bound = @$this->bind($bindDN, $bindPass);
                if ($bound) {
                    $method = $this->_searchMethod();
                    $result = @$this->{$method}(
                        $this->get('searchDN'),
                        $this->_userFilter($name),
                        ['dn', $this->_idAttribute()],
                        0,
                        0,
                        self::LOOKUP_TIMEOUT
                    );
                    // A search that stopped early also gives entries.
                    $entries = $result && 0 === $this->errno() ? $this->get_entries($result) : false;
                }
                if (is_array($entries)) {
                    return $entries;
                }
                $code = $this->errno();
                $failed = 'the search failed with LDAP error ' . $code;
                $notPermitted = '' === $bindDN && in_array($code, self::NOT_PERMITTED, true);
                return $notPermitted ? false : $this->_nextOrStop($bound ? $code : $this->_bindResult());
            }, false);
            if (!is_array($entries)) {
                if ($notPermitted) {
                    return null;
                }
                throw new \Exception($failed);
            }
            unset($entries['count']);
            if (!$entries && '' === $bindDN) {
                // Nobody has the name, or the server hides the entry.
                return null;
            }
            $rows = [];
            foreach ($entries as $entry) {
                $rows[] = ['dn' => (string)$entry['dn'], 'external' => $this->_externalID($entry)];
            }
            return $rows;
        } finally {
            @$this->unbind();
        }
    }
    /**
     * Whether this Active Directory lists another server as one of its domain
     * controllers. It says so also when the other one is down.
     *
     * Only an administrator of the domain can put a computer in the groups
     * Domain Controllers (516) and Read-only Domain Controllers (521).
     *
     * @param string $address the address of the other server, a host name
     * @param string $pass    the password of the person, when there is one
     *
     * @return bool
     */
    public function listsController($address, $pass = '')
    {
        $domain = $this->domain();
        if ('ad' !== $this->_idKind || '' === $domain || !$this->_bindToSearch($pass)) {
            return false;
        }
        $result = @$this->search(
            $domain,
            sprintf(
                '(&(objectClass=computer)(|(primaryGroupID=516)(primaryGroupID=521))(dNSHostName=%s))',
                $this->escape((string)$address, '', LDAP_ESCAPE_FILTER)
            ),
            ['dn'],
            0,
            0,
            self::LOOKUP_TIMEOUT
        );
        $entries = $result && 0 === $this->errno() ? $this->get_entries($result) : [];
        @$this->unbind();
        return 1 === (int)($entries['count'] ?? 0);
    }
    /**
     * The search base in lowercase, with no spaces around its separators.
     *
     * @return string
     */
    private function _base()
    {
        return mb_strtolower(
            preg_replace('/\s*(?<!\\\\)([,=+])\s*/', '$1', trim((string)$this->get('searchDN'))),
            'UTF-8'
        );
    }
    /**
     * The domain part of the search base: its last dc= parts.
     *
     * @return string '' when it has none
     */
    public function domain()
    {
        return 1 === preg_match('/(?:^|,)(dc=[^,]+(?:,dc=[^,]+)*)$/D', $this->_base(), $match) ? $match[1] : '';
    }
    /**
     * Whether a username is the same person here and at the server that just
     * accepted the person, when both have the same directory.
     *
     * Both must search the same part of the directory for the same attribute.
     * Active Directory keeps sAMAccountName unique in a domain, so there the
     * domain is enough. It does not do that for userPrincipalName on each
     * version and for each writer.
     *
     * A global catalog also has the people of the other domains of the forest.
     * So it is the same only as another global catalog with the same base.
     *
     * @param LDAP $accepted the server that accepted the person
     *
     * @return bool
     */
    public function findsSamePerson($accepted)
    {
        $attribute = strtolower((string)$this->get('userNamAttr'));
        if ($attribute !== strtolower((string)$accepted->get('userNamAttr'))) {
            return false;
        }
        $catalog = $this->_isGlobalCatalog();
        if ($catalog !== $accepted->_isGlobalCatalog()) {
            return false;
        }
        if (!$catalog && 'ad' === $accepted->_idKind && 'samaccountname' === $attribute) {
            return '' !== $this->domain() && $this->domain() === $accepted->domain();
        }
        return '' !== $this->_base()
            && $this->_base() === $accepted->_base()
            && $this->_searchMethod() === $accepted->_searchMethod();
    }
    /**
     * Whether the port is one of a global catalog, without or with TLS.
     *
     * @return bool
     */
    private function _isGlobalCatalog()
    {
        return in_array((int)$this->get('port'), [3268, 3269], true);
    }
    /**
     * Connects and binds for a search about the person who just signed in:
     * with the bind account, or as the person when there is none.
     *
     * @param string $pass the password of the person, when there is one
     *
     * @return bool
     */
    private function _bindToSearch($pass)
    {
        $bindDN = $this->get('bindDN');
        $bindPass = \FOG\Agent\DirectoryPlacement::decodeStored(
            $this->get('bindPwd')
        );
        $asPerson = empty($bindDN);
        if ($asPerson) {
            $bindDN = $this->_signedInDN;
            $bindPass = trim($pass);
        }
        @$this->unbind();
        // Without a password a server can accept the bind as anonymous.
        if (empty($bindDN)
            || empty($bindPass)
            || !$this->_walk(function () use ($asPerson, $bindDN, $bindPass) {
                return $asPerson
                    ? $this->_bindAsPerson($bindDN, $bindPass)
                    : @$this->bind($bindDN, $bindPass);
            })
        ) {
            @$this->unbind();
            return false;
        }
        return true;
    }
    /**
     * Why another name is not a name of the person who just signed in here.
     *
     * Call it after authLDAP() or kerberosLookup() accepted the person. It
     * searches for the other name as the sign-in searched for the person,
     * with the bind account, or as the person when there is none. The other
     * name must give exactly one entry, with the DN of the person.
     *
     * @param string $name the other name
     * @param string $pass the password of the person, when there is one
     *
     * @return string the reason, or '' when both names are the same entry
     */
    public function otherNameRefusal($name, $pass = '')
    {
        $failed = 'the directory could not look up the name of the FOG account';
        if (!$this->_bindToSearch($pass)) {
            return $failed;
        }
        $result = @$this->_rawSearch(
            $this->get('searchDN'),
            $this->_userFilter($name),
            ['dn']
        );
        // A search that stopped early also gives entries, so read the error.
        $entries = $result && 0 === $this->errno() ? $this->get_entries($result) : false;
        @$this->unbind();
        if (!is_array($entries)) {
            return $failed;
        }
        if (1 !== (int)$entries['count']) {
            return $entries['count'] > 1
                ? $this->severalEntries($name)
                : 'the directory has no entry for the name of the FOG account';
        }
        // Both DNs come from a search on this server, so one entry has one
        // spelling. Some naming attributes are case-sensitive.
        return $this->_signedInDN === $entries[0]['dn']
            ? ''
            : 'the FOG account belongs to a different entry in the directory';
    }
    /**
     * Answers "which of this server's mapped groups is this user in?".
     *
     * With group matching off we cannot enumerate groups at all, so the
     * empty array is not "matched nothing" -- it is "there was nothing to
     * match against". The caller separates the two by reading
     * useGroupMatch, and gives that case the single configured fallback
     * role (FOG_PLUGIN_LDAP_NOMATCH_ROLE).
     *
     * Closes the connection on every path.
     *
     * @param mixed  $useGroupMatch whether group matching is on
     * @param string $grpNamAttr    the group name attribute
     * @param string $grpMemAttr    the group member attribute
     * @param string $userDN        the user's DN
     * @param string $user          the user name
     *
     * @return array|bool the matched group names, [] for matching off, or
     *                    false when this server grants nothing
     */
    private function _groupsFor(
        $useGroupMatch,
        $grpNamAttr,
        $grpMemAttr,
        $userDN,
        $user
    ) {
        // A group search that does not finish takes this back.
        $this->_answered = true;
        if (!$useGroupMatch) {
            @$this->unbind();
            return [];
        }
        $this->_searchesDone = true;
        $this->_stalled = false;
        $matched = $this->_getMatchedGroups(
            $grpNamAttr,
            $grpMemAttr,
            $userDN,
            $user
        );
        // A part of the groups from a directory that stopped answering would
        // take away rights. This server gives nothing, as when it is down.
        if ($this->_stalled) {
            error_log(
                'FOG LDAP: ' . $this->get('name')
                . ': the directory stopped answering during the group search, so no access is allowed'
            );
            @$this->unbind();
            return false;
        }
        $base = $this->_groupBase($userDN);
        $this->_inNoGroup = empty($matched)
            && $this->_searchesDone
            && $this->_showsGroups($base, $grpMemAttr);
        if ($this->_inNoGroup && !$this->_mapsAGroup($base, $grpNamAttr, $grpMemAttr)) {
            $this->_inNoGroup = false;
            error_log('FOG LDAP: ' . $this->get('name') . ': no mapped name is a group that FOG can find on this server, so nobody loses rights');
        }
        /**
         * Close our connection
         */
        @$this->unbind();
        /**
         * Group matching is on and the user is in none of the mapped
         * groups, so this server grants nothing. Denying here preserves
         * the old accessLevel == 0 behaviour: a bind alone has never been
         * enough when the server is configured to check groups.
         */
        if (empty($matched)) {
            $dead = self::deadMappings($this->_mappedGroupNames());
            if ($dead) {
                error_log('FOG LDAP: ' . $this->get('name') . ': these mapped names match no group: ' . implode('; ', $dead));
            }
            error_log(
                sprintf(
                    '%s %s() %s. %s!',
                    _('Plugin'),
                    __METHOD__,
                    _('User matched none of the mapped groups'),
                    _('No access is allowed')
                )
            );
            return false;
        }
        /**
         * Return the group names that matched
         *
         * @return array
         */
        return $matched;
    }
    /**
     * Whether the last sign-in proved the person here, and every search for
     * their groups came to its end and gave no mapped group.
     *
     * False after a wrong password, when a search failed or was cut off, and
     * when no mapped name is a group: then the mapping is wrong, and it says
     * nothing about the person.
     *
     * @return bool
     */
    public function inNoMappedGroup()
    {
        return $this->_inNoGroup;
    }
    /**
     * Whether this connection can read who is in a group.
     *
     * A server that hides its groups gives no entry and no error, the same as
     * for a person who is in no group. One group with a member tells them
     * apart.
     *
     * @param string $base       where the groups live
     * @param string $grpMemAttr the group member attribute
     *
     * @return bool
     */
    private function _showsGroups($base, $grpMemAttr)
    {
        if ('' === (string)$grpMemAttr) {
            return false;
        }
        // One entry is enough, so a server that has more reports the limit.
        $result = @$this->{$this->_searchMethod()}($base, "($grpMemAttr=*)", [$grpMemAttr], 0, 1);
        $entries = $result ? $this->get_entries($result) : [];
        return !empty($entries[0]['count']);
    }
    /**
     * Whether at least one mapped name is a group that this server has.
     *
     * A container or a person with that name does not count. A group that has
     * no member counts when its class is known.
     *
     * @param string $base       where the groups live
     * @param string $grpNamAttr the group name attribute
     * @param string $grpMemAttr the group member attribute
     *
     * @return bool false also when the search failed
     */
    private function _mapsAGroup($base, $grpNamAttr, $grpMemAttr)
    {
        $mapped = $this->_mappedGroupNames();
        $mapped = array_diff($mapped, self::deadMappings($mapped));
        $names = '';
        foreach ($mapped as $name) {
            $value = $this->escape(trim($name), '', LDAP_ESCAPE_FILTER);
            foreach (array_filter(array_unique([$grpNamAttr, 'cn', 'ou'])) as $attribute) {
                $names .= "($attribute=$value)";
            }
            foreach (self::_parseDN($name)[0] ?? [] as list($attribute, $value)) {
                $names .= "($attribute=" . $this->escape($value, '', LDAP_ESCAPE_FILTER) . ')';
            }
        }
        if ('' === $names) {
            return false;
        }
        $result = @$this->_rawSearch(
            $base,
            "(&(|($grpMemAttr=*)(objectClass=group)(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)"
            . "(objectClass=groupOfMembers)(objectClass=posixGroup))(|$names))",
            [$grpNamAttr ?: 'cn']
        );
        return $result && [] !== $this->_namesFromEntries($this->get_entries($result), $grpNamAttr, $mapped);
    }
    /**
     * Where this server searches for groups.
     *
     * @param string $userDN the user's DN, for a server that names no base
     *
     * @return string
     */
    private function _groupBase($userDN)
    {
        $base = $this->get('grpSearchDN');
        if (!$base) {
            $parsedDN = $this->_ldapParseDn($userDN);
            $base = 'dc=' . implode(',dc=', (array)($parsedDN['DC'] ?? []));
        }
        return $base;
    }
    /**
     * Whether this server answers for a Kerberos realm.
     *
     * Kerberos sign-in has to be switched on for the server, and the realm
     * has to be one of the comma-separated entries in kerberosRealms. Compared
     * case-insensitively and trimmed, so a hand-written or API-written list
     * behaves like the normalized one the management page stores. An empty
     * list accepts nothing.
     *
     * @param string $realm the realm from the Kerberos principal
     *
     * @return bool
     */
    public function acceptsRealm($realm)
    {
        if ('1' !== (string)$this->get('kerberos')) {
            return false;
        }
        $realm = strtoupper(trim((string)$realm));
        if ('' === $realm) {
            return false;
        }
        foreach (explode(',', (string)$this->get('kerberosRealms')) as $entry) {
            $entry = strtoupper(trim($entry));
            if ('' !== $entry && $entry === $realm) {
                return true;
            }
        }
        return false;
    }
    /**
     * Normalizes a comma-separated realm list for storage.
     *
     * Split on comma, trimmed, upper-cased, empties dropped, duplicates
     * removed, joined with a comma. Kerberos realm names are case-sensitive
     * in principle and upper case by long convention; storing upper case
     * keeps the list readable and acceptsRealm() compares the same way.
     *
     * @param string $raw what the admin typed
     *
     * @throws \Exception when an entry is not a plausible realm name
     * @return string
     */
    public static function normalizeRealms($raw)
    {
        $realms = [];
        foreach (explode(',', (string)$raw) as $realm) {
            $realm = strtoupper(trim($realm));
            if ('' === $realm) {
                continue;
            }
            if (!preg_match('/^[A-Z0-9][A-Z0-9.-]*$/', $realm)) {
                throw new \Exception(
                    sprintf(
                        _('"%s" is not a valid Kerberos realm name'),
                        $realm
                    )
                );
            }
            $realms[$realm] = $realm;
        }
        $list = implode(',', array_values($realms));
        // The column is VARCHAR(255); a truncated list silently drops realms.
        if (strlen($list) > 255) {
            throw new \Exception(
                _('The Kerberos realm list must be 255 characters or fewer')
            );
        }
        return $list;
    }
    /**
     * Looks a user up without that user's password.
     *
     * Kerberos has already proved who the person is, so there is no
     * credential to bind with. This binds with the server's bind account
     * only, finds the one entry for the name, and answers the same question
     * authLDAP() does, with the same return contract.
     *
     * An unreachable server, a failed bind, no entry, or more than one entry
     * all end in false: the account is never taken from an ambiguous result.
     *
     * @param string $user the user name from the Kerberos principal
     *
     * @return array|bool the matched mapped group names, [] when group
     *                    matching is off, or false when this server grants
     *                    nothing
     */
    public function kerberosLookup($user)
    {
        @$this->unbind();
        $this->_kerberosDisplay = null;
        $this->_signedInDN = null;
        $this->_signedInID = '';
        $this->_passwordProved = false;
        $this->_nameRefusal = '';
        $this->_inNoGroup = false;
        $this->_answered = false;
        $this->_onlyAddress = null;
        $user = trim((string)$user);
        if ('' === $user || !preg_match(\FOG\Items\User::PATTERN, $user)) {
            return false;
        }
        $bindDN = $this->get('bindDN');
        $bindPass = \FOG\Agent\DirectoryPlacement::decodeStored(
            $this->get('bindPwd')
        );
        if (empty($bindDN) || empty($bindPass)) {
            error_log(
                sprintf(
                    '%s %s() %s: %s',
                    _('Plugin'),
                    __METHOD__,
                    _('Kerberos sign-in needs a bind account'),
                    $this->get('name')
                )
            );
            return false;
        }
        $displayAttr = strtolower(trim((string)$this->get('displayNameAttr')));
        $method = __METHOD__;
        $entries = $this->_walk(function ($server) use ($method, $bindDN, $bindPass, $displayAttr, $user) {
            if (!@$this->bind($bindDN, $bindPass)) {
                $code = $this->_bindResult();
                error_log(
                    sprintf(
                        '%s %s() %s %s',
                        _('Plugin'),
                        $method,
                        _('Cannot bind to the LDAP server'),
                        $server
                    )
                );
                @$this->unbind();
                return $this->_nextOrStop($code);
            }
            $attr = ['dn', $this->_idAttribute()];
            if ($this->get('displayNameOn') && '' !== $displayAttr) {
                $attr[] = $displayAttr;
            }
            $entries = $this->_findUser(
                $user,
                $attr,
                _('Search results returned false')
            );
            if (false === $entries) {
                $code = $this->errno();
                @$this->unbind();
                return $this->_nextOrStop($code);
            }
            $this->_stayHere();
            return $entries;
        });
        if (false === $entries) {
            return false;
        }
        $this->_signedInDN = $entries[0]['dn'];
        $this->_signedInID = $this->_externalID($entries[0]);
        $this->_kerberosDisplay = (
            isset($entries[0][$displayAttr][0])
            ? (string)$entries[0][$displayAttr][0]
            : null
        );
        return $this->_groupsFor(
            $this->get('useGroupMatch'),
            strtolower($this->get('grpNamAttr')),
            strtolower($this->get('grpMemberAttr')),
            $entries[0]['dn'],
            $user
        );
    }
    /**
     * The display name for a user kerberosLookup() just found.
     *
     * Read by the same search, so there is one search per server. Without
     * display names on, or when the entry has none, the user name stands in,
     * as getDisplayName() does.
     *
     * @param string $user the user name
     *
     * @return string
     */
    public function kerberosDisplayName($user)
    {
        if (!$this->get('displayNameOn') || null === $this->_kerberosDisplay) {
            return trim((string)$user);
        }
        return $this->_kerberosDisplay;
    }
    /**
     * The directory group names mapped to something on this server.
     *
     * Read with raw bound SQL rather than Route::getIds() on purpose:
     * _buildSql() rewrites '*' and '+' in a scalar filter value into a SQL
     * LIKE wildcard, and both are legal in an LDAP group name -- '+'
     * separates the components of a multi-valued RDN. A group called
     * "Techs+Chicago" would otherwise silently match rows it must not.
     *
     * @return array the distinct group names, empty when none are mapped
     */
    private function _mappedGroupNames()
    {
        try {
            $rows = self::$DB
                ->query(
                    'SELECT `lgName` FROM `LDAPGroups` '
                    . 'WHERE `lgServerID` = :server',
                    [],
                    ['server' => (int)$this->get('id')]
                )
                ->fetch('', 'fetch_all')
                ->get();
        } catch (\Exception $e) {
            error_log(
                sprintf(
                    '%s %s() %s: %s',
                    _('Plugin'),
                    __METHOD__,
                    _('Could not read the group mappings'),
                    $e->getMessage()
                )
            );
            $this->_searchesDone = false;
            $this->_answered = false;
            return [];
        }
        /**
         * PDODB reports a failed query as false rather than throwing
         * (throwOnQueryError is off), and (array)false is [false], not [].
         * Normalise before iterating or a missing table becomes a bogus
         * row instead of no rows.
         */
        if (!is_array($rows)) {
            $this->_searchesDone = false;
            $this->_answered = false;
            return [];
        }
        $names = [];
        foreach ($rows as $row) {
            $name = trim((string)($row['lgName'] ?? ''));
            if ('' !== $name) {
                $names[] = $name;
            }
        }
        return array_values(array_unique($names));
    }
    /**
     * Which of this server's mapped groups the user belongs to.
     *
     * This replaces _getAccessLevel(), which answered the narrower
     * question "is this user an admin, a plain user, or neither?" by
     * running the same membership query twice -- once against the admin
     * group list, once against the user group list -- and collapsing the
     * answer to 2, 1 or 0. That shape could only ever express two tiers.
     *
     * Returning the matched names instead costs nothing: the old code
     * already OR'd a comma-separated list of names into one filter, so
     * asking for the group name attribute back turns two scalar queries
     * into one that says which names matched. Everything above this is
     * then free to treat membership as additive, the way RBAC does.
     *
     * Refs https://github.com/FOGProject/fogproject/issues/882
     *
     * @param string $grpNamAttr the group name item
     * @param string $grpMemAttr the group finder item
     * @param string $userDN     the user dn information
     * @param string $user       the actual username
     *
     * @return array the mapped group names the user is a member of
     */
    private function _getMatchedGroups($grpNamAttr, $grpMemAttr, $userDN, $user)
    {
        $mapped = $this->_mappedGroupNames();
        /**
         * Nothing is mapped, so nothing can match. Bail before querying
         * the directory rather than building a filter with an empty OR.
         */
        if (empty($mapped)) {
            return [];
        }
        /**
         * The user name attribute in use (e.g. uid=)
         */
        $usrNamAttr = strtolower($this->get('userNamAttr'));
        /**
         * Use search base where the groups are located
         */
        $grpSearchDN = $this->_groupBase($userDN);
        /**
         * Nesting inverts the query, so it cannot share the filter below.
         *
         * The filter below ORs the *mapped* names in, which is only correct
         * while membership is direct. The group that bridges a user to a
         * mapped group is usually not itself mapped -- in
         * "all-staff -> all-techs -> chicago-techs -> alice" nobody maps
         * "chicago-techs" -- so a filter that names the mapped groups up
         * front can never reach alice. _expandGroups() therefore discovers
         * real membership first and intersects against the mapped names at
         * the end.
         *
         * 'chain' keeps the filter below exactly as it is and lets the
         * directory resolve transitivity server-side, so it stays a single
         * query -- see the matching rule applied below.
         *
         * Refs https://github.com/FOGProject/fogproject/issues/884
         */
        $nested = (string)$this->get('nestedGroups');
        if ('expand' === $nested) {
            return $this->_expandGroups(
                $grpNamAttr,
                $grpMemAttr,
                $grpSearchDN,
                $userDN,
                $user,
                $mapped
            );
        }
        /**
         * Group filter layout should be consistent across
         * the board.
         *
         * Group names are escaped here where the two-bucket version did
         * not escape them. They now come from an admin-editable table
         * rather than a settings string, and an unescaped '*' or ')' in a
         * name would otherwise alter the filter's meaning.
         *
         * The second argument is '' rather than null throughout this file:
         * ldap_escape()'s $ignore is a non-nullable string, and passing null
         * to a non-nullable internal parameter is deprecated in PHP 8.1+ and
         * is slated to become a TypeError. '' is what null coerced to
         * anyway, so this is the same escape with no notice attached.
         */
        $grpNamAttr_forimplode = ')(' . $grpNamAttr . '=';
        $escaped = [];
        foreach ($mapped as $name) {
            $escaped[] = $this->escape($name, '', LDAP_ESCAPE_FILTER);
        }
        /**
         * Under 'chain' the matching rule is appended to the member
         * attribute in the FULL-DN alternative only, which is what makes the
         * one query below transitive.
         *
         * Not the other two alternatives: the rule walks a DN through the
         * directory, so it is meaningless against a bare or
         * attribute-qualified username. 1.5 applies it to the qualified form
         * as well, which cannot match anything. Leaving those two direct is
         * also what keeps chain a superset of off.
         */
        $chainMemAttr = $grpMemAttr;
        if ('chain' === $nested) {
            $chainMemAttr .= ':' . self::CHAIN_MATCHING_RULE . ':';
        }
        $filter = sprintf(
            '(&(|(%s=%s))(|(%s=%s)(%s=%s=%s)(%s=%s)))',
            $grpNamAttr,
            implode($grpNamAttr_forimplode, $escaped),
            $chainMemAttr,
            $this->escape($userDN, '', LDAP_ESCAPE_FILTER),
            $grpMemAttr,
            $usrNamAttr,
            $this->escape($user, '', LDAP_ESCAPE_FILTER),
            $grpMemAttr,
            $this->escape($user, '', LDAP_ESCAPE_FILTER)
        );
        /**
         * Ask for the name back -- that is what turns "did anything match"
         * into "which ones matched".
         */
        $attr = [$grpNamAttr, $grpMemAttr];
        /**
         * Read in the attributes
         */
        $result = $this->_result($grpSearchDN, $filter, $attr);
        $this->_noteSearch();
        // The next search would wait as long again.
        if ($this->_stalled) {
            return [];
        }
        $matched = [];
        if (false !== $result) {
            $matched = $this->_namesFromEntries(
                $this->get_entries($result),
                $grpNamAttr,
                $mapped
            );
            // The filter above cannot find a group by its DN or by
            // attribute=value, so those names need the search below too.
            if (!empty($matched) && !preg_grep('/=/', array_diff($mapped, $matched))) {
                return $matched;
            }
        }
        /**
         * The filter returned nothing usable, so fall back to the looping
         * method. This path is kept because some directories do not answer
         * the compound filter above -- it is the same fallback the
         * two-bucket version had, generalised from two names to N.
         *
         * Scoped to the groups this user is actually in, rather than the
         * '(memberAttr=*)' enumeration of the whole group subtree it used
         * to be. _result() returns false both when the search fails and
         * when it matched nothing, so "this user is in none of the mapped
         * groups" is indistinguishable from "the filter broke" and the
         * fallback therefore fires on *every* no-match login -- including
         * every mistyped password, and every API request made with basic
         * auth by an account that maps to nothing. Pulling an entire AD
         * group subtree to answer "is this user in one of five groups?"
         * made the cheapest request to send the most expensive one to
         * serve.
         *
         * This is the same member half as the compound filter above, with
         * only the group-name half dropped -- which is the half that
         * fails on a server whose group name attribute is misconfigured,
         * and the reason this fallback exists at all. A group is named here
         * by its attribute or by its DN; see _isNamed().
         *
         * Under 'chain' it also finds the groups above a group of the
         * person. The check below decides which names that can grant.
         *
         * Refs https://github.com/FOGProject/fogproject/issues/891
         */
        $filter = sprintf(
            '(|%s(%s=%s)(%s=%s=%s)(%s=%s))',
            $chainMemAttr === $grpMemAttr ? '' : "($chainMemAttr=" . $this->escape($userDN, '', LDAP_ESCAPE_FILTER) . ')',
            $grpMemAttr,
            $this->escape($userDN, '', LDAP_ESCAPE_FILTER),
            $grpMemAttr,
            $usrNamAttr,
            $this->escape($user, '', LDAP_ESCAPE_FILTER),
            $grpMemAttr,
            $this->escape($user, '', LDAP_ESCAPE_FILTER)
        );
        /**
         * The attribute to get.
         */
        $attr = [$grpNamAttr, $grpMemAttr];
        /**
         * Read in the attributes.
         *
         * _rawSearch() rather than _result() because the filter above is
         * now targeted: zero entries means the user is in no groups at
         * all, which is an answer and not a failure. Routing it through
         * _result() would log that ordinary outcome as an error on every
         * no-match login, and the message below would blame the group
         * search DN for it.
         *
         * Refs https://github.com/FOGProject/fogproject/issues/891
         */
        $result = $this->_rawSearch($grpSearchDN, $filter, $attr);
        $this->_noteSearch();
        /**
         * Return immediately if the search itself failed
         */
        if (false === $result) {
            error_log(
                sprintf(
                    '%s %s() %s. %s: %s',
                    _('Plugin'),
                    __METHOD__,
                    _('Group membership search failed'),
                    _('Group Search DN'),
                    $grpSearchDN
                )
            );
            @$this->unbind();
            return $matched;
        }
        /**
         * Get the entries found
         */
        $entries = $this->get_entries($result);
        /**
         * Only the groups that have the user's DN as a member. The filter
         * also finds a group by the bare username, which is not enough here.
         *
         * The directory says it, not the member list in the entry: Active
         * Directory gives a large list in parts, as "member;range=0-1499".
         */
        foreach (array_diff_key((array)$entries, ['count' => 0]) as $entry) {
            $names = array_diff($this->_namesFromEntries([$entry], $grpNamAttr, $mapped), $matched);
            if (!$names) {
                continue;
            }
            // The first search is the one that finds a plain name by the
            // chain rule. It cannot find a DN or attribute=value.
            $attribute = preg_grep('/=/', $names) ? $chainMemAttr : $grpMemAttr;
            $value = $this->escape($userDN, '', LDAP_ESCAPE_FILTER);
            $filter = "(|($grpMemAttr=$value)($attribute=$value))";
            $result = @$this->read($entry['dn'], $filter, [$grpNamAttr]);
            $this->_noteSearch();
            if ($this->_stalled) {
                break;
            }
            if ($result && $this->count_entries($result) > 0) {
                $matched = array_merge($matched, $names);
            } else {
                // The group knows the person in another way.
                $this->_searchesDone = false;
            }
        }
        return array_values($matched);
    }
    /**
     * Notes whether the search that just ran came to its end.
     *
     * A search that stopped early also gives entries.
     *
     * @return void
     */
    private function _noteSearch()
    {
        $error = $this->errno();
        $this->_searchesDone = $this->_searchesDone && 0 === $error;
        $this->_answered = $this->_answered && 0 === $error;
        $this->_stalled = $this->_stalled || in_array($error, self::NO_ANSWER, true);
        // The time, size and administrative limits: the search ran, and
        // gave only a part. The sign-in goes on with that part.
        if (in_array($error, [3, 4, 11], true)) {
            error_log(
                'FOG LDAP: ' . $this->get('name')
                . ': the directory cut off a group search (LDAP error ' . $error
                . '), so only the groups that came back were used'
            );
        }
    }
    /**
     * Text without its case, for a comparison.
     *
     * @param string $text the text
     *
     * @return string|null null when it is not UTF-8, which equals nothing
     */
    private static function _fold($text)
    {
        return mb_check_encoding($text, 'UTF-8') ? mb_strtolower($text, 'UTF-8') : null;
    }
    /**
     * Splits a DN, so that two spellings of one DN are equal.
     *
     * Reads the escapes of RFC 4514 (a backslash with a character or with two
     * hex digits), spaces around a separator, and an RDN with more than one
     * part. Case does not count, and neither does the order of those parts.
     *
     * @param string $dn the DN, or one RDN
     *
     * @return array|null the RDNs, each a sorted list of [attribute, value].
     *                    null when the text is not a DN
     */
    private static function _parseDN($dn)
    {
        $dn = trim((string)$dn);
        // A backslash at the end escapes a space that trim() took.
        if (1 === preg_match('/(?<!\\\\)(?:\\\\\\\\)*\\\\$/D', $dn)) {
            $dn .= ' ';
        }
        $rdns = [];
        $parts = [];
        $at = 0;
        do {
            if (1 !== preg_match(
                '/\G\s*([a-z][a-z0-9-]*|[0-9]+(?:\.[0-9]+)*)\s*=\s*((?:\\\\[0-9a-f]{2}|\\\\.|[^,+\\\\])*)(,|\+|$)/isD',
                $dn,
                $match,
                0,
                $at
            )) {
                return null;
            }
            $at += strlen($match[0]);
            // Spaces at the end do not count, but an escaped one does.
            $value = preg_replace('/((?:\\\\.|[^\\\\\s])?)\s*$/sD', '$1', $match[2]);
            $value = self::_fold(
                preg_replace_callback(
                    '/\\\\([0-9a-f]{2}|.)/is',
                    static function ($escape) {
                        return 2 === strlen($escape[1]) ? chr(hexdec($escape[1])) : $escape[1];
                    },
                    $value
                )
            );
            if (null === $value || '' === $value) {
                return null;
            }
            $parts[] = [strtolower($match[1]), $value];
            if ('+' !== $match[3]) {
                sort($parts);
                $rdns[] = $parts;
                $parts = [];
            }
        } while ('' !== $match[3]);
        return $rdns;
    }
    /**
     * Whether a mapped name is the name of a group.
     *
     * A full DN names the group with that DN only. Another name must be equal
     * to a value of the group name attribute, or to the first RDN of the
     * group: to its value, or to attribute=value. Case does not count. A part
     * of a name, or the name of a container above the group, is not its name.
     *
     * @param string $name   the mapped name
     * @param array  $values the values of the group name attribute
     * @param string $dn     the DN of the group
     *
     * @return bool
     */
    private static function _isNamed($name, array $values, $dn)
    {
        $wanted = self::_parseDN($name);
        $group = self::_parseDN($dn);
        if ($wanted && count($wanted) > 1) {
            return $wanted === $group;
        }
        $plain = self::_fold(trim($name));
        if (null === $plain || '' === $plain) {
            return false;
        }
        foreach ($values as $value) {
            if ($plain === self::_fold(trim((string)$value))) {
                return true;
            }
        }
        foreach ($group[0] ?? [] as list($attribute, $value)) {
            if (in_array($plain, [$value, $attribute . '=' . $value], true)
                || $wanted === [[[$attribute, $value]]]
            ) {
                return true;
            }
        }
        return $wanted && $wanted[0] === ($group[0] ?? null);
    }
    /**
     * The mapped names that cannot be the name of a group.
     *
     * An old group field with a DN in it was split at its commas, and that
     * left names such as dc=example.
     *
     * @param array $names the mapped names of one server
     *
     * @return array
     */
    public static function deadMappings(array $names)
    {
        $domain = preg_grep('/^\s*dc\s*=[^,]*$/i', $names);
        // A group can have an ou= name, but not next to pieces of a DN.
        return array_values(
            $domain ? preg_grep('/^\s*(?:dc|ou|o|c|l|st)\s*=[^,]*$/i', $names) : []
        );
    }
    /**
     * How many levels the nested walk may descend on this server.
     *
     * Per-server override wins, 0 there means "inherit the global". The
     * literal at the bottom is not a third setting: it is there because an
     * absent or zero global would otherwise make `expand` resolve nothing
     * at all, which is the silent no-op #884 exists to kill.
     *
     * @return int always at least 1
     */
    private function _nestedDepth()
    {
        $depth = (int)$this->get('nestedDepth');
        if ($depth < 1) {
            $depth = (int)self::getSetting('FOG_PLUGIN_LDAP_NESTED_DEPTH');
        }
        if ($depth < 1) {
            $depth = 10;
        }
        return $depth;
    }
    /**
     * Walks the group tree upwards from the user and reports the mapped
     * groups reached, however many hops away they are.
     *
     * One query per level: the whole frontier is OR'd into a single filter
     * rather than queried group by group, because a round trip is the
     * expensive part (0.26 ms on loopback vs 36.66 ms to a remote
     * directory). Measured, this is not a worry: OpenLDAP answered a
     * 1.3 MB / 25,000-clause filter in 107 ms and Samba took 2,000
     * clauses, so the visited-set and the depth cap bound this long before
     * filter size does. Hence no breadth chunking and no breadth cap.
     *
     * Deliberately additive and deliberately widening: a parent group's
     * role is granted to everyone beneath it, including users who already
     * matched directly. There is no "only if nothing else matched" carve
     * out, because that would make one user's roles depend on their other
     * memberships.
     *
     * `memberUid`-style groups (posixGroup) stay direct-only here, and by
     * schema rather than by choice -- memberUid holds bare usernames, so it
     * cannot express a group inside a group. Levels 1+ still cost one
     * query each against such a server; they simply match nothing.
     *
     * Refs https://github.com/FOGProject/fogproject/issues/884
     *
     * @param string $grpNamAttr  the group name item
     * @param string $grpMemAttr  the group finder item
     * @param string $grpSearchDN where the groups live
     * @param string $userDN      the user dn information
     * @param string $user        the actual username
     * @param array  $mapped      this server's mapped group names
     *
     * @return array the mapped group names the user reaches
     */
    private function _expandGroups(
        $grpNamAttr,
        $grpMemAttr,
        $grpSearchDN,
        $userDN,
        $user,
        array $mapped
    ) {
        /**
         * The user name attribute in use (e.g. uid=)
         */
        $usrNamAttr = strtolower($this->get('userNamAttr'));
        $cap = $this->_nestedDepth();
        $attr = [$grpNamAttr, $grpMemAttr];
        /**
         * Level 0 seeds all three member forms the direct filter tests --
         * full DN, attribute-qualified name, bare name. That is what makes
         * `expand` a strict superset of `off`: switching nesting on can
         * add access but can never take any away. Levels 1+ can only ever
         * be DNs, because that is what the directory returns.
         */
        $frontier = [
            sprintf(
                '(%s=%s)',
                $grpMemAttr,
                $this->escape($userDN, '', LDAP_ESCAPE_FILTER)
            ),
            sprintf(
                '(%s=%s=%s)',
                $grpMemAttr,
                $usrNamAttr,
                $this->escape($user, '', LDAP_ESCAPE_FILTER)
            ),
            sprintf(
                '(%s=%s)',
                $grpMemAttr,
                $this->escape($user, '', LDAP_ESCAPE_FILTER)
            )
        ];
        $visited = [];
        $discovered = [];
        for ($level = 0; $level < $cap && !empty($frontier); $level++) {
            $filter = '(|' . implode('', $frontier) . ')';
            $result = $this->_rawSearch($grpSearchDN, $filter, $attr);
            $this->_noteSearch();
            /**
             * The search itself failed, which is not the same as "this
             * level has no parents". Stop walking and grant what was
             * already proven rather than inventing the rest -- if level 0
             * is what failed, nothing is proven and the caller denies.
             */
            if (false === $result) {
                error_log(
                    sprintf(
                        '%s %s() %s. %s: %s; %s: %s',
                        _('Plugin'),
                        __METHOD__,
                        _('Nested group search failed'),
                        _('LDAP Server'),
                        $this->get('name'),
                        _('Level'),
                        $level
                    )
                );
                break;
            }
            $entries = (array)$this->get_entries($result);
            $count = (int)($entries['count'] ?? 0);
            $frontier = [];
            for ($i = 0; $i < $count; $i++) {
                $dn = (string)($entries[$i]['dn'] ?? '');
                if ('' === $dn) {
                    continue;
                }
                /**
                 * Keyed on the DN, lower-cased because DN comparison is
                 * case insensitive and a directory that answers with a
                 * different spelling at a different level would otherwise
                 * re-walk the same group.
                 *
                 * Marked at discovery rather than at expansion, which is
                 * what makes a diamond cost one query instead of two: both
                 * paths into a group see it as visited the moment the first
                 * one finds it. There is no separate cycle check because
                 * this *is* the cycle handling -- cycle-a <-> cycle-b
                 * terminates here, not at the depth cap.
                 */
                $key = strtolower($dn);
                if (isset($visited[$key])) {
                    continue;
                }
                $visited[$key] = true;
                $discovered[] = $entries[$i];
                $frontier[] = sprintf(
                    '(%s=%s)',
                    $grpMemAttr,
                    $this->escape($dn, '', LDAP_ESCAPE_FILTER)
                );
            }
        }
        /**
         * Still groups left to expand means the cap stopped the walk, so
         * the answer below is incomplete and somebody is missing access
         * they were configured to have. Say so loudly, naming what to
         * raise: silent truncation is exactly the failure mode #884 was
         * filed about.
         */
        if (!empty($frontier)) {
            $this->_searchesDone = false;
            $this->_answered = false;
            error_log(
                sprintf(
                    '%s %s() %s. %s: %s; %s: %s; %s: %d',
                    _('Plugin'),
                    __METHOD__,
                    _('Nested group depth cap reached, so group '
                    . 'membership may be incomplete'),
                    _('LDAP Server'),
                    $this->get('name'),
                    _('Username'),
                    $user,
                    _('Depth'),
                    $cap
                )
            );
        }
        /**
         * Membership is already proven by the queries above, so all that
         * is left is which of the discovered groups are mapped.
         */
        return $this->_namesFromEntries($discovered, $grpNamAttr, $mapped);
    }
    /**
     * Pulls the mapped group names out of a set of directory entries.
     *
     * The names are reported in the spelling of the mapping table, because
     * the lookup in LDAPPluginHook has to match against that one.
     *
     * @param array  $entries    entries as returned by get_entries()
     * @param string $grpNamAttr the group name attribute
     * @param array  $mapped     the mapped group names to match against
     *
     * @return array
     */
    private function _namesFromEntries($entries, $grpNamAttr, array $mapped)
    {
        $matched = [];
        foreach (array_diff_key((array)$entries, ['count' => 0]) as $entry) {
            // get_entries() puts an item count alongside the values.
            $values = array_diff_key((array)($entry[$grpNamAttr] ?? []), ['count' => 0]);
            foreach ($mapped as $name) {
                if (self::_isNamed($name, $values, (string)($entry['dn'] ?? ''))) {
                    $matched[] = $name;
                }
            }
        }
        return array_values(array_unique($matched));
    }
    /**
     * The ldap_* read function this server's search scope asks for.
     *
     * Split out of _result() so the nested-group walk can run a search
     * under the admin's configured scope without inheriting _result()'s
     * "no entries means failure" verdict; see _expandGroups().
     *
     * Search scope
     * 0 = read
     * 1 = list (ls on current directory)
     * 2 = search (ls -R on current directory)
     *
     * @return string the back half of the ldap_ function name
     */
    private function _searchMethod()
    {
        switch ((int)$this->get('searchScope')) {
            case 1:
                return 'list';
            case 2:
                return 'search';
        }
        return 'read';
    }
    /**
     * Runs one search and hands back whatever the directory said.
     *
     * No interpretation: false means the search itself failed, a result
     * with zero entries means the filter matched nothing. _result()
     * collapses those two into false, which is fine for the callers that
     * only need "did I get my one entry", but the nested walk has to tell
     * "this level has no parents" from "the query broke".
     *
     * @param string $searchDN the search dn
     * @param string $filter   filter string
     * @param array  $attr     attributes to get
     *
     * @return resource|false
     */
    private function _rawSearch($searchDN, $filter, array $attr)
    {
        /**
         * Ensure our search dn is utf-8 encoded for searching
         */
        $searchDN = mb_convert_encoding($searchDN, 'utf-8');
        $method = $this->_searchMethod();
        return $this->{$method}($searchDN, $filter, $attr);
    }
    /**
     * Get the results
     *
     * @param string $searchDN the search dn
     * @param string $filter   filter string
     * @param array  $attr     attributes to get
     *
     * @return resource
     */
    private function _result($searchDN, $filter, array $attr)
    {
        $method = $this->_searchMethod();
        /**
         * Get the results
         */
        $result = $this->_rawSearch($searchDN, $filter, $attr);
        /**
         * Count our entries
         */
        $retcount = $result ? $this->count_entries($result) : 0;
        /**
         * If multiple entries or no entries return immediately
         */
        if ($retcount < 1) {
            error_log(
                sprintf(
                    '%s %s(). %s: %s; %s: %s; %s: %s',
                    _('Plugin'),
                    __METHOD__,
                    _('Search Method'),
                    $method,
                    _('Filter'),
                    $filter,
                    _('Result'),
                    $retcount
                )
            );
            return false;
        }
        /**
         * Return the result
         */
        return $result;
    }
    /**
     * Gets an item from the key sent, if no key all object data is returned.
     *
     * @param string $key the key to get.
     *
     * @return mixed
     */
    public function get($key = '')
    {
        $keys = [
            'searchDN',
            'grpSearchDN',
            'bindDN'
        ];
        if (in_array($key, $keys)) {
            $dn = trim(parent::get($key));
            $dn = strtolower($dn);
            $dn = html_entity_decode(
                $dn,
                ENT_QUOTES | ENT_HTML401,
                'utf-8'
            );
            $dn = mb_convert_case(
                $dn,
                MB_CASE_LOWER,
                'utf-8'
            );
            $this->set($key, $dn);
        }
        return parent::get($key);
    }
}
