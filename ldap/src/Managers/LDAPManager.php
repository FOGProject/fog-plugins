<?php
/**
 * LDAPManager
 *
 * PHP version 5
 *
 * @category LDAPManager
 * @package  FOGProject
 * @author   Fernando Gietz <nah@nah.com>
 * @author   george1421 <nah@nah.com>
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\LDAP\Managers;

use FOG\Plugins\LDAP\Hooks\LDAPPluginHook;
use FOG\Plugins\LDAP\Util\LDAPDatabase;

/**
 * LDAPManager
 *
 * @category LDAP
 * @package  FOGProject
 * @author   Fernando Gietz <nah@nah.com>
 * @author   george1421 <nah@nah.com>
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class LDAPManager extends \FOG\Base\FOGManagerController
{
    /**
     * The base table name.
     *
     * @var string
     */
    public $tablename = 'LDAPServers';
    /**
     * Returns the CREATE TABLE (IF NOT EXISTS) statement for this table.
     *
     * Non-destructive and safe to re-run. Used as a step in schema().
     *
     * @return string
     */
    public function createSql()
    {
        return $this->createTableSql(
            $this->tablename,
            true,
            [
                'lsID',
                'lsName',
                'lsDesc',
                'lsCreatedBy',
                'lsAddress',
                'lsCreatedTime',
                'lsUserSearchDN',
                'lsPort',
                'lsUserNamAttr',
                'lsGroupNamAttr',
                'lsGrpMemberAttr',
                'lsAdminGroup',
                'lsUserGroup',
                'lsSearchScope',
                'lsBindDN',
                'lsBindPwd',
                'lsGrpSearchDN',
                'lsUseGroupMatch',
                'lsUserFilter',
                'lsDisplayNameEnabled',
                'lsDisplayNameAttr',
                'lsIsLDAPs',
                'lsAllowAPI',
                // Nested-group resolution is per server, because whether
                // nesting works and what it costs is a property of the
                // directory -- an install can have an AD and an OpenLDAP
                // configured at once. See schema() steps 22-24.
                'lsNestedGroups',
                'lsNestedDepth',
                // LDAPS certificate verification, per server. See schema()
                // steps 25-26 and issue #893.
                'lsTlsVerify',
                'lsTlsCaCert',
                // Kerberos (SPNEGO) sign-in, per server (#3155). See
                // schema() steps 30-32.
                'lsKerberos',
                'lsKerberosRealms',
                // The domain that a person signs in with. See schema()
                // step 35.
                'lsDomain',
                // The other addresses of this FOG server. See schema()
                // step 38.
                'lsOtherHosts'
            ],
            [
                'INTEGER',
                'VARCHAR(255)',
                'LONGTEXT',
                'VARCHAR(40)',
                'VARCHAR(255)',
                'TIMESTAMP',
                'LONGTEXT',
                'INTEGER',
                'VARCHAR(255)',
                'VARCHAR(255)',
                'VARCHAR(255)',
                'LONGTEXT',
                'LONGTEXT',
                "ENUM('0', '1', '2')",
                'LONGTEXT',
                'LONGTEXT',
                'LONGTEXT',
                'TINYINT(1)',
                'VARCHAR(255)',
                'TINYINT(1)',
                'VARCHAR(255)',
                'TINYINT(1)',
                'TINYINT(1)',
                // Words rather than the 0/1/2 this table uses elsewhere:
                // the value is read straight out in LDAP::authLDAP(), and a
                // strategy name that says what it does beats a sentinel
                // that needs a lookup table to interpret.
                "ENUM('off', 'chain', 'expand')",
                'INTEGER',
                // 'inherit' means "leave whatever ldap.conf already does
                // alone" -- the plugin sets no TLS option today, so making
                // 'hard' the default would break installs that rely on a
                // relaxed TLS_REQCERT to reach an internal CA.
                "ENUM('inherit', 'hard', 'never')",
                'VARCHAR(255)',
                'TINYINT(1)',
                'VARCHAR(255)',
                'VARCHAR(29)',
                'VARCHAR(255)'
            ],
            [
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                // The domain is NULL when there is none: it is unique.
                true,
                false
            ],
            [
                false,
                false,
                false,
                false,
                false,
                'CURRENT_TIMESTAMP',
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                '0',
                false,
                false,
                false,
                '0',
                false,
                false,
                false,
                false,
                false,
                // Default off: an existing install keeps resolving direct
                // membership exactly as it does today, and turning nesting
                // on stays a deliberate act with a visible cost.
                'off',
                // 0 means "inherit FOG_PLUGIN_LDAP_NESTED_DEPTH". A
                // sentinel rather than NULL because every other column in
                // this table is NOT NULL.
                '0',
                // Default 'inherit': the plugin sets no TLS option today, so
                // ldap.conf governs. Defaulting to 'hard' would silently
                // start asserting verification on installs that relaxed it
                // there to reach an internal CA.
                'inherit',
                '',
                // Off: Kerberos sign-in is something an admin turns on.
                '0',
                '',
                false,
                // Empty: every URL uses FOG_WEB_HOST.
                "''"
            ],
            [
                'lsID',
                'lsName',
                'lsDomain'
            ],
            'InnoDB',
            'utf8',
            'lsID',
            'lsID'
        );
    }
    /**
     * Seeds this plugin's global settings, but only the ones that are
     * missing, so an admin's existing values are never overwritten on a
     * re-run/upgrade. Used as a step in schema().
     *
     * @return bool
     */
    public function seedSettings()
    {
        $category = 'Plugin: LDAP';
        $fields = [
            'name',
            'description',
            'value',
            'category'
        ];
        $settings = [
            [
                'FOG_PLUGIN_LDAP_PORTS',
                'Allowed LDAP Ports as defined by user. Default: 389,636',
                '389,636',
                $category
            ],
            [
                'FOG_PLUGIN_LDAP_ADMIN_ROLE',
                'Role granted to a user found in an LDAP server\'s admin '
                . 'group. Blank grants nothing.',
                self::_defaultRoleId('Administrator'),
                $category
            ],
            [
                'FOG_PLUGIN_LDAP_USER_ROLE',
                'Role granted to a user found in an LDAP server\'s user '
                . 'group. Blank grants nothing.',
                self::_defaultRoleId('Technician'),
                $category
            ],
            [
                // Group matching is per-server and off by default, and with
                // it off the directory cannot tell an admin from anyone who
                // can bind -- so this is the role EVERY bindable account
                // gets on such a server. It used to be hardcoded to full
                // administrator, which made every account in the directory
                // a FOG superuser on a stock config. Defaulting it to the
                // technician tier keeps that from being the shipped
                // behaviour while leaving the choice with the admin.
                'FOG_PLUGIN_LDAP_NOMATCH_ROLE',
                'Role granted to every account that can bind to an LDAP '
                . 'server which has group matching disabled. Blank grants '
                . 'nothing.',
                self::_defaultRoleId('Technician'),
                $category
            ],
            [
                // The default ceiling for the `expand` strategy, which walks
                // up one query per level. A server can override it with
                // lsNestedDepth; 0 there means "use this".
                //
                // 10 is chosen to be effectively unreachable rather than
                // protective. Real directories nest three or four deep, and
                // `chain` has no limit at all -- so a cap low enough to bite
                // would make the two strategies silently disagree on the same
                // directory, which is precisely the "the group is mapped, the
                // user is in it, and no access appears" complaint #884 exists
                // to remove. LDAP::_getMatchedGroups() logs when the frontier
                // is still non-empty at the cap, so hitting it is diagnosable
                // rather than a silent wrong answer.
                'FOG_PLUGIN_LDAP_NESTED_DEPTH',
                'How many levels of nested group membership to walk when an '
                . 'LDAP server uses the "expand" strategy. A server can '
                . 'override this; each level costs one query per sign-in. '
                . 'Default: 10',
                '10',
                $category
            ],
            [
                // Off by default: with it on, an anonymous visit to the
                // login page goes straight to Kerberos sign-in. A browser
                // with no ticket comes back to management/login.php, which
                // is never redirected, so the form stays reachable.
                'FOG_PLUGIN_LDAP_KERBEROS_REDIRECT',
                'Send the login page straight to Kerberos sign-in. A '
                . 'browser without a ticket returns to the sign-in form. '
                . 'Default: 0 (off)',
                '0',
                $category
            ]
        ];
        $SettingManager = new \FOG\Managers\SettingManager();
        $toInsert = [];
        foreach ($settings as $setting) {
            if (!$SettingManager->exists($setting[0], '', 'name')) {
                $toInsert[] = $setting;
            }
        }
        if (count($toInsert)) {
            $SettingManager->insertBatch($fields, $toInsert);
        }
        return true;
    }
    /**
     * The id of a seeded role, looked up by name.
     *
     * Matched by name rather than by the ids the core schema seeds (1 and
     * 2), following the precedent core itself sets when it back-grants the
     * technician permission set: a role can be renamed or renumbered, and a
     * blank default is a safe answer here because a blank role setting
     * grants nothing.
     *
     * @param string $name the role name to resolve
     *
     * @return string
     */
    private static function _defaultRoleId($name)
    {
        $ids = \FOG\Router\Route::getIds('role', ['name' => $name], 'id');
        return (string)(array_shift($ids) ?: '');
    }
    /**
     * Brings shadow rows created before role mapping into the new model.
     *
     * Rows this plugin created previously carry uType 990/991, no
     * provenance stamp and no role, which under native RBAC resolves to
     * implicit administrator. Two things have to happen to them, and
     * neither can wait for the user to log in again: the stamp is what
     * stops core accepting a local password against the row, and the role
     * is what stops the zero-role fallback granting everything.
     *
     * 990 is deliberately mapped to the admin role even though it also
     * covers users of a server with group matching disabled -- the old code
     * stored both as 990. Mapping them all to the admin role preserves the
     * access these accounts have today rather than cutting anyone off mid
     * upgrade, and the first login afterwards re-syncs each of them to the
     * tier they actually belong to, because role sync is authoritative over
     * the mapped roles. An account that never logs in again holds a visible,
     * revocable role instead of silent implicit administrator, which is the
     * improvement either way.
     *
     * @return mixed true, or an error string to halt the update
     */
    public function backfillIdentities()
    {
        // uAuthSource arrives in core schema step 314. A plugin update can
        // be run before the core update has happened, and PDODB does not
        // throw on query errors, so stamping a column that is not there yet
        // would fail silently and leave these rows unprotected.
        $column = array_filter(
            (array)\FOG\Db\DatabaseManager::getColumns('users', 'uAuthSource')
        );
        if (count($column) < 1) {
            return _(
                'The FOG schema update must be run before this plugin can '
                . 'be updated: users.uAuthSource does not exist yet.'
            );
        }
        $roleByType = [
            LDAPPluginHook::LDAP_ADMIN => self::getSetting(
                'FOG_PLUGIN_LDAP_ADMIN_ROLE'
            ),
            LDAPPluginHook::LDAP_MOBILE => self::getSetting(
                'FOG_PLUGIN_LDAP_USER_ROLE'
            )
        ];
        foreach ($roleByType as $uType => $roleId) {
            $roleId = trim((string)$roleId);
            if ('' === $roleId) {
                // No mapping configured: stamp only. The row ends up with a
                // provenance and no role, which denies rather than grants.
                continue;
            }
            // INSERT IGNORE leans on the unique (ruaRoleID, ruaUserID) key
            // so re-running the update cannot duplicate a grant.
            self::$DB->query(
                'INSERT IGNORE INTO `roleUserAssoc` '
                . '(`ruaRoleID`, `ruaUserID`) '
                . 'SELECT :roleid, `uId` FROM `users` '
                . 'WHERE `uType` = :utype',
                [],
                ['roleid' => $roleId, 'utype' => $uType]
            );
        }
        // Stamped last, so a failure part way through leaves rows without
        // provenance rather than with provenance and no role -- the former
        // is the pre-existing state, the latter would lock the account out.
        self::$DB->query(
            'UPDATE `users` SET `uAuthSource` = :source '
            . 'WHERE `uType` IN (:admintype, :mobiletype) '
            . "AND `uAuthSource` = ''",
            [],
            [
                'source' => LDAPPluginHook::AUTH_SOURCE,
                'admintype' => LDAPPluginHook::LDAP_ADMIN,
                'mobiletype' => LDAPPluginHook::LDAP_MOBILE
            ]
        );
        return true;
    }
    /**
     * Turns each server's two group buckets into LDAPGroupMap rows.
     *
     * lsAdminGroup and lsUserGroup are already comma-separated lists of
     * group names; what they lacked was any way to point different names
     * at different roles. Every name in the admin list becomes a mapping
     * to whatever FOG_PLUGIN_LDAP_ADMIN_ROLE names, and every name in the
     * user list a mapping to FOG_PLUGIN_LDAP_USER_ROLE -- so this reshapes
     * the data without changing anyone's access.
     *
     * Servers with group matching off are migrated too. Their group lists
     * are inert while it stays off (nothing queries groups), but they are
     * the admin's configuration and dropping them would lose work the
     * moment they enabled matching.
     *
     * Idempotent: INSERT IGNORE against the unique index means re-running
     * cannot duplicate a mapping, and an admin who has since deleted a
     * mapping does not get it resurrected -- because the source columns
     * are read as they are, and a second run inserts the same rows the
     * first one did.
     *
     * Deliberately raw SQL rather than Route::getIds(): a directory group
     * name can legitimately contain '+' (multi-valued RDNs) or '*', and
     * Route's query builder rewrites both into a SQL wildcard, turning an
     * exact lookup into a LIKE that matches far too much.
     *
     * Refs https://github.com/FOGProject/fogproject/issues/882
     *
     * @return bool|string true, or the database error
     */
    public function migrateGroupMappings()
    {
        /**
         * LDAPGroupMap was the first shape of this feature: one row per
         * (group name, target) pair. An install that has it already folded
         * lsAdminGroup/lsUserGroup into it, so it is the better source.
         *
         * First, before the guard below: the next schema step drops the
         * table, so a table that is still here was not copied completely.
         */
        $hasMap = $this->_tableExists('LDAPGroupMap');
        if (is_string($hasMap)) {
            return $hasMap;
        }
        // An install that is past steps 5 to 7 may not have these tables yet.
        // Each one is a CREATE IF NOT EXISTS.
        $managers = [
            new \FOG\Plugins\LDAP\Managers\LDAPGroupManager(),
            new \FOG\Plugins\LDAP\Managers\LDAPGroupRoleAssociationManager(),
            new \FOG\Plugins\LDAP\Managers\LDAPGroupUserGroupAssociationManager(),
        ];
        foreach ($managers as $manager) {
            $manager->install();
        }
        if ($hasMap) {
            return $this->_migrateFromGroupMap();
        }
        /**
         * Idempotence guard. This runs on every plugin install because
         * applyUpdates() replays the whole list from zero, and a seed that
         * re-ran would resurrect mappings an admin had deliberately
         * deleted. Any existing row means the migration has already
         * happened.
         */
        $count = $this->_ldapGroupCount();
        if (is_string($count)) {
            return $count;
        }
        if ($count > 0) {
            return true;
        }
        return $this->_migrateFromServerColumns();
    }
    /**
     * How many directory groups are defined.
     *
     * @return int|string the number, or the database error
     */
    private function _ldapGroupCount()
    {
        $rows = self::$DB
            ->query('SELECT COUNT(`lgID`) AS `cnt` FROM `LDAPGroups`')
            ->fetch('', 'fetch_all')
            ->get();
        if (self::$DB->error) {
            // "No group" would copy again what an admin has deleted.
            return self::$DB->error;
        }
        return (int)($rows[0]['cnt'] ?? 0);
    }
    /**
     * Whether a table is present in the current database.
     *
     * Not SHOW TABLES LIKE :table. MySQL and MariaDB refuse a placeholder there.
     *
     * @param string $table the table name
     *
     * @return bool|string the answer, or the database error
     */
    private function _tableExists($table)
    {
        $count = self::$DB->query(
            'SELECT COUNT(*) AS `c` FROM `information_schema`.`TABLES` '
            . 'WHERE `TABLE_SCHEMA` = DATABASE() AND `TABLE_NAME` = :table',
            [],
            ['table' => $table]
        )->fetch()->get('c');
        if (self::$DB->error) {
            // "No table" would let the next step drop it.
            return self::$DB->error;
        }
        return (int)$count > 0;
    }
    /**
     * Ensures a directory group row exists and returns its id.
     *
     * INSERT IGNORE then SELECT rather than lastInsertId, because the row
     * may already exist -- the unique index on (server, name) is what makes
     * the whole migration safe to replay.
     *
     * @param int    $serverId the LDAP server the group belongs to
     * @param string $name     the directory group name
     *
     * @return int the group id, 0 when it could not be created
     */
    private function _ensureGroup($serverId, $name)
    {
        self::$DB->query(
            'INSERT IGNORE INTO `LDAPGroups` (`lgServerID`, `lgName`) '
            . 'VALUES (:server, :name)',
            [],
            ['server' => (int)$serverId, 'name' => $name]
        );
        if (self::$DB->error) {
            // The read below would clear the error.
            return 0;
        }
        $rows = self::$DB
            ->query(
                'SELECT `lgID` FROM `LDAPGroups` '
                . 'WHERE `lgServerID` = :server AND `lgName` = :name',
                [],
                ['server' => (int)$serverId, 'name' => $name]
            )
            ->fetch('', 'fetch_all')
            ->get();
        if (!is_array($rows) || empty($rows)) {
            return 0;
        }
        return (int)($rows[0]['lgID'] ?? 0);
    }
    /**
     * Links a directory group to a role or a user group.
     *
     * @param int    $groupId  the LDAPGroups row id
     * @param string $type     'role' or 'usergroup'
     * @param int    $targetId the role or user group id
     *
     * @return void
     */
    private function _linkGroup($groupId, $type, $targetId)
    {
        if ($groupId < 1 || $targetId < 1) {
            return;
        }
        if ('usergroup' === $type) {
            $sql = 'INSERT IGNORE INTO `ldapGroupUserGroupAssoc` '
                . '(`lgugGroupID`, `lgugUserGroupID`) '
                . 'VALUES (:group, :target)';
        } else {
            $sql = 'INSERT IGNORE INTO `ldapGroupRoleAssoc` '
                . '(`lgraGroupID`, `lgraRoleID`) '
                . 'VALUES (:group, :target)';
        }
        self::$DB->query(
            $sql,
            [],
            ['group' => (int)$groupId, 'target' => (int)$targetId]
        );
    }
    /**
     * Moves LDAPGroupMap rows into the group + association tables.
     *
     * An error stops the updater before the step that drops LDAPGroupMap.
     *
     * @return bool|string true, or the database error
     */
    private function _migrateFromGroupMap()
    {
        $rows = self::$DB
            ->query(
                'SELECT `lgmServerID`, `lgmGroup`, `lgmTargetType`, '
                . '`lgmTargetID` FROM `LDAPGroupMap`'
            )
            ->fetch('', 'fetch_all')
            ->get();
        if (self::$DB->error) {
            return self::$DB->error;
        }
        foreach ((array)$rows as $row) {
            $name = trim((string)($row['lgmGroup'] ?? ''));
            if ('' === $name) {
                continue;
            }
            $groupId = $this->_ensureGroup(
                (int)($row['lgmServerID'] ?? 0),
                $name
            );
            $this->_linkGroup(
                $groupId,
                (string)($row['lgmTargetType'] ?? 'role'),
                (int)($row['lgmTargetID'] ?? 0)
            );
            // Also the error of _ensureGroup(): _linkGroup() then asks nothing.
            if (self::$DB->error) {
                return self::$DB->error;
            }
        }
        return true;
    }
    /**
     * Seeds the group + association tables from the original two buckets.
     *
     * lsAdminGroup and lsUserGroup are comma-separated name lists, each
     * pointing at one globally configured role. Both columns and both
     * settings are left in place: they are the migration's only input, and
     * an install that re-runs before an admin has authored anything must
     * still be able to reconstruct the same mappings.
     *
     * All of it is stored or nothing. The next run would take a part for the
     * whole, because it finds a group.
     *
     * @return bool|string true, or the database error
     */
    private function _migrateFromServerColumns()
    {
        $roleByColumn = [
            'lsAdminGroup' => 'FOG_PLUGIN_LDAP_ADMIN_ROLE',
            'lsUserGroup' => 'FOG_PLUGIN_LDAP_USER_ROLE'
        ];
        foreach ($roleByColumn as $column => $setting) {
            $roleByColumn[$column] = trim((string)self::getSetting($setting));
            // Core gives no value for a setting that it could not read.
            if (self::$DB->error) {
                return self::$DB->error;
            }
        }
        $servers = self::$DB
            ->query(
                'SELECT `lsID`, `lsAdminGroup`, `lsUserGroup` '
                . 'FROM `LDAPServers`'
            )
            ->fetch('', 'fetch_all')
            ->get();
        if (self::$DB->error) {
            return self::$DB->error;
        }
        try {
            LDAPDatabase::inTransaction(function () use ($servers, $roleByColumn) {
                $this->_copyServerColumns((array)$servers, $roleByColumn);
            });
        } catch (\Exception $e) {
            return $e->getMessage() ?: 'database error';
        }
        return true;
    }
    /**
     * Stores the groups of the servers with their roles. Runs in a
     * transaction, so a query that fails throws.
     *
     * @param array $servers      rows of LDAPServers
     * @param array $roleByColumn the role id, or '', by column
     *
     * @return void
     */
    private function _copyServerColumns(array $servers, array $roleByColumn)
    {
        foreach ($servers as $server) {
            foreach ($roleByColumn as $column => $roleId) {
                if ('' === $roleId) {
                    // No role configured for this bucket, so there is
                    // nothing for the group names to map to. Leaving the
                    // source column alone means the admin can set the
                    // mapping up by hand later without having lost it.
                    continue;
                }
                $groups = array_filter(
                    array_map(
                        'trim',
                        explode(',', (string)($server[$column] ?? ''))
                    ),
                    'strlen'
                );
                foreach ($groups as $group) {
                    $groupId = $this->_ensureGroup(
                        (int)$server['lsID'],
                        $group
                    );
                    $this->_linkGroup($groupId, 'role', (int)$roleId);
                }
            }
        }
    }
    /**
     * Seeds the grant record for users who signed in before it existed.
     *
     * Without this, an existing LDAP user's first sign in after the upgrade
     * finds nothing recorded, so nothing is revocable, and it then records
     * only what they earn now -- which means a role they should have lost
     * would survive that login and every one after it. Seeding from the
     * current state closes that window.
     *
     * The seed deliberately reproduces the OLD managed-set rule: a grant is
     * assumed to be this plugin's if the target is currently a mapping
     * target (or is the no-match role). That is exactly what the sync would
     * have considered its own a moment before the upgrade, so nothing an
     * admin attached by hand is captured, and nothing the plugin granted is
     * missed -- except a target whose last mapping was already deleted,
     * which the old rule had already given away for good.
     *
     * Scoped to uAuthSource = 'ldap' so a local account that happens to
     * hold a mapped role is never recorded as a plugin grant.
     *
     * @return bool
     */
    public function seedUserGrants()
    {
        $nomatch = trim(
            (string)self::getSetting('FOG_PLUGIN_LDAP_NOMATCH_ROLE')
        );
        $roleFilter = '`ruaRoleID` IN (SELECT `lgraRoleID` '
            . 'FROM `ldapGroupRoleAssoc`)';
        $binds = ['source' => LDAPPluginHook::AUTH_SOURCE];
        if ('' !== $nomatch) {
            $roleFilter = '(' . $roleFilter . ' OR `ruaRoleID` = :nomatch)';
            $binds['nomatch'] = (int)$nomatch;
        }
        try {
            self::$DB->query(
                'INSERT IGNORE INTO `ldapUserGrant` '
                . '(`lugUserID`, `lugTargetType`, `lugTargetID`) '
                . "SELECT `ruaUserID`, 'role', `ruaRoleID` "
                . 'FROM `roleUserAssoc` '
                . 'INNER JOIN `users` ON `uID` = `ruaUserID` '
                . 'WHERE `uAuthSource` = :source AND ' . $roleFilter,
                [],
                $binds
            );
            self::$DB->query(
                'INSERT IGNORE INTO `ldapUserGrant` '
                . '(`lugUserID`, `lugTargetType`, `lugTargetID`) '
                . "SELECT `ugmUserID`, 'usergroup', `ugmGroupID` "
                . 'FROM `userGroupMembers` '
                . 'INNER JOIN `users` ON `uID` = `ugmUserID` '
                . 'WHERE `uAuthSource` = :source '
                . 'AND `ugmGroupID` IN (SELECT `lgugUserGroupID` '
                . 'FROM `ldapGroupUserGroupAssoc`)',
                [],
                ['source' => LDAPPluginHook::AUTH_SOURCE]
            );
        } catch (\Exception $e) {
            error_log(
                sprintf(
                    '%s %s() %s: %s',
                    _('Plugin'),
                    __METHOD__,
                    _('Could not seed the granted targets'),
                    $e->getMessage()
                )
            );
        }
        return true;
    }
    /**
     * The plugin's ordered, append-only schema migration list. Append new
     * steps (e.g. "ALTER TABLE `LDAPServers` ADD COLUMN ...") to the END.
     *
     * @return array
     */
    public function schema()
    {
        return [
            // 0
            $this->createSql(),
            // 1
            function () {
                return $this->seedSettings();
            },
            // 2
            // seedSettings() again, deliberately. It only inserts settings
            // that are missing, so re-running it is how an already-installed
            // plugin picks up the role mapping keys added above without
            // disturbing values an admin has already chosen. Step 1 does not
            // re-run on an existing install; a new step does.
            function () {
                return $this->seedSettings();
            },
            // 3
            function () {
                return $this->backfillIdentities();
            },
            // 4
            // FOG_PLUGIN_LDAP_USER_FILTER answered "which user rows does
            // this plugin own?" with a list of uType sentinels. uAuthSource
            // answers it directly, so the setting is gone from the UI and
            // from seedSettings(); drop the stored row too rather than
            // leave an orphan an admin can still find and edit to no
            // effect.
            "DELETE FROM `globalSettings` "
            . "WHERE `settingKey` = 'FOG_PLUGIN_LDAP_USER_FILTER'",
            // 5
            // Steps 5 and 6 used to create LDAPGroupMap and migrate the two
            // buckets into it. That table is superseded by LDAPGroups plus
            // two association tables, and these two slots were rewritten in
            // place to build the new ones instead.
            //
            // That rewrite was a mistake, and steps 10-16 exist to repair
            // it. Plugin::installdb() passes the plugin's stored pSchema as
            // $applied, so applyUpdates() SKIPS the first $applied steps --
            // it does not replay from zero. An install that had already
            // recorded 7 applied steps therefore never ran the rewritten 5,
            // 6 and 7, and ended up with the migration and the DROP running
            // against tables that were never created.
            //
            // Rewriting a step that anyone has already applied is invisible
            // to them. Only ever append.
            function () {
                return (new \FOG\Plugins\LDAP\Managers\LDAPGroupManager())->install();
            },
            // 6
            function () {
                return (new \FOG\Plugins\LDAP\Managers\LDAPGroupRoleAssociationManager())
                    ->install();
            },
            // 7
            function () {
                return (new \FOG\Plugins\LDAP\Managers\LDAPGroupUserGroupAssociationManager())
                    ->install();
            },
            // 8
            function () {
                return $this->migrateGroupMappings();
            },
            // 9
            // Dropped only after step 8 has copied it out. Ordering within
            // the list is what makes that safe.
            'DROP TABLE IF EXISTS `LDAPGroupMap`',
            // 10-16: repair for the in-place rewrite of steps 5-7 described
            // above. Every one of these is idempotent, so an install that
            // ran 5-9 correctly passes straight through them, while an
            // install that skipped them gets the tables, the migration and
            // the drop it missed -- in that order, so the drop still cannot
            // outrun the copy.
            // 10
            function () {
                return (new \FOG\Plugins\LDAP\Managers\LDAPGroupManager())->install();
            },
            // 11
            function () {
                return (new \FOG\Plugins\LDAP\Managers\LDAPGroupRoleAssociationManager())
                    ->install();
            },
            // 12
            function () {
                return (new \FOG\Plugins\LDAP\Managers\LDAPGroupUserGroupAssociationManager())
                    ->install();
            },
            // 13
            // CREATE TABLE IF NOT EXISTS cannot repair a table that already
            // exists, so a partial run that created an association table
            // before the name column was added leaves it without one --
            // and Route::ids() orders by name, so every lookup against it
            // fails. ALTER explicitly; applyUpdates() tolerates 1060 when
            // the column is already there.
            "ALTER TABLE `ldapGroupRoleAssoc` "
            . "ADD COLUMN `lgraName` VARCHAR(60) NOT NULL DEFAULT ''",
            // 14
            "ALTER TABLE `ldapGroupUserGroupAssoc` "
            . "ADD COLUMN `lgugName` VARCHAR(60) NOT NULL DEFAULT ''",
            // 15
            function () {
                return $this->migrateGroupMappings();
            },
            // 16
            'DROP TABLE IF EXISTS `LDAPGroupMap`',
            // 17
            function () {
                return (new \FOG\Plugins\LDAP\Managers\LDAPUserGrantManager())->install();
            },
            // 18
            function () {
                return $this->seedUserGrants();
            },
            // 19-21: one-off sweep of rows orphaned before LDAPDeleteMassItems
            // existed. Deleting a user, role or user group did not clear this
            // plugin's rows, so an upgraded install can hold mappings and
            // grant records pointing at ids that are gone. The hook stops new
            // ones; these clear the backlog, which is otherwise unreachable
            // from the UI.
            // 19
            "DELETE FROM `ldapUserGrant` "
            . "WHERE `lugUserID` NOT IN (SELECT `uID` FROM `users`) "
            . "OR (`lugTargetType` = 'role' "
            . "AND `lugTargetID` NOT IN (SELECT `rID` FROM `roles`)) "
            . "OR (`lugTargetType` = 'usergroup' "
            . "AND `lugTargetID` NOT IN (SELECT `ugID` FROM `userGroups`))",
            // 20
            "DELETE FROM `ldapGroupRoleAssoc` "
            . "WHERE `lgraRoleID` NOT IN (SELECT `rID` FROM `roles`)",
            // 21
            "DELETE FROM `ldapGroupUserGroupAssoc` "
            . "WHERE `lgugUserGroupID` NOT IN (SELECT `ugID` FROM `userGroups`)",
            // 22-24: nested/transitive group membership (#884).
            //
            // createSql() above carries these columns for a fresh install;
            // these ALTERs are what an existing install gets. Appended, not
            // folded into an earlier step -- installdb() skips the first
            // pSchema steps rather than replaying from zero, so a rewritten
            // step is invisible to anyone who has already passed it. That is
            // exactly what broke installs in e39306e9c.
            //
            // applyUpdates() tolerates 1060 (duplicate column), so re-running
            // is safe.
            // 22
            "ALTER TABLE `LDAPServers` ADD COLUMN `lsNestedGroups` "
            . "ENUM('off', 'chain', 'expand') NOT NULL DEFAULT 'off'",
            // 23
            "ALTER TABLE `LDAPServers` ADD COLUMN `lsNestedDepth` "
            . "INT(11) NOT NULL DEFAULT 0",
            // 24
            // seedSettings() again, so an existing install picks up
            // FOG_PLUGIN_LDAP_NESTED_DEPTH. It only inserts what is missing,
            // so an admin's chosen values are untouched.
            function () {
                return $this->seedSettings();
            },
            // LDAPS certificate verification (#893). Appended for the same
            // reason as 22-24 above.
            //
            // 'inherit' is the default and it means "do not override
            // whatever the system already does". That is not a cosmetic
            // choice: today the plugin sets no TLS option at all, so
            // ldap.conf's TLS_REQCERT governs, and installs that put
            // 'never' or 'allow' there to make LDAPS work against an
            // internal CA would break the moment an upgrade started
            // asserting 'hard' for them.
            // 25
            "ALTER TABLE `LDAPServers` ADD COLUMN `lsTlsVerify` "
            . "ENUM('inherit', 'hard', 'never') NOT NULL DEFAULT 'inherit'",
            // 26
            "ALTER TABLE `LDAPServers` ADD COLUMN `lsTlsCaCert` "
            . "VARCHAR(255) NOT NULL DEFAULT ''",
            // 27 - two-state columns become tinyint(1) (fogproject ADR
            // 0028). They were enum('0','1'), and an integer written to an
            // ENUM is a member INDEX rather than a value: 1 selects the
            // member '0' -- FALSE -- and 0 is the error value
            // STRICT_TRANS_TABLES refuses. tinyint has no such trap.
            //
            // Appended rather than folded into the createSql() step above,
            // for the same reason as every ALTER here: installdb() SKIPS the
            // pSchema steps an install has already passed instead of
            // replaying them, so an edit to an earlier step is invisible to
            // everyone already past it. createSql() now declares these
            // TINYINT(1) for a fresh install; this is what an existing one
            // gets. The historical ADD COLUMN steps above still say ENUM and
            // must stay that way -- rewriting one changes nothing for anyone
            // who ran it, and applyUpdates() tolerates 1060 so a fresh
            // install runs them harmlessly against columns that are already
            // tinyint.
            //
            // 🔴 Schema::enumToTinyint() and not a hand-written ALTER: a
            // direct `ALTER TABLE t MODIFY c TINYINT(1)` converts an ENUM BY
            // INDEX, turning every '0' into 1 and every '1' into 2 -- both
            // truthy, silently, on every upgrading server. The helper goes
            // through VARCHAR(1) so the conversion is by label, and carries
            // this table's nullability and defaults across (lsAllowAPI is nullable and lsUseGroupMatch has no default at all).
            function () {
                return \FOG\Items\Schema::enumToTinyint(
                    [
                        'LDAPServers' => [
                            'lsAllowAPI',
                            'lsDisplayNameEnabled',
                            'lsIsLDAPs',
                            'lsUseGroupMatch',
                        ],
                    ]
                );
            },
            // 28 - the plugin's six foreign keys.
            //
            // fogproject ADR 0031 decision 8: sweep, then add. ADD CONSTRAINT
            // validates the rows already in the table and answers 1452 if any
            // of them point at a parent that is gone -- and applyConstraints()
            // REPORTS a refusal rather than returning it, so an install that
            // skipped the sweep would succeed while silently not creating the
            // constraint. Both calls are filtered to this plugin's own group,
            // so neither can reach another plugin's tables or core's.
            //
            // Steps 19-21 above are the same idea hand-written, and they are
            // why this plugin needed it first: deleting a user, role or user
            // group did not clear this plugin's rows, so an install upgraded
            // from before LDAPDeleteMassItems existed holds mappings pointing
            // at ids that are gone. They stay exactly as they are -- anyone
            // past them has already run them -- but they only ever ran once,
            // against a backlog. These constraints are what stops the backlog
            // ever forming again, in the database rather than in a hook.
            //
            // The relationships are declared in fogproject's
            // commons/schema-constraints.php:
            //   LDAPGroups.lgServerID              -> LDAPServers.lsID
            //   ldapGroupRoleAssoc.lgraGroupID     -> LDAPGroups.lgID
            //   ldapGroupRoleAssoc.lgraRoleID      -> roles.rID
            //   ldapGroupUserGroupAssoc.lgugGroupID     -> LDAPGroups.lgID
            //   ldapGroupUserGroupAssoc.lgugUserGroupID -> userGroups.ugID
            //   ldapUserGrant.lugUserID            -> users.uId
            // all CASCADE. LDAPGroups is a satellite of its server -- a group
            // has no meaning without the directory it was read from -- and
            // the rest are junctions.
            //
            // ldapUserGrant.lugTargetID is deliberately NOT among them. Its
            // parent table is chosen by the sibling lugTargetType column, so
            // there is no single table to reference; step 19 sweeps it by
            // hand and LDAPDeleteMassItems keeps it clean. Same shape as
            // core's scheduledTasks.stGroupHostID.
            //
            // No column change was needed: all six are int(11) NOT NULL
            // against int(11) parents, and none carries a sentinel.
            //
            // Appended, never folded into an earlier step -- installdb()
            // SKIPS the pSchema steps an install has already passed, which is
            // the mistake steps 10-16 above exist to repair.
            function () {
                $res = \FOG\Db\SchemaReconciler::sweepOrphans('ldap');
                if (is_string($res)) {
                    return $res;
                }
                return \FOG\Db\SchemaReconciler::applyConstraints('ldap');
            },
            // 29 - the five columns a 1.5 table never had (forum 18300).
            // CREATE TABLE IF NOT EXISTS left a 1.5 table as it was, and
            // save() names every declared column, so each add or edit of a
            // server failed with "Unknown column 'lsGroupNamAttr'".
            function () {
                return $this->_addMissing15Columns();
            },
            // 30-32 - Kerberos (SPNEGO) sign-in (#3155). Appended for the
            // same reason as every step above: an install already past the
            // createSql() step never replays it. applyUpdates() tolerates
            // 1060, so a fresh install that createSql() already gave the
            // columns runs these harmlessly.
            // 30
            "ALTER TABLE `LDAPServers` ADD COLUMN `lsKerberos` "
            . "TINYINT(1) NOT NULL DEFAULT 0",
            // 31
            "ALTER TABLE `LDAPServers` ADD COLUMN `lsKerberosRealms` "
            . "VARCHAR(255) NOT NULL DEFAULT ''",
            // 32
            // seedSettings() again, so an existing install picks up
            // FOG_PLUGIN_LDAP_KERBEROS_REDIRECT. It only inserts what is
            // missing.
            function () {
                return $this->seedSettings();
            },
            // 33 - the links between accounts and directory entries. Core
            // keeps its list of plugin classes for some minutes, and the
            // dashboard counts these steps. So only the step itself names
            // the new class.
            function () {
                self::$DB->query((new LDAPIdentityManager())->createSql());
                return self::$DB->error ?: true;
            },
            // 34 - and their foreign keys, as in step 28:
            //   ldapIdentity.liServerID -> LDAPServers.lsID
            //   ldapIdentity.liUserID   -> users.uId
            // A FOG release that does not list them yet makes none.
            // LDAPDeleteMassItems deletes the links there.
            function () {
                $res = \FOG\Db\SchemaReconciler::sweepOrphans('ldap');
                if (is_string($res)) {
                    return $res;
                }
                return \FOG\Db\SchemaReconciler::applyConstraints('ldap');
            },
            // 35 - the domain that a person signs in with. NULL, because the
            // key allows many of those and one blank text only.
            "ALTER TABLE `LDAPServers` ADD COLUMN `lsDomain` VARCHAR(29) NULL UNIQUE",
            // 36 - the links that were removed. Only the step names the new
            // class, as in step 33.
            function () {
                self::$DB->query((new LDAPPastLinkManager())->createSql());
                return self::$DB->error ?: true;
            },
            // 37 - and its foreign key, as in step 34:
            //   ldapPastLink.plUserID -> users.uId
            // A FOG release that does not list it yet makes none.
            // LDAPDeleteMassItems deletes the rows of an account there.
            function () {
                $res = \FOG\Db\SchemaReconciler::sweepOrphans('ldap');
                if (is_string($res)) {
                    return $res;
                }
                return \FOG\Db\SchemaReconciler::applyConstraints('ldap');
            },
            // 38 - the other addresses of this FOG server, for Kerberos
            // sign-in. Empty, so an upgrade changes no URL. applyUpdates()
            // tolerates 1060, so a new install, which has the column from
            // createSql(), runs it harmlessly.
            "ALTER TABLE `LDAPServers` ADD COLUMN `lsOtherHosts` "
            . "VARCHAR(255) NOT NULL DEFAULT ''",
        ];
    }
    /**
     * Adds the LDAPServers columns that a table created by 1.5 lacks, and
     * backfills the existing rows to what 1.5 did without the column.
     *
     * A column that is already present is left alone, rows and all.
     *
     * @return bool|string true, or the database error
     */
    private function _addMissing15Columns()
    {
        $columns = [
            // 1.5 hard-coded (name=%s) as the group-name filter.
            'lsGroupNamAttr' => [
                'definition' => "VARCHAR(255) NOT NULL DEFAULT ''",
                'backfill' => "UPDATE `LDAPServers` SET `lsGroupNamAttr` = 'name'",
            ],
            // 1.5 had no display-name feature.
            'lsDisplayNameEnabled' => [
                'definition' => 'TINYINT(1) NOT NULL DEFAULT 0',
                'backfill' => null,
            ],
            'lsDisplayNameAttr' => [
                'definition' => "VARCHAR(255) NOT NULL DEFAULT ''",
                'backfill' => null,
            ],
            // 1.5 chose LDAPS by port, with this exact list.
            'lsIsLDAPs' => [
                'definition' => 'TINYINT(1) NOT NULL DEFAULT 0',
                'backfill' => 'UPDATE `LDAPServers` SET `lsIsLDAPs` = 1 '
                    . 'WHERE `lsPort` IN (636, 686, 3269, 7636)',
            ],
            // 1.5 had no API sign-in through LDAP; keep it off.
            'lsAllowAPI' => [
                'definition' => 'TINYINT(1) NOT NULL DEFAULT 0',
                'backfill' => null,
            ],
        ];
        $rows = self::$DB->query(
            "SELECT `COLUMN_NAME` AS `c` "
            . "FROM `information_schema`.`COLUMNS` "
            . "WHERE `TABLE_SCHEMA` = DATABASE() "
            . "AND LOWER(`TABLE_NAME`) = 'ldapservers'"
        )->fetch(\PDO::FETCH_ASSOC, 'fetch_all')->get();
        if (self::$DB->error) {
            // A failed read must not record the step as applied: it would
            // never run again.
            return self::$DB->error;
        }
        $have = array_map(
            function ($row) {
                return strtolower((string)($row['c'] ?? ''));
            },
            (array)$rows
        );
        if (!count($have)) {
            // Step 0 creates the table, so this is not expected. Change
            // nothing rather than guess.
            return true;
        }
        foreach ($columns as $column => $spec) {
            if (in_array(strtolower($column), $have, true)) {
                continue;
            }
            $statements = [
                sprintf(
                    'ALTER TABLE `LDAPServers` ADD COLUMN `%s` %s',
                    $column,
                    $spec['definition']
                ),
            ];
            if ($spec['backfill']) {
                $statements[] = $spec['backfill'];
            }
            foreach ($statements as $sql) {
                self::$DB->query($sql);
                if (self::$DB->error) {
                    return self::$DB->error;
                }
            }
        }
        return true;
    }
    /**
     * Installs the plugin database non-destructively (create-if-absent +
     * seed any missing settings). Does not drop existing data or values.
     *
     * @return bool
     */
    public function install()
    {
        $res = \FOG\Items\Schema::applyUpdates($this->schema(), 0);
        return $res['error'] === null;
    }
    /**
     * Uninstalls the plugin
     *
     * @return bool
     */
    public function uninstall()
    {
        // Which rows this plugin owns is the provenance stamp, not the old
        // uType sentinels. Keying on uType meant uninstalling could only
        // find rows written by this plugin's own past versions, and would
        // happily delete a local account that had somehow been given a 990
        // -- uType is a shared column anyone can write, including over the
        // API and CSV import.
        $find = ['authsource' => LDAPPluginHook::AUTH_SOURCE];
        $userIDs = \FOG\Router\Route::getIds(
            'user',
            $find
        );
        \FOG\Router\Route::deletemass(
            'setting',
            ['category' => 'Plugin: LDAP']
        );
        if (count($userIDs ?: [])) {
            \FOG\Router\Route::deletemass(
                'user',
                ['id' => $userIDs]
            );
        }
        // Associations first, then the groups they point at: dropping the
        // groups first would leave association rows referencing ids that no
        // longer exist if either drop failed part way.
        (new \FOG\Plugins\LDAP\Managers\LDAPPastLinkManager())->uninstall();
        (new \FOG\Plugins\LDAP\Managers\LDAPIdentityManager())->uninstall();
        (new \FOG\Plugins\LDAP\Managers\LDAPUserGrantManager())->uninstall();
        (new \FOG\Plugins\LDAP\Managers\LDAPGroupRoleAssociationManager())->uninstall();
        (new \FOG\Plugins\LDAP\Managers\LDAPGroupUserGroupAssociationManager())->uninstall();
        (new \FOG\Plugins\LDAP\Managers\LDAPGroupManager())->uninstall();
        return parent::uninstall();
    }
}
