<?php
/**
 * Location manager mass management class
 *
 * PHP version 5
 *
 * @category LocationManager
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\Location\Managers;

/**
 * Location manager mass management class
 *
 * @category LocationManager
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class LocationManager extends \FOG\Base\FOGManagerController
{
    /**
     * The base table name.
     *
     * @var string
     */
    public $tablename = 'location';
    /**
     * Returns the CREATE TABLE (IF NOT EXISTS) statement for this table.
     *
     * Non-destructive: it only creates the table when absent and is safe to
     * re-run. Used as the first step in schema().
     *
     * @return string
     */
    public function createSql()
    {
        return $this->createTableSql(
            $this->tablename,
            true,
            [
                'lID',
                'lName',
                'lDesc',
                'lStorageGroupID',
                'lStorageNodeID',
                'lCreatedBy',
                'lCreatedTime',
                'lTftpEnabled',
                'lStorageNodeProto'
            ],
            [
                'INTEGER',
                'VARCHAR(255)',
                'LONGTEXT',
                'INTEGER',
                'INTEGER',
                'VARCHAR(40)',
                'TIMESTAMP',
                'TINYINT(1)',
                "ENUM('http', 'https')"
            ],
            // Nullability, in field order. lStorageNodeID is the one true
            // entry: the column is a tri-state, and NULL is how it spells
            // "no specific node -- let the group choose". See step 4 of
            // schema() for why that stopped being 0, and
            // Location::getStorageNode() for the reader, which treats any
            // falsy value the same way and so needed no change.
            [
                false,
                false,
                false,
                false,
                true,
                false,
                false,
                false,
                false
            ],
            [
                false,
                false,
                false,
                false,
                false,
                false,
                'CURRENT_TIMESTAMP',
                false,
                false
            ],
            // Unique on identity only. There used to be a third entry here,
            // UNIQUE (lStorageGroupID, lStorageNodeID), and it was wrong:
            // nothing stops two locations sharing a storage group, and a
            // location that names no specific node stores lStorageNodeID = 0,
            // so EVERY such location in the same group collided on that pair.
            // Because FOGController::save() writes INSERT ... ON DUPLICATE KEY
            // UPDATE, the collision did not raise an error -- it silently
            // renamed and repointed the existing location (moving its hosts
            // with it) while reporting "Location added!". Dropped in step 2 of
            // schema() below. lName stays unique; that is the constraint the
            // create page actually checks and reports on.
            [
                'lID',
                'lName'
            ],
            'InnoDB',
            'utf8',
            'lID',
            'lID'
        );
    }
    /**
     * The plugin's ordered, append-only schema migration list.
     *
     * One flat list covering every table this plugin owns. New schema
     * changes are appended to the END (e.g. "ALTER TABLE `location` ADD
     * COLUMN ...") and are applied incrementally and non-destructively by
     * Schema::applyUpdates(), tracked via the plugins.pSchema counter.
     *
     * @return array
     */
    public function schema()
    {
        return [
            // 0
            $this->createSql(),
            // 1
            (new \FOG\Plugins\Location\Managers\LocationAssociationManager())->createSql(),
            // 2 - retire the bogus UNIQUE (lStorageGroupID, lStorageNodeID).
            // See createSql() for what it was doing: silently overwriting an
            // existing location instead of creating a second one in the same
            // storage group. Existing installs carry the index and only lose
            // it here. Schema::createTable() names its indexes by position,
            // so this one is `index2`; applyUpdates() tolerates error 1091
            // ("Can't DROP; does not exist"), which is what a fresh install
            // -- built from the corrected createSql() above -- will hit.
            sprintf(
                'ALTER TABLE `%s` DROP INDEX `index2`',
                $this->tablename
            ),
            // 3 - lTftpEnabled becomes tinyint(1) (fogproject ADR 0028). It
            // was enum('0','1'), and an integer written to an ENUM is a
            // member INDEX rather than a value: 1 selects the member '0' --
            // FALSE -- and 0 is the error value STRICT_TRANS_TABLES refuses.
            // tinyint has no such trap.
            //
            // Appended rather than folded into step 0, for the same reason
            // as step 2: installdb() SKIPS the pSchema steps an install has
            // already passed instead of replaying them, so an edit to an
            // earlier step is invisible to everyone already past it.
            // createSql() now declares TINYINT(1) for a fresh install; this
            // is what an existing one gets.
            //
            // 🔴 Schema::enumToTinyint() and not a hand-written ALTER: a
            // direct `ALTER TABLE t MODIFY c TINYINT(1)` converts an ENUM BY
            // INDEX, turning every '0' into 1 and every '1' into 2 -- both
            // truthy, silently, on every upgrading server. The helper goes
            // through VARCHAR(1) so the conversion is by label.
            function () {
                return \FOG\Items\Schema::enumToTinyint(
                    [
                        $this->tablename => ['lTftpEnabled'],
                    ]
                );
            },
            // 4 - lStorageNodeID stops spelling "no node" as 0.
            //
            // fogproject ADR 0031. A foreign key accepts NULL for "no
            // reference" and nothing else: 0 is a value, so a constraint
            // over this column would demand a storage node with ngmID = 0
            // and refuse every location that had not pinned one.
            //
            // The column is genuinely a tri-state and always has been --
            // Location::getStorageNode() returns the named node when it is
            // truthy and falls through to the group's optimal node when it
            // is not -- so this changes how "none" is spelled, not what the
            // column means. FOGController::get() reads through isset(), so
            // NULL comes back as '' and is falsy exactly as 0 was; the
            // reader needed no change, which is the point.
            //
            // Appended rather than folded into step 0 for the reason step 3
            // gives: installdb() skips the pSchema steps an install has
            // already passed. createSql() above now builds the column
            // nullable for a fresh install; this is what an existing one
            // gets.
            function () {
                $sql = sprintf(
                    'ALTER TABLE `%s` MODIFY COLUMN `lStorageNodeID`'
                    . ' INTEGER NULL DEFAULT NULL',
                    $this->tablename
                );
                if (false !== self::$DB->query($sql)->error) {
                    return self::$DB->error;
                }
                $sql = sprintf(
                    'UPDATE `%s` SET `lStorageNodeID` = NULL'
                    . ' WHERE `lStorageNodeID` = 0',
                    $this->tablename
                );
                if (false !== self::$DB->query($sql)->error) {
                    return self::$DB->error;
                }
                // Logged rather than silent: this rewrites rows, and the
                // count is the only evidence it did.
                error_log(
                    sprintf(
                        '%s: %s: %d %s',
                        _('Location schema'),
                        'lStorageNodeID',
                        (int)self::$DB->affectedRows(),
                        _('row(s) converted from 0 to NULL')
                    )
                );
                return true;
            },
            // 5 - the plugin's foreign keys.
            //
            // fogproject ADR 0031 decision 8: sweep, then add. ADD
            // CONSTRAINT validates the rows already there and answers 1452
            // if any of them point at a parent that is gone, so the sweep is
            // the precondition for the statement rather than a policy
            // choice. Both calls are filtered to this plugin's own group, so
            // nothing here can reach another plugin's tables or core's.
            //
            // The relationships themselves are declared in fogproject's
            // commons/schema-constraints.php, not here -- half of them point
            // at core tables, and the map is meant to answer "what points at
            // hosts?" from one file.
            //
            // Idempotent, and re-run by the unfiltered reconcile after every
            // core schema update: planConstraints() skips a constraint whose
            // declaration already matches the map.
            function () {
                $res = \FOG\Db\SchemaReconciler::sweepOrphans('location');
                if (is_string($res)) {
                    return $res;
                }
                return \FOG\Db\SchemaReconciler::applyConstraints('location');
            },
        ];
    }
    /**
     * Install our database non-destructively (create-if-absent + apply any
     * pending additive steps). Does not drop existing data.
     *
     * @return bool
     */
    public function install()
    {
        $res = \FOG\Items\Schema::applyUpdates($this->schema(), 0);
        return $res['error'] === null;
    }
    /**
     * Whether an uninstall may drop Location's tables (#2962).
     *
     * On FOG 1.8 the drop is the data loss: a host still in a location
     * loses its site. So the uninstall stops while any host link remains,
     * and when the links cannot be counted. Before 1.8 there is no helper to
     * move the hosts, and the uninstall goes ahead as it always did.
     *
     * @param string   $version   the FOG version
     * @param bool     $hasScopes whether core has the NetworkScopes class
     * @param int|null $count     the host links, null when the count failed
     *
     * @return string '' to go ahead, else why the uninstall stops
     */
    public static function uninstallBlock($version, $hasScopes, $count)
    {
        if (!\FOG\Plugins\Location\Util\ScopeMigration::supports(
            $version,
            $hasScopes
        )) {
            return '';
        }
        // Core sets the plugin inactive before it calls uninstall(), and a
        // refusal does not set it back.
        $again = _('Activate Location again to run the helper.');
        if (null === $count) {
            return _('Location could not count its host links, so nothing was removed.')
                . ' ' . $again;
        }
        if ((int)$count > 0) {
            return sprintf(
                _('Location still links %d host(s). Run Move from Location to scopes, or remove the hosts from their locations, then uninstall.'),
                (int)$count
            ) . ' ' . $again;
        }
        return '';
    }
    /**
     * The number of host links in locationAssoc, every row.
     *
     * Raw SQL rather than Route::getCount(): that path answers 0 on a
     * failed query, and it may apply the caller's host scope.
     *
     * @return int|null null when the count failed
     */
    public function linkCount()
    {
        try {
            $res = self::$DB->query(
                sprintf(
                    'SELECT COUNT(*) AS `n` FROM `%s`',
                    (new \FOG\Plugins\Location\Managers\LocationAssociationManager())
                        ->tablename
                )
            );
            if (false !== $res->error) {
                return $this->_countFailed((string)$res->error);
            }
            $rows = $res->fetch(\PDO::FETCH_ASSOC, 'fetch_all')->get();
        } catch (\Throwable $ex) {
            return $this->_countFailed($ex->getMessage());
        }
        if (!is_array($rows) || !isset($rows[0]['n'])) {
            return $this->_countFailed('no row returned');
        }
        return (int)$rows[0]['n'];
    }
    /**
     * Logs why linkCount() failed: the admin's message has no cause in it.
     *
     * @param string $why the error
     *
     * @return null
     */
    private function _countFailed($why)
    {
        error_log('FOG location: counting locationAssoc for uninstall failed: ' . $why);
        return null;
    }
    /**
     * Uninstalls the database.
     *
     * On FOG 1.8 it stops first, with nothing dropped or deleted, while a
     * host is still in a location (uninstallBlock()). Core shows only the
     * message of an exception, so the refusal throws.
     *
     * @throws \Exception when uninstallBlock() refuses
     *
     * @return bool
     */
    public function uninstall()
    {
        $version = defined('FOG_VERSION') ? FOG_VERSION : '0';
        $hasScopes = class_exists('\FOG\Net\NetworkScopes');
        // Counted only where the answer matters: before 1.8 no new query
        // runs.
        $count = \FOG\Plugins\Location\Util\ScopeMigration::supports(
            $version,
            $hasScopes
        ) ? $this->linkCount() : 0;
        $block = self::uninstallBlock($version, $hasScopes, $count);
        if ('' !== $block) {
            throw new \Exception($block);
        }
        $res = true;
        \FOG\Router\Route::deletemass(
            'setting',
            ['name' => 'FOG_SNAPIN_LOCATION_SEND_ENABLED']
        );
        (new \FOG\Plugins\Location\Managers\LocationAssociationManager())->uninstall();
        return parent::uninstall();
    }
    /**
     * Build protocol select box
     *
     * @return string
     */
    public static function buildProtocolSelectBox($preselection)
    {
        $protocols = ['http' => 'HTTP', 'https' => 'HTTPS'];
        ob_start();
        foreach ($protocols as $short => $long) {
            printf(
                '<option value="%s"%s>%s</option>',
                \Initiator::e($short),
                ($preselection === $short ? ' selected' : ''),
                \Initiator::e($long)
            );
        }
        return '<select class="form-control" name="storagenodeprotocol" '
            . 'id="storagenodeprotocol">'
            . '<option value="">- '
            . _('Please select an option')
            .' -</option>'
            . ob_get_clean()
            . '</select>';
    }
}
