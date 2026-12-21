<?php
/**
 * The pushbullet database and object definer
 *
 * PHP version 5
 *
 * @category Pushbullet
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @author   Joe Schmitt <jbob182@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\Pushbullet\Items;

/**
 * The pushbullet database and object definer
 *
 * @category Pushbullet
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @author   Joe Schmitt <jbob182@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class Pushbullet extends \FOG\Base\FOGController
{
    /**
     * The pushbullet table
     *
     * @var string
     */
    protected $databaseTable = 'pushbullet';
    /**
     * The pushbullet fields and common names
     *
     * @var array
     */
    protected $databaseFields = [
        'id' => 'pID',
        'token' => 'pToken',
        'name' => 'pName',
        'email' => 'pEmail'
    ];
    /**
     * The fields core stores sealed.
     *
     * Core seals these on save and opens them on read; the plugin never
     * does. An older core ignores the property, so the value stays plain.
     *
     * @var array
     */
    protected $sealedFields = ['token'];
    /**
     * The required fields
     *
     * @var array
     */
    protected $databaseFieldsRequired = [
        'token',
        'name',
        'email'
    ];
    /**
     * Whether another account already holds this token.
     *
     * Core stores the token sealed, and a sealed value differs on every
     * save, so a UNIQUE index or a SQL comparison cannot find a duplicate.
     * Each stored value is opened and compared here. An older core stores it
     * plain and has no open(), so the stored value is compared as it is.
     *
     * @param string $token     The plain token.
     * @param int    $excludeID The account to leave out (the one being saved).
     *
     * @return bool
     */
    public static function tokenInUse($token, $excludeID = 0)
    {
        $rows = self::$DB->query(
            'SELECT `pID` AS `i`, `pToken` AS `v` FROM `pushbullet`'
        )->fetch(\PDO::FETCH_ASSOC, 'fetch_all')->get();
        // An unchanged value on the row being saved is no new duplicate: a
        // server that already holds a duplicate pair must still be able to
        // edit either row. Checked first, whatever the row order.
        foreach ((array)$rows as $row) {
            if (0 === (int)$excludeID
                || (int)$row['i'] !== (int)$excludeID
            ) {
                continue;
            }
            $own = (string)$row['v'];
            if (class_exists('\FOG\Util\StoredSecret')) {
                $own = (string)\FOG\Util\StoredSecret::open($own);
            }
            if ('' !== $own && hash_equals($own, (string)$token)) {
                return false;
            }
        }
        foreach ((array)$rows as $row) {
            if ((int)$row['i'] === (int)$excludeID) {
                continue;
            }
            $stored = (string)$row['v'];
            if (class_exists('\FOG\Util\StoredSecret')) {
                $stored = (string)\FOG\Util\StoredSecret::open($stored);
            }
            // A value this server cannot open reads '' and is skipped: this
            // check decides no trust, it only refuses a duplicate.
            if ('' !== $stored && hash_equals($stored, (string)$token)) {
                return true;
            }
        }
        return false;
    }
    /**
     * Saves the account, and refuses a token that another account holds.
     *
     * The page and the REST create both end here, so both refuse a
     * duplicate. The UNIQUE index that did it was dropped, because a sealed
     * value cannot be compared by an index.
     *
     * @throws \Exception The token is already linked.
     *
     * @return mixed
     */
    public function save()
    {
        $token = trim((string)$this->get('token'));
        if ('' !== $token
            && static::tokenInUse($token, (int)$this->get('id'))
        ) {
            if (class_exists('\FOG\Exception\DuplicateKey')) {
                throw new \FOG\Exception\DuplicateKey(
                    $this->databaseTable,
                    'token',
                    ['pToken'],
                    ['token']
                );
            }
            throw new \Exception(_('Account already linked'));
        }
        return parent::save();
    }
}
