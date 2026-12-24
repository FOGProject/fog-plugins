<?php
/**
 * The Windows Keys class.
 *
 * PHP version 5
 *
 * @category WindowsKey
 * @package  FOGProject
 * @author   Lee Rowlett <nope@nope.nope>
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\WindowsKey\Items;

/**
 * The Windows Keys class.
 *
 * @category WindowsKey
 * @package  FOGProject
 * @author   Lee Rowlett <nope@nope.nope>
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class WindowsKey extends \FOG\Base\FOGController
{
    /**
     * The windows keys table
     *
     * @var string
     */
    protected $databaseTable = 'windowsKeys';
    /**
     * The windows keys table fields and common names
     *
     * @var array
     */
    protected $databaseFields = [
        'id' => 'wkID',
        'name' => 'wkName',
        'description' => 'wkDesc',
        'createdBy' => 'wkCreatedBy',
        'createdTime' => 'wkCreatedTime',
        'key' => 'wkKey'
    ];
    /**
     * The fields core stores sealed.
     *
     * Core seals these on save and opens them on read; the plugin never
     * does. An older core ignores the property, so the value stays plain.
     *
     * @var array
     */
    protected $sealedFields = ['key'];
    /**
     * The required fields
     *
     * @var array
     */
    protected $databaseFieldsRequired = [
        'name',
        'key'
    ];
    /**
     * Additional fields.
     *
     * @var array
     */
    protected $additionalFields = [
        'images'
    ];
    /**
     * Decodes a stored key to the plain key.
     *
     * Older rows hold the key encrypted or base64 encoded. The edit page, the
     * list mask and the host key hook all need the same plain value, so the
     * decode lives here once. A value shaped like a key wins; then the
     * decrypted value; then its base64 reading.
     *
     * @param mixed $stored The stored value.
     *
     * @return string
     */
    public static function decodeStoredKey($stored)
    {
        $key = (string)$stored;
        // A list row holds the value as core stores it, sealed on 1.9. Open
        // it first. An unsealed value comes back as it is, and one that
        // cannot be opened comes back empty.
        if (class_exists('\\FOG\\Util\\StoredSecret')) {
            $key = (string)\FOG\Util\StoredSecret::open($key);
        }
        // A value already shaped like a product key is the plain key. Some
        // plain keys are also valid base64 that decodes to valid UTF-8, so
        // the base64 reading below must never get the chance to win.
        if (self::_isKeyShape($key)) {
            return $key;
        }
        // Core's aesdecrypt() echoes an error and EXITS when openssl cannot
        // decrypt, which would end a deploy completion or a whole grid
        // response on one bad row. Call it only on a value it can decrypt.
        $keytest = self::_isCipherShape($key) ? static::aesdecrypt($key) : $key;
        if (false !== strpos($key, '|') && $keytest === $key) {
            // Looked like ciphertext but is not: show nothing, not the blob.
            return '';
        }
        if (self::_isKeyShape($keytest)) {
            return $keytest;
        }
        // Rows from older releases may be base64 of the key. Strict, with a
        // round trip, as core's decoder does: a lenient base64_decode()
        // reads almost any text as base64 (fog-plugins#61).
        $test_base64 = base64_decode($keytest, true);
        if (false !== $test_base64
            && '' !== $test_base64
            && base64_encode($test_base64) === $keytest
            && mb_detect_encoding($test_base64, 'utf-8', true)
        ) {
            return $test_base64;
        }
        if (mb_detect_encoding($keytest, 'utf-8', true)) {
            return $keytest;
        }
        return $key;
    }
    /**
     * Whether a value is shaped like a product key: five groups of five
     * letters or digits, with or without the hyphens (older rows may lack
     * them, and a bare key can also read as valid base64).
     *
     * @param string $value The value.
     *
     * @return bool
     */
    private static function _isKeyShape($value)
    {
        return 1 === preg_match('/^(?:[A-Z0-9]{5}(-[A-Z0-9]{5}){4}|[A-Z0-9]{25})\z/i', (string)$value);
    }
    /**
     * Whether core's aesdecrypt() can decrypt a value without exiting.
     *
     * Its format is hex IV | hex ciphertext | hex key. The key part is
     * required: without it core reads a missing index (a warning on PHP 8)
     * and returns '' anyway. With
     * OPENSSL_NO_PADDING, openssl_decrypt fails (and aesdecrypt exits) unless
     * the IV is one block and the ciphertext is a whole number of blocks.
     *
     * @param string $value The stored value.
     *
     * @return bool
     */
    private static function _isCipherShape($value)
    {
        $parts = explode('|', (string)$value);
        if (3 !== count($parts)) {
            return false;
        }
        foreach ($parts as $part) {
            if ('' === $part || !ctype_xdigit($part) || 0 !== strlen($part) % 2) {
                return false;
            }
        }
        $block = openssl_cipher_iv_length('aes-128-cbc');
        return strlen($parts[0]) === 2 * $block
            && 0 === (strlen($parts[1]) / 2) % $block;
    }
    /**
     * Whether another record already holds this product key.
     *
     * Core stores the key sealed, and a sealed value differs on every save,
     * so a SQL comparison (exists()) never matches. Each stored value is
     * opened and compared here. An older core stores it plain, and open()
     * is absent there, so the stored value is compared as it is.
     *
     * @param string $key       The plain product key.
     * @param int    $excludeID The record being saved, or 0.
     *
     * @return bool
     */
    public static function productKeyInUse($key, $excludeID = 0)
    {
        $rows = self::$DB->query(
            'SELECT `wkID` AS `id`, `wkKey` AS `v` FROM `windowsKeys`'
        )->fetch(\PDO::FETCH_ASSOC, 'fetch_all')->get();
        // An unchanged value on the row being saved is no new duplicate: a
        // server that already holds a duplicate pair must still be able to
        // edit either row. Checked first, whatever the row order.
        foreach ((array)$rows as $row) {
            if (0 === (int)$excludeID
                || (int)$row['id'] !== (int)$excludeID
            ) {
                continue;
            }
            $own = (string)$row['v'];
            if (class_exists('\FOG\Util\StoredSecret')) {
                $own = (string)\FOG\Util\StoredSecret::open($own);
            }
            $own = (string)self::productKeyFormat(self::decodeStoredKey($own));
            if ('' !== $own && hash_equals($own, (string)self::productKeyFormat((string)$key))) {
                return false;
            }
        }
        foreach ((array)$rows as $row) {
            if ((int)$row['id'] === (int)$excludeID) {
                continue;
            }
            $stored = (string)$row['v'];
            if (class_exists('\FOG\Util\StoredSecret')) {
                $stored = (string)\FOG\Util\StoredSecret::open($stored);
            }
            // A legacy row holds the key encrypted, base64 encoded or
            // unformatted, and the sweep seals that form as it is. Decode
            // and format both sides, so a legacy duplicate is refused too.
            // A value this server cannot open reads '' and is skipped: this
            // check decides no trust, it only refuses a duplicate.
            $stored = (string)self::productKeyFormat(
                self::decodeStoredKey($stored)
            );
            $plain = (string)self::productKeyFormat((string)$key);
            if ('' !== $stored && hash_equals($stored, $plain)) {
                return true;
            }
        }
        return false;
    }
    /**
     * Destroy this particular object.
     *
     * A core with one delete path (fogproject#3158) deletes the key by id
     * through Route::deletemass(), and WindowsKeyDeleteMassItems removes
     * the image links inside that delete, so Recently Deleted keeps a copy
     * of them. An older core deletes the row directly, so this method keeps
     * doing the cleanup there.
     *
     * @param string $key the key to destroy for match
     *
     * @return bool
     */
    public function destroy($key = 'id')
    {
        // key() maps a column name, such as wkID, to 'id', as core does.
        $deferKey = $key ?: 'id';
        if ('id' === $this->key($deferKey)
            && method_exists(\FOG\Base\FOGController::class, 'destroysThroughDeleteMass')
            && \FOG\Base\FOGController::destroysThroughDeleteMass('windowskey')
        ) {
            return parent::destroy($key);
        }
        \FOG\Router\Route::deletemass(
            'windowskeyassociation',
            ['windowskeyID' => $this->get('id')]
        );
        return parent::destroy($key);
    }
    /**
     * Stores the item in the DB either stored or updated.
     *
     * @return object
     */
    public function save()
    {
        // The page and the REST create both end here, so both refuse a
        // product key that another record holds. A UNIQUE index would
        // silently overwrite that record (save() is INSERT ... ON DUPLICATE
        // KEY UPDATE), and a sealed value cannot be compared by an index.
        $key = trim((string)$this->get('key'));
        if ('' !== $key
            && static::productKeyInUse($key, (int)$this->get('id'))
        ) {
            if (class_exists('\FOG\Exception\DuplicateKey')) {
                throw new \FOG\Exception\DuplicateKey(
                    $this->databaseTable,
                    'key',
                    ['wkKey'],
                    ['key']
                );
            }
            throw new \Exception(
                _('A Windows Key already exists with this product key!')
            );
        }
        parent::save();
        return $this
            ->assocSetter('WindowsKey', 'image');
    }
    /**
     * Add image to the windows key
     *
     * @param array $addArray the items to add.
     *
     * @return object
     */
    public function addImage($addArray)
    {
        return $this->addRemItem(
            'images',
            (array)$addArray,
            'merge'
        );
    }
    /**
     * Remove image from the windows key.
     *
     * @param array $removeArray the items to remove.
     *
     * @return object
     */
    public function removeImage($removeArray)
    {
        return $this->addRemItem(
            'images',
            (array)$removeArray,
            'diff'
        );
    }
    /**
     * Loads the windows keys images.
     *
     * @return void
     */
    protected function loadImages()
    {
        $find = ['windowskeyID' => $this->get('id')];
        $images = \FOG\Router\Route::getIds(
            'windowskeyassociation',
            $find,
            'imageID'
        );
        $this->set('images', (array)$images);
    }
}
