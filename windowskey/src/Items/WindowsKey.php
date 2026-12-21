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
     * Destroy this particular object.
     *
     * @param string $key the key to destroy for match
     *
     * @return bool
     */
    public function destroy($key = 'id')
    {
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
