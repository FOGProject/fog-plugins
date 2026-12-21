<?php
/**
 * Page presenter for pushbullet plugin
 *
 * PHP version 5
 *
 * @category PushbulletManagement
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\Pushbullet\Pages;

/**
 * Page presenter for pushbullet plugin
 *
 * @category PushbulletManagement
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class PushbulletManagement extends \FOG\Base\FOGPage
{
    /**
     * The node name
     *
     * @var string
     */
    public $node = 'pushbullet';
    /**
     * The initializer for the page.
     *
     * @param string $name the name of the page
     *
     * @return void
     */
    public function __construct($name = '')
    {
        $this->name = _('Pushbullet Management');
        parent::__construct($this->name);
        $this->headerData = [
            _('Name'),
            _('Email'),
        ];
        $this->attributes = [
            [],
            []
        ];
    }
    /**
     * Builds the create-form fields (shared by add() and addModal()).
     *
     * @return array
     */
    protected function _addFields()
    {
        $apiToken = filter_input(INPUT_POST, 'apiToken');

        $labelClass = 'col-sm-3 col-form-label';

        return [
            self::makeLabel(
                $labelClass,
                'apiToken',
                _('Access token')
            ) => self::makeInput(
                'form-control pushbullettoken-input',
                'apiToken',
                _('Pushbullet Token'),
                'text',
                'apiToken',
                $apiToken,
                true
            )
        ];
    }
    /**
     * Presents for creating a new link
     *
     * @return void
     */
    public function add()
    {
        $this->renderAddForm(
            'pushbullet',
            _('Link Pushbullet Account'),
            'PUSHBULLET_ADD_FIELDS',
            'Pushbullet'
        );
    }
    /**
     * Presents for creating a new link
     *
     * @return void
     */
    public function addModal()
    {
        $this->renderAddModalForm(
            'pushbullet',
            'PUSHBULLET_ADD_FIELDS',
            'Pushbullet'
        );
    }
    /**
     * Whether an account already holds this token.
     *
     * Core stores the token sealed, and a sealed value differs on every
     * save, so a SQL comparison (exists()) never matches. Each stored value
     * is opened and compared here. An older core stores it plain, and open()
     * is absent there, so the stored value is compared as it is.
     *
     * @param string $token The plain token.
     *
     * @return bool
     */
    private static function _tokenInUse($token)
    {
        $rows = self::$DB->query(
            'SELECT `pToken` AS `v` FROM `pushbullet`'
        )->fetch(\PDO::FETCH_ASSOC, 'fetch_all')->get();
        foreach ((array)$rows as $row) {
            $stored = (string)$row['v'];
            if (class_exists('\FOG\Util\StoredSecret')) {
                $stored = (string)\FOG\Util\StoredSecret::open($stored);
            }
            if ('' !== $stored && hash_equals($stored, (string)$token)) {
                return true;
            }
        }
        return false;
    }
    /**
     * Actually insert the new object
     *
     * @return void
     */
    public function addPost()
    {
        $this->handleAddPost(
            'Pushbullet',
            'PUSHBULLET_ADD',
            _('Account successfully added!'),
            _('Link Pushbullet Account Success'),
            _('Link Pushbullet Account Fail'),
            function (&$serverFault) {
                $token = trim(
                    filter_input(INPUT_POST, 'apiToken')
                );
                if (self::_tokenInUse($token)) {
                    throw new \Exception(_('Account already linked'));
                }
                $userInfo = (new \FOG\Plugins\Pushbullet\Util\PushbulletHandler($token))->getUserInformation();
                $Pushbullet = (new \FOG\Plugins\Pushbullet\Items\Pushbullet())
                    ->set('token', $token)
                    ->set('name', $userInfo->name)
                    ->set('email', $userInfo->email);
                if (!$Pushbullet->save()) {
                    $serverFault = true;
                    throw new \Exception(_('Add pushbullet account failed!'));
                }
                $userInfo->pushNote(
                    '',
                    'FOG',
                    _('Account linked')
                );
                return $Pushbullet;
            }
        );
    }
}
