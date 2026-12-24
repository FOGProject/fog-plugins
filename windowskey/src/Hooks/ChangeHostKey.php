<?php
/**
 * Adds the windows key in the image to the host on
 * deploy completion.
 *
 * PHP version 5
 *
 * @category ChangeHostKey
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\WindowsKey\Hooks;

/**
 * Adds the windows key in the image to the host on
 * deploy completion.
 *
 * @category ChangeHostKey
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class ChangeHostKey extends \FOG\Base\Hook
{
    /**
     * The name of this hook.
     *
     * @var string
     */
    public $name = 'ChangeHostKey';
    /**
     * The description of this hook.
     *
     * @var string
     */
    public $description = 'Add the image associated key to the host.';
    /**
     * The active flag (always true but for posterity)
     *
     * @var bool
     */
    public $active = true;
    /**
     * THe node this hook enacts with.
     *
     * @var string
     */
    public $node = 'windowskey';
    /**
     * Initialize object.
     *
     * @return void
     */
    public function __construct()
    {
        parent::__construct();
        $this->registerInstalled([
            ['HOST_TASKING_COMPLETE', 'changeHostProductKey'],
        ]);
    }
    /**
     * Changes the host's product key
     *
     * @param mixed $arguments The arguments to change.
     *
     * @return void
     */
    public function changeHostProductKey($arguments)
    {
        if (!$arguments['Task']->isDeploy()) {
            return;
        }
        // The task of an edition names the image that holds the WIM file. The
        // key belongs to the image that was picked (fogproject#3571). An older
        // core has no editions. An edition that is deleted has no key.
        $Image = method_exists('\\FOG\\Util\\WimEdition', 'shownImage')
            ? \FOG\Util\WimEdition::shownImage($arguments['Task'])
            : $arguments['Task']->getImage();
        $imageID = (int)$Image->get('id');
        if ($imageID < 1) {
            return;
        }
        $find = ['imageID' => $imageID];
        $windowskeys = \FOG\Router\Route::getIds(
            'windowskeyassociation',
            $find,
            'windowskeyID'
        );

        $cnt = count($windowskeys ?: []);
        if ($cnt !== 1) {
            return;
        }
        // Read the key through the model. Route::getIds() refuses a
        // sensitive field, and on the web SAPI that refusal exits 400 and
        // ends deploy completion (fog-plugins#58).
        $windowskey = $this->loadKey(array_shift($windowskeys));
        // A sealed key that this server cannot open (stored.key is missing
        // or is another server's, fogproject#3156) reads as ''. Writing that
        // would erase the host's product key. An older core has no sealed
        // fields and no such method.
        if (method_exists($windowskey, 'isSealedUnreadable')
            && $windowskey->isSealedUnreadable('key')
        ) {
            return;
        }
        $productKey = trim(
            \FOG\Plugins\WindowsKey\Items\WindowsKey::decodeStoredKey(
                $windowskey->get('key')
            )
        );
        $arguments['Host']->set('productKey', $productKey)->save();
    }
    /**
     * Loads the Windows key model. A seam, so a test can supply the model.
     *
     * @param mixed $id The Windows key id.
     *
     * @return \FOG\Plugins\WindowsKey\Items\WindowsKey
     */
    protected function loadKey($id)
    {
        return new \FOG\Plugins\WindowsKey\Items\WindowsKey($id);
    }
}
