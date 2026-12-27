<?php
/**
 * Injects wol broadcast stuff into the api system.
 *
 * PHP version 5
 *
 * @category AddWOLBroadcastAPI
 * @package  FOGProject
 * @author   Fernando Gietz <fernando.gietz@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\WOLBroadcast\Hooks;

/**
 * Injects wol broadcast stuff into the api system.
 *
 * @category AddWOLBroadcastAPI
 * @package  FOGProject
 * @author   Fernando Gietz <fernando.gietz@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class AddWOLBroadcastAPI extends \FOG\Base\Hook
{
    /**
     * The name of the hook.
     *
     * @var string
     */
    public $name = 'AddWOLBroadcastAPI';
    /**
     * The hook description.
     *
     * @var string
     */
    public $description = 'Add WOL Broadcast stuff into the api system.';
    /**
     * For posterity.
     *
     * @var bool
     */
    public $active = true;
    /**
     * The node this plugin works from.
     *
     * @var string
     */
    public $node = 'wolbroadcast';
    /**
     * Initialize object.
     *
     * @return void
     */
    public function __construct()
    {
        parent::__construct();
        $this->registerInstalled([
            ['API_VALID_CLASSES', 'injectAPIElements'],
            ['API_CLASS_POLICY', 'declareClassPolicy'],
        ]);
    }
    /**
     * Declares the path of the WOL broadcasts on /api/v2.
     *
     * @param mixed $arguments The arguments to modify.
     *
     * @return void
     */
    public function declareClassPolicy($arguments)
    {
        $arguments['policies'][$this->node] = ['v2Path' => 'wol-broadcasts'];
    }
    /**
     * This function injects site elements for
     * api access.
     *
     * @param mixed $arguments The arguments to modify.
     *
     * @return void
     */
    public function injectAPIElements($arguments)
    {
        $arguments['validClasses'][] = $this->node;
    }
}
