<?php
/**
 * Injects ntfy stuff into the api system.
 *
 * PHP version 5
 *
 * @category AddNtfyAPI
 * @package  FOGProject
 * @author   Tony Lam <tonylam5349@gmail.com>
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\Ntfy\Hooks;

/**
 * Injects ntfy stuff into the api system.
 *
 * @category AddNtfyAPI
 * @package  FOGProject
 * @author   Tony Lam <tonylam5349@gmail.com>
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class AddNtfyAPI extends \FOG\Base\Hook
{
    /**
     * The name of the hook.
     *
     * @var string
     */
    public $name = 'AddNtfyAPI';
    /**
     * The description.
     *
     * @var string
     */
    public $description = 'Add ntfy stuff into the api system.';
    /**
     * For posterity.
     *
     * @var bool
     */
    public $active = true;
    /**
     * The node the hook works with.
     *
     * @var string
     */
    public $node = 'ntfy';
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
            ['API_SENSITIVE_FIELDS', 'declareSensitiveFields'],
        ]);
    }
    /**
     * Declares the ntfy credentials as a secret that the API never sends.
     *
     * The class is in $validClasses, so without this an API answer holds the
     * token or "user:pass" of each row for any caller with ntfy.view. Only
     * the sender reads the value, through the model (see NtfyExtends). The
     * audit trail reads this registry too, so it keeps no old value.
     *
     * @param mixed $arguments The tier maps to modify.
     *
     * @return void
     */
    public function declareSensitiveFields($arguments)
    {
        $arguments['always'][$this->node][] = 'credentials';
    }
    /**
     * Declares the path of the ntfy topics on /api/v2.
     *
     * @param mixed $arguments The arguments to modify.
     *
     * @return void
     */
    public function declareClassPolicy($arguments)
    {
        $arguments['policies'][$this->node] = ['v2Path' => 'ntfy-topics'];
    }
    /**
     * This function injects ntfy elements for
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
