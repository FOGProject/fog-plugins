<?php
/**
 * Sets the javascript files up for this plugin.
 *
 * PHP version 5
 *
 * @category AddLDAPJS
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\LDAP\Hooks;

/**
 * Sets the javascript files up for this plugin.
 *
 * @category AddLDAPJS
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class AddLDAPJS extends \FOG\Base\Hook
{
    /**
     * The name of this hook.
     *
     * @var string
     */
    public $name = 'AddLDAPJS';
    /**
     * The description.
     *
     * @var string
     */
    public $description = 'Add LDAP JS files.';
    /**
     * For posterity.
     *
     * @var bool
     */
    public $active = true;
    /**
     * What plugin this works against.
     *
     * @var string
     */
    public $node = 'ldap';
    /**
     * Initialize object.
     *
     * @return void
     */
    public function __construct()
    {
        parent::__construct();
        $this->registerInstalled([
            ['PAGE_JS_FILES', 'injectJSFiles'],
        ]);
    }
    /**
     * The files we need to inject.
     *
     * @param mixed $arguments The arguments to modify.
     *
     * @return void
     */
    public function injectJSFiles($arguments)
    {
        // role/usergroup carry the injected LDAP Groups association tab, so
        // they need this plugin's JS on a page that is not its own node.
        $this->injectPluginJS($arguments, [
            'ldap' => ['fallback' => true],
            'ldapgroup' => ['fallback' => true],
            'report' => ['secondary' => true, 'fallback' => true],
            'role' => ['secondary' => true],
            'usergroup' => ['secondary' => true],
            // The user edit page carries the injected directory links tab.
            'user' => ['secondary' => true],
        ]);
        // The template select and the domain are on the create and edit pages and, through
        // the create modal, on the list.
        global $node;
        if ('ldap' === $node) {
            foreach (['template', 'domain'] as $script) {
                $arguments['files'][] = \FOG\Items\Plugin::bundledWebRoot()
                    . "{$this->node}/js/fog.ldap.$script.js";
            }
        }
    }
}
