<?php
/**
 * The ntfy database and object definer
 *
 * PHP version 5
 *
 * @category Ntfy
 * @package  FOGProject
 * @author   Tony Lam <tonylam5349@gmail.com>
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\Ntfy\Items;

/**
 * The ntfy database and object definer
 *
 * @category Ntfy
 * @package  FOGProject
 * @author   Tony Lam <tonylam5349@gmail.com>
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class Ntfy extends \FOG\Base\FOGController
{
    /**
     * The ntfy table.
     *
     * @var string
     */
    protected $databaseTable = 'ntfy';
    /**
     * The database fields and commonized items.
     *
     * @var array
     */
    protected $databaseFields = [
        'id' => 'nID',
        'serverURL' => 'nServerURL',
        'topicEndpoint' => 'nTopicEndpoint',
        'credentials' => 'nCredentials',
    ];
    /**
     * The fields core stores sealed.
     *
     * Core seals these on save and opens them on read; the plugin never
     * does. An older core ignores the property, so the value stays plain.
     *
     * @var array
     */
    protected $sealedFields = ['credentials'];
    /**
     * The required fields
     *
     * @var array
     */
    protected $databaseFieldsRequired = [
        'serverURL',
        'topicEndpoint',
    ];
}
