<?php
/**
 * The OU class.
 *
 * PHP version 5
 *
 * @category OU
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\OU\Items;

/**
 * The OU class.
 *
 * @category OU
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class OU extends \FOG\Base\FOGController
{
    /**
     * The location table
     *
     * @var string
     */
    protected $databaseTable = 'ou';
    /**
     * The location table fields and common names
     *
     * @var array
     */
    protected $databaseFields = [
        'id' => 'ouID',
        'name' => 'ouName',
        'description' => 'ouDesc',
        'createdBy' => 'ouCreatedBy',
        'createdTime' => 'ouCreatedTime',
        'ou' => 'ouDN'
    ];
    /**
     * The required fields
     *
     * @var array
     */
    protected $databaseFieldsRequired = [
        'name',
        'ou'
    ];
    /**
     * Additional fields.
     *
     * @var array
     */
    protected $additionalFields = [
        'hosts'
    ];
    /**
     * Destroy this particular object.
     *
     * A core with one delete path (fogproject#3158) deletes the OU by id
     * through Route::deletemass(), and OUDeleteMassItems removes the host
     * links inside that delete, so Recently Deleted keeps a copy of them.
     * An older core deletes the row directly, so this method keeps doing
     * the cleanup there.
     *
     * @param string $key the key to destroy for match
     *
     * @return bool
     */
    public function destroy($key = 'id')
    {
        // key() maps a column name, such as ouID, to 'id', as core does.
        $deferKey = $key ?: 'id';
        if ('id' === $this->key($deferKey)
            && method_exists(\FOG\Base\FOGController::class, 'destroysThroughDeleteMass')
            && \FOG\Base\FOGController::destroysThroughDeleteMass('ou')
        ) {
            return parent::destroy($key);
        }
        \FOG\Router\Route::deletemass(
            'ouassociation',
            ['ouID' => $this->get('id')]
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
            ->assocSetter('OU', 'host')
            ->load();
    }
    /**
     * Add host to the location.
     *
     * @param array $addArray the items to add.
     *
     * @return object
     */
    public function addHost($addArray)
    {
        return $this->addRemItem(
            'hosts',
            (array)$addArray,
            'merge'
        );
    }
    /**
     * Remove host from the location.
     *
     * @param array $removeArray the items to remove.
     *
     * @return object
     */
    public function removeHost($removeArray)
    {
        return $this->addRemItem(
            'hosts',
            (array)$removeArray,
            'diff'
        );
    }
    /**
     * Loads the locations hosts.
     *
     * @return void
     */
    protected function loadHosts()
    {
        $this->_loadHostIds(
            'ouassociation',
            ['OUID' => $this->get('id')],
            'hostID'
        );
    }
}
