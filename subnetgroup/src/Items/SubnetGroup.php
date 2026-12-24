<?php
/**
 * Subnet Group plugin
 *
 * PHP version 5
 *
 * @category SubnetGroup
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @author   sctt <none@none.org>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\SubnetGroup\Items;

/**
 * Subnet Group plugin
 *
 * @category SubnetGroup
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @author   sctt <none@none.org>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class SubnetGroup extends \FOG\Base\FOGController
{
    /**
     * The table name.
     *
     * @var string
     */
    protected $databaseTable = 'subnetgroup';
    /**
     * The table fields.
     *
     * @var array
     */
    protected $databaseFields = [
        'id' => 'sgID',
        'name' => 'sgName',
        'groupID' => 'sgGroupID',
        'subnets' => 'sgSubnets'
    ];
    /**
     * The required fields.
     *
     * @var array
     */
    protected $databaseFieldsRequired = [
        'name',
        'groupID',
        'subnets'
    ];
    /**
     * Additional fields
     *
     * @var array
     */
    protected $additionalFields = [
        'group'
    ];
    /**
     * Database -> Class field relationships.
     *
     * @var array
     */
    protected $databaseFieldClassRelationships = [
        'Group' => [
            'id',
            'groupID',
            'group'
        ]
    ];
    /**
     * Whether every entry of a comma separated list is a CIDR subnet:
     * a.b.c.d/0-32, with each octet 0-255 and no leading zero, which
     * ip2long() does not read. Spaces around an entry are fine.
     *
     * The add page, the edit page, save() and the client check-in hook all
     * ask here, so they cannot disagree.
     *
     * @param mixed $subnets The list, or one entry.
     *
     * @return bool
     */
    public static function isValidSubnetList($subnets)
    {
        if (!is_string($subnets)) {
            return false;
        }
        foreach (explode(',', $subnets) as $entry) {
            $parts = explode('/', trim($entry));
            if (2 !== count($parts)
                || false === filter_var($parts[0], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)
                || 1 !== preg_match('/^(3[0-2]|[12]?[0-9])\z/', $parts[1])
            ) {
                return false;
            }
        }
        return true;
    }
    /**
     * Refuses a list that isValidSubnetList() does not accept.
     *
     * @param mixed $subnets The list.
     *
     * @throws \Exception The list is not valid.
     *
     * @return void
     */
    public static function assertSubnetList($subnets)
    {
        if (!self::isValidSubnetList($subnets)) {
            throw new \Exception(
                _('Please enter a valid CIDR subnet.')
                . ' '
                . _('Can be a comma seperated list.')
            );
        }
    }
    /**
     * Stores the subnet group, and refuses an invalid subnet list.
     *
     * The pages, the import and the REST API all end here. A bad entry stops
     * client check-in and boot, or matches every host.
     *
     * @throws \Exception The list is not valid.
     *
     * @return mixed
     */
    public function save()
    {
        self::assertSubnetList($this->get('subnets'));
        return parent::save();
    }
}
