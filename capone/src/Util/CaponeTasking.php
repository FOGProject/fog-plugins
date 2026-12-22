<?php
/**
 * This is only used for capone plugin.
 *
 * PHP version 5
 *
 * @category CaponeTasking
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\Capone\Util;

/**
 * This is only used for capone plugin.
 *
 * @category CaponeTasking
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class CaponeTasking extends \FOG\Base\FOGBase
{
    /**
     * The actions supported fog capone.
     *
     * @var array
     */
    protected $actions = [
        'dmi',
        'imagelookup'
    ];
    /**
     * The image types so capone follows.
     *
     * @var array
     */
    protected $imgTypes = [
        1 => 'n',
        2 => 'mps',
        3 => 'mpa',
        4 => 'dd'
    ];
    /**
     * The base64 line for one image, or null when core refuses its path.
     *
     * FOS reads only encoded image lines from this endpoint, so the reason
     * goes to the server's error log, never to the response.
     *
     * @param object $Image       the image
     * @param object $StorageNode the node the deploy policy selected
     * @param array  $imgTypes    image type id => FOS type letter
     *
     * @return string|null
     */
    public static function encodedLine($Image, $StorageNode, array $imgTypes)
    {
        try {
            return base64_encode(self::imageLine($Image, $StorageNode, $imgTypes));
        } catch (\RuntimeException $e) {
            error_log(sprintf(
                'FOG Capone: image %s on node %s skipped: %s',
                $Image->get('path'),
                $StorageNode->get('ip'),
                $e->getMessage()
            ));
            return null;
        }
    }
    /**
     * Builds the unencoded line FOS reads for one Capone image.
     *
     * Fields: path|osid|type|parttype|format|storage|storageip|osfamily.
     * Fields 1-7 keep their order because an old FOS reads them by position
     * and ignores a field it does not know. The eighth is the OS family, so
     * FOS can place an osid it has no table entry for. It is empty when core
     * has no Image::getOSFamily() (before fogproject#2085), which FOS reads
     * as "not sent". This lives in its own static method because the
     * constructor reads filter_input() and builds its own Image, so a test
     * cannot drive it (FOGProject/fog-plugins#43).
     *
     * @param object $Image       the image
     * @param object $StorageNode the storage node the image comes from
     * @param array  $imgTypes    image type id => FOS type name
     *
     * @return string
     */
    public static function imageLine($Image, $StorageNode, array $imgTypes)
    {
        $strSetup = '%s|%s|%s|%s|%s|%s|%s|%s';
        $family = method_exists($Image, 'getOSFamily') ?
            $Image->getOSFamily() :
            '';
        $resolver = 'FOG\Util\StoragePaths';
        $root = method_exists($resolver, 'resolve') ?
            $resolver::resolve($Image, $StorageNode)['path'] :
            $StorageNode->get('path');
        return sprintf(
            $strSetup,
            $Image->get('path'),
            $Image->get('osID'),
            $imgTypes[$Image->get('imageTypeID')],
            $Image->getPartitionType(),
            (int)$Image->get('format'),
            sprintf(
                '%s:%s',
                $StorageNode->get('ip'),
                $root
            ),
            $StorageNode->get('ip'),
            $family
        );
    }
    /**
     * The storage node FOS reads one Capone image from, or null to skip it.
     *
     * The image id lets the core's image deploy policy steer the pick
     * (fogproject#2429): under Require Verified only a node with a verified
     * copy is offered, and a group with none throws DeployRefused. That image
     * is then left out of the listing, as an image with no valid node already
     * is, rather than handed to FOS from an unverified copy. FOS reads the
     * answer as base64 lines and cannot show a reason, so the reason goes to
     * the server's error log.
     *
     * Capone hands FOS the node, so it checks the final node, as every core
     * hand-off does: a listener of the core's OPTIMAL_STORAGE_NODE event can
     * replace the node after the filter.
     *
     * A core without the policy ignores the extra argument, has no
     * DeployPolicy to call, and picks as before. The classes are named as
     * strings so the plugin loads on such a core.
     *
     * @param object $Image the image
     *
     * @return object|null
     */
    public static function nodeFor($Image)
    {
        try {
            $StorageNode = $Image
                ->getStorageGroup()
                ->getOptimalStorageNode((int)$Image->get('id'));
            $policy = 'FOG\Util\DeployPolicy';
            if ($StorageNode && method_exists($policy, 'assertNodeVerified')) {
                $policy::assertNodeVerified($Image, $StorageNode);
            }
            return $StorageNode;
        } catch (\Exception $e) {
            if (is_a($e, 'FOG\Exception\DeployRefused')) {
                error_log('FOG Capone: ' . $e->getMessage());
                return null;
            }
            throw $e;
        }
    }
    /**
     * Initializes the Capone tasking class.
     *
     * @return void
     */
    public function __construct()
    {
        parent::__construct();
        $action = filter_input(INPUT_POST, 'action');
        switch ($action) {
            case 'dmi':
                echo self::getSetting('FOG_PLUGIN_CAPONE_DMI');
                break;
            case 'imagelookup':
                $key = filter_input(INPUT_POST, 'key');
                if (!$key) {
                    break;
                }
                try {
                    ob_start();
                    $capones = \FOG\Router\Route::getList(
                        'capone',
                        ['key' => $key]
                    );
                    foreach ($capones as &$Capone) {
                        $Image = new \FOG\Items\Image($Capone->imageID);
                        $OS = $Image->getOS();
                        $StorageNode = self::nodeFor($Image);
                        if (!$Image->isValid()
                            || !$OS->isValid()
                            || !$StorageNode
                            || !$StorageNode->isValid()
                        ) {
                            continue;
                        }
                        $line = self::encodedLine($Image, $StorageNode, $this->imgTypes);
                        if (null === $line) {
                            continue;
                        }
                        printf("%s\n", $line);
                        unset($Capone);
                    }
                    throw new \Exception(
                        (
                            ob_get_contents() ?
                            ob_get_clean() :
                            base64_encode('')
                        )
                    );
                } catch (\Exception $e) {
                    echo $e->getMessage();
                }
        }
    }
}
