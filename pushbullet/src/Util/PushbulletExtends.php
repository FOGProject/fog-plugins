<?php
/**
 * The base class of pushbullet elements
 *
 * Extends the pushbullet elements into the event class.
 *
 * PHP version 5
 *
 * @category PushbulletExtends
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @author   Joe Schmitt <jbob182@gmail.com>
 * @license  http://opensource.org/license/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\Pushbullet\Util;

/**
 * The base class of pushbullet elements
 *
 * Extends the pushbullet elements into the event class.
 *
 * @category PushbulletExtends
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @author   Joe Schmitt <jbob182@gmail.com>
 * @license  http://opensource.org/license/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
abstract class PushbulletExtends extends \FOG\Base\Event
{
    /**
     * The name of the pushbullet
     *
     * @var string
     */
    protected $name;
    /**
     * The description
     *
     * @var string
     */
    protected $description;
    /**
     * The event loop
     *
     * @var mixed
     */
    protected static $eventloop;
    /**
     * The elements to use
     *
     * @var mixed
     */
    protected static $elements;
    /**
     * The short description
     *
     * @var mixed
     */
    protected static $shortdesc;
    /**
     * The message
     *
     * @var mixed
     */
    protected static $message;
    /**
     * The item is active
     *
     * @var bool
     */
    public $active;
    /**
     * Initialize the class item
     *
     * @return void
     */
    public function __construct()
    {
        parent::__construct();
        self::$eventloop = function (&$Pushbullet) {
            // Some events (e.g. login failure) carry no host, so HostName
            // may be absent -- build the title without a leading space.
            $hostName = self::$elements['HostName'] ?? '';
            $title = trim(
                sprintf(
                    '%s %s',
                    $hostName,
                    _(self::$shortdesc)
                )
            );
            // One account that fails stops neither the others nor the event.
            // The log names the account, never its token.
            try {
                $response = (new \FOG\Plugins\Pushbullet\Util\PushbulletHandler($Pushbullet->token))->pushNote(
                    '',
                    $title,
                    _(self::$message)
                );
            } catch (\Throwable $e) {
                error_log(
                    sprintf(
                        'FOG Pushbullet: push to %s failed: %s',
                        $Pushbullet->name,
                        $e->getMessage()
                    )
                );
                return;
            }
            // A refused token answers with an "error" object, and a failed
            // connection decodes to null. Neither one throws.
            if (!is_object($response) || isset($response->error)) {
                error_log(
                    sprintf(
                        'FOG Pushbullet: push to %s failed: %s',
                        $Pushbullet->name,
                        $response->error->message ?? _('no response from server')
                    )
                );
            }
        };
    }
    /**
     * Perform action
     *
     * @param string $event the event to enact
     * @param mixed  $data  the data
     *
     * @return void
     */
    public function onEvent($event, $data)
    {
        self::$elements = $data;
        $Pushbullets = \FOG\Router\Route::getList('pushbullet');
        // Invoke the closure stored in the static property. Calling
        // self::$eventloop($x) directly is parsed as a static method named
        // by a local variable, not as invoking the closure.
        $eventloop = self::$eventloop;
        foreach ($Pushbullets as &$Pushbullet) {
            $eventloop($Pushbullet);
            unset($Pushbullet);
        }
    }
}
