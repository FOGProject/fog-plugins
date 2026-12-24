<?php
/**
 * Slack class.
 *
 * PHP Version 5
 *
 * @category Slack
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  https://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\Slack\Items;

use FOG\Plugins\Slack\Util\SlackException;

/**
 * Slack class.
 *
 * @category Slack
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  https://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class Slack extends \FOG\Base\FOGController
{
    /**
     * The table.
     *
     * @var string
     */
    protected $databaseTable = 'slack';
    /**
     * The fields within the table.
     *
     * @var array
     */
    protected $databaseFields = [
        'id'     => 'sID',
        'token'  => 'sToken',
        'name' => 'sUsername'
    ];
    /**
     * The fields core stores sealed.
     *
     * Core seals these on save and opens them on read; the plugin never
     * does. An older core ignores the property, so the value stays plain.
     *
     * @var array
     */
    protected $sealedFields = ['token'];
    /**
     * The required fields.
     *
     * @var array
     */
    protected $databaseFieldsRequired = [
        'token',
        'name'
    ];
    /**
     * Whether another account already holds this token.
     *
     * Core stores the token sealed, and a sealed value differs on every
     * save, so a UNIQUE index or a SQL comparison cannot find a duplicate.
     * Each stored value is opened and compared here. An older core stores it
     * plain and has no open(), so the stored value is compared as it is.
     *
     * @param string $token     The plain token.
     * @param int    $excludeID The account to leave out (the one being saved).
     *
     * @return bool
     */
    public static function tokenInUse($token, $excludeID = 0)
    {
        $rows = self::$DB->query(
            'SELECT `sID` AS `i`, `sToken` AS `v` FROM `slack`'
        )->fetch(\PDO::FETCH_ASSOC, 'fetch_all')->get();
        // An unchanged value on the row being saved is no new duplicate: a
        // server that already holds a duplicate pair must still be able to
        // edit either row. Checked first, whatever the row order.
        foreach ((array)$rows as $row) {
            if (0 === (int)$excludeID
                || (int)$row['i'] !== (int)$excludeID
            ) {
                continue;
            }
            $own = (string)$row['v'];
            if (class_exists('\FOG\Util\StoredSecret')) {
                $own = (string)\FOG\Util\StoredSecret::open($own);
            }
            if ('' !== $own && hash_equals($own, (string)$token)) {
                return false;
            }
        }
        foreach ((array)$rows as $row) {
            if ((int)$row['i'] === (int)$excludeID) {
                continue;
            }
            $stored = (string)$row['v'];
            if (class_exists('\FOG\Util\StoredSecret')) {
                $stored = (string)\FOG\Util\StoredSecret::open($stored);
            }
            // A value this server cannot open reads '' and is skipped: this
            // check decides no trust, it only refuses a duplicate.
            if ('' !== $stored && hash_equals($stored, (string)$token)) {
                return true;
            }
        }
        return false;
    }
    /**
     * Saves the account, and refuses a token that another account holds.
     *
     * The page and the REST create both end here, so both refuse a
     * duplicate. The UNIQUE index that did it was dropped, because a sealed
     * value cannot be compared by an index.
     *
     * @throws \Exception The token is already linked.
     *
     * @return mixed
     */
    public function save()
    {
        $token = trim((string)$this->get('token'));
        if ('' !== $token
            && static::tokenInUse($token, (int)$this->get('id'))
        ) {
            if (class_exists('\FOG\Exception\DuplicateKey')) {
                throw new \FOG\Exception\DuplicateKey(
                    $this->databaseTable,
                    'token',
                    ['sToken'],
                    ['token']
                );
            }
            throw new \Exception(_('Account already linked'));
        }
        return parent::save();
    }
    /**
     * Get the conversations of the slack you're logging in with.
     *
     * @throws SlackException
     *
     * @return array
     */
    public function getConversations()
    {
        $channels = [];
        $channelnames = $this->call('conversations.list');
        if (!$channelnames['ok']) {
            throw new SlackException(_('Channel call is invalid'));
        }
        foreach ((array)$channelnames['channels'] as $channelname) {
            $channels[] = $channelname['name'];
        }
        natcasesort($channels);
        $channels = array_values($channels ?? []);
        return $channels;
    }
    /**
     * Get the users of the slack you're logging in with.
     *
     * @throws SlackException
     *
     * @return array
     */
    public function getUsers()
    {
        $users = [];
        $usernames = $this->call('users.list');
        if (!$usernames['ok']) {
            throw new SlackException(_('User call is invalid'));
        }
        foreach ((array)$usernames['members'] as $names) {
            if ($names['name'] == 'slackbot') {
                continue;
            }
            $users[] = $names['name'];
        }
        unset($usernames);
        @natcasesort($users);
        $users = array_values((array)$users);
        return (array)$users;
    }
    /**
     * Validates the token.
     *
     * @return bool
     */
    public function verifyToken()
    {
        $testAuth = (new \FOG\Plugins\Slack\Util\SlackHandler($this->get('token')))->call('auth.test');
        return (bool)$testAuth['ok'];
    }
    /**
     * Posts one message to each linked account.
     *
     * The accounts are loaded by id. A getList() row does not serve: the grid
     * columns of AddSlackAPI::customizeDT() put the team name in its id, so
     * the account loaded from that id has no token.
     *
     * @param string $text The message.
     *
     * @return void
     */
    public static function postToAll($text)
    {
        foreach ((array)\FOG\Router\Route::getIds('slack') as $id) {
            // One account that fails stops neither the others nor the event.
            try {
                $Slack = new self($id);
                if (!$Slack->isValid()) {
                    continue;
                }
                $Slack->call(
                    'chat.postMessage',
                    [
                        'channel' => $Slack->get('name'),
                        'text' => $text
                    ]
                );
            } catch (\Throwable $e) {
                error_log(
                    sprintf(
                        'FOG Slack: message to account %d failed: %s',
                        $id,
                        $e->getMessage()
                    )
                );
            }
        }
    }
    /**
     * Call the chat elements.
     *
     * @param string $method How is the message passing.
     * @param array  $args   Any extra arguments sent in.
     *
     * @return mixed
     */
    public function call($method, $args = [])
    {
        if ($method === 'chat.postMessage') {
            // A name that starts with # is a channel, also when it is the same
            // as the user name of the token.
            $name = (string)$this->get('name');
            $username = $this->call('auth.test');
            if (0 === strpos($name, '#')
                || preg_replace('/^@/', '', $name) != $username['user']
            ) {
                $args['username'] = $username['user'];
                $args['as_user'] = true;
            }
        }
        return (new \FOG\Plugins\Slack\Util\SlackHandler($this->get('token')))->call($method, $args);
    }
}
