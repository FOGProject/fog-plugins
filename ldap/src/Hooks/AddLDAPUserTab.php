<?php
/**
 * Shows and removes the directory links of an account on the user edit page.
 *
 * PHP version 7.4+
 *
 * @category AddLDAPUserTab
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\LDAP\Hooks;

use FOG\Plugins\LDAP\Items\LDAP;
use FOG\Plugins\LDAP\Items\LDAPIdentity;
use FOG\Plugins\LDAP\Items\LDAPPastLink;
use FOG\Plugins\LDAP\Util\LDAPDatabase;

/**
 * Shows and removes the directory links of an account on the user edit page.
 *
 * The core page ignores a tab it does not know, so the POST arrives at
 * USER_EDIT_SUCCESS and has changed nothing. LDAPIdentity holds the rules.
 *
 * @category AddLDAPUserTab
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class AddLDAPUserTab extends \FOG\Base\Hook
{
    /**
     * The tab id, which the POST carries back.
     *
     * @var string
     */
    const TAB = 'user-ldapidentity';
    /**
     * The name of this hook.
     *
     * @var string
     */
    public $name = 'AddLDAPUserTab';
    /**
     * The description of this hook.
     *
     * @var string
     */
    public $description = 'Show and remove directory links on the user page';
    /**
     * The active flag.
     *
     * @var bool
     */
    public $active = true;
    /**
     * The node to enact upon.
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
            ['PLUGINS_INJECT_TABDATA', 'injectTabData'],
            ['USER_EDIT_SUCCESS', 'editSuccess'],
            // Only a FOG that keeps an off of an administrator fires this.
            ['USER_API_LIMIT', 'apiLimit'],
        ]);
    }
    /**
     * Says that the next sign-in can turn API access off again, when an
     * administrator turned it on and "Allow API" is off.
     *
     * Counts the servers that the account is linked to, or every server when
     * it has no link. The sentence is text and not HTML.
     *
     * @param mixed $arguments The user, and the notes to add to.
     *
     * @return void
     */
    public function apiLimit($arguments)
    {
        $user = $arguments['User'];
        if (LDAPPluginHook::AUTH_SOURCE !== trim((string)$user->get('authsource'))) {
            return;
        }
        try {
            $linked = array_column(LDAPIdentity::forUser($user->get('id')), 'serverID');
            $servers = LDAPDatabase::readRows(
                'SELECT `lsID` AS `id`, `lsName` AS `name`, `lsAllowAPI` AS `allowapi` '
                . 'FROM `LDAPServers` ORDER BY `lsID`',
                []
            );
        } catch (\Exception $e) {
            // The user is saved, and a guess would not help.
            error_log('FOG LDAP: no note about API access: ' . $e->getMessage());
            return;
        }
        if ($linked) {
            $servers = array_filter($servers, static function ($row) use ($linked) {
                return in_array($row['id'], $linked);
            });
        }
        $off = array_filter($servers, static function ($row) {
            return !$row['allowapi'];
        });
        if (!$off) {
            return;
        }
        $isAll = count($off) === count($servers);
        if (!\FOG\Auth\Authorization::can('ldap.view')) {
            $arguments['notes'][] = $isAll
                ? _('API access is on now. "Allow API" is off on the sign-in server, so the next sign-in of this user turns it off again.')
                : _('API access is on now. "Allow API" is off on the sign-in server, so a sign-in through it can turn it off again.');
            return;
        }
        if (1 === count($off)) {
            $text = $isAll
                /* translators: %s is the name of an LDAP server */
                ? _('API access is on now. "Allow API" is off on the LDAP server %s, so the next sign-in of this user turns it off again.')
                /* translators: %s is the name of an LDAP server */
                : _('API access is on now. "Allow API" is off on the LDAP server %s, so a sign-in through it can turn it off again.');
        } else {
            $text = $isAll
                /* translators: %s is a list of names of LDAP servers */
                ? _('API access is on now. "Allow API" is off on the LDAP servers %s, so the next sign-in of this user turns it off again.')
                /* translators: %s is a list of names of LDAP servers */
                : _('API access is on now. "Allow API" is off on the LDAP servers %s, so a sign-in through one of them can turn it off again.');
        }
        $arguments['notes'][] = sprintf($text, implode(', ', array_column($off, 'name')));
    }
    /**
     * Adds the tab when the account has a link, or had one.
     *
     * @param mixed $arguments The arguments to change.
     *
     * @return void
     */
    public function injectTabData($arguments)
    {
        global $node;
        if ('user' !== $node || !\FOG\Auth\Authorization::can('*')) {
            return;
        }
        $user = $arguments['obj'];
        try {
            $links = LDAPIdentity::forUser($user->get('id'));
            $pasts = LDAPPastLink::forUser($user->get('id'));
            $domains = $links ? LDAP::domains() : [];
        } catch (\Exception $e) {
            // The page of the user must open without the tab.
            error_log('FOG LDAP: no Directory Links tab: ' . $e->getMessage());
            return;
        }
        if (!$links && !$pasts) {
            return;
        }
        $arguments['pluginsTabData'][] = [
            'name' => _('Directory Links'),
            'id' => self::TAB,
            'generator' => function () use ($user, $links, $pasts, $domains) {
                $this->renderTab($user, $links, $pasts, $domains);
            }
        ];
    }
    /**
     * What the dialog says, by what happens after the removal.
     *
     * @return array HTML
     */
    private static function _dialogTexts()
    {
        $other = '<p>' . _('If the account has a link to another LDAP server, that server must accept the same sign-in. To let a new directory entry use the account, remove every link that belongs to the old one.') . '</p>';
        $owner = '<p class="mb-0">' . _('Remove a link only when the username still belongs to the person who owns this account. If somebody else has the username now, delete the account.') . '</p>';
        $release = '<p class="mb-0">' . _('This table then shows a past link. Remove it too to release the account.') . '</p>';
        return [
            'reserved' => '<p>' . _('The account stays reserved for the person of this link. Only the same directory entry, at an LDAP server with the same domain, can sign in and get the link back. The account keeps its roles and its API tokens.') . '</p>' . $release,
            'open' => '<p>' . _('The next person who signs in with this username at this LDAP server gets this account, with its roles. The API tokens of the account stay valid.') . '</p>' . $other . $owner,
            'past' => '<p>' . _('This releases the account. After that, the next person who signs in with this username can get this account, with its roles. The API tokens of the account stay valid.') . '</p>'
                . '<p>' . _('If this table shows other links, remove them too.') . '</p>' . $owner
        ];
    }
    /**
     * One row of the table.
     *
     * @param array  $row   a link or a past link
     * @param string $where HTML: the server, or what is left of it
     * @param string $key   the POST key: linkid or pastid
     * @param string $text  a key of _dialogTexts()
     *
     * @return void
     */
    private static function _renderRow(array $row, $where, $key, $text)
    {
        $id = (int)$row['id'];
        echo '<tr><td class="text-break">' . $where . '</td>';
        foreach (['name', 'external', 'createdTime'] as $column) {
            echo '<td class="text-break">' . \Initiator::e($row[$column]) . '</td>';
        }
        echo '<td>' . \FOG\Base\FOGPage::makeButton(
            self::TAB . '-remove-' . $key . '-' . $id,
            _('Remove'),
            'btn btn-danger float-start ldap-link-remove',
            'type="button" data-key="' . $key . '" data-id="' . $id . '" data-text="' . $text . '"'
        ) . '</td></tr>';
    }
    /**
     * Renders the links and the past links.
     *
     * @param User  $user    the user being edited
     * @param array $links   rows from LDAPIdentity::forUser()
     * @param array $pasts   rows from LDAPPastLink::forUser()
     * @param array $domains the domains from LDAP::domains()
     *
     * @return void
     */
    public function renderTab($user, array $links, array $pasts, array $domains)
    {
        echo '<div class="card card-primary card-outline">';
        echo '<div class="card-header">';
        echo '<h4 class="card-title">' . _('Linked Directory Entries') . '</h4>';
        if ($links) {
            echo '<p class="form-text">' . _('Only these directory entries can sign in to this FOG account, also when another entry gets the username.') . '</p>';
        }
        if ($pasts) {
            echo '<p class="form-text">' . _('A past link is a link that was removed, alone or with its LDAP server. When it has a domain, the account stays reserved for that person until you remove the past link. Without a domain, it reserves nothing.') . '</p>';
        }
        echo '</div>';
        echo '<div class="card-body">';
        echo '<table id="' . self::TAB . '-table" class="table table-bordered table-striped">';
        echo '<thead><tr class="header">';
        foreach (
            [
                _('LDAP Server'),
                _('Username'),
                _('External ID'),
                $links ? ($pasts ? _('Linked or Removed On') : _('Linked On')) : _('Removed On'),
                _('Action')
            ] as $heading
        ) {
            echo '<th scope="col">' . $heading . '</th>';
        }
        echo '</tr></thead><tbody>';
        foreach ($links as $row) {
            $where = \Initiator::e($row['server'])
                . '<br><small class="text-body-secondary text-break">' . \Initiator::e($row['address']) . '</small>';
            $text = isset($domains[(int)$row['serverID']]) ? 'reserved' : 'open';
            self::_renderRow($row, $where, 'linkid', $text);
        }
        foreach ($pasts as $row) {
            $where = '' === (string)$row['domain']
                ? _('Past link, no domain')
                /* translators: %s is a domain, such as example.com */
                : sprintf(_('Past link, domain %s'), \Initiator::e($row['domain']));
            $where .= '<br><small class="text-body-secondary">' . _('The LDAP server or the link was removed.') . '</small>';
            self::_renderRow($row, $where, 'pastid', 'past');
        }
        echo '</tbody></table>';
        $texts = '';
        foreach (self::_dialogTexts() as $key => $html) {
            $texts .= '<div class="ldap-link-text d-none" data-text="' . $key . '">' . $html . '</div>';
        }
        echo '</div>';
        echo '<div class="card-footer">' . \FOG\Base\FOGPage::makeModal(
            'ldapLinkRemoveModal',
            '<h4 class="modal-title">' . _('Remove Directory Link') . '</h4>',
            $texts,
            \FOG\Base\FOGPage::makeButton(
                'ldapLinkRemoveCancel',
                _('Cancel'),
                'btn btn-outline-secondary float-start',
                'type="button" data-bs-dismiss="modal"'
            )
            . \FOG\Base\FOGPage::makeButton(
                'ldapLinkRemoveConfirm',
                _('Remove'),
                'btn btn-danger float-end',
                'type="button" method="post" action="'
                . \FOG\Base\FOGPage::makeTabUpdateURL(self::TAB, $user->get('id')) . '"'
            )
        ) . '</div>';
        echo '</div>';
    }
    /**
     * Removes a link or a past link that was posted from the tab.
     *
     * @param mixed $arguments The arguments to change.
     *
     * @return void
     */
    public function editSuccess($arguments)
    {
        global $node;
        global $tab;
        if ('user' !== $node || self::TAB !== $tab) {
            return;
        }
        self::checkAuthAndCSRF();
        try {
            LDAPIdentity::assertFullAccess();
            if (!isset($_POST['removelink'])) {
                throw new \Exception(_('Nothing was selected'));
            }
            $pastId = (int)filter_input(INPUT_POST, 'pastid', FILTER_VALIDATE_INT);
            if ($pastId > 0) {
                LDAPPastLink::release($arguments['User'], $pastId);
            } else {
                $link = new LDAPIdentity(
                    (int)filter_input(INPUT_POST, 'linkid', FILTER_VALIDATE_INT)
                );
                // The page of one account must not answer for another.
                if (!$link->isValid()
                    || (int)$link->get('userID') !== (int)$arguments['User']->get('id')
                ) {
                    throw new \Exception(_('The link no longer exists. Load the page again.'));
                }
                $link->removeLink();
            }
            $arguments['msg'] = json_encode(
                [
                    'msg' => _('The link is removed.'),
                    'title' => _('Directory Link')
                ]
            );
        } catch (\Exception $e) {
            // Nothing above this hook catches, and the page must show why.
            $arguments['code'] = in_array((int)$e->getCode(), [403, 409], true)
                ? (int)$e->getCode()
                : \FOG\Router\HTTPResponseCodes::HTTP_BAD_REQUEST;
            $arguments['msg'] = json_encode(
                [
                    'error' => $e->getMessage(),
                    'title' => _('Directory Link Fail')
                ]
            );
        }
    }
}
