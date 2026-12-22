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

use FOG\Plugins\LDAP\Items\LDAPIdentity;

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
        ]);
    }
    /**
     * Adds the tab when the account has a link.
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
        $links = LDAPIdentity::forUser($user->get('id'));
        if (count($links) < 1) {
            return;
        }
        $arguments['pluginsTabData'][] = [
            'name' => _('Directory Links'),
            'id' => self::TAB,
            'generator' => function () use ($user, $links) {
                $this->renderTab($user, $links);
            }
        ];
    }
    /**
     * Renders the links.
     *
     * @param User  $user       the user being edited
     * @param array $links rows from LDAPIdentity::forUser()
     *
     * @return void
     */
    public function renderTab($user, array $links)
    {
        echo '<div class="card card-primary card-outline">';
        echo '<div class="card-header">';
        echo '<h4 class="card-title">' . _('Linked Directory Entries') . '</h4>';
        echo '<p class="form-text">' . _('Only these directory entries can sign in to this FOG account, also when another entry gets the username.') . '</p>';
        echo '</div>';
        echo '<div class="card-body">';
        echo '<table id="' . self::TAB . '-table" class="table table-bordered table-striped">';
        echo '<thead><tr class="header">';
        foreach (
            [
                _('LDAP Server'),
                _('Username'),
                _('External ID'),
                _('Linked On'),
                _('Action')
            ] as $heading
        ) {
            echo '<th scope="col">' . $heading . '</th>';
        }
        echo '</tr></thead><tbody>';
        foreach ($links as $row) {
            $id = (int)$row['id'];
            echo '<tr><td>' . \Initiator::e($row['server'])
                . '<br><small class="text-body-secondary text-break">'
                . \Initiator::e($row['address']) . '</small></td>';
            foreach (['name', 'external', 'createdTime'] as $column) {
                echo '<td class="text-break">' . \Initiator::e($row[$column]) . '</td>';
            }
            echo '<td>' . \FOG\Base\FOGPage::makeButton(
                self::TAB . '-remove-' . $id,
                _('Remove'),
                'btn btn-danger float-start ldap-link-remove',
                'type="button" data-linkid="' . $id . '"'
            ) . '</td></tr>';
        }
        echo '</tbody></table>';
        echo '</div>';
        echo '<div class="card-footer">' . \FOG\Base\FOGPage::makeModal(
            'ldapLinkRemoveModal',
            '<h4 class="modal-title">' . _('Remove Directory Link') . '</h4>',
            '<p>' . _('The next person who signs in with this username at this LDAP server gets linked to this account, with its roles.') . '</p>'
            . '<p>' . _('If the account has a link to another LDAP server, that server must accept the same sign-in. To let a new directory entry use the account, remove every link that belongs to the old one.') . '</p>'
            . '<p class="mb-0">' . _('Remove a link only when the username still belongs to the person who owns this account. If somebody else has the username now, delete the account.') . '</p>',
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
     * Removes a link that was posted from the tab.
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
            $arguments['msg'] = json_encode(
                [
                    'msg' => _('The link is removed.'),
                    'title' => _('Directory Link')
                ]
            );
        } catch (\Exception $e) {
            // Nothing above this hook catches, and the page must show why.
            $arguments['code'] = \FOG\Router\HTTPResponseCodes::HTTP_FORBIDDEN === (int)$e->getCode()
                ? \FOG\Router\HTTPResponseCodes::HTTP_FORBIDDEN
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
