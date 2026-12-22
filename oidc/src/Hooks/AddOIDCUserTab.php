<?php
/**
 * Approves first sign-ins from the user edit page.
 *
 * PHP version 7.4+
 *
 * @category AddOIDCUserTab
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\OIDC\Hooks;

use FOG\Plugins\OIDC\Items\OIDCLinkRequest;

/**
 * Approves first sign-ins from the user edit page.
 *
 * Lists the identities that ask to be linked to this account. The core page
 * ignores a tab it does not know, so the POST arrives at USER_EDIT_SUCCESS
 * and has changed nothing. OIDCLinkRequest holds the rules.
 *
 * @category AddOIDCUserTab
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class AddOIDCUserTab extends \FOG\Base\Hook
{
    /**
     * The tab id, which the POST carries back.
     *
     * @var string
     */
    const TAB = 'user-oidclinkrequest';
    /**
     * The name of this hook.
     *
     * @var string
     */
    public $name = 'AddOIDCUserTab';
    /**
     * The description of this hook.
     *
     * @var string
     */
    public $description = 'Approve a first sign-in from the user page';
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
    public $node = 'oidc';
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
     * Adds the tab when a sign-in waits for this account.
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
        $userId = (int)$arguments['obj']->get('id');
        $requests = OIDCLinkRequest::forUser($userId);
        if (count($requests) < 1) {
            return;
        }
        $arguments['pluginsTabData'][] = [
            'name' => _('Sign-in Link Requests'),
            'id' => self::TAB,
            'generator' => function () use ($userId, $requests) {
                $this->renderTab($userId, $requests);
            }
        ];
    }
    /**
     * Renders the open requests.
     *
     * @param int   $userId   the user being edited
     * @param array $requests rows from OIDCLinkRequest::forUser()
     *
     * @return void
     */
    public function renderTab($userId, array $requests)
    {
        $props = 'type="button" method="post" action="'
            . \FOG\Base\FOGPage::makeTabUpdateURL(self::TAB, $userId) . '"';

        echo '<div class="card card-primary card-outline">';
        echo '<div class="card-header">';
        echo '<h4 class="card-title">' . _('Sign-in Link Requests') . '</h4>';
        echo '<p class="form-text">';
        echo _('These identities signed in at an identity provider with the name of this FOG account. Approve a request only when you know that the person owns this account.');
        echo '</p>';
        echo '</div>';
        echo '<div class="card-body">';
        echo '<table id="' . self::TAB . '-table" class="table table-bordered table-striped">';
        echo '<thead><tr class="header">';
        foreach (
            [
                _('Identity Provider'),
                _('Claimed Name'),
                _('Provider Subject'),
                _('Requested'),
                _('Action')
            ] as $heading
        ) {
            echo '<th scope="col">' . $heading . '</th>';
        }
        echo '</tr></thead><tbody>';
        foreach ($requests as $request) {
            $id = (int)$request['id'];
            echo '<tr>';
            foreach (['provider', 'name', 'subject', 'createdTime'] as $column) {
                echo '<td>' . \Initiator::e($request[$column]) . '</td>';
            }
            echo '<td>';
            echo \FOG\Base\FOGPage::makeButton(
                self::TAB . '-approve-' . $id,
                _('Approve'),
                'btn btn-primary float-end oidc-link-approve',
                'type="button" data-request="' . $id . '"'
            );
            echo \FOG\Base\FOGPage::makeButton(
                self::TAB . '-dismiss-' . $id,
                _('Dismiss'),
                'btn btn-danger float-start oidc-link-dismiss',
                $props . ' data-request="' . $id . '"'
            );
            echo '</td></tr>';
        }
        echo '</tbody></table>';
        echo '</div>';
        echo '<div class="card-footer">';
        echo \FOG\Base\FOGPage::makeModal(
            'oidcLinkApproveModal',
            '<h4 class="modal-title">' . _('Approve Sign-in Link') . '</h4>',
            _('This links the identity to the account, replaces the FOG password of the account with a random one that nobody knows (an account that another directory owns keeps its password there), and removes its remembered sign-ins, API tokens and OAuth clients.'),
            \FOG\Base\FOGPage::makeButton(
                'oidcLinkApproveCancel',
                _('Cancel'),
                'btn btn-outline-secondary float-start',
                'type="button" data-bs-dismiss="modal"'
            )
            . \FOG\Base\FOGPage::makeButton(
                'oidcLinkApproveConfirm',
                _('Approve'),
                'btn btn-primary float-end',
                $props
            )
        );
        echo '</div>';
        echo '</div>';
    }
    /**
     * Applies an approval or a dismissal posted from the tab.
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
            OIDCLinkRequest::assertFullAccess();
            $approve = isset($_POST['approvelink']);
            if (!$approve && !isset($_POST['dismisslink'])) {
                throw new \Exception(_('Nothing was selected'));
            }
            $request = new OIDCLinkRequest(
                (int)filter_input(INPUT_POST, 'request', FILTER_VALIDATE_INT)
            );
            // The page of one account must not answer for another.
            if (!$request->isValid()
                || (int)$request->get('userId') !== (int)$arguments['User']->get('id')
            ) {
                throw new \Exception(_('The request no longer exists'));
            }
            if ($approve) {
                $request->approve();
                $msg = _('The identity is linked. The person can now sign in with the identity provider.');
            } else {
                $request->dismiss();
                $msg = _('The request is dismissed.');
            }
            $arguments['msg'] = json_encode(
                [
                    'msg' => $msg,
                    'title' => _('Sign-in Link Request')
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
                    'title' => _('Sign-in Link Request Fail')
                ]
            );
        }
    }
}
