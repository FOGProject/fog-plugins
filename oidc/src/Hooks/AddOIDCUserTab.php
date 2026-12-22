<?php
/**
 * Shows and changes the identities of an account on the user edit page.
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

use FOG\Plugins\OIDC\Items\OIDC;
use FOG\Plugins\OIDC\Items\OIDCIdentity;
use FOG\Plugins\OIDC\Items\OIDCLinkRequest;

/**
 * Shows and changes the identities of an account on the user edit page.
 *
 * Lists the identities that ask to be linked to this account and the ones
 * that are linked. The core page ignores a tab it does not know, so the POST
 * arrives at USER_EDIT_SUCCESS and has changed nothing. OIDCLinkRequest and
 * OIDCIdentity hold the rules.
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
    public $description = 'Approve and unlink identities from the user page';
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
     * Adds the tab when the account has a request or a linked identity.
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
        $requests = OIDCLinkRequest::forUser($user->get('id'));
        $identities = OIDCIdentity::forUser($user->get('id'));
        if (count($requests) + count($identities) < 1) {
            return;
        }
        $arguments['pluginsTabData'][] = [
            'name' => _('Identity Provider Links'),
            'id' => self::TAB,
            'generator' => function () use ($user, $requests, $identities) {
                $this->renderTab($user, $requests, $identities);
            }
        ];
    }
    /**
     * Renders the open requests and the linked identities.
     *
     * @param User  $user       the user being edited
     * @param array $requests   rows from OIDCLinkRequest::forUser()
     * @param array $identities rows from OIDCIdentity::forUser()
     *
     * @return void
     */
    public function renderTab($user, array $requests, array $identities)
    {
        $props = 'type="button" method="post" action="'
            . \FOG\Base\FOGPage::makeTabUpdateURL(self::TAB, $user->get('id')) . '"';

        if (count($requests) > 0) {
            $this->_renderCard(
                'request',
                _('Sign-in Link Requests'),
                _('These identities signed in at an identity provider with the name of this FOG account. Approve a request only when you know that the person owns this account.'),
                _('Requested'),
                $requests,
                static function ($id) use ($props) {
                    return \FOG\Base\FOGPage::makeButton(
                        self::TAB . '-approve-' . $id,
                        _('Approve'),
                        'btn btn-primary float-end oidc-link-approve',
                        'type="button" data-linkid="' . $id . '"'
                    )
                    . \FOG\Base\FOGPage::makeButton(
                        self::TAB . '-dismiss-' . $id,
                        _('Dismiss'),
                        'btn btn-danger float-start oidc-link-dismiss',
                        $props . ' data-linkid="' . $id . '"'
                    );
                },
                $this->_modal(
                    'Approve',
                    _('Approve Sign-in Link'),
                    $this->_approveText($user, count($identities)),
                    _('Approve'),
                    'btn btn-primary float-end',
                    $props
                )
            );
        }
        if (count($identities) > 0) {
            $this->_renderCard(
                'identity',
                _('Linked Identities'),
                _('These identities can sign in to this FOG account.'),
                _('Linked On'),
                $identities,
                static function ($id) {
                    return \FOG\Base\FOGPage::makeButton(
                        self::TAB . '-unlink-' . $id,
                        _('Unlink'),
                        'btn btn-danger float-start oidc-link-unlink',
                        'type="button" data-linkid="' . $id . '"'
                    );
                },
                $this->_modal(
                    'Unlink',
                    _('Unlink Identity'),
                    '<p>' . _('This identity can no longer sign in to this account. A session that is open now stays open.') . '</p>'
                    . '<p class="mb-0">' . _('If the account signs in only with an identity provider, nobody can sign in to it after its last identity is unlinked.')
                    . ' ' . self::_localLoginText() . '</p>',
                    _('Unlink'),
                    'btn btn-danger float-end',
                    $props
                )
            );
        }
    }
    /**
     * How an account gets a FOG password again.
     *
     * @return string
     */
    private static function _localLoginText()
    {
        return _('To give the account a FOG password again, use Return To Local Login on the General tab and then set a new password.');
    }
    /**
     * What an approval does to this account.
     *
     * @param User $user  the user being edited
     * @param int  $count how many identities are linked to it now
     *
     * @return string
     */
    private function _approveText($user, $count)
    {
        $source = trim((string)$user->get('authsource'));
        $sentences = [_('This links the identity to the account.')];
        if ('' === $source) {
            $sentences[] = _('From then on the account signs in only with an identity provider: its FOG password is replaced and stops working.');
            $sentences[] = self::_localLoginText();
        } elseif (OIDC::AUTH_SOURCE !== $source) {
            $sentences[] = sprintf(
                _('The account also keeps its sign-in through %s.'),
                \Initiator::e($source)
            );
        }
        $sentences[] = _('The approval removes the remembered sign-ins, API tokens and OAuth clients of the account.');
        if ($count > 0) {
            $sentences[] = sprintf(
                _('Other identities that can sign in to this account: %d. The approval does not remove them.'),
                $count
            );
        }
        return '<p>' . implode('</p><p>', $sentences) . '</p>';
    }
    /**
     * Renders one table of identities with its dialog.
     *
     * @param string   $what    the second part of the table id
     * @param string   $title   the title
     * @param string   $help    the sentence below the title
     * @param string   $when    the heading of the date
     * @param array    $rows    the identities
     * @param callable $buttons gives the buttons for a row id
     * @param string   $modal   the dialog
     *
     * @return void
     */
    private function _renderCard($what, $title, $help, $when, array $rows, callable $buttons, $modal)
    {
        echo '<div class="card card-primary card-outline">';
        echo '<div class="card-header">';
        echo '<h4 class="card-title">' . $title . '</h4>';
        echo '<p class="form-text">' . $help . '</p>';
        echo '</div>';
        echo '<div class="card-body">';
        echo '<table id="' . self::TAB . '-' . $what . '-table" class="table table-bordered table-striped">';
        echo '<thead><tr class="header">';
        foreach (
            [
                _('Identity Provider'),
                _('Claimed Name'),
                _('Provider Subject'),
                $when,
                _('Action')
            ] as $heading
        ) {
            echo '<th scope="col">' . $heading . '</th>';
        }
        echo '</tr></thead><tbody>';
        foreach ($rows as $row) {
            echo '<tr><td>' . \Initiator::e($row['provider'])
                . '<br><small class="text-body-secondary text-break">'
                . \Initiator::e($row['issuer']) . '</small></td>';
            foreach (['name', 'subject', 'createdTime'] as $column) {
                echo '<td class="text-break">' . \Initiator::e($row[$column]) . '</td>';
            }
            echo '<td>' . $buttons((int)$row['id']) . '</td></tr>';
        }
        echo '</tbody></table>';
        echo '</div>';
        echo '<div class="card-footer">' . $modal . '</div>';
        echo '</div>';
    }
    /**
     * The dialog that asks before an answer is sent.
     *
     * @param string $what    Approve or Unlink, for the ids
     * @param string $title   the title
     * @param string $body    the text
     * @param string $confirm the label of the button that sends
     * @param string $class   the class of that button
     * @param string $props   where that button sends to
     *
     * @return string
     */
    private function _modal($what, $title, $body, $confirm, $class, $props)
    {
        return \FOG\Base\FOGPage::makeModal(
            'oidcLink' . $what . 'Modal',
            '<h4 class="modal-title">' . $title . '</h4>',
            $body,
            \FOG\Base\FOGPage::makeButton(
                'oidcLink' . $what . 'Cancel',
                _('Cancel'),
                'btn btn-outline-secondary float-start',
                'type="button" data-bs-dismiss="modal"'
            )
            . \FOG\Base\FOGPage::makeButton(
                'oidcLink' . $what . 'Confirm',
                $confirm,
                $class,
                $props
            )
        );
    }
    /**
     * Applies an answer posted from the tab.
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
            $answers = [
                'approvelink' => [
                    OIDCLinkRequest::class,
                    'approve',
                    _('The identity is linked. The person can now sign in with the identity provider.')
                ],
                'dismisslink' => [
                    OIDCLinkRequest::class,
                    'dismiss',
                    _('The request is dismissed.')
                ],
                'unlinkidentity' => [
                    OIDCIdentity::class,
                    'unlink',
                    _('The identity is unlinked.')
                ]
            ];
            $chosen = array_values(array_intersect_key($answers, $_POST));
            if (1 !== count($chosen)) {
                throw new \Exception(_('Nothing was selected'));
            }
            list($class, $method, $msg) = $chosen[0];
            $item = new $class(
                (int)filter_input(INPUT_POST, 'linkid', FILTER_VALIDATE_INT)
            );
            // The page of one account must not answer for another.
            if (!$item->isValid()
                || (int)$item->get('userId') !== (int)$arguments['User']->get('id')
            ) {
                throw new \Exception(_('The request or the link no longer exists. Load the page again.'));
            }
            $item->$method();
            $arguments['msg'] = json_encode(
                [
                    'msg' => $msg,
                    'title' => _('Identity Provider Link')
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
                    'title' => _('Identity Provider Link Fail')
                ]
            );
        }
    }
}
