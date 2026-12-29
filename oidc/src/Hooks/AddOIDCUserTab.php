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

use FOG\Plugins\OIDC\Items\OIDCIdentity;
use FOG\Plugins\OIDC\Util\OIDCDatabase;

/**
 * Shows and changes the identities of an account on the user edit page.
 *
 * Lists the identities that are linked to this account. The core page ignores
 * a tab it does not know, so the POST arrives at USER_EDIT_SUCCESS and has
 * changed nothing. OIDCIdentity holds the rules.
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
    const TAB = 'user-oidcidentity';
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
    public $description = 'Show and unlink identities on the user page';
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
            // Only a FOG that keeps an off of an administrator fires this.
            ['USER_API_LIMIT', 'apiLimit'],
        ]);
    }
    /**
     * Says that the next sign-in can turn API access off again, when an
     * administrator turned it on and "Allow API" is off.
     *
     * Counts the enabled providers that the account is linked to, whoever owns
     * the account: a sign-in with a link applies "Allow API" to each of them.
     * A disabled provider signs nobody in. The sentence is text and not HTML.
     *
     * @param mixed $arguments The user, and the notes to add to.
     *
     * @return void
     */
    public function apiLimit($arguments)
    {
        try {
            $providers = OIDCDatabase::readRows(
                'SELECT DISTINCT `opID` AS `id`, `opName` AS `name`, `opAllowAPI` AS `allowapi` '
                . 'FROM `oidcIdentity` '
                . 'INNER JOIN `OIDCProviders` ON `opID` = `oiProviderID` '
                . "WHERE `oiUserID` = :user AND `opEnabled` = '1' ORDER BY `opID`",
                ['user' => (int)$arguments['User']->get('id')]
            );
        } catch (\Exception $e) {
            // The user is saved, and a guess would not help.
            error_log('FOG OIDC: no note about API access: ' . $e->getMessage());
            return;
        }
        $off = array_filter($providers, static function ($row) {
            return !$row['allowapi'];
        });
        if (!$off) {
            return;
        }
        $isAll = count($off) === count($providers);
        if (!\FOG\Auth\Authorization::can('oidc.view')) {
            $arguments['notes'][] = $isAll
                ? _('API access is on now. "Allow API" is off on the sign-in server, so the next sign-in of this user turns it off again.')
                : _('API access is on now. "Allow API" is off on the sign-in server, so a sign-in through it can turn it off again.');
            return;
        }
        if (1 === count($off)) {
            $text = $isAll
                /* translators: %s is the name of an identity provider */
                ? _('API access is on now. "Allow API" is off on the identity provider %s, so the next sign-in of this user turns it off again.')
                /* translators: %s is the name of an identity provider */
                : _('API access is on now. "Allow API" is off on the identity provider %s, so a sign-in through it can turn it off again.');
        } else {
            $text = $isAll
                /* translators: %s is a list of names of identity providers */
                ? _('API access is on now. "Allow API" is off on the identity providers %s, so the next sign-in of this user turns it off again.')
                /* translators: %s is a list of names of identity providers */
                : _('API access is on now. "Allow API" is off on the identity providers %s, so a sign-in through one of them can turn it off again.');
        }
        $arguments['notes'][] = sprintf($text, implode(', ', array_column($off, 'name')));
    }
    /**
     * Adds the tab when the account has a linked identity.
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
            $identities = OIDCIdentity::forUser($user->get('id'));
        } catch (\Exception $e) {
            // The page of the user must open without the tab.
            error_log('FOG OIDC: no Identity Provider Links tab: ' . $e->getMessage());
            return;
        }
        if (count($identities) < 1) {
            return;
        }
        $arguments['pluginsTabData'][] = [
            'name' => _('Identity Provider Links'),
            'id' => self::TAB,
            'generator' => function () use ($user, $identities) {
                $this->renderTab($user, $identities);
            }
        ];
    }
    /**
     * Renders the linked identities.
     *
     * @param User  $user       the user being edited
     * @param array $identities rows from OIDCIdentity::forUser()
     *
     * @return void
     */
    public function renderTab($user, array $identities)
    {
        echo '<div class="card card-primary card-outline">';
        echo '<div class="card-header">';
        echo '<h4 class="card-title">' . _('Linked Identities') . '</h4>';
        echo '<p class="form-text">' . _('These identities can sign in to this FOG account.') . '</p>';
        echo '</div>';
        echo '<div class="card-body">';
        echo '<table id="' . self::TAB . '-table" class="table table-bordered table-striped">';
        echo '<thead><tr class="header">';
        foreach (
            [
                _('Identity Provider'),
                _('Claimed Name'),
                _('Provider Subject'),
                _('Linked On'),
                _('Action')
            ] as $heading
        ) {
            echo '<th scope="col">' . $heading . '</th>';
        }
        echo '</tr></thead><tbody>';
        foreach ($identities as $row) {
            $id = (int)$row['id'];
            echo '<tr><td>' . \Initiator::e($row['provider'])
                . '<br><small class="text-body-secondary text-break">'
                . \Initiator::e($row['issuer']) . '</small></td>';
            foreach (['name', 'subject', 'createdTime'] as $column) {
                echo '<td class="text-break">' . \Initiator::e($row[$column]) . '</td>';
            }
            echo '<td>' . \FOG\Base\FOGPage::makeButton(
                self::TAB . '-unlink-' . $id,
                _('Unlink'),
                'btn btn-danger float-start oidc-link-unlink',
                'type="button" data-linkid="' . $id . '"'
            ) . '</td></tr>';
        }
        echo '</tbody></table>';
        echo '</div>';
        echo '<div class="card-footer">' . \FOG\Base\FOGPage::makeModal(
            'oidcLinkUnlinkModal',
            '<h4 class="modal-title">' . _('Unlink Identity') . '</h4>',
            '<p>' . _('This identity can no longer sign in to this account. A session that is open now stays open.') . '</p>'
            . '<p>' . _('It does not come back by itself: FOG refuses the next sign-in of this identity while a FOG account has its username.') . '</p>'
            . '<p class="mb-0">' . _('If the account signs in only with an identity provider, nobody can sign in to it after its last identity is unlinked.')
            . ' ' . _('To give the account a FOG password again, use Return To Local Login on the General tab and then set a new password.')
            . ' ' . _('To link an identity to it again, use the REST API class oidcidentity.') . '</p>',
            \FOG\Base\FOGPage::makeButton(
                'oidcLinkUnlinkCancel',
                _('Cancel'),
                'btn btn-outline-secondary float-start',
                'type="button" data-bs-dismiss="modal"'
            )
            . \FOG\Base\FOGPage::makeButton(
                'oidcLinkUnlinkConfirm',
                _('Unlink'),
                'btn btn-danger float-end',
                'type="button" method="post" action="'
                . \FOG\Base\FOGPage::makeTabUpdateURL(self::TAB, $user->get('id')) . '"'
            )
        ) . '</div>';
        echo '</div>';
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
            OIDCIdentity::assertFullAccess();
            if (!isset($_POST['unlinkidentity'])) {
                throw new \Exception(_('Nothing was selected'));
            }
            $identity = new OIDCIdentity(
                (int)filter_input(INPUT_POST, 'linkid', FILTER_VALIDATE_INT)
            );
            // The page of one account must not answer for another.
            if (!$identity->isValid()
                || (int)$identity->get('userId') !== (int)$arguments['User']->get('id')
            ) {
                throw new \Exception(_('The link no longer exists. Load the page again.'));
            }
            $identity->unlink();
            $arguments['msg'] = json_encode(
                [
                    'msg' => _('The identity is unlinked.'),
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
