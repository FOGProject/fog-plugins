<?php
/**
 * OpenID Connect provider management page.
 *
 * PHP version 7.4+
 *
 * @category OIDCManagement
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Plugins\OIDC\Pages;

use FOG\Plugins\OIDC\Items\OIDC;

/**
 * OpenID Connect provider management page.
 *
 * @category OIDCManagement
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */
class OIDCManagement extends \FOG\Base\FOGPage
{
    /**
     * Placeholder shown in the secret field of an existing provider.
     *
     * The stored secret is never rendered back into the form. Posting this
     * value means "leave it alone", which is what an admin editing the group
     * claim expects to happen to a credential they did not touch.
     *
     * @var string
     */
    const SECRET_UNCHANGED = '********';
    /**
     * The node this page operates on.
     *
     * @var string
     */
    public $node = 'oidc';
    /**
     * Initialize the page and define the list table columns.
     *
     * @param string $name The page name.
     *
     * @return void
     */
    public function __construct($name = '')
    {
        $this->name = _('OpenID Connect Providers');
        parent::__construct($this->name);
        $this->headerData = [
            _('Name'),
            _('Issuer'),
            _('Enabled')
        ];
        $this->attributes = [
            [],
            [],
            []
        ];
    }
    /**
     * The label column class every field on this page uses.
     *
     * @var string
     */
    private $_labelClass = 'col-sm-3 col-form-label';
    /**
     * The field for the other addresses of this server.
     *
     * @param string $value the value to show
     *
     * @return string
     */
    private static function _otherHostsInput($value)
    {
        return self::makeTextarea(
            'form-control oidcotherhosts-input',
            'otherHosts',
            'fog.example.com',
            'otherHosts',
            $value
        )
        . '<small class="form-text text-muted">'
        . _('Host names that people also open this server with, one per line, as the browser shows them. Add a port only if the browser shows one. Enter an international name in its xn-- form. A sign-in that starts on one of these names comes back to it. After you save a change, reload this page and register the new URIs that it shows at your provider. Leave empty to use the FOG web host only.')
        . '</small>';
    }
    /**
     * The help below "Allow API". An older FOG does not keep an off of an
     * administrator, so the text is not true there and does not show.
     *
     * @return string
     */
    private static function _allowApiHelp()
    {
        return defined(\FOG\Items\User::class . '::SIGN_IN_KEEPS_API_OFF')
            ? '<small class="form-text text-muted">'
            . _('Off: a person loses API access at their next sign-in here. Until then their User API Token still works. To stop it now, turn off API access of the person. On: a new person starts with API access, and an administrator can turn it off for one person.')
            . '</small>'
            : '';
    }
    /**
     * Read-only fields with the URLs to register at the provider.
     *
     * One for each address of this server. They do not depend on the address
     * that the administrator has open.
     *
     * @param string $name       the name and id of the first field
     * @param string $path       the path of the URL, relative to the webroot
     * @param string $otherHosts the saved other addresses
     * @param string $extra      more attributes for the first field
     *
     * @return string
     */
    private static function _urlInputs($name, $path, $otherHosts, $extra = '')
    {
        $html = '';
        foreach (OIDC::urlsToRegister($path, $otherHosts) as $i => $url) {
            $id = $name . ($i ? $i + 1 : '');
            $html .= self::makeInput(
                'form-control' . ($i ? ' mt-2' : ''),
                $id,
                '',
                'text',
                $id,
                $url,
                false,
                false,
                -1,
                -1,
                $i ? '' : $extra,
                true
            );
        }
        return $html;
    }
    /**
     * Builds the create-form fields (shared by add() and addModal()).
     *
     * @return array
     */
    protected function _addFields()
    {
        $name = filter_input(INPUT_POST, 'name');
        $description = filter_input(INPUT_POST, 'description');
        $issuer = filter_input(INPUT_POST, 'issuer');
        $clientId = filter_input(INPUT_POST, 'clientId');
        $scopes = filter_input(INPUT_POST, 'scopes');
        $userClaim = filter_input(INPUT_POST, 'userClaim');
        $groupClaim = filter_input(INPUT_POST, 'groupClaim');
        $icon = filter_input(INPUT_POST, 'icon');
        $otherHosts = filter_input(INPUT_POST, 'otherHosts');

        return [
            self::makeLabel($this->_labelClass, 'name', _('Name'))
            => self::makeInput(
                'form-control oidcname-input',
                'name',
                _('Name'),
                'text',
                'name',
                $name,
                true
            ),
            self::makeLabel(
                $this->_labelClass,
                'description',
                _('Description')
            ) => self::makeTextarea(
                'form-control oidcdescription-input',
                'description',
                _('Description'),
                'description',
                $description
            ),
            self::makeLabel($this->_labelClass, 'issuer', _('Issuer URL'))
            => self::makeInput(
                'form-control oidcissuer-input',
                'issuer',
                'https://login.example.com/realms/fog',
                'url',
                'issuer',
                $issuer,
                true
            ),
            self::makeLabel($this->_labelClass, 'clientId', _('Client ID'))
            => self::makeInput(
                'form-control oidcclientid-input',
                'clientId',
                _('Client ID'),
                'text',
                'clientId',
                $clientId,
                true
            ),
            self::makeLabel(
                $this->_labelClass,
                'clientSecret',
                _('Client Secret')
            ) => self::makeInput(
                'form-control oidcclientsecret-input',
                'clientSecret',
                _('Client Secret'),
                'password',
                'clientSecret',
                ''
            ),
            self::makeLabel($this->_labelClass, 'scopes', _('Scopes'))
            => self::makeInput(
                'form-control oidcscopes-input',
                'scopes',
                'openid profile email',
                'text',
                'scopes',
                $scopes ?: 'openid profile email'
            ),
            self::makeLabel(
                $this->_labelClass,
                'userClaim',
                _('Username Claim')
            ) => self::makeInput(
                'form-control oidcuserclaim-input',
                'userClaim',
                'preferred_username',
                'text',
                'userClaim',
                $userClaim ?: 'preferred_username'
            ),
            self::makeLabel(
                $this->_labelClass,
                'groupClaim',
                _('Group Claim')
            ) => self::makeInput(
                'form-control oidcgroupclaim-input',
                'groupClaim',
                'groups',
                'text',
                'groupClaim',
                $groupClaim ?: 'groups'
            ),
            self::makeLabel($this->_labelClass, 'icon', _('Button Icon'))
            => self::makeInput(
                'form-control oidcicon-input',
                'icon',
                'far fa-id-badge',
                'text',
                'icon',
                $icon ?: 'far fa-id-badge'
            ),
            self::makeLabel(
                $this->_labelClass,
                'otherHosts',
                _('Other addresses of this server')
            ) => self::_otherHostsInput($otherHosts),
            self::makeLabel(
                $this->_labelClass,
                'redirectUri',
                _('Redirect URI')
                . '<br/>('
                . _('register this at your provider')
                . ')'
            ) => self::_urlInputs('redirectUri', OIDC::CALLBACK_PATH, '')
        ];
    }
    /**
     * The standalone "create" page (sub=add).
     *
     * @return void
     */
    public function add()
    {
        $this->renderAddForm(
            'oidc',
            _('Create New OpenID Connect Provider'),
            'OIDC_ADD_FIELDS',
            'OIDC'
        );
    }
    /**
     * The "create" form rendered inside the list page modal.
     *
     * @return void
     */
    public function addModal()
    {
        $this->renderAddModalForm(
            'oidc',
            'OIDC_ADD_FIELDS',
            'OIDC'
        );
    }
    /**
     * Persist a new provider. Returns JSON.
     *
     * A provider is created switched off and with JIT provisioning off --
     * neither is offered on the create form. Adding a row is not the same
     * act as opening a new way into the server, and an admin part way
     * through pasting a client secret should not have a half-configured
     * login live while they finish.
     *
     * @return void
     */
    public function addPost()
    {
        $this->handleAddPost(
            'OIDC',
            'OIDC_ADD',
            _('Provider added!'),
            _('OpenID Connect Provider Create Success'),
            _('OpenID Connect Provider Create Fail'),
            function (&$serverFault) {
                $name = trim((string)filter_input(INPUT_POST, 'name'));
                if ('' === $name) {
                    throw new \Exception(_('Please enter a name'));
                }
                if ((new \FOG\Plugins\OIDC\Managers\OIDCManager())->exists($name)) {
                    throw new \Exception(
                        _('A provider already exists with this name!')
                    );
                }
                $OIDC = (new \FOG\Plugins\OIDC\Items\OIDC())
                    ->set('name', $name)
                    ->set(
                        'description',
                        trim((string)filter_input(INPUT_POST, 'description'))
                    )
                    ->set('issuer', filter_input(INPUT_POST, 'issuer'))
                    ->set('clientId', filter_input(INPUT_POST, 'clientId'))
                    ->set(
                        'clientSecret',
                        (string)filter_input(INPUT_POST, 'clientSecret')
                    )
                    ->set('scopes', filter_input(INPUT_POST, 'scopes'))
                    ->set('userClaim', filter_input(INPUT_POST, 'userClaim'))
                    ->set('groupClaim', filter_input(INPUT_POST, 'groupClaim'))
                    ->set('icon', trim((string)filter_input(INPUT_POST, 'icon')))
                    ->set('otherHosts', filter_input(INPUT_POST, 'otherHosts'))
                    ->set('enabled', '0')
                    ->set('jitProvision', '0')
                    ->set('allowapi', '0')
                    ->set('singleLogout', '0')
                    ->set('autoRedirect', '0');
                if (!$OIDC->save()) {
                    $serverFault = true;
                    throw new \Exception(_('Add provider failed!'));
                }
                return $OIDC;
            }
        );
    }
    /**
     * The conditional rules of the General tab (fogproject#3385), by field.
     *
     * A core without FOGPage::fieldWhen() (FOG 1.8) gets '', and its form
     * does not change.
     *
     * @return array
     */
    private static function _rules()
    {
        $when = static function (array $show) {
            return method_exists('\FOG\Base\FOGPage', 'fieldWhen')
                ? \FOG\Base\FOGPage::fieldWhen($show)
                : '';
        };
        $on = ['enabled' => ['checked']];
        return [
            'singleLogout' => $when($on),
            'autoRedirect' => $when($on),
            'postLogoutUri' => $when($on + ['singleLogout' => ['checked']])
        ];
    }
    /**
     * The "General" tab body shown on the edit page.
     *
     * @return void
     */
    public function oidcGeneral()
    {
        $get = function ($key) {
            $posted = filter_input(INPUT_POST, $key);
            return null === $posted ? $this->obj->get($key) : $posted;
        };
        $checked = function ($key) {
            return $this->obj->get($key) ? 'checked' : '';
        };
        $rules = self::_rules();

        $fields = [
            self::makeLabel($this->_labelClass, 'name', _('Name'))
            => self::makeInput(
                'form-control oidcname-input',
                'name',
                _('Name'),
                'text',
                'name',
                $get('name'),
                true
            ),
            self::makeLabel(
                $this->_labelClass,
                'description',
                _('Description')
            ) => self::makeTextarea(
                'form-control oidcdescription-input',
                'description',
                _('Description'),
                'description',
                $get('description')
            ),
            self::makeLabel($this->_labelClass, 'issuer', _('Issuer URL'))
            => self::makeInput(
                'form-control oidcissuer-input',
                'issuer',
                'https://login.example.com/realms/fog',
                'url',
                'issuer',
                $get('issuer'),
                true
            ),
            self::makeLabel($this->_labelClass, 'clientId', _('Client ID'))
            => self::makeInput(
                'form-control oidcclientid-input',
                'clientId',
                _('Client ID'),
                'text',
                'clientId',
                $get('clientId'),
                true
            ),
            // The stored secret is never sent back to the browser. The field
            // shows a placeholder, and posting it unchanged leaves the
            // stored value alone -- see oidcGeneralPost().
            self::makeLabel(
                $this->_labelClass,
                'clientSecret',
                _('Client Secret')
                . '<br/>('
                . _('leave to keep the current one')
                . ')'
            ) => self::makeInput(
                'form-control oidcclientsecret-input',
                'clientSecret',
                '',
                'password',
                'clientSecret',
                ('' !== (string)$this->obj->get('clientSecret')
                    ? self::SECRET_UNCHANGED
                    : '')
            ),
            self::makeLabel($this->_labelClass, 'scopes', _('Scopes'))
            => self::makeInput(
                'form-control oidcscopes-input',
                'scopes',
                'openid profile email',
                'text',
                'scopes',
                $get('scopes')
            ),
            self::makeLabel(
                $this->_labelClass,
                'userClaim',
                _('Username Claim')
            ) => self::makeInput(
                'form-control oidcuserclaim-input',
                'userClaim',
                'preferred_username',
                'text',
                'userClaim',
                $get('userClaim')
            ),
            self::makeLabel(
                $this->_labelClass,
                'groupClaim',
                _('Group Claim')
            ) => self::makeInput(
                'form-control oidcgroupclaim-input',
                'groupClaim',
                'groups',
                'text',
                'groupClaim',
                $get('groupClaim')
            ),
            self::makeLabel($this->_labelClass, 'icon', _('Button Icon'))
            => self::makeInput(
                'form-control oidcicon-input',
                'icon',
                'far fa-id-badge',
                'text',
                'icon',
                $get('icon')
            ),
            self::makeLabel(
                $this->_labelClass,
                'otherHosts',
                _('Other addresses of this server')
            ) => self::_otherHostsInput($get('otherHosts')),
            self::makeLabel(
                $this->_labelClass,
                'redirectUri',
                _('Redirect URI')
                . '<br/>('
                . _('register this at your provider')
                . ')'
            ) => self::_urlInputs(
                'redirectUri',
                OIDC::CALLBACK_PATH,
                $this->obj->get('otherHosts')
            ),
            self::makeLabel($this->_labelClass, 'enabled', _('Enabled'))
            => self::makeInput(
                '',
                'enabled',
                '',
                'checkbox',
                'enabled',
                '',
                false,
                false,
                -1,
                -1,
                $checked('enabled')
            ),
            self::makeLabel(
                $this->_labelClass,
                'jitProvision',
                _('Create Users On First Login')
            ) => self::makeInput(
                '',
                'jitProvision',
                '',
                'checkbox',
                'jitProvision',
                '',
                false,
                false,
                -1,
                -1,
                $checked('jitProvision')
            )
            . '<small class="form-text text-muted">'
            . _('On: a new person gets a FOG account. It has no roles unless a provider group mapping gives some, and an administrator can add roles to it. Off: nobody new can sign in. An account that you create by hand is a local account, and this provider cannot sign in to it.')
            . '</small>',
            self::makeLabel($this->_labelClass, 'allowapi', _('Allow API'))
            => self::makeInput(
                '',
                'allowapi',
                '',
                'checkbox',
                'allowapi',
                '',
                false,
                false,
                -1,
                -1,
                $checked('allowapi')
            ) . self::_allowApiHelp(),
            self::makeLabel(
                $this->_labelClass,
                'singleLogout',
                _('Single Logout')
                . '<br/>('
                . _('signing out of FOG also signs out of this provider')
                . ')'
            ) => self::makeInput(
                '',
                'singleLogout',
                '',
                'checkbox',
                'singleLogout',
                '',
                false,
                false,
                -1,
                -1,
                $checked('singleLogout') . $rules['singleLogout']
            ),
            // Read-only, and shown for the same reason the redirect URI is:
            // a provider that follows the spec refuses a post-logout
            // redirect it has not been told about, and then logout ends on
            // the provider's error page instead of back at FOG. That looks
            // like this plugin is broken, and the fix is a value an admin
            // has to copy from somewhere.
            self::makeLabel(
                $this->_labelClass,
                'autoRedirect',
                _('Redirect Login To This Provider')
                . '<br/>('
                . sprintf(
                    // The escape hatch is named right here, on purpose. An
                    // admin who ticks this without knowing about login.php
                    // has one bad certificate between themselves and being
                    // locked out of their own server -- and the URL is not
                    // something they could guess at that point.
                    _('the local login form stays available at %s'),
                    '<code>' . \Initiator::e(OIDC::localLoginUrl()) . '</code>'
                )
                . ')'
            ) => self::makeInput(
                '',
                'autoRedirect',
                '',
                'checkbox',
                'autoRedirect',
                '',
                false,
                false,
                -1,
                -1,
                $checked('autoRedirect') . $rules['autoRedirect']
            ),
            self::makeLabel(
                $this->_labelClass,
                'postLogoutUri',
                _('Post-Logout Redirect URI')
                . '<br/>('
                . _('register this too, if you enable single logout')
                . ')'
            ) => self::_urlInputs(
                'postLogoutUri',
                // The path of OIDC::postLogoutUri().
                'management/index.php',
                $this->obj->get('otherHosts'),
                $rules['postLogoutUri']
            )
        ];

        $buttons = self::makeButton(
            'general-send',
            _('Update'),
            'btn btn-primary float-end'
        );
        $buttons .= self::makeButton(
            'general-delete',
            _('Delete'),
            'btn btn-danger float-start'
        );

        self::$HookManager->processEvent(
            'OIDC_GENERAL_FIELDS',
            [
                'fields' => &$fields,
                'buttons' => &$buttons,
                'OIDC' => $this->obj
            ]
        );
        $rendered = self::formFields($fields);
        unset($fields);

        echo self::makeFormTag(
            '',
            'oidc-general-form',
            self::makeTabUpdateURL('oidc-general', $this->obj->get('id')),
            'post',
            'application/x-www-form-urlencoded',
            true
        );
        echo '<div class="card">';
        echo '<div class="card-body">';
        echo $rendered;
        echo '</div>';
        echo '<div class="card-footer">';
        echo $buttons;
        echo $this->deleteModal();
        echo '</div>';
        echo '</div>';
        echo '</form>';
    }
    /**
     * The delete dialog, with what it means for the people of the provider.
     *
     * @return string
     */
    protected function deleteModal()
    {
        return self::makeModal(
            'deleteModal',
            _('Delete') . ': ' . \Initiator::e($this->obj->get('name')),
            '<p>' . _('Confirm you would like to delete this identity provider.') . '</p>'
            . '<p>' . _('Its links to FOG accounts are deleted too. The people whose account it created cannot sign in any more. The same provider, added again, does not get the accounts back.') . '</p>'
            . '<p class="mb-0">' . _('To let a person in again, link the identity to the account with the REST API class oidcidentity, use Return To Local Login on the account, or delete the account so that a new one is made.') . '</p>',
            self::makeButton(
                'closeDeleteModal',
                _('Cancel'),
                'btn btn-outline-secondary float-start',
                'data-bs-dismiss="modal"'
            )
            . self::makeButton(
                'confirmDeleteModal',
                _('Delete'),
                'btn btn-outline-secondary float-end'
            ),
            '',
            'danger'
        );
    }
    /**
     * Apply the General tab edits to $this->obj (saved by editPost()).
     *
     * @return void
     */
    public function oidcGeneralPost()
    {
        self::checkAuthAndCSRF();
        $name = trim((string)filter_input(INPUT_POST, 'name'));
        if ('' === $name) {
            throw new \Exception(_('Please enter a name'));
        }
        if ($name != $this->obj->get('name')
            && (new \FOG\Plugins\OIDC\Managers\OIDCManager())->exists($name)
        ) {
            throw new \Exception(
                _('A provider already exists with this name!')
            );
        }
        $this->obj
            ->set('name', $name)
            ->set(
                'description',
                trim((string)filter_input(INPUT_POST, 'description'))
            )
            ->set('issuer', filter_input(INPUT_POST, 'issuer'))
            ->set('clientId', filter_input(INPUT_POST, 'clientId'))
            ->set('scopes', filter_input(INPUT_POST, 'scopes'))
            ->set('userClaim', filter_input(INPUT_POST, 'userClaim'))
            ->set('groupClaim', filter_input(INPUT_POST, 'groupClaim'))
            ->set('icon', trim((string)filter_input(INPUT_POST, 'icon')))
            ->set('enabled', isset($_POST['enabled']) ? '1' : '0')
            ->set(
                'jitProvision',
                isset($_POST['jitProvision']) ? '1' : '0'
            )
            ->set('allowapi', isset($_POST['allowapi']) ? '1' : '0')
            ->set(
                'singleLogout',
                isset($_POST['singleLogout']) ? '1' : '0'
            )
            ->set(
                'autoRedirect',
                isset($_POST['autoRedirect']) ? '1' : '0'
            );

        // Set only for a change, as in OIDC::save().
        $hosts = OIDC::normalizeHosts(filter_input(INPUT_POST, 'otherHosts'));
        if ($hosts !== (string)$this->obj->get('otherHosts')) {
            $this->obj->set('otherHosts', $hosts);
        }

        // The secret is only written when the admin actually typed one. An
        // empty field and the placeholder both mean "unchanged"; without
        // this, editing any other setting would blank the credential and the
        // next login would fail with a provider-side error nobody would
        // connect to the edit they just made.
        $secret = (string)filter_input(INPUT_POST, 'clientSecret');
        if ('' !== $secret && self::SECRET_UNCHANGED !== $secret) {
            $this->obj->set('clientSecret', $secret);
        }
    }
    /**
     * The edit page (sub=edit) -- renders tabs.
     *
     * @return void
     */
    public function edit()
    {
        $tabData = [];
        $tabData[] = [
            'name' => _('General'),
            'id' => 'oidc-general',
            'generator' => function () {
                $this->oidcGeneral();
            }
        ];
        $this->renderEditTabs($tabData, $this->obj);
    }
    /**
     * Persist edits. Returns JSON.
     *
     * @return void
     */
    public function editPost()
    {
        $this->handleEditPost(
            'OIDC',
            'OIDC_EDIT',
            _('Provider updated!'),
            _('OpenID Connect Provider Update Success'),
            _('OpenID Connect Provider Update Fail'),
            function (&$serverFault) {
                global $tab;
                switch ($tab) {
                    case 'oidc-general':
                        $this->oidcGeneralPost();
                }
                if (!$this->obj->save()) {
                    $serverFault = true;
                    throw new \Exception(_('Provider update failed!'));
                }
            }
        );
    }
}
