<?php
/**
 * Enough of core's page for a plugin form to render, for
 * tests/conditional-fields.test.php.
 *
 * FOG_STUB_RULE decides which core this is. Without it, FOGPage has no
 * fieldWhen(), as on FOG 1.8. With it, FOGPage has one that writes the same
 * attributes as core's FOGPageRender::fieldWhen() for a list of values and for
 * 'not'. It has no 'min', which no plugin form uses.
 *
 * The input helpers print what core prints, so an extra attribute lands where
 * it does in core.
 *
 * @category Tests
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace {
    class Initiator
    {
        public static function e($value)
        {
            return htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8', false);
        }
    }

    /**
     * The page helpers the plugin forms call.
     */
    class PageStubBase extends \FOG\Base\FOGController
    {
        /**
         * The object the page edits.
         *
         * @var object
         */
        public $obj;

        public static $HookManager;

        public static $ajax = false;

        public static $showhtml = true;

        /**
         * Whether makeButton() writes one. The forms are compared without.
         *
         * @var bool
         */
        public static $buttons = false;

        /**
         * What the last save answered.
         *
         * @var array
         */
        public $answer = [];

        /**
         * The code of the last refusal, and whether it is a server fault.
         *
         * @var array
         */
        public $failure = [];

        public function index(...$args)
        {
            echo 'the list';
        }

        public static function checkAuthAndCSRF()
        {
        }

        /** Where the last redirect goes, and its status. */
        public static $redirect = [];

        public static function redirect($url = '', $status = 308)
        {
            self::$redirect = [$url, $status];
        }

        protected function handleAddPost($entity, $hook, $done, $title, $failed, callable $build)
        {
            $this->_answer($hook, $done, $title, $failed, $build);
        }

        protected function handleEditPost($entity, $hook, $done, $title, $failed, callable $build)
        {
            $this->_answer($hook, $done, $title, $failed, $build);
        }

        /** As core: the message, then the event, which can change it. */
        private function _answer($hook, $done, $title, $failed, callable $build)
        {
            $fault = false;
            try {
                $build($fault);
                $hook .= '_SUCCESS';
                $msg = json_encode(['msg' => $done, 'title' => $title]);
            } catch (\Exception $e) {
                $hook .= '_FAIL';
                $msg = json_encode(['error' => $e->getMessage(), 'title' => $failed]);
            }
            // Core's failureCode() reads both.
            $this->failure = isset($e) ? [$e->getCode(), $fault] : [];
            self::$HookManager->processEvent($hook, ['msg' => &$msg]);
            $this->answer = json_decode($msg, true);
        }

        public static function makeInput(
            $class,
            $name,
            $placeholder = '',
            $type = 'text',
            $id = '',
            $value = '',
            $required = false,
            $autocomplete = false,
            $minlength = -1,
            $maxlength = -1,
            $extra = '',
            $readonly = false
        ) {
            return '<input class="' . $class . '" name="' . $name . '" '
                . 'placeholder="' . $placeholder . '" type="' . $type . '" '
                . 'id="' . ($id ?: $name) . '" value="' . \Initiator::e($value) . '" '
                . ($required ? 'required ' : '')
                . ($readonly ? 'readonly ' : '')
                . 'autocomplete="' . ($autocomplete ? 'on' : 'off') . '"'
                . ($extra ? " $extra" : '')
                . '/>';
        }

        public static function makeTextarea($class, $name, $placeholder = '', $id = '', $value = '')
        {
            return '<textarea class="' . $class . '" name="' . $name . '" id="'
                . ($id ?: $name) . '">' . \Initiator::e($value) . '</textarea>';
        }

        public static function selectForm(
            $name,
            $items = [],
            $selected = '',
            $useidsel = false,
            $addClass = '',
            $addidtodisplay = false,
            $extra = ''
        ) {
            $html = '<select class="form-control" id="' . $name . '" name="'
                . $name . '"' . $extra . '><option value="">- Please select an option -</option>';
            foreach ($items as $id => $item) {
                $value = $useidsel ? $id : $item;
                $html .= '<option value="' . \Initiator::e($value) . '"'
                    // PHP 7.4 says 0 == '', and PHP 8 does not.
                    . ('' !== $selected && $value == $selected ? ' selected' : '') . '>'
                    . \Initiator::e($item) . '</option>';
            }
            return $html . '</select>';
        }

        public static function makeLabel($class, $for, $text)
        {
            return '<label class="' . $class . '" for="' . $for . '">' . $text . '</label>';
        }

        public static function formFields($fields)
        {
            $html = '';
            foreach ($fields as $label => $field) {
                $html .= '<div class="row">' . $label . '<div class="col-sm-9">' . $field . '</div></div>';
            }
            return $html;
        }

        public static function makeFormTag($class, $id, $action)
        {
            return '<form class="' . $class . '" id="' . $id . '">';
        }

        public static function makeTabUpdateURL($tab, $id)
        {
            return '';
        }

        public static function makeButton($id, $text, $class, $props = '')
        {
            return self::$buttons
                ? '<button id="' . $id . '" class="' . $class . '" ' . $props . '>' . $text . '</button>'
                : '';
        }

        public static function makeModal($id, $header, $body, $footer, $addClass = '', $type = '')
        {
            return '';
        }

        protected function deleteModal()
        {
            return '';
        }
    }
}

namespace FOG\Base {
    if (defined('FOG_STUB_RULE')) {
        /**
         * A core with the conditional rule.
         */
        class FOGPage extends \PageStubBase
        {
            public static function fieldWhen(array $showWhen, array $requireWhen = [], array $enableWhen = [])
            {
                $text = static function ($values) {
                    return array_map('strval', array_values((array)$values));
                };
                $ruleSet = static function (array $set) use ($text) {
                    foreach ($set as $controller => $values) {
                        $set[$controller] = isset($values['not'])
                            ? ['not' => $text($values['not'])]
                            : $text($values);
                    }
                    return $set;
                };
                $extra = '';
                foreach (['show' => $showWhen, 'require' => $requireWhen, 'enable' => $enableWhen] as $kind => $rules) {
                    if (count($rules) < 1) {
                        continue;
                    }
                    $rules = array_keys($rules) === range(0, count($rules) - 1)
                        ? array_map($ruleSet, $rules)
                        : $ruleSet($rules);
                    $extra .= ' data-' . $kind . "-when='"
                        . json_encode($rules, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT)
                        . "'";
                }
                return $extra;
            }
        }
    } else {
        /**
         * FOG 1.8: no rule.
         */
        class FOGPage extends \PageStubBase
        {
        }
    }
}

namespace FOG\Auth {
    class Authorization
    {
        /**
         * Whether the caller holds everything.
         *
         * @var bool
         */
        public static $full = true;

        public static function can($perm)
        {
            return self::$full;
        }

        public static function assertPermission($perm, $message = '')
        {
            if (!self::$full) {
                throw new \Exception($message, 403);
            }
        }

        /**
         * Whether an administrator is left.
         *
         * @var bool
         */
        public static $admin = true;

        public static function adminExistsGiven(array $changes)
        {
            return self::$admin;
        }
    }
}
