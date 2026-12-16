<?php
/**
 * The core scope classes the Location migration helper calls, as fakes.
 *
 * Needs fog-stubs.php first. Declared in core's own namespaces so the helper
 * resolves them as it would on a server. Each fake keeps only the behavior
 * the tests assert on:
 *
 *  - NetworkScopes::validateSite() applies the three rules the helper leans
 *    on (a name is required and unique, a v4 network must not overlap another
 *    scope, a v6 network must not equal another scope) and returns core's
 *    result shape and error codes.
 *  - Authorization::refuses() answers from $allow and records the ask.
 *  - NetworkScopeManager::add() and Audit::record() record their calls.
 *
 * PHP version 7.4+
 *
 * @category Tests
 * @package  FOGProject
 * @author   Tom Elliott <tommygunsster@gmail.com>
 * @license  http://opensource.org/licenses/gpl-3.0 GPLv3
 * @link     https://fogproject.org
 */

namespace FOG\Net {
    /**
     * The validateSite() rules the helper depends on.
     */
    class NetworkScopes
    {
        const NAME_MAX = 64;
        /**
         * Validates one site-only scope.
         *
         * @param array $input  name, network, prefix, family
         * @param array $others the other scopes
         *
         * @return array values, errors
         */
        public static function validateSite(array $input, array $others)
        {
            $errors = [];
            $name = (string)($input['name'] ?? '');
            $family = ('' === (string)($input['family'] ?? '')) ? 'v4' : $input['family'];
            if ('' === $name) {
                $errors['name'] = 'missing';
            } elseif (strlen($name) > self::NAME_MAX) {
                $errors['name'] = 'too_long';
            }
            foreach ($others as $o) {
                if (isset($o['name']) && $o['name'] === $name && '' !== $name) {
                    $errors['name'] = 'duplicate';
                }
            }
            $network = (string)($input['network'] ?? '');
            $prefix = (int)($input['prefix'] ?? 0);
            if ('v4' === $family) {
                $a = ip2long($network);
                if (false === $a || $prefix < 8 || $prefix > 30) {
                    $errors['network'] = 'invalid';
                } else {
                    $aEnd = $a + (1 << (32 - $prefix)) - 1;
                    foreach ($others as $o) {
                        if (($o['family'] ?? 'v4') !== 'v4') {
                            continue;
                        }
                        $b = ip2long((string)$o['network']);
                        $bEnd = $b + (1 << (32 - (int)$o['prefix'])) - 1;
                        if ($a <= $bEnd && $b <= $aEnd) {
                            $errors['network'] = 'overlaps';
                        }
                    }
                }
            } else {
                foreach ($others as $o) {
                    if (($o['family'] ?? 'v4') === 'v6'
                        && inet_pton((string)$o['network']) === inet_pton($network)
                    ) {
                        $errors['network'] = 'overlaps';
                    }
                }
            }
            if ($errors) {
                return ['values' => [], 'errors' => $errors];
            }
            return [
                'values' => [
                    'name' => $name,
                    'description' => '',
                    'vlan' => null,
                    'kind' => 'relay',
                    'network' => $network,
                    'prefix' => $prefix,
                    'family' => $family
                ],
                'errors' => []
            ];
        }
    }
    /**
     * The audit row builder.
     */
    class NetworkAuditRows
    {
        /**
         * @param string $type    the type
         * @param int    $subject the id
         * @param string $label   the label
         * @param string $text    the detail
         *
         * @return array
         */
        public static function setting($type, $subject, $label, $text)
        {
            return [
                'type' => $type,
                'subjectID' => $subject,
                'subjectLabel' => $label,
                'permission' => 'settings.edit',
                'text' => $text
            ];
        }
    }
}

namespace FOG\Auth {
    /**
     * The permission check.
     */
    class Authorization
    {
        /**
         * Whether the user holds settings.edit.
         *
         * @var bool
         */
        public static $allow = true;
        /**
         * The permissions asked about.
         *
         * @var array
         */
        public static $asked = [];
        /**
         * @param string $perm the permission
         *
         * @return bool true when refused
         */
        public static function refuses($perm)
        {
            self::$asked[] = $perm;
            return !self::$allow;
        }
        /**
         * @param string $perm the permission
         *
         * @return bool
         */
        public static function can($perm)
        {
            return self::$allow;
        }
    }
}

namespace FOG\Audit {
    /**
     * Records the audit rows.
     */
    class Audit
    {
        /**
         * Every row recorded.
         *
         * @var array
         */
        public static $rows = [];
        /**
         * @param array $row the row
         *
         * @return void
         */
        public static function record($row)
        {
            self::$rows[] = $row;
        }
    }
}

namespace FOG\Managers {
    /**
     * Records the scopes it is asked to store.
     */
    class NetworkScopeManager
    {
        /**
         * Every add() call: values, user id.
         *
         * @var array
         */
        public static $added = [];
        /**
         * The existing scopes all() returns.
         *
         * @var array
         */
        public static $scopes = [];
        /**
         * @param array $values the row
         * @param int   $userId the user
         *
         * @return int the new id
         */
        public function add(array $values, $userId)
        {
            self::$added[] = [$values, $userId];
            return 100 + count(self::$added);
        }
        /**
         * @return array
         */
        public function all()
        {
            return self::$scopes;
        }
        /**
         * @param \Throwable $e the error
         *
         * @return string
         */
        public static function duplicateField(\Throwable $e)
        {
            return '';
        }
    }
}

namespace {
    /**
     * The output escaper.
     */
    class Initiator
    {
        /**
         * @param mixed $v the value
         *
         * @return string
         */
        public static function e($v)
        {
            return htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        }
    }
}
