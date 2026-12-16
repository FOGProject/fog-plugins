<?php
/**
 * The core scope classes the Location migration helper calls, as fakes.
 *
 * Needs fog-stubs.php first. Declared in core's own namespaces so the helper
 * resolves them as it would on a server.
 *
 * Hand-copied from core NetworkScopes::validateSite() and the helpers it
 * calls (src/Net/NetworkScopes.php at fogproject commit 23bcec84fb), and from
 * NetworkScopeManager::_bind() (src/Managers/NetworkScopeManager.php), because
 * core is not in this repository. Update these fakes when core changes.
 *
 *  - NetworkScopes::validateSite() applies core's rules and error codes: the
 *    field shape (missing, invalid, too_long), the case-insensitive unique
 *    name (mb_strtolower), the name length by characters ("invalid", not
 *    "too_long"), the prefix, the network (notnetwork for host bits, notglobal
 *    and prefix64 for IPv6), overlaps, too_many. It returns core's full
 *    'values' row.
 *  - NetworkScopeManager::add() fails loudly when a key core's _bind() reads
 *    is missing, and can be told to throw, so the helper's race branch (a
 *    duplicate on add) is driven.
 *  - Authorization::refuses() answers from $allow and records the ask.
 *  - Audit::record() records its calls.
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
        const DESCRIPTION_MAX = 255;
        const MAX_LENGTH = 1024;
        const MAX_SCOPES = 256;
        const VLAN_MAX = 4094;
        const PREFIX_MIN = 8;
        const PREFIX_MAX = 30;
        const PREFIX6 = 64;
        const TEXT = '/^[^\p{C}\x{10000}-\x{10FFFF}]*$/u';
        const SITE_FIELDS = [
            'name', 'description', 'vlan', 'network', 'prefix', 'family'
        ];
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
            // _readInput(): name, network and prefix are required.
            $in = [];
            foreach (self::SITE_FIELDS as $key) {
                $required = in_array($key, ['name', 'network', 'prefix'], true);
                if (!array_key_exists($key, $input)) {
                    if ($required) {
                        $errors[$key] = 'missing';
                    }
                    $in[$key] = '';
                    continue;
                }
                $val = $input[$key];
                if (null === $val && !$required) {
                    $val = '';
                }
                if (is_int($val) && in_array($key, ['vlan', 'prefix'], true)) {
                    $val = (string)$val;
                }
                if (!is_string($val)) {
                    $errors[$key] = 'invalid';
                } elseif (strlen($val) > self::MAX_LENGTH) {
                    $errors[$key] = 'too_long';
                } else {
                    $in[$key] = $val;
                }
            }
            if (count($others) >= self::MAX_SCOPES) {
                $errors['scopes'] = 'too_many';
            }
            $family = isset($errors['family']) ? '' : (string)($in['family'] ?? '');
            if ('' === $family && !isset($errors['family'])) {
                $family = 'v4';
            }
            if (!in_array($family, ['v4', 'v6'], true) && !isset($errors['family'])) {
                $errors['family'] = 'invalid';
            }
            // _commonFields()
            $name = isset($in['name']) && !isset($errors['name'])
                ? trim($in['name'])
                : '';
            if (!isset($errors['name'])) {
                if ('' === $name || !self::_textOk($name, self::NAME_MAX)) {
                    $errors['name'] = 'invalid';
                } else {
                    $lower = mb_strtolower($name, 'UTF-8');
                    foreach ($others as $other) {
                        if (mb_strtolower((string)($other['name'] ?? ''), 'UTF-8') === $lower) {
                            $errors['name'] = 'duplicate';
                            break;
                        }
                    }
                }
            }
            $description = isset($in['description']) && !isset($errors['description'])
                ? trim($in['description'])
                : '';
            if (!isset($errors['description'])
                && !self::_textOk($description, self::DESCRIPTION_MAX)
            ) {
                $errors['description'] = 'invalid';
            }
            $vlan = null;
            if (!isset($errors['vlan']) && '' !== $in['vlan']) {
                $vlan = self::_number($in['vlan'], 1, self::VLAN_MAX);
                if (null === $vlan) {
                    $errors['vlan'] = 'invalid';
                }
            }
            $network = null;
            $prefix = null;
            if ('v6' === $family) {
                $prefix = self::PREFIX6;
                if (!isset($errors['prefix']) && (string)self::PREFIX6 !== $in['prefix']) {
                    $errors['prefix'] = 'prefix64';
                }
                $net = null;
                if (!isset($errors['network'])) {
                    $network = false === filter_var($in['network'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)
                        ? null
                        : inet_ntop(inet_pton($in['network']));
                    if (null === $network) {
                        $errors['network'] = 'invalid';
                    } else {
                        $net = inet_pton($network);
                        $first = ord($net[0]);
                        if (!(0x20 === ($first & 0xe0) || 0xfc === ($first & 0xfe))) {
                            $errors['network'] = 'notglobal';
                            $net = null;
                        } elseif ("\0\0\0\0\0\0\0\0" !== substr($net, 8)) {
                            $errors['network'] = 'notnetwork';
                            $net = null;
                        }
                    }
                }
                if (null !== $net) {
                    foreach ($others as $other) {
                        $o = filter_var((string)($other['network'] ?? ''), FILTER_VALIDATE_IP, FILTER_FLAG_IPV6);
                        if (false !== $o && substr(inet_pton($o), 0, 8) === substr($net, 0, 8)) {
                            $errors['network'] = 'overlaps';
                            break;
                        }
                    }
                }
            } elseif ('v4' === $family) {
                if (!isset($errors['prefix'])) {
                    $prefix = self::_number($in['prefix'], self::PREFIX_MIN, self::PREFIX_MAX);
                    if (null === $prefix) {
                        $errors['prefix'] = 'invalid';
                    }
                }
                $net = null;
                $mask = 0;
                if (!isset($errors['network'])) {
                    $network = false === filter_var($in['network'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)
                        ? null
                        : $in['network'];
                    if (null === $network) {
                        $errors['network'] = 'invalid';
                    }
                }
                if (null !== $network && null !== $prefix) {
                    $mask = (0xFFFFFFFF << (32 - $prefix)) & 0xFFFFFFFF;
                    $net = ip2long($network);
                    if (($net & $mask) !== $net) {
                        $errors['network'] = 'notnetwork';
                        $net = null;
                    }
                }
                if (null !== $net) {
                    foreach ($others as $other) {
                        $addr = filter_var((string)($other['network'] ?? ''), FILTER_VALIDATE_IP, FILTER_FLAG_IPV4);
                        $bits = (int)($other['prefix'] ?? 0);
                        if (false === $addr || $bits < 1 || $bits > 32) {
                            continue;
                        }
                        $m = (0xFFFFFFFF << (32 - $bits)) & 0xFFFFFFFF;
                        $both = $mask & $m;
                        if (($net & $both) === ((ip2long($addr) & $m) & $both)) {
                            $errors['network'] = 'overlaps';
                            break;
                        }
                    }
                }
            }
            if ([] !== $errors) {
                return ['values' => [], 'errors' => $errors];
            }
            return [
                'values' => [
                    'name' => $name,
                    'description' => $description,
                    'vlan' => $vlan,
                    'kind' => 'relay',
                    'interface' => '',
                    'network' => (string)$network,
                    'prefix' => (int)$prefix,
                    'rangeStart' => '',
                    'rangeEnd' => '',
                    'router' => '',
                    'dns' => '',
                    'leaseTime' => null,
                    'family' => $family,
                ],
                'errors' => []
            ];
        }
        /**
         * Present so groupSource() sees a core that stores a Storage Group
         * as a site source (the real one is storageGroup() at the core
         * commit that added storageGroupID).
         *
         * @param mixed $value the value
         *
         * @return mixed
         */
        public static function storageGroup($value)
        {
            return $value;
        }
        /**
         * Core's _textOk().
         *
         * @param string $text the text
         * @param int    $max  the most characters
         *
         * @return bool
         */
        private static function _textOk($text, $max)
        {
            return 1 === preg_match(self::TEXT, $text)
                && mb_strlen($text, 'UTF-8') <= $max;
        }
        /**
         * Core's _number().
         *
         * @param string $text the text
         * @param int    $min  the least
         * @param int    $max  the most
         *
         * @return int|null
         */
        private static function _number($text, $min, $max)
        {
            if (1 !== preg_match('/^[1-9][0-9]{0,9}$/D', $text)) {
                return null;
            }
            $n = (int)$text;
            return $n >= $min && $n <= $max ? $n : null;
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
         * Ids add() returns next, in order; when empty it returns 100 plus
         * the number stored. Lets a test give a later row a lower id.
         *
         * @var int[]
         */
        public static $nextIds = [];
        /**
         * The existing scopes all() returns.
         *
         * @var array
         */
        public static $scopes = [];
        /**
         * A throwable add() throws once, then clears: two saves at once.
         *
         * @var \Throwable|null
         */
        public static $throwOnAdd = null;
        /**
         * What duplicateField() answers: name, network, or ''.
         *
         * @var string
         */
        public static $duplicateField = '';
        /**
         * The keys core's _bind() reads from a row.
         *
         * @var array
         */
        const BIND_KEYS = [
            'name', 'description', 'vlan', 'kind', 'interface', 'network',
            'prefix', 'rangeStart', 'rangeEnd', 'router', 'dns', 'leaseTime'
        ];
        /**
         * @param array $values the row
         * @param int   $userId the user
         *
         * @return int the new id
         */
        public function add(array $values, $userId)
        {
            foreach (self::BIND_KEYS as $key) {
                if (!array_key_exists($key, $values)) {
                    throw new \LogicException(
                        'NetworkScopeManager::add() was not given "' . $key
                        . '", which core _bind() reads'
                    );
                }
            }
            if (null !== self::$throwOnAdd) {
                $ex = self::$throwOnAdd;
                self::$throwOnAdd = null;
                throw $ex;
            }
            // Core's add() refuses two site sources.
            if (!empty($values['storageGroupID'])
                && [] !== ($values['storageNodeIDs'] ?? [])
            ) {
                throw new \InvalidArgumentException('one site source');
            }
            self::$added[] = [$values, $userId];
            if ([] !== self::$nextIds) {
                return array_shift(self::$nextIds);
            }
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
            return self::$duplicateField;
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
