<?php
/**
 * The API access rules of core's User, for a stand-in with its rows in $rows.
 *
 * FOG 1.9 remembers in apiOffBy when a sign-in turned API access off, and only
 * that off comes on again. Core proves the real rules in
 * tests/user-api-off-by-db.test.php.
 *
 * $GLOBALS['apiAsked'] gets the arguments of each directoryApi(). With
 * $GLOBALS['apiFails'] it cannot read the account. $GLOBALS['storedStates'] gets
 * the row after each save.
 */
trait ApiOffBy
{
    /** Whether a sign-in set api, for the next save only. */
    private $_bySignIn = false;
    /** Whether somebody set api since the last save. */
    private $_setsApi = false;
    /** Whether the stand-in of the database fails this read. */
    abstract protected static function apiUnread($sql);
    public function set($key, $value, $override = false)
    {
        if ('api' === $key) {
            $this->_bySignIn = false;
            $this->_setsApi = true;
        }
        return parent::set($key, $value, $override);
    }
    public function save()
    {
        list($bySignIn, $setsApi) = [$this->_bySignIn, $this->_setsApi];
        $this->_bySignIn = $this->_setsApi = false;
        $row = array_intersect_key(self::$rows[$this->data['id'] ?? 0] ?? [], ['api' => 1, 'apiOffBy' => 1]);
        if ($row && !$setsApi) {
            // Core writes only what somebody set.
            unset($this->data['api'], $this->data['apiOffBy']);
            $this->data += $row;
        } elseif ($setsApi) {
            // Never over an off by an administrator.
            if ($bySignIn && isset($row['api']) && !$row['api'] && 'signin' !== ($row['apiOffBy'] ?? '')) {
                $this->data['api'] = '0';
                $bySignIn = false;
            }
            $this->data['apiOffBy'] = $bySignIn && !$this->data['api'] ? 'signin' : '';
        }
        $saved = parent::save();
        if ($saved) {
            $GLOBALS['storedStates'][] = self::$rows[$this->data['id']];
        }
        return $saved;
    }
    public function directoryApi(bool $allowed, bool $sure): void
    {
        $GLOBALS['apiAsked'][] = [$allowed, $sure];
        $row = self::$rows[$this->get('id')] ?? null;
        if (!$row || !empty($GLOBALS['apiFails']) || self::apiUnread('SELECT `uAllowAPI`, `uAPIOffBy` FROM `users`')) {
            throw new \Exception('The account could not be read.', 500);
        }
        $before = $this->data;
        // The default of uAllowAPI is on.
        $this->data = ['api' => $row['api'] ?? '1', 'apiOffBy' => $row['apiOffBy'] ?? ''] + $this->data;
        if ($this->data['api']) {
            if ($allowed) {
                return;
            }
            $this->endDirectoryApi();
        } elseif ($allowed && $sure && 'signin' === $this->data['apiOffBy']) {
            $this->startDirectoryApi(true);
        } else {
            return;
        }
        try {
            if (!$this->save()) {
                throw new \Exception('The API access of the account could not be stored.', 500);
            }
        } catch (\Throwable $e) {
            // As core: the object is as it was before.
            $this->data = $before;
            throw $e;
        }
    }
    public function endDirectoryApi(): void
    {
        if ($this->get('api')) {
            $this->startDirectoryApi(false);
        }
    }
    public function startDirectoryApi(bool $allowed): void
    {
        // As the table gives it back.
        $this->set('api', $allowed ? '1' : '0')->set('apiOffBy', $allowed ? '' : 'signin');
        $this->_bySignIn = true;
    }
}
