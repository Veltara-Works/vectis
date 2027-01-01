// Run with `php -r` in the webmail container, see webmail.go. Reads
// {"address": "...", "action": "look"|"remove"|"export", "before": 0} from standard input.
define('INSTALL_PATH', '/var/www/html/');
require_once INSTALL_PATH . 'program/include/clisetup.php';

$fail = function ($why) {
    fwrite(STDERR, $why . "\n");
    exit(1);
};
$in = json_decode(stream_get_contents(STDIN), true);
if (!is_array($in) || empty($in['address']) || empty($in['action'])) {
    $fail('no address or action');
}
$address = $in['address'];

$db = rcube::get_instance()->get_dbh();
$db->db_connect('w');
if (!$db->is_connected() || $db->is_error()) {
    $fail('no database connection');
}
$rows = function ($sql, ...$args) use ($db, $fail) {
    $result = $db->query($sql, ...$args);
    if (!$result || $db->is_error()) {
        $fail('database error: ' . $db->is_error());
    }
    $all = [];
    while (stripos($sql, 'SELECT') === 0 && ($row = $db->fetch_assoc($result))) {
        $all[] = $row;
    }
    return $all;
};
$t = function ($name) use ($db) {
    return $db->table_name($name, true);
};
$accounts = $rows('SELECT * FROM ' . $t('users') . ' WHERE LOWER(`username`) = ?', $address);
$later = [];
if ($in['action'] === 'remove' && !empty($in['before'])) {
    $limit = gmdate('Y-m-d H:i:s', $in['before']); // the database has UTC as well
    $later = array_filter($accounts, function ($account) use ($limit) { return $account['created'] > $limit; });
    $accounts = array_diff_key($accounts, $later);
}
$answer = ['found' => count($accounts) > 0];
$max = 16 << 20; // of an export, pictures of contacts included; see maxWebmailAnswer in webmail.go

if ($in['action'] === 'remove' && !$later) {
    // Everything or nothing: without the account, a second try would find nothing to do.
    if (!$db->startTransaction()) {
        $fail('no transaction');
    }
    // The database can give the number of a deleted account to the next one, so an open
    // session would show that person's contacts.
    $mark = sprintf('username|s:%d:"%s";', strlen($address), $address);
    foreach ($rows('SELECT `sess_id`, `vars` FROM ' . $t('session')) as $session) {
        if (stripos((string) base64_decode($session['vars']), $mark) !== false) {
            $rows('DELETE FROM ' . $t('session') . ' WHERE `sess_id` = ?', $session['sess_id']);
        }
    }
    foreach ($accounts as $account) {
        $rows('DELETE FROM ' . $t('users') . ' WHERE `user_id` = ?', $account['user_id']);
        // The rest goes with the account. Make sure of it, for the same reason.
        foreach (['users', 'contacts', 'contactgroups', 'collected_addresses', 'identities', 'responses'] as $table) {
            if ($rows('SELECT 1 FROM ' . $t($table) . ' WHERE `user_id` = ? LIMIT 1', $account['user_id'])) {
                $fail("$table of the account are still there"); // ending here undoes everything
            }
        }
    }
    if (!$db->endTransaction()) {
        $fail('the deletion was not saved');
    }
}

if ($in['action'] === 'export' && $accounts) {
    ini_set('memory_limit', '256M');
    $size = 0;
    foreach ($accounts as $account) {
        foreach (['contacts' => 'LENGTH(`vcard`) + LENGTH(`words`)', 'identities' => 'LENGTH(`signature`)', 'responses' => 'LENGTH(`data`)'] as $table => $length) {
            $size += $rows("SELECT SUM($length) AS size FROM " . $t($table) . ' WHERE `user_id` = ?', $account['user_id'])[0]['size'];
        }
    }
    $answer['too_large'] = $size > $max;
}
if ($in['action'] === 'export' && $accounts && !$answer['too_large']) {
    $answer['data'] = ['accounts' => []];
    foreach ($accounts as $account) {
        $id = $account['user_id'];
        $settings = @unserialize((string) $account['preferences'], ['allowed_classes' => false]) ?: [];
        unset($settings['client_hash']); // a secret of the webmail, not data about the person
        $of = function ($table) use ($rows, $t, $id) {
            return array_map(function ($row) {
                if (isset($row['del'])) {
                    $row['deleted'] = (bool) $row['del']; // the webmail keeps deleted ones for some time
                }
                unset($row['user_id'], $row['del'], $row['words']);
                return $row;
            }, $rows('SELECT * FROM ' . $t($table) . ' WHERE `user_id` = ?', $id));
        };
        $answer['data']['accounts'][] = [
            'username' => $account['username'],
            'created' => $account['created'],
            'last_login' => $account['last_login'],
            'language' => $account['language'],
            'settings' => $settings ?: null,
            'identities' => $of('identities'),
            'contacts' => $of('contacts'),
            'contact_groups' => $of('contactgroups'),
            'contact_group_members' => $rows('SELECT m.`contactgroup_id`, m.`contact_id`, m.`created` FROM ' . $t('contactgroupmembers')
                . ' m JOIN ' . $t('contactgroups') . ' g ON g.`contactgroup_id` = m.`contactgroup_id` WHERE g.`user_id` = ?', $id),
            'collected_addresses' => $of('collected_addresses'),
            'saved_replies' => $of('responses'),
            'saved_searches' => $of('searches'),
            'dictionary' => $of('dictionary'),
        ];
    }
}
$json = json_encode($answer, JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
if ($json === false) {
    $fail('the answer cannot be written as JSON');
}
if (strlen($json) > $max + (2 << 20)) {
    $json = '{"found":true,"too_large":true}';
}
echo "\nVECTIS-RESULT ", $json, "\n";
