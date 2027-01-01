// Run with `php -r` in the webmail container, see webmail.go. Reads
// {"address": "...", "remove": true|false} from standard input.
define('INSTALL_PATH', '/var/www/html/');
require_once INSTALL_PATH . 'program/include/clisetup.php';

$fail = function ($why) {
    fwrite(STDERR, $why . "\n");
    exit(1);
};
$in = json_decode(stream_get_contents(STDIN), true);
if (!is_array($in) || empty($in['address'])) {
    $fail('no address');
}
$address = $in['address'];

$db = rcube::get_instance()->get_dbh();
$db->db_connect('w');
if (!$db->is_connected() || $db->is_error()) {
    $fail('no database connection');
}
$users = $db->table_name('users', true);
$sessions = $db->table_name('session', true);
$query = function (...$args) use ($db, $fail) {
    $result = $db->query(...$args);
    if ($db->is_error()) {
        $fail('database error: ' . $db->is_error());
    }
    return $result;
};
$accounts = function () use ($db, $query, $users, $address) {
    $row = $db->fetch_assoc($query("SELECT COUNT(*) AS n FROM $users WHERE LOWER(`username`) = ?", $address));
    return (int) $row['n'];
};

$found = $accounts() > 0;
if (!empty($in['remove'])) {
    // Contacts, identities and settings go with the account. The database can give its
    // number to the next one, so an open session would show that person's contacts.
    $query("DELETE FROM $users WHERE LOWER(`username`) = ?", $address);
    $mark = sprintf('username|s:%d:"%s";', strlen($address), $address);
    $open = [];
    $result = $query("SELECT `sess_id`, `vars` FROM $sessions");
    while ($row = $db->fetch_assoc($result)) {
        if (stripos((string) base64_decode($row['vars']), $mark) !== false) {
            $open[] = $row['sess_id'];
        }
    }
    foreach ($open as $id) {
        $query("DELETE FROM $sessions WHERE `sess_id` = ?", $id);
    }
    if ($accounts() > 0) {
        $fail('the account is still there');
    }
}
echo "\nVECTIS-RESULT ", json_encode(['found' => $found]), "\n";
