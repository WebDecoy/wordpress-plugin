<?php

declare(strict_types=1);

/**
 * Block page Reference IDs and contact link, run in its own process
 * (tests/BlockReferenceTest.php starts it) so its WordPress stand-ins cannot
 * collide with other tests' stubs.
 *
 * The stand-ins model just enough WordPress to run the real code: $wpdb keeps
 * the block table in memory, with or without the reference_id column, and
 * refuses a write to the column while it does not exist, as MySQL would.
 */

$wd_root = dirname(__DIR__, 2);
$wd_abspath = sys_get_temp_dir() . '/webdecoy-ref-test-' . getmypid() . '/';
@mkdir($wd_abspath . 'wp-admin/includes', 0777, true);
// create_tables() requires WordPress's upgrade.php for dbDelta().
file_put_contents($wd_abspath . 'wp-admin/includes/upgrade.php', "<?php\nfunction dbDelta(\$sql) { \$GLOBALS['wd']['dbdelta'][] = \$sql; return []; }\n");

define('ABSPATH', $wd_abspath);
define('WP_CONTENT_DIR', $wd_abspath . 'wp-content');
define('ARRAY_A', 'ARRAY_A');
define('WEBDECOY_PLUGIN_URL', 'https://example.com/wp-content/plugins/webdecoy/');
define('WEBDECOY_VERSION', '9.9.9');
define('AUTH_KEY', 'test-auth-key-0123456789abcdef');
define('SECURE_AUTH_KEY', 'test-secure-key-0123456789abcdef');

require $wd_root . '/tests/bootstrap.php';

// ---------------------------------------------------------------------------
// WordPress stand-ins
// ---------------------------------------------------------------------------

$GLOBALS['wd'] = [];
function wd_reset(array $options = [], bool $column = true, string $db_version = '2.21.3'): void
{
    $GLOBALS['wd'] = [
        'options' => [
            'webdecoy_options' => $options,
            'webdecoy_db_version' => $db_version,
            'admin_email' => 'owner-admin@example.com',
            // As WordPress stores it: escaped when saved.
            'blogname' => 'Example &quot;Shop&quot; &amp; Co',
            'date_format' => 'Y-m-d',
            'time_format' => 'H:i',
        ],
        'can' => true,
        'dbdelta' => [],
        'settings_errors' => [],
    ];
    $GLOBALS['wpdb'] = new WD_Fake_Wpdb($column);
}

function get_option($name, $default = false) { return array_key_exists($name, $GLOBALS['wd']['options']) ? $GLOBALS['wd']['options'][$name] : $default; }
function update_option($name, $value, $autoload = null) { $GLOBALS['wd']['options'][$name] = $value; return true; }
function add_option($name, $value = '', $deprecated = '', $autoload = 'yes') { if (!array_key_exists($name, $GLOBALS['wd']['options'])) { $GLOBALS['wd']['options'][$name] = $value; } return true; }
function delete_option($name) { unset($GLOBALS['wd']['options'][$name]); return true; }
function add_action(...$args) { return true; }
function add_filter(...$args) { return true; }
function do_action(...$args) { return null; }
function wp_clear_scheduled_hook(...$args) { return 0; }
function esc_sql($v) { return $v; }
function wp_cache_get($key, $group = '') { return false; }
function wp_cache_set(...$args) { return true; }
function wp_cache_delete(...$args) { return true; }
function is_user_logged_in() { return false; }
function wp_unslash($v) { return is_string($v) ? stripslashes($v) : $v; }
function sanitize_text_field($v) { return trim((string) preg_replace('/[\r\n\t ]+/', ' ', strip_tags((string) $v))); }
function esc_html($v) { return htmlspecialchars((string) $v, ENT_QUOTES, 'UTF-8'); }
function esc_attr($v) { return htmlspecialchars((string) $v, ENT_QUOTES, 'UTF-8'); }
function esc_textarea($v) { return htmlspecialchars((string) $v, ENT_QUOTES, 'UTF-8'); }
function esc_html__($t, $d = 'default') { return esc_html($t); }
function esc_html_e($t, $d = 'default') { echo esc_html($t); }
function esc_attr_e($t, $d = 'default') { echo esc_attr($t); }
/** Close to WordPress: drops characters outside the URL set, refuses other protocols, encodes & and quotes. */
function esc_url($url, $protocols = null)
{
    $url = (string) preg_replace('|[^a-z0-9-~+_.?#=!&;,/:%@$\|*\'()\[\]\x80-\xff]|i', '', (string) $url);
    $scheme = strtolower((string) strtok($url, ':'));
    if (strpos($url, ':') !== false && !in_array($scheme, $protocols ?? ['http', 'https', 'mailto'], true)) {
        return '';
    }
    return str_replace(['&', "'"], ['&#038;', '&#039;'], $url);
}
function wp_kses_post($v) { return strip_tags((string) $v, '<a><b><strong><em><i><br><p>'); }
function nocache_headers() {}
function status_header($code) {}
function language_attributes() { echo 'lang="en-US"'; }
function bloginfo($show) { echo esc_html(get_bloginfo($show)); }
function get_bloginfo($show = '') { return $show === 'name' ? get_option('blogname', '') : ($show === 'charset' ? 'UTF-8' : ''); }
function wp_specialchars_decode($v, $quote = ENT_NOQUOTES) { return htmlspecialchars_decode((string) $v, $quote); }
function wp_register_style(...$args) { return true; }
function wp_print_styles(...$args) { return []; }
function date_i18n($format, $ts = false) { return gmdate($format, (int) $ts); }
function get_date_from_gmt($date, $format = 'Y-m-d H:i:s') { return $date; }
function current_user_can($cap) { return $GLOBALS['wd']['can']; }
function wp_verify_nonce($nonce, $action = -1) { return $nonce === 'nonce-' . $action ? 1 : false; }
function wp_nonce_field($action = -1, $name = '_wpnonce', $referer = true, $echo = true) { echo '<input type="hidden" name="' . esc_attr($name) . '" value="nonce-' . esc_attr($action) . '" />'; }
function wp_nonce_url($url, $action = -1) { return $url . (strpos($url, '?') === false ? '?' : '&') . '_wpnonce=nonce-' . $action; }
function admin_url($path = '') { return 'https://example.com/wp-admin/' . $path; }
function add_query_arg($key, $value, $url = '') { return $url . (strpos($url, '?') === false ? '?' : '&') . rawurlencode((string) $key) . '=' . rawurlencode((string) $value); }
function paginate_links($args) { return ''; }
function wp_parse_args($args, $defaults = []) { return array_merge($defaults, (array) $args); }
function wp_die($message = '', $title = '', $args = []) { throw new RuntimeException('wp_die: ' . $message); }
function add_settings_error($setting, $code, $message, $type = 'error') { $GLOBALS['wd']['settings_errors'][] = $code; }
/** WordPress is_email(), same rules. */
function is_email($email)
{
    $email = (string) $email;
    if (strlen($email) < 6 || strpos($email, '@', 1) === false) {
        return false;
    }
    [$local, $domain] = explode('@', $email, 2);
    if (!preg_match('/^[a-zA-Z0-9!#$%&\'*+\/=?^_`{|}~\.-]+$/', $local) || preg_match('/\.{2,}/', $domain) || trim($domain, " \t\n\r\0\x0B.") !== $domain) {
        return false;
    }
    $subs = explode('.', $domain);
    if (count($subs) < 2) {
        return false;
    }
    foreach ($subs as $sub) {
        if (trim($sub, " \t\n\r\0\x0B-") !== $sub || !preg_match('/^[a-z0-9-]+$/i', $sub)) {
            return false;
        }
    }
    return $email;
}
/** WordPress sanitize_email(): strips what is_email() would refuse. */
function sanitize_email($email)
{
    $email = (string) $email;
    if (strlen($email) < 6 || strpos($email, '@', 1) === false) {
        return '';
    }
    [$local, $domain] = explode('@', $email, 2);
    $local = (string) preg_replace('/[^a-zA-Z0-9!#$%&\'*+\/=?^_`{|}~\.-]/', '', $local);
    $domain = (string) preg_replace('/\.{2,}/', '', $domain);
    $domain = trim($domain, " \t\n\r\0\x0B.");
    $subs = [];
    foreach (explode('.', $domain) as $sub) {
        $sub = trim((string) preg_replace('/[^a-z0-9-]+/i', '', $sub), " \t\n\r\0\x0B-");
        if ($sub !== '') {
            $subs[] = $sub;
        }
    }
    if ($local === '' || count($subs) < 2) {
        return '';
    }
    return $local . '@' . implode('.', $subs);
}

/**
 * The block table in memory. Without the reference_id column, SELECT * rows
 * have no such key and a write naming it fails, as on a site that has not
 * run the upgrade yet.
 */
class WD_Fake_Wpdb
{
    public $prefix = 'wp_';
    public $rows = [];
    public $column;
    public $alters = 0;
    public $fail_alter = false;
    public $errors = [];
    private $next_id = 1;

    public function __construct(bool $column)
    {
        $this->column = $column;
    }

    public function get_charset_collate() { return ''; }
    public function esc_like($v) { return addcslashes((string) $v, '_%\\'); }

    public function prepare($query, ...$args)
    {
        if (count($args) === 1 && is_array($args[0])) {
            $args = $args[0];
        }
        $i = 0;
        return preg_replace_callback('/%%|%s|%d/', function ($m) use (&$i, $args) {
            if ($m[0] === '%%') {
                return '%';
            }
            $v = $args[$i++];
            return $m[0] === '%d' ? (string) (int) $v : "'" . addslashes((string) $v) . "'";
        }, $query);
    }

    private function shape(array $row): array
    {
        if ($this->column && !array_key_exists('reference_id', $row)) {
            $row['reference_id'] = null;
        }
        if (!$this->column) {
            unset($row['reference_id']);
        }
        return $row;
    }

    private function active(array $row): bool
    {
        return $row['expires_at'] === null || $row['expires_at'] > gmdate('Y-m-d H:i:s');
    }

    private function names_missing_column(string $sql): bool
    {
        if (!$this->column && strpos($sql, 'reference_id') !== false) {
            $this->errors[] = "Unknown column 'reference_id'";
            return true;
        }
        return false;
    }

    public function get_var($sql)
    {
        if (preg_match("/^SHOW COLUMNS FROM \S+ LIKE '([^']*)'/", $sql, $m)) {
            return ($this->column && $m[1] === 'reference_id') ? 'reference_id' : null;
        }
        if (preg_match("/^SHOW TABLES LIKE '([^']*)'/", $sql, $m)) {
            return str_replace('\\', '', $m[1]);
        }
        if (strpos($sql, 'SELECT COUNT(*)') === 0) {
            return count($this->rows);
        }
        return null;
    }

    public function get_row($sql, $output = 'OBJECT')
    {
        if ($this->names_missing_column(preg_replace('/^SELECT \* /', '', $sql))) {
            return null;
        }
        foreach ($this->rows as $row) {
            if (preg_match("/WHERE ip_address = '([^']*)'/", $sql, $m) && $row['ip_address'] === stripslashes($m[1])) {
                if (strpos($sql, 'expires_at >') !== false && !$this->active($row)) {
                    continue;
                }
                return $this->shape($row);
            }
            if (preg_match("/WHERE reference_id = '([^']*)'/", $sql, $m) && ($row['reference_id'] ?? null) === stripslashes($m[1])) {
                return $this->shape($row);
            }
        }
        return null;
    }

    public function get_results($sql, $output = 'OBJECT')
    {
        if ($this->names_missing_column(preg_replace('/^SELECT \* /', '', $sql))) {
            return null;
        }
        $out = [];
        foreach ($this->rows as $row) {
            if (strpos($sql, "LIKE '%/%'") !== false && strpos($row['ip_address'], '/') === false) {
                continue;
            }
            if (strpos($sql, 'expires_at >') !== false && !$this->active($row)) {
                continue;
            }
            $out[] = $this->shape($row);
        }
        return $out;
    }

    public function get_col($sql)
    {
        return array_column($this->get_results($sql) ?? [], 'ip_address');
    }

    public function insert($table, $data)
    {
        if ($this->names_missing_column(implode(',', array_keys($data)))) {
            return false;
        }
        foreach ($this->rows as $row) {
            if ($row['ip_address'] === $data['ip_address']) {
                return false;
            }
        }
        $this->rows[] = ['id' => $this->next_id++] + $data + ['expires_at' => null];
        return 1;
    }

    public function update($table, $data, $where)
    {
        if ($this->names_missing_column(implode(',', array_keys($data)))) {
            return false;
        }
        $n = 0;
        foreach ($this->rows as &$row) {
            if ($row['ip_address'] === $where['ip_address']) {
                $row = array_merge($row, $data);
                $n++;
            }
        }
        return $n;
    }

    public function query($sql)
    {
        if (strpos($sql, 'ALTER TABLE wp_webdecoy_blocked_ips ADD COLUMN reference_id') === 0) {
            if ($this->column || $this->fail_alter) {
                $this->errors[] = $this->column ? "Duplicate column name 'reference_id'" : 'ALTER refused';
                return false;
            }
            $this->column = true;
            $this->alters++;
            return true;
        }
        return 0;
    }
}

require $wd_root . '/includes/class-webdecoy-block-reference.php';
require $wd_root . '/includes/class-webdecoy-blocker.php';
require $wd_root . '/includes/class-webdecoy-early-gate.php';
require $wd_root . '/includes/class-webdecoy-early-blocking.php';
require $wd_root . '/includes/class-webdecoy-activator.php';

$t = ['TestRunner', 'test'];
$same = ['TestRunner', 'assertSame'];
$true = ['TestRunner', 'assertTrue'];
$null = ['TestRunner', 'assertNull'];

const WD_REF = '/^[0-9A-F]{16}$/';

/** The block page as the plugin includes it, with these settings. */
function wd_block_page(array $options, string $visitor_ip, ?string $reference_id = null): string
{
    $GLOBALS['wd']['options']['webdecoy_options'] = $options;
    if ($reference_id === null) {
        unset($reference_id);
    }
    ob_start();
    include dirname(__DIR__, 2) . '/templates/block-page.php';
    return (string) ob_get_clean();
}

/** The Blocked IPs admin page for this query string. */
function wd_blocked_ips_page(array $get): string
{
    $saved = $_GET;
    $_GET = $get;
    ob_start();
    try {
        include dirname(__DIR__, 2) . '/admin/partials/blocked-ips-page.php';
    } finally {
        $_GET = $saved;
    }
    return (string) ob_get_clean();
}

function wd_ref_on_page(string $html): string
{
    return preg_match('#Reference ID:\s*<code>([^<]*)</code>#', $html, $m) ? $m[1] : '';
}

// ---------------------------------------------------------------------------
echo "\nReference ID: creation and storage\n";

$t('the ID is random, not made from the address or date', function () use ($true) {
    $seen = [];
    for ($i = 0; $i < 200; $i++) {
        $ref = WebDecoy_Block_Reference::generate();
        $true(preg_match(WD_REF, $ref) === 1, "form: {$ref}");
        $seen[$ref] = true;
    }
    $true(count($seen) === 200, 'no repeats in 200');
    $src = (string) file_get_contents(dirname(__DIR__, 2) . '/includes/class-webdecoy-block-reference.php');
    $body = substr($src, strpos($src, 'function generate('), 200);
    $true(strpos($body, 'random_bytes(') !== false, 'from random_bytes()');
    foreach (['md5(', 'sha1(', 'hash(', 'REMOTE_ADDR', 'date(', 'time('] as $bad) {
        $true(strpos($body, $bad) === false, "not from {$bad}");
    }
    $template = (string) file_get_contents(dirname(__DIR__, 2) . '/templates/block-page.php');
    $true(strpos($template, 'md5(') === false, 'the block page no longer computes an ID from the address and date');
});

$t('blocking saves an ID with the block; each block gets its own', function () use ($same, $true) {
    wd_reset();
    $blocker = new WebDecoy_Blocker();
    $true($blocker->block('203.0.113.7', 'Honeypot triggered: comment', 1), 'blocked');
    $true($blocker->block('203.0.113.8', 'Bot detection score: 90', 1), 'blocked');
    $a = $GLOBALS['wpdb']->rows[0]['reference_id'] ?? '';
    $b = $GLOBALS['wpdb']->rows[1]['reference_id'] ?? '';
    $true(preg_match(WD_REF, $a) === 1 && preg_match(WD_REF, $b) === 1, 'both saved');
    $true($a !== $b, 'different');
    $same($a, $blocker->reference_for('203.0.113.7'), 'read back for the address');
});

$t('the block page shows the saved ID, and only that one', function () use ($same, $true) {
    wd_reset();
    $blocker = new WebDecoy_Blocker();
    $blocker->block('203.0.113.7', 'Bot detection score: 90', 1);
    $saved = $GLOBALS['wpdb']->rows[0]['reference_id'];
    $html = wd_block_page(['show_block_page' => true], '203.0.113.7', $blocker->reference_for('203.0.113.7'));
    $same($saved, wd_ref_on_page($html), 'saved ID on the page');
    $same(1, substr_count($html, 'Reference ID:'), 'shown once');
});

$t('a repeat visit shows the ID of the original block', function () use ($same, $true) {
    wd_reset();
    $blocker = new WebDecoy_Blocker();
    $blocker->block('203.0.113.7', 'Honeypot triggered: login', 1);
    $first = $blocker->reference_for('203.0.113.7');
    // Later requests from the address: the repeat-visit path looks the block up again.
    $same($first, wd_ref_on_page(wd_block_page([], '203.0.113.7', $blocker->reference_for('203.0.113.7'))), 'same ID on the next visit');
    // Blocked again while the row still exists: the ID the visitor holds keeps working.
    $blocker->block('203.0.113.7', 'Bot detection score: 95', 6);
    $same($first, $blocker->reference_for('203.0.113.7'), 'kept when the block is renewed');
    $row = $blocker->find_by_reference($first);
    $same('203.0.113.7', $row['ip_address'] ?? null, 'and it leads back to the block');
    // An address inside a blocked range gets the range's ID.
    $blocker->block('198.51.100.0/24', 'Network block', 1, true);
    $range = $GLOBALS['wpdb']->rows[1]['reference_id'];
    $same($range, $blocker->reference_for('198.51.100.20'), 'range ID for an address in the range');
    $same('', $blocker->reference_for('192.0.2.1'), 'no block, no ID');
});

$t('an old block with no ID shows no ID and no error', function () use ($same, $true) {
    wd_reset();
    // A row written before the upgrade: the column exists now, the value is NULL.
    $GLOBALS['wpdb']->rows[] = ['id' => 99, 'ip_address' => '203.0.113.9', 'reason' => 'Old block', 'blocked_at' => gmdate('Y-m-d H:i:s'), 'expires_at' => null, 'created_by' => 'system'];
    $blocker = new WebDecoy_Blocker();
    $same('', $blocker->reference_for('203.0.113.9'), 'none');
    $html = wd_block_page([], '203.0.113.9', $blocker->reference_for('203.0.113.9'));
    $true(strpos($html, 'Reference ID') === false, 'the page shows no Reference ID line');
    $true(strpos($html, 'Access Denied') !== false, 'the page still renders');
    $html = wd_block_page([], '203.0.113.9');
    $true(strpos($html, 'Reference ID') === false, 'nor when the caller passes none');
    $same([], $GLOBALS['wpdb']->errors, 'no database errors');
});

$t('before the upgrade runs, blocking still works and writes no ID', function () use ($same, $true, $null) {
    wd_reset([], false, '2.21.0');
    $blocker = new WebDecoy_Blocker();
    $true($blocker->block('203.0.113.7', 'Bot detection score: 90', 1), 'the block is written');
    $true(!array_key_exists('reference_id', $GLOBALS['wpdb']->rows[0]), 'without an ID');
    $same('', $blocker->reference_for('203.0.113.7'), 'none to show');
    $null($blocker->find_by_reference('0123456789ABCDEF'), 'search finds nothing');
    $same([], $GLOBALS['wpdb']->errors, 'and never names the missing column');
});

$t('a value that is not a Reference ID is never shown', function () use ($true) {
    wd_reset();
    $html = wd_block_page([], '203.0.113.7', '"><script>alert(1)</script>');
    $true(strpos($html, '<script>alert') === false, 'not echoed');
    $true(strpos($html, 'Reference ID') === false, 'no line at all');
    $html = wd_block_page([], '203.0.113.7', '0123456789abcdef');
    $true(strpos($html, 'Reference ID') === false, 'wrong case is not the stored form');
});

// ---------------------------------------------------------------------------
echo "\nReference ID: database upgrade\n";

$t('the upgrade adds the column once and is safe to run twice', function () use ($same, $true) {
    wd_reset([], false, '2.21.0');
    $db = $GLOBALS['wpdb'];
    WebDecoy_Activator::maybe_upgrade();
    $true($db->column, 'column added');
    $same(1, $db->alters, 'one ALTER');
    $same('2.21.3', get_option('webdecoy_db_version'), 'version recorded');
    $true(WebDecoy_Block_Reference::available(), 'IDs are written from now on');
    WebDecoy_Activator::maybe_upgrade();
    $same(1, $db->alters, 'the second run changes nothing');
    // Even if the version were lost, running the step again does not fail.
    update_option('webdecoy_db_version', '2.21.0');
    WebDecoy_Activator::maybe_upgrade();
    $same(1, $db->alters, 'column found, no second ALTER');
    $same('2.21.3', get_option('webdecoy_db_version'), 'version recorded again');
    $same([], $db->errors, 'no database errors');
    $create = implode("\n", $GLOBALS['wd']['dbdelta']);
    $true(strpos($create, 'reference_id VARCHAR(20) DEFAULT NULL') !== false, 'new installs create the column');
    $true(strpos($create, 'KEY reference_id (reference_id)') !== false, 'with an index for the search');
});

$t('a failed ALTER leaves the version behind so the next admin request retries', function () use ($same, $true) {
    wd_reset([], false, '2.21.0');
    $GLOBALS['wpdb']->fail_alter = true;
    WebDecoy_Activator::maybe_upgrade();
    $same('2.21.0', get_option('webdecoy_db_version'), 'not recorded');
    $true(!WebDecoy_Block_Reference::available(), 'IDs stay off');
    $true((new WebDecoy_Blocker())->block('203.0.113.7', 'x', 1), 'and blocking still works');
    $GLOBALS['wpdb']->fail_alter = false;
    WebDecoy_Activator::maybe_upgrade();
    $same('2.21.3', get_option('webdecoy_db_version'), 'the retry succeeds');
});

$t('uninstall removes the column with its table, and the gate file with the others', function () use ($true) {
    $root = dirname(__DIR__, 2);
    $activator = (string) file_get_contents($root . '/includes/class-webdecoy-activator.php');
    $uninstall = substr($activator, strpos($activator, 'public static function uninstall('));
    $true(strpos($uninstall, "\$wpdb->prefix . 'webdecoy_blocked_ips'") !== false, 'the block table is dropped');
    $true(strpos($uninstall, 'WebDecoy_Early_Blocking::remove_files()') !== false, 'early blocking files are removed');
    $true(strpos((string) file_get_contents($root . '/uninstall.php'), "'webdecoy_blocked_ips'") !== false, 'also by the fallback uninstall');
    // remove_files() deletes every file in the gate directory, refs.php included.
    $blocking = (string) file_get_contents($root . '/includes/class-webdecoy-early-blocking.php');
    $remove = substr($blocking, strpos($blocking, 'public static function remove_files('), 700);
    $true(strpos($remove, "glob(\$dir . '/*')") !== false, 'all files in the directory');
    $true(dirname(WebDecoy_Early_Gate::refs_path()) === WebDecoy_Early_Gate::dir(), 'refs.php lives there');
});

// ---------------------------------------------------------------------------
echo "\nReference ID: early gate\n";

const WD_NOW = 1800000000;

function wd_gate_rules(array $blocks): array
{
    $rules = WebDecoy_Early_Blocking::build_rules($blocks, ['early_blocking' => true, 'enabled' => true], ['suppressed' => false], WD_NOW);
    return WebDecoy_Early_Gate::decode(WebDecoy_Early_Gate::encode($rules, WebDecoy_Early_Gate::signing_key()), WebDecoy_Early_Gate::signing_key(), WD_NOW) ?? [];
}

$t('the gate shows the same saved ID, or none', function () use ($same, $true) {
    $blocks = [
        ['ip_address' => '203.0.113.7', 'expires_at' => null, 'reference_id' => 'A1B2C3D4E5F60718'],
        ['ip_address' => '198.51.100.0/24', 'expires_at' => null, 'reference_id' => '00112233445566FF'],
        ['ip_address' => '203.0.113.9', 'expires_at' => null, 'reference_id' => null],
        ['ip_address' => '2001:DB8::1', 'expires_at' => null, 'reference_id' => 'FFEEDDCCBBAA9988'],
    ];
    $rules = wd_gate_rules($blocks);
    $key = WebDecoy_Early_Gate::signing_key();
    $refs = WebDecoy_Early_Gate::decode_refs(WebDecoy_Early_Blocking::encode_refs($blocks, WD_NOW), $key, WD_NOW);
    $same('A1B2C3D4E5F60718', WebDecoy_Early_Gate::reference_for('203.0.113.7', $rules, $refs, WD_NOW), 'its own block');
    $same('00112233445566FF', WebDecoy_Early_Gate::reference_for('198.51.100.20', $rules, $refs, WD_NOW), 'its range');
    $same('FFEEDDCCBBAA9988', WebDecoy_Early_Gate::reference_for('2001:db8::1', $rules, $refs, WD_NOW), 'IPv6, either case');
    $same('', WebDecoy_Early_Gate::reference_for('203.0.113.9', $rules, $refs, WD_NOW), 'an old block has none');
    $true(strpos(WebDecoy_Early_Gate::refusal_html('A1B2C3D4E5F60718'), 'Reference ID: <code>A1B2C3D4E5F60718</code>') !== false, 'on the short page');
    $true(strpos(WebDecoy_Early_Gate::refusal_html(''), 'Reference ID') === false, 'no line without one');
});

$t('the gate never shows an ID from a file it cannot trust', function () use ($same, $true) {
    $blocks = [['ip_address' => '203.0.113.7', 'expires_at' => null, 'reference_id' => 'A1B2C3D4E5F60718']];
    $key = WebDecoy_Early_Gate::signing_key();
    $raw = WebDecoy_Early_Blocking::encode_refs($blocks, WD_NOW);
    $same([], WebDecoy_Early_Gate::decode_refs($raw, $key, WD_NOW + 1), 'written with other rules');
    $same([], WebDecoy_Early_Gate::decode_refs(str_replace('A1B2', 'B1B2', $raw), $key, WD_NOW), 'edited');
    $same([], WebDecoy_Early_Gate::decode_refs($raw, 'another-site-key-0123456789abcdef', WD_NOW), 'another key');
    $same([], WebDecoy_Early_Gate::decode_refs('garbage', $key, WD_NOW), 'garbage');
    // Even a signed file cannot put markup on the page.
    $rules = wd_gate_rules($blocks);
    $same('', WebDecoy_Early_Gate::reference_for('203.0.113.7', $rules, ['203.0.113.7' => '<script>x</script>'], WD_NOW), 'not an ID');
    $true(strpos(WebDecoy_Early_Gate::refusal_html('<script>x</script>'), '<script>') === false, 'not printed');
});

$t('requests that are not blocked never read the ID file', function () use ($true) {
    $src = (string) file_get_contents(dirname(__DIR__, 2) . '/includes/class-webdecoy-early-gate.php');
    $run = substr($src, strpos($src, 'public static function run('), 1200);
    $refuse = strpos($run, "if (self::\$last === 'refuse')");
    $true($refuse !== false && strpos($run, 'refused_reference(') > $refuse, 'looked up only inside the refuse branch');
    $true(substr_count($src, 'self::refs_path()') === 1, 'one read of the file');
    $true(strpos(substr($src, strpos($src, 'private static function refused_reference(')), 'refs_path()') !== false, 'and it is in refused_reference()');
    // The rules file read on every request does not grow.
    $rules = WebDecoy_Early_Blocking::build_rules([['ip_address' => '203.0.113.7', 'expires_at' => null, 'reference_id' => 'A1B2C3D4E5F60718']], ['early_blocking' => true, 'enabled' => true], [], WD_NOW);
    $true(strpos((string) json_encode($rules), 'A1B2C3D4E5F60718') === false, 'IDs are not in the rules file');
});

// ---------------------------------------------------------------------------
echo "\nReference ID: admin search\n";

$t('search finds the block and shows why it was blocked', function () use ($same, $true) {
    wd_reset();
    $blocker = new WebDecoy_Blocker();
    $blocker->block('203.0.113.7', 'Honeypot triggered: <script>alert(1)</script>', 1);
    $ref = $blocker->reference_for('203.0.113.7');
    $html = wd_blocked_ips_page(['page' => 'webdecoy-blocked', 'wd_ref' => $ref, '_wpnonce' => 'nonce-webdecoy_find_reference']);
    $true(strpos($html, 'Why it was blocked') !== false, 'result shown');
    $true(strpos($html, '<code>203.0.113.7</code>') !== false, 'with the address');
    $true(strpos($html, 'Honeypot triggered: &lt;script&gt;alert(1)&lt;/script&gt;') !== false, 'and the reason, escaped');
    $true(strpos($html, '<script>alert(1)') === false, 'never raw');
    // Typed with spaces, dashes or lower case, it still matches.
    $loose = strtolower(substr($ref, 0, 4) . ' ' . substr($ref, 4, 4) . '-' . substr($ref, 8));
    $html = wd_blocked_ips_page(['page' => 'webdecoy-blocked', 'wd_ref' => $loose, '_wpnonce' => 'nonce-webdecoy_find_reference']);
    $true(strpos($html, 'Why it was blocked') !== false, 'loose input matches');
});

$t('search rejects bad input, a bad nonce and a user without the capability', function () use ($same, $true) {
    wd_reset();
    $blocker = new WebDecoy_Blocker();
    $blocker->block('203.0.113.7', 'Bot detection score: 90', 1);
    $ref = $blocker->reference_for('203.0.113.7');
    $ok = '_wpnonce';
    foreach (["' OR 1=1 --", '%', str_repeat('A', 17), 'ZZZZZZZZZZZZZZZZ', str_repeat('0', 70), '<b>0123456789ABCDEF</b>x'] as $bad) {
        $html = wd_blocked_ips_page(['page' => 'webdecoy-blocked', 'wd_ref' => $bad, $ok => 'nonce-webdecoy_find_reference']);
        $true(strpos($html, 'A Reference ID is 16 characters') !== false, 'refused: ' . $bad);
        $true(strpos($html, 'Why it was blocked') === false, 'no result: ' . $bad);
    }
    $same('', WebDecoy_Block_Reference::normalize_search(str_repeat(' ', 60) . $ref . str_repeat(' ', 10)), 'over the length limit before trimming');
    $html = wd_blocked_ips_page(['page' => 'webdecoy-blocked', 'wd_ref' => $ref, $ok => 'forged']);
    $true(strpos($html, 'The search link has expired') !== false && strpos($html, 'Why it was blocked') === false, 'bad nonce');
    $html = wd_blocked_ips_page(['page' => 'webdecoy-blocked', 'wd_ref' => $ref]);
    $true(strpos($html, 'The search link has expired') !== false && strpos($html, 'Why it was blocked') === false, 'no nonce');
    $html = wd_blocked_ips_page(['page' => 'webdecoy-blocked', 'wd_ref' => '0123456789ABCDEF', $ok => 'nonce-webdecoy_find_reference']);
    $true(strpos($html, 'No block has this Reference ID') !== false, 'valid form, no such block');
    $GLOBALS['wd']['can'] = false;
    $denied = false;
    try {
        wd_blocked_ips_page(['page' => 'webdecoy-blocked', 'wd_ref' => $ref, $ok => 'nonce-webdecoy_find_reference']);
    } catch (RuntimeException $e) {
        $denied = strpos($e->getMessage(), 'wp_die') === 0;
        ob_end_clean();
    }
    $true($denied, 'no capability, no page');
    $src = (string) file_get_contents(dirname(__DIR__, 2) . '/includes/class-webdecoy-blocker.php');
    $true(strpos($src, '"SELECT * FROM {$table} WHERE reference_id = %s LIMIT 1"') !== false, 'the lookup is a prepared query');
});

// ---------------------------------------------------------------------------
echo "\nContact link\n";

$t('off by default: no link, even with an address saved', function () use ($true) {
    wd_reset();
    $html = wd_block_page([], '203.0.113.7', 'A1B2C3D4E5F60718');
    $true(strpos($html, 'mailto:') === false, 'no settings: no link');
    $html = wd_block_page(['contact_email' => 'help@example.com'], '203.0.113.7', 'A1B2C3D4E5F60718');
    $true(strpos($html, 'mailto:') === false, 'address but switch off: no link');
    $main = (string) file_get_contents(dirname(__DIR__, 2) . '/webdecoy.php');
    $true(strpos($main, "'show_contact_on_block' => false,") !== false, 'the default is off');
    $true(strpos($main, "'contact_email' => '',") !== false, 'with no address');
});

$t('switched on with a valid address shows the link with the ID in the subject', function () use ($same, $true) {
    wd_reset();
    $html = wd_block_page(['show_contact_on_block' => true, 'contact_email' => 'help@example.com'], '203.0.113.7', 'A1B2C3D4E5F60718');
    $true(preg_match('#<a href="(mailto:[^"]*)" class="contact-link">#', $html, $m) === 1, 'link shown');
    $same('mailto:help@example.com?subject=Blocked%20on%20Example%20%22Shop%22%20%26%20Co%2C%20Reference%20ID%20A1B2C3D4E5F60718', html_entity_decode($m[1]), 'subject carries the ID, percent-encoded');
    // Without an ID (an old block) the link still works, with no ID in it.
    $html = wd_block_page(['show_contact_on_block' => true, 'contact_email' => 'help@example.com'], '203.0.113.7', '');
    $true(preg_match('#<a href="(mailto:[^"]*)"#', $html, $m) === 1, 'link shown without an ID');
    $same('mailto:help@example.com?subject=Blocked%20on%20Example%20%22Shop%22%20%26%20Co', html_entity_decode($m[1]), 'plain subject');
});

$t('subject and address are encoded so nothing can change the link', function () use ($same, $true) {
    // RFC-valid characters that mean something in a URL.
    $href = WebDecoy_Block_Reference::mailto("a&b?c%d#e+f@example.com", 'A1B2C3D4E5F60718', 'Site?subject=x&body=y#z');
    $same('mailto:a%26b%3Fc%25d%23e%2Bf@example.com?subject=Blocked%20on%20Site%3Fsubject%3Dx%26body%3Dy%23z%2C%20Reference%20ID%20A1B2C3D4E5F60718', $href, 'encoded');
    $same(1, substr_count($href, '?'), 'one query separator');
    $true(strpos($href, '&') === false && strpos($href, '#') === false, 'no stray & or #');
    $same('mailto:help@example.com?subject=Blocked%20on%20S', WebDecoy_Block_Reference::mailto('help@example.com', '<script>', 'S'), 'a bad ID is left out');
    wd_reset();
    $GLOBALS['wd']['options']['blogname'] = '"><script>alert(1)</script>';
    $html = wd_block_page(['show_contact_on_block' => true, 'contact_email' => 'help@example.com'], '203.0.113.7', 'A1B2C3D4E5F60718');
    $true(strpos($html, '<script>alert(1)') === false, 'a hostile site name never reaches the page raw');
});

$t('an invalid address is not saved and shows no link', function () use ($same, $true) {
    foreach (['not-an-email', 'a@b', 'help@example', 'he lp@example.com', 'help@exa_mple.com', '"><script>@x.com', 'help@@example.com', str_repeat('a', 250) . '@example.com', '  '] as $bad) {
        $same('', WebDecoy_Block_Reference::sanitize_contact_email($bad), 'refused: ' . $bad);
    }
    $same('help@example.com', WebDecoy_Block_Reference::sanitize_contact_email(' help@example.com '), 'valid, trimmed');
    $same('', WebDecoy_Block_Reference::sanitize_contact_email(['help@example.com']), 'not a string');
    wd_reset();
    $html = wd_block_page(['show_contact_on_block' => true, 'contact_email' => 'not-an-email'], '203.0.113.7', 'A1B2C3D4E5F60718');
    $true(strpos($html, 'mailto:') === false, 'a bad stored value shows no link');
    $main = (string) file_get_contents(dirname(__DIR__, 2) . '/webdecoy.php');
    $true(strpos($main, "\$sanitized['contact_email'] = WebDecoy_Block_Reference::sanitize_contact_email(") !== false, 'the settings sanitizer uses it');
});

$t('never falls back to the WordPress admin email', function () use ($same, $true) {
    wd_reset();
    foreach ([[], ['show_contact_on_block' => true], ['show_contact_on_block' => true, 'contact_email' => ''], ['show_contact_on_block' => true, 'contact_email' => 'bad']] as $options) {
        $html = wd_block_page($options, '203.0.113.7', 'A1B2C3D4E5F60718');
        $true(strpos($html, 'owner-admin@example.com') === false, 'admin email not shown: ' . json_encode($options));
        $true(strpos($html, 'mailto:') === false, 'no link: ' . json_encode($options));
        $same('', WebDecoy_Block_Reference::contact_email($options), 'no address: ' . json_encode($options));
    }
    $src = (string) file_get_contents(dirname(__DIR__, 2) . '/templates/block-page.php') . file_get_contents(dirname(__DIR__, 2) . '/includes/class-webdecoy-block-reference.php');
    $true(strpos($src, "'admin_email'") === false, 'admin_email is not read');
});

$t('the settings page has the switch, the field, the warning and a preview', function () use ($true) {
    $root = dirname(__DIR__, 2);
    $settings = (string) file_get_contents($root . '/admin/partials/settings-page.php');
    $true(strpos($settings, 'name="webdecoy_options[show_contact_on_block]"') !== false, 'switch');
    $true(strpos($settings, 'type="email" id="webdecoy_contact_email" name="webdecoy_options[contact_email]"') !== false, 'address field');
    $true(strpos($settings, 'including bots') !== false, 'warning');
    $true(strpos($settings, 'admin-post.php?action=webdecoy_block_page_preview') !== false, 'preview link');
    $main = (string) file_get_contents($root . '/webdecoy.php');
    $preview = substr($main, strpos($main, 'public function preview_block_page('), 700);
    $true(strpos($preview, "current_user_can('manage_options')") !== false, 'preview checks the capability');
    $true(strpos($preview, "check_admin_referer('webdecoy_block_page_preview')") !== false, 'and the nonce');
    $true(strpos($main, "add_action('admin_post_webdecoy_block_page_preview'") !== false && strpos($main, 'admin_post_nopriv_webdecoy_block_page_preview') === false, 'logged-in admins only');
});

$t('no em-dashes in the new user-facing text', function () use ($true) {
    $root = dirname(__DIR__, 2);
    foreach (['/includes/class-webdecoy-block-reference.php', '/templates/block-page.php', '/admin/partials/blocked-ips-page.php'] as $file) {
        $true(strpos((string) file_get_contents($root . $file), "\u{2014}") === false, $file);
    }
});

@unlink($wd_abspath . 'wp-admin/includes/upgrade.php');
@rmdir($wd_abspath . 'wp-admin/includes');
@rmdir($wd_abspath . 'wp-admin');
@rmdir($wd_abspath);

exit(TestRunner::summary());
