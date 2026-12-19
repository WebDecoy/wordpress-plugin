<?php
/**
 * Custom login URL: the login page moves to /{slug}, and wp-login.php and
 * wp-admin answer 404 to anyone not logged in.
 *
 * Every login link WordPress builds goes through site_url(), so filtering it
 * moves them all (login, logout, lost password, password reset emails, the
 * two-factor step). The request for /{slug} is served by WordPress's own
 * wp-login.php, so login, 2FA, lockouts and other plugins work unchanged.
 *
 * Recovery: deactivate the plugin, or `wp webdecoy config set login_slug ""`.
 *
 * @package WebDecoy
 */

if (!defined('ABSPATH')) {
    exit;
}

class WebDecoy_Login_Url
{
    /** Slugs that would collide with WordPress itself or be the first guess. */
    public const RESERVED = [
        'wp-admin', 'wp-login', 'wp-login-php', 'login', 'admin', 'dashboard', 'wp-content',
        'wp-includes', 'wp-json', 'feed', 'xmlrpc', 'xmlrpc-php', 'wp-register', 'register',
        'signin', 'sign-in', 'log-in', 'user', 'account', 'my-account', 'embed', 'comments',
    ];

    /** @var string */
    private $slug;

    public function __construct(string $slug)
    {
        $this->slug = $slug;
    }

    // ---------------------------------------------------------------------
    // Pure helpers
    // ---------------------------------------------------------------------

    /**
     * A usable slug, or '' (feature off). Lowercase letters, digits and
     * dashes, 3 to 50 characters, not reserved.
     */
    public static function clean_slug(string $raw): string
    {
        $slug = trim(strtolower($raw), " /\t\n");
        if (!preg_match('/^[a-z0-9][a-z0-9-]{1,48}[a-z0-9]$/', $slug) || in_array($slug, self::RESERVED, true)) {
            return '';
        }
        return $slug;
    }

    /**
     * Is this request for the login page at /{slug}?
     *
     * @param string               $path      request path, no query
     * @param array<string,mixed>  $query     query arguments
     * @param string               $home_path path of the home URL ('' or '/blog')
     * @param bool                 $pretty    pretty permalinks on
     */
    public static function is_login_request(string $path, array $query, string $home_path, string $slug, bool $pretty): bool
    {
        $home_path = rtrim($home_path, '/');
        if ($slug === '') {
            return false;
        }
        if (rtrim($path, '/') === $home_path . '/' . $slug) {
            return true;
        }
        // Without pretty permalinks the page is /?{slug}.
        return !$pretty && array_key_exists($slug, $query) && rtrim($path, '/') === $home_path;
    }

    /**
     * A URL with wp-login.php replaced by the login page; other URLs as
     * they are.
     */
    public static function rewrite(string $url, string $slug, string $home, bool $pretty): string
    {
        if ($slug === '' || strpos($url, 'wp-login.php') === false) {
            return $url;
        }
        $parts = explode('?', $url, 2);
        if (substr($parts[0], -strlen('wp-login.php')) !== 'wp-login.php') {
            return $url;
        }
        $query = $parts[1] ?? '';
        $base = rtrim($home, '/') . '/';
        if ($pretty) {
            return $base . $slug . ($query !== '' ? '?' . $query : '');
        }
        return $base . '?' . $slug . ($query !== '' ? '&' . $query : '');
    }

    /**
     * Should this request get a 404? Direct wp-login.php (except the
     * password-protected-post form) and wp-admin for visitors who are not
     * logged in (except admin-ajax.php and admin-post.php, which front-end
     * features use).
     */
    public static function should_hide(string $pagenow, bool $is_admin, bool $logged_in, string $action): bool
    {
        if ($pagenow === 'wp-login.php' || $pagenow === 'wp-register.php') {
            return $action !== 'postpass';
        }
        if ($is_admin && !$logged_in) {
            return !in_array($pagenow, ['admin-ajax.php', 'admin-post.php'], true);
        }
        return false;
    }

    // ---------------------------------------------------------------------
    // WordPress
    // ---------------------------------------------------------------------

    public function register(): void
    {
        add_filter('site_url', [$this, 'filter_url'], 100);
        add_filter('network_site_url', [$this, 'filter_url'], 100);
        add_filter('wp_redirect', [$this, 'filter_url'], 100);
        add_filter('register', [$this, 'filter_url'], 100);
        // /login, /admin and /dashboard redirect to the login page; that
        // would hand out the hidden address.
        remove_action('template_redirect', 'wp_redirect_admin_locations', 1000);
        add_action('wp_loaded', [$this, 'route'], 0);
    }

    private static function pretty(): bool
    {
        return (string) get_option('permalink_structure') !== '';
    }

    /** @param string $url */
    public function filter_url($url)
    {
        return is_string($url) ? self::rewrite($url, $this->slug, home_url(), self::pretty()) : $url;
    }

    /** The login page's address. */
    public function login_url(): string
    {
        return self::rewrite(home_url('/wp-login.php'), $this->slug, home_url(), self::pretty());
    }

    public function route(): void
    {
        global $pagenow;
        $uri = isset($_SERVER['REQUEST_URI']) ? esc_url_raw(wp_unslash($_SERVER['REQUEST_URI'])) : '/';
        $path = (string) wp_parse_url($uri, PHP_URL_PATH);
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- routing only.
        $query = wp_unslash($_GET);
        $home_path = (string) wp_parse_url(home_url(), PHP_URL_PATH);

        if (self::is_login_request($path, is_array($query) ? $query : [], $home_path, $this->slug, self::pretty())) {
            $this->serve_login();
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- routing only.
        $action = isset($_REQUEST['action']) && is_string($_REQUEST['action']) ? sanitize_key(wp_unslash($_REQUEST['action'])) : '';
        if (self::should_hide((string) $pagenow, is_admin(), is_user_logged_in(), $action)) {
            $this->not_found();
        }
    }

    /** @return never */
    private function serve_login(): void
    {
        // wp-login.php reads these as globals; included from a method its
        // top-level variables would otherwise stay local.
        // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- wp-login.php expects to run as wp-login.php.
        global $error, $interim_login, $action, $user_login, $pagenow;
        // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- as above.
        $pagenow = 'wp-login.php';
        require_once ABSPATH . 'wp-login.php';
        exit;
    }

    /** @return never */
    private function not_found(): void
    {
        global $wp_query;
        status_header(404);
        nocache_headers();
        if ($wp_query instanceof \WP_Query) {
            $wp_query->set_404();
        }
        $template = function_exists('get_404_template') ? get_404_template() : '';
        if ($template !== '' && !is_admin()) {
            include $template;
        } else {
            echo '<!DOCTYPE html><html><head><meta name="robots" content="noindex"><title>' . esc_html__('Page not found', 'webdecoy') . '</title></head><body><h1>' . esc_html__('Page not found', 'webdecoy') . '</h1></body></html>';
        }
        exit;
    }
}
