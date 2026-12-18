<?php
/**
 * Two-factor login in WordPress: the second login step, the profile section
 * where users turn it on, and the optional requirement for administrators.
 *
 * Flow: WordPress checks the password; at the last authenticate priority
 * (after the failed-login lockout and every other check) a user with two-factor login on is not logged
 * in. A short-lived single-purpose token is made and the browser is sent to
 * wp-login.php?action=webdecoy_2fa, which asks for the code. Only a correct
 * code sets the login cookie and fires wp_login.
 *
 * @package WebDecoy
 */

if (!defined('ABSPATH')) {
    exit;
}

require_once __DIR__ . '/class-webdecoy-two-factor.php';
require_once __DIR__ . '/class-webdecoy-qr.php';

class WebDecoy_Two_Factor_Login
{
    public const ACTION = 'webdecoy_2fa';
    /** How long the code step stays open after the password was accepted. */
    public const TOKEN_TTL = 600;
    /** Wrong codes allowed per login before starting again. */
    public const MAX_ATTEMPTS = 5;

    /** @var bool */
    private $require_admins;
    /** @var callable(\WP_User): mixed Returns a WP_Error to refuse (a lockout). */
    private $refuse;
    /** @var \WP_Error|null */
    private $profile_error;
    /** @var int User just authenticated by an application password, consumed by the next gate(). */
    private $app_password_user = 0;

    public function __construct(bool $require_admins, callable $refuse)
    {
        $this->require_admins = $require_admins;
        $this->refuse = $refuse;
    }

    public function register(): void
    {
        // Last, so every other check (lockout, blocks, other plugins) has
        // already run: gate() ends the request when it asks for a code.
        add_filter('authenticate', [$this, 'gate'], PHP_INT_MAX, 3);
        add_action('application_password_did_authenticate', [$this, 'note_app_password']);
        add_action('login_form_' . self::ACTION, [$this, 'step']);
        add_filter('login_message', [$this, 'login_message']);
        add_action('show_user_profile', [$this, 'render_profile']);
        add_action('edit_user_profile', [$this, 'render_profile']);
        add_action('personal_options_update', [$this, 'save_profile']);
        add_action('edit_user_profile_update', [$this, 'save_profile']);
        add_filter('user_profile_update_errors', [$this, 'profile_errors']);
        if ($this->require_admins) {
            add_action('admin_init', [$this, 'require_for_admins']);
            add_action('admin_notices', [$this, 'required_notice']);
        }
    }

    /** A token from the request: letters and digits only, case kept (sanitize_key would lowercase it). */
    public static function clean_token(string $raw): string
    {
        return substr((string) preg_replace('/[^A-Za-z0-9]/', '', $raw), 0, 64);
    }

    private static function token_key(string $token): string
    {
        return 'webdecoy_2fa_t_' . hash('sha256', $token);
    }

    // ---------------------------------------------------------------------
    // Login
    // ---------------------------------------------------------------------

    /**
     * After the password check: hold back the login of a user with
     * two-factor login on until they give a code.
     *
     * @param \WP_User|\WP_Error|null $user
     * @return \WP_User|\WP_Error|null
     */
    public function gate($user, $username = '', $password = '')
    // phpcs:ignore WordPressVIPMinimum.Hooks.AlwaysReturnInFilter.TerminatingInsteadOfReturn -- redirects to the code step; registered last, so no later check is skipped.
    {
        if (!($user instanceof \WP_User) || !WebDecoy_Two_Factor::is_enabled((int) $user->ID)) {
            return $user;
        }
        // Application passwords are WordPress's own answer for apps and
        // scripts; they replace both factors. Only for the login they just
        // authenticated: one request can hold several logins (XML-RPC
        // system.multicall), and a password-only one must still be refused.
        $by_app_password = $this->app_password_user === (int) $user->ID;
        $this->app_password_user = 0;
        if ($by_app_password) {
            return $user;
        }
        // No way to ask for a code here. Refuse like a wrong password, so
        // the response never confirms that the password was right.
        if ((defined('XMLRPC_REQUEST') && XMLRPC_REQUEST) || (defined('REST_REQUEST') && REST_REQUEST) || wp_doing_ajax() || (defined('WP_CLI') && WP_CLI)) {
            return new \WP_Error('webdecoy_2fa_required', __('This account uses two-factor login. Log in on the login page, or use an application password.', 'webdecoy'));
        }

        // phpcs:disable WordPress.Security.NonceVerification.Missing -- reading the login form WordPress itself is processing.
        $redirect = '';
        foreach (['redirect_to', 'redirect'] as $field) {
            if (isset($_POST[$field]) && is_string($_POST[$field])) {
                $redirect = wp_validate_redirect(esc_url_raw(wp_unslash($_POST[$field])), '');
                break;
            }
        }
        $remember = !empty($_POST['rememberme']);
        // phpcs:enable WordPress.Security.NonceVerification.Missing

        $token = wp_generate_password(40, false, false);
        set_transient(self::token_key($token), [
            'user' => (int) $user->ID,
            'remember' => $remember,
            'redirect' => $redirect,
            'attempts' => 0,
        ], self::TOKEN_TTL);

        wp_safe_redirect(add_query_arg(['action' => self::ACTION, 'wd2fa' => $token], wp_login_url()));
        // The password was right but the login must not complete yet. This
        // runs last, so no later check is skipped.
        exit;
    }

    /** @param \WP_User $user */
    public function note_app_password($user): void
    {
        $this->app_password_user = $user instanceof \WP_User ? (int) $user->ID : 0;
    }

    /** The code step on wp-login.php. */
    public function step(): void
    {
        nocache_headers();
        // The token is in the address: never pass it on in a Referer.
        header('Referrer-Policy: no-referrer');

        // phpcs:disable WordPress.Security.NonceVerification -- the token is the request's secret; the nonce is checked below for POST.
        $token = isset($_REQUEST['wd2fa']) && is_string($_REQUEST['wd2fa']) ? self::clean_token(sanitize_text_field(wp_unslash($_REQUEST['wd2fa']))) : '';
        // phpcs:enable WordPress.Security.NonceVerification
        $pending = $token !== '' ? get_transient(self::token_key($token)) : false;
        $user = is_array($pending) && !empty($pending['user']) ? get_userdata((int) $pending['user']) : false;
        if (!($user instanceof \WP_User) || !WebDecoy_Two_Factor::is_enabled((int) $user->ID)) {
            $this->back_to_login('expired');
        }

        $error = '';
        $method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper(sanitize_key(wp_unslash($_SERVER['REQUEST_METHOD']))) : 'GET';
        if ($method === 'POST') {
            $nonce = isset($_POST['webdecoy_2fa_nonce']) ? sanitize_text_field(wp_unslash($_POST['webdecoy_2fa_nonce'])) : '';
            $refusal = ($this->refuse)($user);
            if (!wp_verify_nonce($nonce, self::ACTION . '|' . $token)) {
                $error = __('Your login form expired. Enter the code again.', 'webdecoy');
            } elseif ($refusal instanceof \WP_Error) {
                $error = $refusal->get_error_message();
            } else {
                $code = isset($_POST['webdecoy_2fa_code']) ? sanitize_text_field(wp_unslash($_POST['webdecoy_2fa_code'])) : '';
                if (WebDecoy_Two_Factor::verify_login_code((int) $user->ID, $code, time()) !== null) {
                    delete_transient(self::token_key($token));
                    $this->complete($user, $pending);
                }
                // A wrong code counts toward the failed-login lockout.
                do_action('wp_login_failed', $user->user_login, new \WP_Error('webdecoy_2fa_invalid', __('Wrong two-factor code.', 'webdecoy')));
                $pending['attempts'] = (int) ($pending['attempts'] ?? 0) + 1;
                if ($pending['attempts'] >= self::MAX_ATTEMPTS) {
                    delete_transient(self::token_key($token));
                    $this->back_to_login('too_many');
                }
                set_transient(self::token_key($token), $pending, self::TOKEN_TTL);
                $error = __('That code is not right. Try again.', 'webdecoy');
            }
        }

        $this->render_step($token, $error, WebDecoy_Two_Factor::secret_bytes((int) $user->ID) === null);
        exit;
    }

    /**
     * @param array<string,mixed> $pending
     * @return never
     */
    private function complete(\WP_User $user, array $pending): void
    {
        wp_set_auth_cookie((int) $user->ID, !empty($pending['remember']), is_ssl());
        do_action('wp_login', $user->user_login, $user);
        $requested = (string) ($pending['redirect'] ?? '');
        $default = user_can($user, 'edit_posts') ? admin_url() : home_url('/');
        $to = apply_filters('login_redirect', $requested !== '' ? $requested : $default, $requested, $user);
        wp_safe_redirect(is_string($to) && $to !== '' ? $to : $default);
        exit;
    }

    /** @return never */
    private function back_to_login(string $why): void
    {
        wp_safe_redirect(add_query_arg('webdecoy_2fa', $why, wp_login_url()));
        exit;
    }

    /**
     * @param string $message
     * @return string
     */
    public function login_message($message)
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display-only flag.
        $why = isset($_GET['webdecoy_2fa']) ? sanitize_key(wp_unslash($_GET['webdecoy_2fa'])) : '';
        $text = [
            'expired' => __('Your two-factor login expired. Log in again.', 'webdecoy'),
            'too_many' => __('Too many wrong two-factor codes. Log in again.', 'webdecoy'),
        ][$why] ?? '';
        return $text === '' ? $message : $message . '<div id="login_error" class="notice notice-error"><p>' . esc_html($text) . '</p></div>';
    }

    private function render_step(string $token, string $error, bool $secret_unreadable): void
    {
        $wp_error = new \WP_Error();
        if ($error !== '') {
            $wp_error->add('webdecoy_2fa', esc_html($error));
        }
        if ($secret_unreadable) {
            $wp_error->add('webdecoy_2fa_keys', esc_html__('Authenticator codes cannot be checked right now because this site\'s security keys changed. Use one of your backup codes, or ask an administrator to turn off two-factor login for your account.', 'webdecoy'), 'message');
        }
        login_header(__('Two-factor login', 'webdecoy'), '', $wp_error);
        ?>
        <form name="webdecoy_2fa" id="loginform" action="<?php echo esc_url(add_query_arg(['action' => self::ACTION, 'wd2fa' => $token], wp_login_url())); ?>" method="post" autocomplete="off">
            <p>
                <label for="webdecoy_2fa_code"><?php esc_html_e('Authentication code', 'webdecoy'); ?></label>
                <input type="text" name="webdecoy_2fa_code" id="webdecoy_2fa_code" class="input" inputmode="numeric" autocomplete="one-time-code" spellcheck="false" required size="20" />
            </p>
            <p class="description"><?php esc_html_e('Enter the 6-digit code from your authenticator app. Lost your phone? Enter one of your backup codes instead.', 'webdecoy'); ?></p>
            <?php wp_nonce_field(self::ACTION . '|' . $token, 'webdecoy_2fa_nonce', false); ?>
            <p class="submit">
                <input type="submit" class="button button-primary button-large" value="<?php esc_attr_e('Log In', 'webdecoy'); ?>" />
            </p>
        </form>
        <?php
        login_footer('webdecoy_2fa_code');
    }

    // ---------------------------------------------------------------------
    // Profile
    // ---------------------------------------------------------------------

    /** @param \WP_User $user */
    public function render_profile($user): void
    {
        $user_id = (int) $user->ID;
        $own = get_current_user_id() === $user_id;
        $enabled = WebDecoy_Two_Factor::is_enabled($user_id);
        if (!$own && !current_user_can('edit_users')) {
            return;
        }
        ?>
        <h2 id="webdecoy-2fa"><?php esc_html_e('Two-factor login', 'webdecoy'); ?></h2>
        <table class="form-table" role="presentation">
            <tr>
                <th scope="row"><?php esc_html_e('Authenticator app', 'webdecoy'); ?></th>
                <td>
                    <?php wp_nonce_field('webdecoy_2fa_profile_' . $user_id, 'webdecoy_2fa_nonce'); ?>
                    <?php if ($enabled) : ?>
                        <p><strong><?php esc_html_e('On.', 'webdecoy'); ?></strong>
                            <?php
                            $since = (int) get_user_meta($user_id, WebDecoy_Two_Factor::META_SINCE, true);
                            if ($since > 0) {
                                /* translators: %s: date two-factor login was turned on */
                                echo esc_html(sprintf(__('Since %s.', 'webdecoy'), wp_date(get_option('date_format'), $since)));
                            }
                            echo ' ';
                            /* translators: %d: number of unused backup codes */
                            echo esc_html(sprintf(_n('%d backup code left.', '%d backup codes left.', WebDecoy_Two_Factor::backup_codes_left($user_id), 'webdecoy'), WebDecoy_Two_Factor::backup_codes_left($user_id)));
                            ?>
                        </p>
                        <?php if ($own) : ?>
                            <?php $this->render_fresh_codes($user_id); ?>
                            <p><label><input type="checkbox" name="webdecoy_2fa_regen" value="1" /> <?php esc_html_e('Make new backup codes (the old ones stop working)', 'webdecoy'); ?></label></p>
                            <p><label><input type="checkbox" name="webdecoy_2fa_disable" value="1" /> <?php esc_html_e('Turn off two-factor login, confirmed with a current code:', 'webdecoy'); ?></label>
                                <input type="text" name="webdecoy_2fa_disable_code" class="regular-text" inputmode="numeric" autocomplete="one-time-code" spellcheck="false" style="width:10em" aria-label="<?php esc_attr_e('Current code', 'webdecoy'); ?>" /></p>
                        <?php else : ?>
                            <p><label><input type="checkbox" name="webdecoy_2fa_disable" value="1" /> <?php esc_html_e('Turn off two-factor login for this user, for someone who lost their phone and backup codes', 'webdecoy'); ?></label></p>
                        <?php endif; ?>
                    <?php elseif ($own) : ?>
                        <?php
                        $secret = WebDecoy_Two_Factor::pending_secret($user_id);
                        $issuer = wp_specialchars_decode(get_bloginfo('name'), ENT_QUOTES);
                        $issuer = $issuer !== '' ? $issuer : (string) wp_parse_url(home_url(), PHP_URL_HOST);
                        $uri = WebDecoy_Two_Factor::otpauth_uri($secret, $user->user_login, $issuer);
                        ?>
                        <p><?php esc_html_e('Off. Turn it on so a stolen password is not enough to log in as you.', 'webdecoy'); ?></p>
                        <ol>
                            <li><?php esc_html_e('Scan this code with an authenticator app (Google Authenticator, Microsoft Authenticator, 1Password, Authy or similar):', 'webdecoy'); ?>
                                <div style="margin:8px 0"><?php echo wp_kses(WebDecoy_QR::svg($uri), self::svg_tags()); ?></div>
                                <?php esc_html_e('Or enter this key by hand:', 'webdecoy'); ?>
                                <code style="font-size:1.1em;letter-spacing:.05em"><?php echo esc_html(trim(chunk_split($secret, 4, ' '))); ?></code>
                            </li>
                            <li><label for="webdecoy_2fa_enable_code"><?php esc_html_e('Enter the 6-digit code the app shows, then click Update Profile:', 'webdecoy'); ?></label>
                                <input type="text" name="webdecoy_2fa_enable_code" id="webdecoy_2fa_enable_code" class="regular-text" inputmode="numeric" autocomplete="one-time-code" spellcheck="false" style="width:10em" />
                            </li>
                        </ol>
                    <?php else : ?>
                        <p><?php esc_html_e('Off. Users turn it on from their own profile.', 'webdecoy'); ?></p>
                    <?php endif; ?>
                </td>
            </tr>
        </table>
        <?php
    }

    private function render_fresh_codes(int $user_id): void
    {
        $codes = get_transient('webdecoy_2fa_codes_' . $user_id);
        if (!is_array($codes) || $codes === []) {
            return;
        }
        delete_transient('webdecoy_2fa_codes_' . $user_id);
        ?>
        <div class="notice notice-warning inline" style="padding:8px 12px">
            <p><strong><?php esc_html_e('Your backup codes. Save them now; they are shown only once.', 'webdecoy'); ?></strong>
                <?php esc_html_e('Each one logs you in once if you lose your phone.', 'webdecoy'); ?></p>
            <pre style="font-size:1.1em;line-height:1.6"><?php echo esc_html(implode("\n", $codes)); ?></pre>
        </div>
        <?php
    }

    /** @return array<string, array<string, bool>> */
    private static function svg_tags(): array
    {
        return [
            'svg' => ['xmlns' => true, 'width' => true, 'height' => true, 'viewbox' => true, 'role' => true, 'aria-label' => true],
            'rect' => ['width' => true, 'height' => true, 'fill' => true],
            'path' => ['fill' => true, 'd' => true],
        ];
    }

    /** @param int $user_id */
    public function save_profile($user_id): void
    {
        $user_id = (int) $user_id;
        $nonce = isset($_POST['webdecoy_2fa_nonce']) ? sanitize_text_field(wp_unslash($_POST['webdecoy_2fa_nonce'])) : '';
        if (!wp_verify_nonce($nonce, 'webdecoy_2fa_profile_' . $user_id) || !current_user_can('edit_user', $user_id)) {
            return;
        }
        $own = get_current_user_id() === $user_id;
        $enabled = WebDecoy_Two_Factor::is_enabled($user_id);
        $field = static function (string $name): string {
            // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified above.
            return isset($_POST[$name]) ? sanitize_text_field(wp_unslash($_POST[$name])) : '';
        };

        if ($own && !$enabled && $field('webdecoy_2fa_enable_code') !== '') {
            $codes = WebDecoy_Two_Factor::enable($user_id, $field('webdecoy_2fa_enable_code'), time());
            if ($codes === null) {
                $this->profile_error = new \WP_Error('webdecoy_2fa', __('Two-factor login: that code is not right. Check the time on your phone is set automatically and try the newest code.', 'webdecoy'));
                return;
            }
            set_transient('webdecoy_2fa_codes_' . $user_id, $codes, 600);
            return;
        }
        if (!$enabled || ($field('webdecoy_2fa_disable') === '' && $field('webdecoy_2fa_regen') === '')) {
            return;
        }
        if ($field('webdecoy_2fa_disable') !== '') {
            if ($own && WebDecoy_Two_Factor::verify_login_code($user_id, $field('webdecoy_2fa_disable_code'), time()) === null) {
                $this->profile_error = new \WP_Error('webdecoy_2fa', __('Two-factor login stays on: enter a current code from your app (or a backup code) to turn it off.', 'webdecoy'));
                return;
            }
            if (!$own && !current_user_can('edit_users')) {
                return;
            }
            WebDecoy_Two_Factor::disable($user_id);
            return;
        }
        if ($own) {
            set_transient('webdecoy_2fa_codes_' . $user_id, WebDecoy_Two_Factor::regenerate_backup_codes($user_id), 600);
        }
    }

    /**
     * @param \WP_Error $errors
     * @return \WP_Error
     */
    public function profile_errors($errors)
    {
        if ($this->profile_error instanceof \WP_Error && $errors instanceof \WP_Error) {
            $errors->add($this->profile_error->get_error_code(), $this->profile_error->get_error_message());
        }
        return $errors;
    }

    // ---------------------------------------------------------------------
    // Required for administrators
    // ---------------------------------------------------------------------

    private function must_set_up(): bool
    {
        $user = wp_get_current_user();
        return $user->exists() && user_can($user, 'manage_options') && !WebDecoy_Two_Factor::is_enabled((int) $user->ID);
    }

    public function require_for_admins(): void
    {
        global $pagenow;
        if (wp_doing_ajax() || (defined('DOING_CRON') && DOING_CRON) || $pagenow === 'profile.php' || !$this->must_set_up()) {
            return;
        }
        wp_safe_redirect(admin_url('profile.php#webdecoy-2fa'));
        exit;
    }

    public function required_notice(): void
    {
        global $pagenow;
        if ($pagenow !== 'profile.php' || !$this->must_set_up()) {
            return;
        }
        echo '<div class="notice notice-warning"><p>' . esc_html__('This site requires two-factor login for administrators. Set it up below (Two-factor login) to use the rest of the dashboard.', 'webdecoy') . '</p></div>';
    }
}
