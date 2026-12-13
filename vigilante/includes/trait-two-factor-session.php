<?php
/**
 * Shared two-factor session and trusted-device logic
 *
 * Used by Vigilante_Two_Factor_Email and Vigilante_Two_Factor_TOTP. Until
 * 2.11.0 both classes carried their own copy of this code, byte for byte,
 * which is how the trusted-device check kept identifying a browser by its
 * User-Agent in two places at once (S1 of the 28 Aug 2026 audit).
 *
 * The using class must provide $this->database (Vigilante_Database),
 * $this->policy() (the two_factor settings array) and log_event().
 *
 * @package Vigilante
 * @since 2.11.0
 */

// Prevent direct access
if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/**
 * Trait Vigilante_Two_Factor_Session
 */
trait Vigilante_Two_Factor_Session {

    /**
     * The second factor mechanics in force, resolved once per request
     *
     * The method, the expiry and the grace period come from the main site on a
     * network, so they are the same wherever the login arrives. Read here and not
     * in the constructor because the constructors run on init on EVERY request of
     * every site: reading the main site's settings there meant a switch_to_blog()
     * and the whole autoloaded option set of the main site on every front page
     * view of every subsite, measured at 318 rows and 89 KB by the third cross
     * review of 2.11.10. Nothing outside a login needs this value.
     *
     * Whether an account NEEDS a second factor, and which class asks for it, are
     * separate questions with their own answers: two_factor_required_for() and
     * two_factor_handler_for().
     *
     * @since 2.11.10
     *
     * @return array
     */
    protected function policy() {
        if ( null === $this->options ) {
            $this->options = Vigilante_Settings::two_factor_policy();
        }

        return $this->options;
    }

    /**
     * Whether this class is the one that must ask this account for its factor
     *
     * @since 2.11.10
     * @since 2.11.11 The enrolment can be passed in by a caller that has just read it.
     *
     * @param WP_User   $user     User being authenticated.
     * @param string    $method   Method this class implements, 'email' or 'totp'.
     * @param bool|null $enrolled Whether the account has a TOTP enrolment, when the
     *                            caller already read its row. On a network that read
     *                            can search every site the account belongs to, and
     *                            the dashboard hooks run on every screen.
     * @return bool
     */
    protected function handles_second_factor( $user, $method, $enrolled = null ) {
        if ( null === $enrolled ) {
            /*
             * One election per account and request when the enrolment is read
             * here (the login filters and the pending session). Each of the two
             * classes used to read it again, and since 3.0.14 the election moves
             * between them with it: an enrolment removed between the filter of
             * the email class (it saw one, so not its login) and the one of the
             * TOTP class (it saw none, so not its login either) let the login
             * through with the password alone (first blind review of B134). Read
             * once, the TOTP class keeps that login and refuses it, because its
             * row is gone.
             */
            $elected = Vigilante_Settings::remembered_login_handler( $user->ID );
            if ( null === $elected ) {
                $enrolled = $this->database && method_exists( $this->database, 'has_totp_enrolment' )
                    ? $this->database->has_totp_enrolment( $user->ID )
                    : false;
                $elected  = Vigilante_Settings::two_factor_handler_for( $user, $enrolled );
                Vigilante_Settings::remember_login_handler( $user->ID, $elected );
            }

            return ( $method === $elected );
        }

        return ( $method === Vigilante_Settings::two_factor_handler_for( $user, $enrolled ) );
    }

    /**
     * Whether the verification pending in this request belongs to this class
     *
     * Both second factor classes hang off login_form_vigilante_2fa and login_form
     * since 2.11.10, so without this the two of them printed a form on the same
     * page and both tried to verify the same code. Measured as "the second factor
     * is asked for twice" by the release matrix. The same election as the
     * authenticate filter, so a given pending session is handled start to finish
     * by one class.
     *
     * @since 2.11.10
     *
     * @param string $method Method this class implements, 'email' or 'totp'.
     * @return bool True also when there is nothing pending, so each class goes on
     *              applying its own rules.
     */
    protected function pending_belongs_to( $method ) {
        $user_id = $this->get_pending_user_id();

        if ( ! $user_id ) {
            return true;
        }

        $user = get_userdata( $user_id );

        return $user ? $this->handles_second_factor( $user, $method ) : true;
    }

    /**
     * User ID authenticated through an application password in this request, or 0.
     *
     * Set by the core action application_password_did_authenticate, which only
     * fires when the credentials were an application password. That is a second
     * factor of its own, so the interactive verification does not apply (S16).
     *
     * @var int
     */
    private $app_password_user_id = 0;

    /**
     * Whether this request opened a verification session (B103, 3.2.0).
     *
     * Set by set_pending_verification(). Only the class that opened it moves
     * the login screen on to the code form: see finish_pending_on_login_screen().
     *
     * @var bool
     */
    private $pending_opened_here = false;

    /**
     * Account whose open session met the login screen in this request (B156, 3.2.1).
     *
     * Set by note_session_already_open() for an account this class asks the
     * code of; finish_pending_on_login_screen() sends it on without a new
     * session.
     *
     * @var int
     */
    private $open_session_user = 0;

    // =========================================================================
    // Names
    // =========================================================================

    /**
     * Cookie carrying the pending-verification token.
     *
     * @return string
     */
    private function pending_cookie_name() {
        return 'vigilante_2fa_token';
    }

    /**
     * Cookie carrying the trusted-device secret.
     *
     * @return string
     */
    private function device_cookie_name() {
        return 'vigilante_2fa_device';
    }

    // =========================================================================
    // Request context (S16)
    // =========================================================================

    /**
     * Register the hook that flags application-password logins.
     *
     * Called from the module's init_hooks().
     */
    protected function init_session_hooks() {
        add_action( 'application_password_did_authenticate', array( $this, 'remember_app_password_user' ) );

        // Why the verification session ended, explained on the login screen it
        // sends the visitor back to. Both classes use the trait, so both
        // register this; the notice itself prints once (see the method).
        add_filter( 'login_message', array( $this, 'show_2fa_session_notice' ) );

        // Last on authenticate, so every other plugin's filter runs first (B103).
        add_filter( 'authenticate', array( $this, 'finish_pending_on_login_screen' ), PHP_INT_MAX );
    }

    /**
     * Explain on the login screen why a verification session ended
     *
     * Until 2.11.12 running out of verification attempts cleared the pending
     * session and redirected to wp-login.php with no message at all: the visitor
     * was back at the password form with no idea why, typed the password again,
     * and that correct password was counted as one more failed login.
     *
     * The query argument only picks one of the literal strings below. It decides
     * nothing and it is not trusted for anything (rule 21): anyone can add it to
     * a URL, and all it can produce is one of these notices on a login screen.
     *
     * @since 2.11.12
     *
     * @param string $message Login screen message so far.
     * @return string
     */
    public function show_2fa_session_notice( $message ) {
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only display of a static notice on the login screen; nothing is decided or written.
        $notice = isset( $_GET['vigilante_2fa_notice'] ) ? sanitize_key( wp_unslash( $_GET['vigilante_2fa_notice'] ) ) : '';

        if ( '' === $notice ) {
            return $message;
        }

        // Both two-factor classes use this trait and both register the filter,
        // so without this the notice would print twice on a site that has them
        // both loaded. A trait gives each using class its own statics, hence the
        // prefixed global rather than a static property.
        if ( ! empty( $GLOBALS['vigilante_2fa_notice_printed'] ) ) {
            return $message;
        }

        $texts = array(
            'attempts' => __( 'Too many incorrect verification codes. The verification session was closed for security. Log in again to start a new one.', 'vigilante' ),
            'expired'  => __( 'The verification session expired. Log in again to start a new one.', 'vigilante' ),
            'locked'   => __( 'Too many wrong verification codes for this account. Verification is stopped for a while; try again later.', 'vigilante' ),
        );

        if ( ! isset( $texts[ $notice ] ) ) {
            return $message;
        }

        $GLOBALS['vigilante_2fa_notice_printed'] = true;

        return $message . '<div id="login_error" class="notice notice-error"><p>' . esc_html( $texts[ $notice ] ) . '</p></div>';
    }

    /**
     * The login screen that draws the code form: wp-login.php itself
     *
     * Every second factor redirect goes here. The code form hangs off
     * login_form and the notices off login_message, and only wp-login.php
     * fires them. wp_login_url() is the address the site gives for logging in,
     * and another plugin can point it at a page of its own (membership and
     * custom login plugins do, for every account): an administrator sent
     * there after a correct password found no code field and could not finish
     * (B155, blind round A of 3.2.0), and the same happened since 2.11.12 after
     * a wrong code or a new code by email. This is wp_login_url() before its
     * filter (general-template.php:677 in 7.1.5). Vigilant's hidden login URL
     * still applies: it rewrites this address on site_url, the same way it
     * rewrites the action of the login form
     * (Vigilante_Login_Security::filter_site_url()).
     *
     * @since 3.2.0
     *
     * @return string
     */
    private function login_screen_url() {
        return site_url( 'wp-login.php', 'login' );
    }

    /**
     * Send the visitor back to the login screen with an explanation
     *
     * @since 2.11.12
     *
     * @param string $notice One of the keys of show_2fa_session_notice().
     * @return void
     */
    private function redirect_to_login_with_notice( $notice ) {
        wp_safe_redirect( add_query_arg( 'vigilante_2fa_notice', rawurlencode( $notice ), $this->login_screen_url() ) );
        exit;
    }

    /**
     * Remember which user authenticated with an application password.
     *
     * @param WP_User $user Authenticated user.
     */
    public function remember_app_password_user( $user ) {
        if ( $user instanceof WP_User ) {
            $this->app_password_user_id = (int) $user->ID;
        }
    }

    /**
     * Whether this user was authenticated with an application password in this request.
     *
     * @param WP_User|mixed $user User being authenticated.
     * @return bool
     */
    private function authenticated_with_app_password( $user ) {
        return $user instanceof WP_User
            && $this->app_password_user_id > 0
            && (int) $user->ID === $this->app_password_user_id;
    }

    /**
     * Whether the request comes through REST or XML-RPC, where no form can be shown.
     *
     * @return bool
     */
    private function is_api_request() {
        if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
            return true;
        }

        if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
            return true;
        }

        return false;
    }

    /**
     * The error returned to an API login that still needs its second factor.
     *
     * No pending session is created and no code is sent: a connector that
     * retries with the main password used to trigger one email per attempt.
     *
     * @return WP_Error
     */
    private function api_requires_2fa_error() {
        // A controlled rejection, not a wrong password: the credentials were
        // right and the account simply needs its second factor. The error code
        // is what keeps it out of the brute force count; see
        // Vigilante_Login_Security::CONTROLLED_REJECTIONS.
        return new WP_Error(
            'vigilante_2fa_required',
            __( 'This account requires two-factor authentication. Log in from a browser, or use an application password for API access.', 'vigilante' )
        );
    }

    /**
     * Whether this "login" is the session the browser already has open (B62)
     *
     * wp-login.php calls wp_signon() with no credentials on every load, and
     * wp_authenticate_cookie() (priority 30) then returns the account of a valid
     * auth cookie (wp-includes/user.php:338-342 in 7.1.5). The browser only sends
     * that cookie to wp-login.php when its path covers it: on a single site and a
     * subdomain network it lives under /wp-admin (default-constants.php:318,
     * pluggable.php:1193-1194), but on a subdirectory network it is the site root
     * (ms-default-constants.php:73-75). There, until 3.2.0, opening the login
     * screen while logged in opened a verification session, and with the email
     * method sent a code.
     *
     * That session was opened with its second factor, so there is nothing to ask.
     * Both conditions are needed: no credentials, which is what core checks, and
     * the same account as the auth cookie, so a plugin that signs someone in with
     * empty credentials (single sign-on, say) is still asked for the code.
     *
     * @since 3.2.0
     *
     * @param WP_User $user     Account being authenticated.
     * @param string  $username Username sent, if any.
     * @param string  $password Password sent, if any.
     * @return bool
     */
    private function is_session_already_open( $user, $username, $password ) {
        if ( ! empty( $username ) || ! empty( $password ) ) {
            return false;
        }

        return (int) $user->ID === (int) wp_validate_auth_cookie();
    }

    /**
     * Remember that the session already open was let through (B156)
     *
     * Only for an account this class would ask the code of: for any other
     * account the login screen does what core does.
     *
     * @since 3.2.1
     *
     * @param WP_User $user   The account of the auth cookie.
     * @param string  $method Second factor of this class: totp or email.
     */
    private function note_session_already_open( $user, $method ) {
        if ( $this->user_requires_2fa( $user ) && $this->handles_second_factor( $user, $method ) ) {
            $this->open_session_user = (int) $user->ID;
        }
    }

    /**
     * What the session already open gets on wp-login.php (B156)
     *
     * Returning the account to wp_signon() makes core issue another auth cookie
     * and fire wp_login (wp-includes/user.php:115 and :138 in 7.2), so whoever
     * holds a stolen auth cookie got a second session out of a POST with no
     * credentials, one that is not closed with the stolen one and does not go
     * through the limit of sessions. That is what core does without a second
     * factor; with one, 3.1 asked for the code, and 3.2.0 made it like core
     * with B62 (found by blind round A of 3.2.0).
     *
     * Called last on authenticate, so a plugin that refuses the login before
     * PHP_INT_MAX still does; one hooked at PHP_INT_MAX after Vigilant is
     * skipped on wp-login.php, where nothing is issued and the cookie was
     * already valid. On wp-login.php the visitor is sent where core
     * would send them, with no new session: the requested redirect_to on this
     * site, through the login_redirect filter, or the dashboard core picks for
     * the account (wp-login.php:1349 and :1401-1415 in 7.2). With reauth=1, or in the
     * re-login window, core's own answer to a load with no credentials, so
     * wp-login.php shows its form, clears the cookie when reauth asks for it
     * and announces no failed login (empty_username is one of the codes
     * wp_authenticate() does not announce). Anywhere else the account goes on
     * as in 3.2.0: core issues it a session, as it does without a second
     * factor. The WooCommerce login refuses an empty username before it calls
     * wp_signon(), but not one that sanitize_user() empties (%41, a tag): what
     * stands in the way there is its nonce, which a visitor with only the
     * cookie does not get printed (blind round A of 3.2.1, no path found).
     * Core's admin email confirmation is not
     * added here: it waits for the next login with a password.
     *
     * @since 3.2.1
     *
     * @param WP_User $user The account of the auth cookie.
     * @return WP_Error Only for reauth and the re-login window; otherwise it redirects and exits.
     */
    private function session_already_open_outcome( $user ) {
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read as wp-login.php reads them (wp-login.php:564 and :1310 in 7.2); they only choose between the form and a redirect, never who is logged in.
        if ( ! empty( $_REQUEST['reauth'] ) || isset( $_REQUEST['interim-login'] ) ) {
            $error = new WP_Error( 'empty_username', '' );
            $error->add( 'empty_password', '' );
            return $error;
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Validated against the site by wp_safe_redirect(), as wp-login.php does with it.
        $requested = ( isset( $_REQUEST['redirect_to'] ) && is_string( $_REQUEST['redirect_to'] ) ) ? esc_url_raw( wp_unslash( $_REQUEST['redirect_to'] ) ) : '';
        $to        = '' !== $requested ? $requested : admin_url();

        /** This filter is documented in wp-login.php */
        $to = apply_filters( 'login_redirect', $to, $requested, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core filter, applied as wp-login.php applies it (:1349 in 7.2).

        // The dashboard core picks is built by core, possibly on the main site
        // of the network, and core sends it with wp_redirect(); the requested
        // address goes through wp_safe_redirect(), as in wp-login.php.
        if ( empty( $to ) || 'wp-admin/' === $to || admin_url() === $to ) {
            if ( is_multisite() && ! get_active_blog_for_user( $user->ID ) && ! is_super_admin( $user->ID ) ) {
                $to = user_admin_url();
            } elseif ( is_multisite() && ! $user->has_cap( 'read' ) ) {
                $to = get_dashboard_url( $user->ID );
            } elseif ( ! $user->has_cap( 'edit_posts' ) ) {
                $to = $user->has_cap( 'read' ) ? admin_url( 'profile.php' ) : home_url();
            }

            wp_redirect( $to ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- An address built by core for this account, sent as wp-login.php sends it (wp-login.php:1411 in 7.2).
            exit;
        }

        wp_safe_redirect( $to );
        exit;
    }

    /**
     * On wp-login.php, go on to the code form instead of failing the login (B103)
     *
     * check_2fa_requirement() returns a WP_Error to stop the login, and
     * wp_authenticate() fires wp_login_failed for every WP_Error except
     * empty_username and empty_password (wp-includes/pluggable.php:716-719 in
     * 7.1.5). Vigilant skips its own rejections (CONTROLLED_REJECTIONS), but every
     * other listener took each correct password for a failed login: WP Hide sent
     * a "Login failed" email, and lockout plugins counted it.
     *
     * Hooked last on authenticate, so every other plugin's filter still runs and
     * can still refuse the login with its own error. If the verification opened
     * in this request is still the only outcome, and this is wp-login.php
     * (login_init has fired), the visitor is sent to the code form, which the
     * pending cookie shows on the next load, and the request ends before core
     * announces a failure. redirect_to travels in the session.
     *
     * Anywhere else nothing changes: the WooCommerce login and other forms keep
     * the WP_Error, which is what stops them, and REST and XML-RPC never open a
     * session, so they still refuse.
     *
     * The exit also skips any filter another plugin hooks on authenticate at
     * PHP_INT_MAX after Vigilant (B160): ending the request here is what keeps
     * wp_login_failed from firing, and nothing runs later before it.
     *
     * @since 3.2.0
     *
     * @param WP_User|WP_Error|null $user Outcome of the authenticate filter so far.
     * @return WP_User|WP_Error|null
     */
    public function finish_pending_on_login_screen( $user ) {
        // What this pass of the authenticate filter left noted, and nothing for
        // the next one in the same request (B160, 3.2.1). The two refusals with
        // the same error code that open no session (an app that cannot be read,
        // an API login) only reach the redirect below with a session opened in
        // this same pass, which is the one the code form is for.
        $opened    = $this->pending_opened_here;
        $open_user = $this->open_session_user;

        $this->pending_opened_here = false;
        $this->open_session_user   = 0;

        if ( ! did_action( 'login_init' ) || $this->is_api_request() ) {
            return $user;
        }

        // The session already open, still the outcome after every other filter (B156).
        if ( $open_user && $user instanceof WP_User && (int) $user->ID === $open_user ) {
            return $this->session_already_open_outcome( $user );
        }

        if ( ! $opened ) {
            return $user;
        }

        if ( ! is_wp_error( $user ) || array( 'vigilante_2fa_required' ) !== $user->get_error_codes() ) {
            return $user;
        }

        // Cookies off: the pending cookie would not come back, and core explains
        // that right after (wp-login.php:1329 in 7.1.5), so the error is left to it.
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Core's own test-cookie flag, read as wp-login.php reads it; it only decides whether to redirect, and without the redirect the login fails as before 3.2.0.
        if ( isset( $_POST['testcookie'] ) && empty( $_COOKIE[ TEST_COOKIE ] ) ) {
            return $user;
        }

        $args = array( 'vigilante_2fa' => '1' );

        // wp-login.php clears the auth cookie when reauth=1 shows its form
        // (wp-login.php:1475 in 7.2), past the point where this request ends,
        // so it is done here (B160, 3.2.1). The verification issues its own.
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read as wp-login.php reads it (:1310); it only clears the cookie of the session being re-authenticated.
        if ( ! empty( $_REQUEST['reauth'] ) ) {
            wp_clear_auth_cookie();
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Keeps the modal re-login layout, read as wp-login.php reads it (wp-login.php:568); decides nothing else.
        if ( isset( $_REQUEST['interim-login'] ) ) {
            $args['interim-login'] = '1';
        }

        wp_safe_redirect( add_query_arg( $args, $this->login_screen_url() ) );
        exit;
    }

    // =========================================================================
    // Pending verification session (S3, S15)
    // =========================================================================

    /**
     * Set pending verification state
     *
     * The token travels only in an HttpOnly cookie (and in the hidden field of
     * the form the cookie holder is shown). There is no lookup by IP address:
     * behind a proxy or a CDN that used to hand one user's pending session to
     * whoever shared the apparent address (S3).
     *
     * @param int $user_id User ID.
     * @return string Token for the pending session
     */
    private function set_pending_verification( $user_id ) {
        $user_id = absint( $user_id );
        $token   = $this->get_existing_token_for_user( $user_id );
        $data    = $token ? get_transient( 'vigilante_2fa_pending_' . $token ) : false;

        if ( ! $token ) {
            $token = wp_generate_password( 32, false );
        }

        // The attempt counter survives a fresh password login within the hour,
        // so re-authenticating does not reset it (S2).
        $attempts = ( is_array( $data ) && isset( $data['attempts'] ) ) ? absint( $data['attempts'] ) : 0;

        // Where the login was headed. The verification form is a second request
        // with its own POST, so redirect_to has to travel in the session or it
        // is lost and every login lands on the dashboard (2.11.12). Kept from a
        // previous pending session when this request does not carry one.
        // A list in redirect_to made esc_url_raw() throw in PHP 8 and cut the
        // login with a fatal error until 3.0.6 (B63).
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Not a decision: stored as-is and validated against the site by wp_validate_redirect() before use, in pending_login_redirect().
        $redirect_to = ( isset( $_REQUEST['redirect_to'] ) && is_string( $_REQUEST['redirect_to'] ) ) ? esc_url_raw( wp_unslash( $_REQUEST['redirect_to'] ) ) : '';

        if ( '' === $redirect_to && is_array( $data ) && ! empty( $data['redirect_to'] ) ) {
            $redirect_to = (string) $data['redirect_to'];
        }

        set_transient(
            'vigilante_2fa_pending_' . $token,
            array(
                'user_id'     => $user_id,
                'created_at'  => time(),
                'attempts'    => $attempts,
                'redirect_to' => $redirect_to,
            ),
            HOUR_IN_SECONDS
        );

        // Reverse lookup (user_id -> token), used only to reuse the token on a
        // repeated password login. It is never handed to a visitor.
        set_transient( 'vigilante_2fa_user_token_' . $user_id, $token, HOUR_IN_SECONDS );

        $this->set_cookie( $this->pending_cookie_name(), $token, time() + HOUR_IN_SECONDS, 'Strict' );

        // Make the token available in the current request.
        $_COOKIE[ $this->pending_cookie_name() ] = $token;

        $this->pending_opened_here = true;

        return $token;
    }

    /**
     * Get the existing pending token for a user if still valid
     *
     * @param int $user_id User ID.
     * @return string|false Token or false if not found
     */
    private function get_existing_token_for_user( $user_id ) {
        $token = get_transient( 'vigilante_2fa_user_token_' . absint( $user_id ) );

        if ( ! $token ) {
            return false;
        }

        $data = get_transient( 'vigilante_2fa_pending_' . $token );

        if ( ! is_array( $data ) || empty( $data['user_id'] ) || absint( $data['user_id'] ) !== absint( $user_id ) ) {
            return false;
        }

        return $token;
    }

    /**
     * The pending token presented by this request, from the form or the cookie.
     *
     * @return string Token or empty string.
     */
    private function get_pending_token() {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Session token, not form data: the verification form nonce is checked in handle_2fa_form() before anything acts on it.
        if ( isset( $_POST['vigilante_2fa_token'] ) ) {
            // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Same token as the line above.
            return sanitize_text_field( wp_unslash( $_POST['vigilante_2fa_token'] ) );
        }

        if ( isset( $_COOKIE[ $this->pending_cookie_name() ] ) ) {
            return sanitize_text_field( wp_unslash( $_COOKIE[ $this->pending_cookie_name() ] ) );
        }

        return '';
    }

    /**
     * The pending session presented by this request.
     *
     * @return array|false Session data (user_id, created_at, attempts, token) or false.
     */
    private function get_pending_session() {
        $token = $this->get_pending_token();

        if ( '' === $token ) {
            return false;
        }

        $data = get_transient( 'vigilante_2fa_pending_' . $token );

        if ( ! is_array( $data ) || empty( $data['user_id'] ) ) {
            return false;
        }

        $data['user_id']  = absint( $data['user_id'] );
        $data['attempts'] = isset( $data['attempts'] ) ? absint( $data['attempts'] ) : 0;
        $data['token']    = $token;

        return $data;
    }

    /**
     * Get pending verification user ID
     *
     * @return int|false User ID or false if not pending
     */
    private function get_pending_user_id() {
        $session = $this->get_pending_session();

        return $session ? $session['user_id'] : false;
    }

    /**
     * Where to send the visitor once the second factor is verified
     *
     * @since 2.11.12
     *
     * @return string URL on this site.
     */
    private function pending_login_redirect() {
        $session = $this->get_pending_session();
        $stored  = ( is_array( $session ) && ! empty( $session['redirect_to'] ) ) ? (string) $session['redirect_to'] : '';

        if ( '' === $stored ) {
            return admin_url();
        }

        // Same gate core uses: anything off this site falls back to the
        // dashboard, so a stored value cannot send anyone off-site.
        return wp_validate_redirect( $stored, admin_url() );
    }

    /**
     * Failed attempts recorded on the pending session presented by this request.
     *
     * @return int
     */
    private function get_pending_attempts() {
        $session = $this->get_pending_session();

        return $session ? $session['attempts'] : 0;
    }

    /**
     * Record one more failed attempt on the pending session.
     *
     * @return int Attempts after the increment, or 0 if there is no session.
     */
    private function increment_pending_attempts() {
        $session = $this->get_pending_session();

        if ( ! $session ) {
            return 0;
        }

        $token = $session['token'];
        unset( $session['token'] );
        $session['attempts']++;

        set_transient( 'vigilante_2fa_pending_' . $token, $session, HOUR_IN_SECONDS );

        return $session['attempts'];
    }

    /**
     * Clear pending verification
     */
    private function clear_pending_verification() {
        $token = $this->get_pending_token();

        if ( '' !== $token ) {
            $data = get_transient( 'vigilante_2fa_pending_' . $token );

            if ( is_array( $data ) && ! empty( $data['user_id'] ) ) {
                delete_transient( 'vigilante_2fa_user_token_' . absint( $data['user_id'] ) );
            }

            delete_transient( 'vigilante_2fa_pending_' . $token );
        }

        $this->set_cookie( $this->pending_cookie_name(), '', time() - YEAR_IN_SECONDS, 'Strict' );
        unset( $_COOKIE[ $this->pending_cookie_name() ] );
    }

    // =========================================================================
    // Codes per account (B61)
    // =========================================================================

    /**
     * Wrong codes an account may send within the window before it is stopped.
     *
     * Until 3.0.9 the only limits were the three tries of each pending session,
     * which a new correct password opened again from zero once they ran out,
     * and the lockout of Login Security, which counts per address and does not
     * exist on a subsite of a network that switched that module off. Whoever
     * had the password could go on guessing codes without end from one subsite,
     * and from anywhere with a new address per round: measured on 1 Nov 2026,
     * 150 codes over 50 passwords without a single refusal in both cases. The
     * count lives on the account, in user meta, which a network shares, and
     * depends on no other module.
     *
     * @since 3.0.10
     *
     * @return int
     */
    private function account_failure_limit() {
        return max( 1, absint( apply_filters( 'vigilante_2fa_account_max_failures', 10 ) ) );
    }

    /**
     * Seconds a wrong code counts against the account for the short limit.
     *
     * @since 3.0.10
     *
     * @return int
     */
    private function account_failure_window() {
        return max( MINUTE_IN_SECONDS, absint( apply_filters( 'vigilante_2fa_account_failure_window', 15 * MINUTE_IN_SECONDS ) ) );
    }

    /**
     * Wrong codes an account may send in a day.
     *
     * The short limit alone let whoever had the password send nine codes every
     * 15 minutes for good, about 860 a day: with the three TOTP codes that are
     * valid at any moment, a 7.5 % chance in a month, and never a stop, so no
     * email either (B127, reported by Albert Calzada). The first fix doubled
     * the window at each stop in a row, and the first blind review of 3.0.12
     * showed that staying one code under the limit never stops. With 20 a day,
     * 600 in a month at most, a 0.18 % chance, and each day that ends in a stop
     * sends its email. Cell E4 of poc/2fa-tope-cuenta.sh runs this code with
     * a clock of its own.
     *
     * @since 3.0.12
     *
     * @return int
     */
    private function account_daily_limit() {
        return max( $this->account_failure_limit(), absint( apply_filters( 'vigilante_2fa_account_max_daily_failures', 20 ) ) );
    }

    /**
     * When the holder of the account was last told of a stop, and when its
     * password last changed.
     *
     * One user meta row, shared by a network like the count.
     *
     * @since 3.0.12
     *
     * @param int $user_id User ID.
     * @return array{noticed: int, since: int}
     */
    private function account_lock_state( $user_id ) {
        $state = get_user_meta( absint( $user_id ), 'vigilante_2fa_lock', true );

        return array(
            'noticed' => is_array( $state ) && isset( $state['noticed'] ) ? absint( $state['noticed'] ) : 0,
            'since'   => is_array( $state ) && isset( $state['since'] ) ? absint( $state['since'] ) : 0,
            'pass'    => is_array( $state ) && isset( $state['pass'] ) && is_string( $state['pass'] ) ? $state['pass'] : '',
        );
    }

    /**
     * Start the day of wrong codes again if the password changed where Vigilant did not see it (B132)
     *
     * The day starts again when the password changes, through the hooks of
     * vigilante.php. On a network where Vigilant is active only on some sites,
     * a password changed on a site where it is not loaded fires none of them,
     * and the holder could stay stopped for up to a day. So the mark keeps a
     * digest of the stored password hash (never the hash), and the count
     * compares it: a different one means the password changed since the day
     * began. WordPress storing the same password with a newer hash at login
     * also changes it, once per account and per change of algorithm, and that
     * gives whoever logged in one more day, as the hooks do before 6.7.
     *
     * @since 3.1.0
     *
     * @param int $user_id User ID.
     * @return int Start of the day of tries, 0 when none.
     */
    private function sync_password_day( $user_id ) {
        $state  = $this->account_lock_state( $user_id );
        $digest = function_exists( 'vigilante_two_factor_password_digest' ) ? vigilante_two_factor_password_digest( $user_id ) : '';

        if ( '' === $digest ) {
            return $state['since'];
        }

        if ( '' === $state['pass'] ) {
            // The first count with this mark: note the password it is counting for.
            update_user_meta(
                absint( $user_id ),
                'vigilante_2fa_lock',
                array(
                    'noticed' => $state['noticed'],
                    'since'   => $state['since'],
                    'pass'    => $digest,
                )
            );
            return $state['since'];
        }

        if ( hash_equals( $state['pass'], $digest ) ) {
            return $state['since'];
        }

        $now = time();
        update_user_meta(
            absint( $user_id ),
            'vigilante_2fa_lock',
            array(
                'noticed' => 0,
                'since'   => $now,
                'pass'    => $digest,
            )
        );

        return $now;
    }

    /**
     * Tries counted against the account, oldest first.
     *
     * One meta row per try, holding its time. Rows are only ever added, never
     * rewritten, so two requests that arrive together cannot overwrite each
     * other's count the way a single counter read and written back would. The
     * cache is dropped first so the count includes what other requests added.
     *
     * The tries of the short window, or of the last day. The day starts again
     * when the password changes: whoever had the old one cannot send codes.
     *
     * @since 3.0.10
     *
     * @param int  $user_id User ID.
     * @param bool $day     The last day instead of the short window (3.0.12).
     * @return int[]
     */
    private function account_failures( $user_id, $day = false ) {
        wp_cache_delete( absint( $user_id ), 'user_meta' );

        $since = time() - ( $day ? DAY_IN_SECONDS : $this->account_failure_window() );
        if ( $day ) {
            $since = max( $since, $this->sync_password_day( $user_id ) );
        }

        $stamps = array();

        foreach ( (array) get_user_meta( absint( $user_id ), 'vigilante_2fa_failed_code', false ) as $stamp ) {
            $stamp = absint( $stamp );

            if ( $stamp > $since ) {
                $stamps[] = $stamp;
            }
        }

        sort( $stamps );

        return $stamps;
    }

    /**
     * Whether the account has used up its wrong codes for now.
     *
     * @since 3.0.10
     *
     * @param int $user_id User ID.
     * @return bool
     */
    protected function account_is_locked( $user_id ) {
        return count( $this->account_failures( $user_id ) ) >= $this->account_failure_limit()
            || count( $this->account_failures( $user_id, true ) ) >= $this->account_daily_limit();
    }

    /**
     * Take one try from the account before a code is checked.
     *
     * Counted before the check and not after it, so that requests sent in
     * parallel each see the tries of the others: with the count written after
     * the check, all of them would pass the test at once. A correct code clears
     * the count afterwards (clear_account_failures()). Rows older than a day
     * are removed here, so an account never holds more than the daily limit
     * plus the requests that arrived at the same time.
     *
     * @since 3.0.10
     *
     * @param int $user_id User ID.
     * @return bool False when the account has no try left.
     */
    protected function reserve_code_attempt( $user_id ) {
        $user_id = absint( $user_id );

        if ( ! $user_id || $this->account_is_locked( $user_id ) ) {
            return false;
        }

        $since = time() - DAY_IN_SECONDS;

        foreach ( (array) get_user_meta( $user_id, 'vigilante_2fa_failed_code', false ) as $stamp ) {
            if ( absint( $stamp ) <= $since ) {
                delete_user_meta( $user_id, 'vigilante_2fa_failed_code', $stamp );
            }
        }

        add_user_meta( $user_id, 'vigilante_2fa_failed_code', (string) time() );

        return count( $this->account_failures( $user_id ) ) <= $this->account_failure_limit()
            && count( $this->account_failures( $user_id, true ) ) <= $this->account_daily_limit();
    }

    /**
     * Forget the tries of an account once it got a code right.
     *
     * The state of its stops goes with them: whoever sent the right code
     * holds the second factor.
     *
     * @since 3.0.10
     *
     * @param int $user_id User ID.
     */
    protected function clear_account_failures( $user_id ) {
        delete_user_meta( absint( $user_id ), 'vigilante_2fa_failed_code' );
        delete_user_meta( absint( $user_id ), 'vigilante_2fa_lock' );
    }

    /**
     * Seconds until the account may send a code again.
     *
     * The longer of the two waits: until the short window lets one code
     * through, and until the day does.
     *
     * @since 3.0.12 (minutes, as account_wait_minutes(), since 3.0.10)
     *
     * @param int $user_id User ID.
     * @return int At least one minute.
     */
    private function account_wait_seconds( $user_id ) {
        $wait   = 0;
        $limits = array(
            array( false, $this->account_failure_window(), $this->account_failure_limit() ),
            array( true, DAY_IN_SECONDS, $this->account_daily_limit() ),
        );

        foreach ( $limits as $limit ) {
            $stamps = $this->account_failures( $user_id, $limit[0] );
            $over   = count( $stamps ) - $limit[2];

            if ( $over >= 0 ) {
                $wait = max( $wait, $stamps[ $over ] + $limit[1] - time() );
            }
        }

        return max( MINUTE_IN_SECONDS, $wait );
    }

    /**
     * The refusal given at login while the account is stopped.
     *
     * Only reached with the right password, and Login Security does not count
     * it as a failed login (CONTROLLED_REJECTIONS).
     *
     * @since 3.0.10
     *
     * @param int $user_id User ID.
     * @return WP_Error
     */
    protected function account_locked_error( $user_id ) {
        return new WP_Error(
            'vigilante_2fa_locked',
            sprintf(
                /* translators: %s: Time to wait, such as "15 mins" or "2 hours". */
                __( 'Too many wrong verification codes for this account. Try again in %s.', 'vigilante' ),
                human_time_diff( time(), time() + $this->account_wait_seconds( $user_id ) )
            )
        );
    }

    /**
     * After a wrong code: when it was the last one, log it and tell people.
     *
     * Every one of those codes came after the right password, so this is the
     * clearest sign the plugin gets that a password is in someone else's
     * hands. The account holder and the site recipients are told once a day
     * at most while the codes keep coming, and again after a new password.
     * The mark lives in user meta with the count, so it holds for the whole
     * network: until 3.0.12 it was a transient of each site, and on a network
     * every subsite could send the mail again for the same run of codes (B126,
     * reported by Albert Calzada).
     *
     * @since 3.0.10
     *
     * @param int $user_id User ID.
     */
    protected function note_failed_code( $user_id ) {
        $user_id = absint( $user_id );

        if ( ! $user_id || ! $this->account_is_locked( $user_id ) ) {
            return;
        }

        // Once a day at most. With the daily limit, every try the day frees
        // opens a new stop, and telling each one was some 20 mails a day
        // (cell E4 of poc/2fa-tope-cuenta.sh, first version of this fix).
        $state = $this->account_lock_state( $user_id );

        if ( $state['noticed'] > time() - DAY_IN_SECONDS ) {
            return;
        }

        $state['noticed'] = time();
        update_user_meta( $user_id, 'vigilante_2fa_lock', $state );

        $user = get_userdata( $user_id );

        if ( ! $user ) {
            return;
        }

        // The short limit, or the daily one when the codes came slower.
        $limit = count( $this->account_failures( $user_id ) ) >= $this->account_failure_limit() ? $this->account_failure_limit() : $this->account_daily_limit();
        $wait  = human_time_diff( time(), time() + $this->account_wait_seconds( $user_id ) );

        $this->log_event(
            '2fa_account_locked',
            $user_id,
            sprintf(
                /* translators: 1: Number of wrong codes, 2: Time, such as "15 mins" or "2 hours". */
                __( 'Two-factor verification stopped for this account after %1$d wrong codes sent with the right password, for %2$s', 'vigilante' ),
                $limit,
                $wait
            ),
            'critical'
        );

        if ( ! class_exists( 'Vigilante_Email_Template' ) ) {
            return;
        }

        $subject = sprintf(
            /* translators: %s: Username. */
            __( 'Two-factor verification stopped for %s', 'vigilante' ),
            $user->user_login
        );

        $body  = Vigilante_Email_Template::alert_box(
            sprintf(
                /* translators: 1: Number of wrong codes, 2: Time, such as "15 mins" or "2 hours". */
                __( 'Someone entered the right password for this account and then %1$d wrong verification codes. Vigilant stopped verification for this account for %2$s.', 'vigilante' ),
                $limit,
                $wait
            )
        );
        $body .= Vigilante_Email_Template::p( __( 'If it was not the account holder, the password is known to someone else: change it now.', 'vigilante' ), '#1d2327', true );
        $body .= Vigilante_Email_Template::p(
            sprintf(
                /* translators: 1: Number of wrong codes, 2: Time, such as "15 mins", 3: Number of wrong codes in a day. */
                __( 'Verification stops after %1$d wrong codes in %2$s, and after %3$d in a day. A new password ends the stop for the day.', 'vigilante' ),
                $this->account_failure_limit(),
                human_time_diff( 0, $this->account_failure_window() ),
                $this->account_daily_limit()
            )
        );
        $body .= Vigilante_Email_Template::data_table(
            array(
                __( 'Username', 'vigilante' )   => $user->user_login,
                __( 'Last address', 'vigilante' ) => Vigilante_IP_Utils::get_client_ip(),
                __( 'Site', 'vigilante' )       => home_url( '/' ),
            )
        );

        // Two sends, so neither side sees the other's address in the To line.
        $admins = array_diff( array_filter( (array) Vigilante_Email_Template::get_admin_recipients() ), array( $user->user_email ) );

        if ( is_email( $user->user_email ) ) {
            Vigilante_Email_Template::send( $user->user_email, $subject, __( 'Two-factor verification stopped', 'vigilante' ), $body, true );
        }

        if ( ! empty( $admins ) ) {
            Vigilante_Email_Template::send( array_values( $admins ), $subject, __( 'Two-factor verification stopped', 'vigilante' ), $body, true );
        }
    }

    /**
     * End a form submission whose nonce did not verify (S15).
     *
     * Until 2.11.0 this redirected to the login screen with no message and no
     * record; the pending cookie was still set, so the form came back with no
     * explanation. Now the holder of a pending session sees why and the
     * attempt is logged. Either way the request ends here: a bare return would
     * let wp-login.php fall through to wp_signon() without the second factor.
     *
     * @param int|false $user_id Pending user, if any.
     */
    private function handle_invalid_nonce( $user_id ) {
        if ( $user_id ) {
            set_transient(
                'vigilante_2fa_error_' . $user_id,
                __( 'The verification form expired. Please try again.', 'vigilante' ),
                60
            );

            $this->log_event( '2fa_nonce_failed', $user_id, __( 'Verification form submitted with an invalid or expired nonce', 'vigilante' ), 'warning' );

            wp_safe_redirect( add_query_arg( 'vigilante_2fa', '1', $this->login_screen_url() ) );
            exit;
        }

        wp_safe_redirect( $this->login_screen_url() );
        exit;
    }

    // =========================================================================
    // Trusted devices (S1, S4)
    // =========================================================================

    /**
     * Check if the current device is trusted
     *
     * The device presents a random secret from an HttpOnly cookie and only its
     * SHA-256 is stored. Until 2.11.0 the identity was a hash of the User-Agent,
     * so anyone with the password who reproduced the browser string skipped the
     * second factor (S1). The option is enforced here as well: with it off no
     * stored row is honoured, whatever the form sent (S4).
     *
     * @param int $user_id User ID.
     * @return bool
     */
    private function is_device_trusted( $user_id ) {
        if ( empty( $this->policy()['allow_remember_device'] ) ) {
            return false;
        }

        $token = $this->present_device_token();

        if ( '' === $token ) {
            return false;
        }

        return $this->database->is_device_trusted( absint( $user_id ), hash( 'sha256', $token ) );
    }

    /**
     * Trust the current device
     *
     * Ignored silently when the option is off: a cached form may still send
     * the checkbox, and that is no reason to refuse the login (S4).
     *
     * @param int $user_id User ID.
     * @return bool True if a device row was written.
     */
    private function trust_device( $user_id ) {
        if ( empty( $this->policy()['allow_remember_device'] ) ) {
            return false;
        }

        try {
            $token = bin2hex( random_bytes( 32 ) );
        } catch ( Exception $e ) {
            return false;
        }

        $user_agent    = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
        $remember_days = absint( $this->policy()['remember_device_days'] ?? 30 );

        if ( $remember_days < 1 ) {
            $remember_days = 30;
        }

        $expires = time() + ( $remember_days * DAY_IN_SECONDS );

        // The User-Agent is kept as a label for the device list only; it plays
        // no part in recognising the device.
        $written = $this->database->trust_device(
            absint( $user_id ),
            hash( 'sha256', $token ),
            $user_agent,
            gmdate( 'Y-m-d H:i:s', $expires )
        );

        if ( ! $written ) {
            return false;
        }

        // Lax, not Strict: the cookie has to travel on the GET that brings the
        // user back to wp-login.php from another site.
        $this->set_cookie( $this->device_cookie_name(), $token, $expires, 'Lax' );

        return true;
    }

    /**
     * The device secret presented by this request, if well formed.
     *
     * @return string 64 hex characters or empty string.
     */
    private function present_device_token() {
        if ( ! isset( $_COOKIE[ $this->device_cookie_name() ] ) ) {
            return '';
        }

        $token = sanitize_text_field( wp_unslash( $_COOKIE[ $this->device_cookie_name() ] ) );

        return preg_match( '/^[0-9a-f]{64}$/', $token ) ? $token : '';
    }

    // =========================================================================
    // Cookies
    // =========================================================================

    /**
     * Set a plugin cookie with the attributes every 2FA cookie shares.
     *
     * @param string $name     Cookie name.
     * @param string $value    Value (empty to clear).
     * @param int    $expires  Expiry timestamp.
     * @param string $samesite Lax or Strict.
     */
    private function set_cookie( $name, $value, $expires, $samesite ) {
        if ( headers_sent() ) {
            return;
        }

        /*
         * On a network these secrets used to travel to every site, while the rows
         * that validate them carry the blog prefix and belong to one: a device
         * trusted on one site handed its 64 hex secret to every other site,
         * where a site administrator, or anything running there, could read it
         * from the request and replay it.
         *
         * Both halves of the scope have to move, and the first attempt only moved
         * one. An empty domain says "this host only", which isolates the sites of
         * a network by subdomains; but in a network by subdirectories every site
         * shares the host and the core leaves COOKIE_DOMAIN empty anyway
         * (wp-includes/ms-default-constants.php sets it only for subdomain
         * installs), so that change alone did nothing there. What separates those
         * sites is the path. Found by the cross review of 2.11.10.
         *
         * So on a network the cookie is scoped to this site's own host and path,
         * which is exactly the reach of the table that validates it. On a single
         * site both come out as the core's own values and nothing changes.
         */
        $domain = COOKIE_DOMAIN;
        $path   = COOKIEPATH;

        if ( is_multisite() ) {
            $domain    = '';
            $site_path = wp_parse_url( home_url( '/' ), PHP_URL_PATH );
            $path      = ( is_string( $site_path ) && '' !== $site_path ) ? $site_path : '/';
        }

        setcookie(
            $name,
            $value,
            array(
                'expires'  => $expires,
                'path'     => $path,
                'domain'   => $domain,
                'secure'   => is_ssl(),
                'httponly' => true,
                'samesite' => $samesite,
            )
        );
    }
}
