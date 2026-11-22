<?php
/**
 * Comment Security Class
 *
 * Handles comment security settings and spam protection
 *
 * @package Vigilante
 */

// Prevent direct access
if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/**
 * Class Vigilante_Comment_Security
 *
 * Manages comment security features
 */
class Vigilante_Comment_Security {

    /**
     * Settings instance
     *
     * @var Vigilante_Settings
     */
    private $settings;

    /**
     * Comment security options
     *
     * @var array
     */
    private $options;

    /**
     * Constructor
     *
     * @param Vigilante_Settings $settings Settings instance.
     */
    public function __construct( $settings ) {
        $this->settings = $settings;
        $this->options  = $settings->get_section( 'wp_hardening' );

        $this->init_hooks();
    }

    /**
     * Initialize hooks
     */
    private function init_hooks() {
        // XML-RPC exposure: one three-way setting. Lives here rather than under
        // Login because this class already owns the xmlrpc_methods filter, and
        // because the module gate for this tab is modules.wp_hardening: keeping
        // the setting and the code it drives under the same gate avoids the trap
        // of a switch that looks on while the class that reads it never runs.
        $xmlrpc_mode = self::resolve_xmlrpc_mode( $this->settings );

        if ( 'full' === $xmlrpc_mode ) {
            // Answer the XML-RPC endpoint here, before core gets as far as
            // building the server object. Until 2.9.9 this pointed the
            // wp_xmlrpc_server_class filter at a class that does not exist,
            // which is not a block but an uncaught Error: xmlrpc.php answered
            // 500 with an empty body and wrote a PHP fatal to the log on every
            // hit, and that endpoint is one of the most hammered by bots.
            $this->block_xmlrpc_request();

            add_filter( 'xmlrpc_enabled', '__return_false' );
            remove_action( 'wp_head', 'rsd_link' );
            remove_action( 'wp_head', 'wlwmanifest_link' );
        } elseif ( 'pingback' === $xmlrpc_mode ) {
            add_filter( 'xmlrpc_methods', array( $this, 'disable_pingback_methods' ) );
        }

        // Disable pingbacks/trackbacks
        if ( ! empty( $this->options['disable_pingbacks'] ) ) {
            add_filter( 'xmlrpc_methods', array( $this, 'disable_pingback_methods' ) );
            add_filter( 'wp_headers', array( $this, 'remove_pingback_header' ) );
            add_filter( 'pings_open', '__return_false', 9999 );
        }

        if ( ! empty( $this->options['disable_trackbacks'] ) ) {
            add_filter( 'pings_open', '__return_false', 9999 );
        }

        // Require Moderation is applied through the option WordPress reads,
        // comment_moderation, which is each site's own. On a migrated network
        // the setting is the network's, and saving it wrote that option only on
        // the site that saved (3.1.0, first blind round of phase 5): while the
        // network asks for moderation, every site reads it on.
        if ( ! empty( $this->options['require_comment_moderation'] ) && is_multisite() && Vigilante_Settings::network_config_active() ) {
            add_filter( 'pre_option_comment_moderation', array( __CLASS__, 'network_requires_moderation' ) );
        }

        // Close old comments (high priority to override WP native if needed)
        if ( ! empty( $this->options['close_old_comments'] ) ) {
            add_filter( 'comments_open', array( $this, 'close_old_comments' ), 9999, 2 );
        }

        // Honeypot
        if ( ! empty( $this->options['honeypot_enabled'] ) ) {
            add_action( 'comment_form', array( $this, 'add_honeypot_field' ) );
            add_filter( 'preprocess_comment', array( $this, 'check_honeypot' ) );
        }

        // Link limit check
        if ( ! empty( $this->options['link_limit'] ) ) {
            add_filter( 'preprocess_comment', array( $this, 'check_link_limit' ) );
        }

        // Block patterns
        if ( ! empty( $this->options['block_patterns'] ) ) {
            add_filter( 'preprocess_comment', array( $this, 'check_blocked_patterns' ) );
        }

        // Block IPs
        if ( ! empty( $this->options['block_ips'] ) ) {
            add_filter( 'preprocess_comment', array( $this, 'check_blocked_ips' ) );
        }
    }

    /**
     * The value of comment_moderation while a migrated network asks for it
     *
     * @since 3.1.0
     *
     * @return string
     */
    public static function network_requires_moderation() {
        return '1';
    }

    /**
     * Disable pingback XML-RPC methods
     *
     * @param array $methods XML-RPC methods.
     * @return array
     */
    /**
     * Resolve the XML-RPC mode.
     *
     * The setting used to be two independent checkboxes under Login that could
     * be on at the same time and contradict each other ("disable everything"
     * plus "disable only pingback"). It is now a single three-way choice stored
     * in wp_hardening.xmlrpc_mode, next to the pingback settings it relates to.
     *
     * Sites upgrading have neither, only the old pair under login_security, so
     * their choice is read from there and nothing changes for them until they
     * save the tab. An install with none of the three gets 'full', which is what
     * the old defaults did (disable_xmlrpc shipped on and took precedence).
     *
     * Public and static so this class, the settings screen and the Security
     * Check all resolve the value the same way and cannot drift apart.
     *
     * @param Vigilante_Settings $settings Settings instance.
     * @return string 'full', 'pingback' or 'none'.
     */
    public static function resolve_xmlrpc_mode( $settings ) {
        $hardening = $settings->get_section( 'wp_hardening' );
        $mode      = isset( $hardening['xmlrpc_mode'] ) ? (string) $hardening['xmlrpc_mode'] : '';

        if ( in_array( $mode, array( 'full', 'pingback', 'none' ), true ) ) {
            return $mode;
        }

        // Legacy pair under Login, only meaningful when one of them was stored.
        $login = $settings->get_section( 'login_security' );
        if ( array_key_exists( 'disable_xmlrpc', $login )
            || array_key_exists( 'disable_xmlrpc_pingback', $login ) ) {
            if ( ! empty( $login['disable_xmlrpc'] ) ) {
                return 'full';
            }
            if ( ! empty( $login['disable_xmlrpc_pingback'] ) ) {
                return 'pingback';
            }
            return 'none';
        }

        return 'full';
    }

    /**
     * Answer an XML-RPC request with a plain 403 and stop
     *
     * Does nothing outside an XML-RPC request, so it is safe to call while the
     * module is wiring its hooks. XMLRPC_REQUEST is defined at the top of
     * xmlrpc.php, before wp-load.php, so it is already there by the time
     * plugins load.
     *
     * The modules are built on init priority 1, which is inside init, so the
     * translation functions are safe to use here.
     *
     * @since 2.9.9
     */
    private function block_xmlrpc_request() {
        if ( ! defined( 'XMLRPC_REQUEST' ) || ! XMLRPC_REQUEST ) {
            return;
        }

        if ( ! headers_sent() ) {
            status_header( 403 );
            nocache_headers();
            $charset = sanitize_text_field( (string) get_option( 'blog_charset', 'UTF-8' ) );
            header( 'Content-Type: text/plain; charset=' . ( '' !== $charset ? $charset : 'UTF-8' ) );
        }

        echo esc_html__( 'XML-RPC services are disabled on this site.', 'vigilante' );
        exit;
    }

    public function disable_pingback_methods( $methods ) {
        unset( $methods['pingback.ping'] );
        unset( $methods['pingback.extensions.getPingbacks'] );
        return $methods;
    }

    /**
     * Remove X-Pingback header
     *
     * @param array $headers HTTP headers.
     * @return array
     */
    public function remove_pingback_header( $headers ) {
        unset( $headers['X-Pingback'] );
        return $headers;
    }

    /**
     * Close comments on old posts
     *
     * @param bool $open    Whether comments are open.
     * @param int  $post_id Post ID.
     * @return bool
     */
    public function close_old_comments( $open, $post_id ) {
        $post = get_post( $post_id );

        if ( ! $post ) {
            return $open;
        }

        // Don't close comments on WooCommerce products (reviews)
        if ( 'product' === $post->post_type ) {
            return 'open' === $post->comment_status;
        }

        if ( ! $open ) {
            return $open;
        }

        $days = absint( $this->options['close_after_days'] ?? 30 );
        $post_date = strtotime( $post->post_date );
        $cutoff    = strtotime( "-{$days} days" );

        if ( $post_date < $cutoff ) {
            return false;
        }

        return $open;
    }

    /**
     * Add honeypot field to comment form
     */
    public function add_honeypot_field() {
        ?>
        <p class="vigilante-hp-field" style="display:none !important;">
            <label for="vigilante_hp_website"><?php esc_html_e( 'Website', 'vigilante' ); ?></label>
            <input type="text" name="vigilante_hp_website" id="vigilante_hp_website" value="" autocomplete="off" tabindex="-1" />
        </p>
        <?php
    }

    /**
     * Check honeypot field
     *
     * @param array $commentdata Comment data.
     * @return array
     */
    public function check_honeypot( $commentdata ) {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        if ( ! empty( $_POST['vigilante_hp_website'] ) ) {
            wp_die(
                esc_html__( 'Your comment could not be submitted. Please try again.', 'vigilante' ),
                esc_html__( 'Comment Blocked', 'vigilante' ),
                array( 'response' => 403, 'back_link' => true )
            );
        }

        return $commentdata;
    }

    /**
     * Check for excessive links in comment
     *
     * @param array $commentdata Comment data.
     * @return array
     */
    public function check_link_limit( $commentdata ) {
        $limit = absint( $this->options['link_limit'] ?? 2 );
        $content = $commentdata['comment_content'];

        // Count links
        $link_count = preg_match_all( '/<a\s/i', $content, $matches );
        $link_count += preg_match_all( '/https?:\/\//i', $content, $matches );

        // Remove duplicates from the count
        $link_count = $link_count / 2;

        if ( $link_count > $limit ) {
            wp_die(
                sprintf(
                    /* translators: %d: Maximum number of links allowed */
                    esc_html__( 'Your comment contains too many links. Maximum allowed: %d', 'vigilante' ),
                    absint( $limit )
                ),
                esc_html__( 'Comment Blocked', 'vigilante' ),
                array( 'response' => 403, 'back_link' => true )
            );
        }

        return $commentdata;
    }

    /**
     * Check for blocked patterns in comment
     *
     * @param array $commentdata Comment data.
     * @return array
     */
    public function check_blocked_patterns( $commentdata ) {
        $patterns = $this->options['block_patterns'] ?? array();

        if ( empty( $patterns ) ) {
            return $commentdata;
        }

        $content = strtolower( $commentdata['comment_content'] . ' ' . $commentdata['comment_author'] );

        foreach ( $patterns as $pattern ) {
            $pattern = trim( strtolower( $pattern ) );
            if ( ! empty( $pattern ) && strpos( $content, $pattern ) !== false ) {
                wp_die(
                    esc_html__( 'Your comment could not be submitted. It contains blocked content.', 'vigilante' ),
                    esc_html__( 'Comment Blocked', 'vigilante' ),
                    array( 'response' => 403, 'back_link' => true )
                );
            }
        }

        return $commentdata;
    }

    /**
     * Check for blocked IPs
     *
     * @param array $commentdata Comment data.
     * @return array
     */
    public function check_blocked_ips( $commentdata ) {
        $blocked_ips = $this->options['block_ips'] ?? array();

        if ( empty( $blocked_ips ) ) {
            return $commentdata;
        }

        // The one resolver of the plugin, so a proxy declared in the Firewall tab
        // counts here too, and the IP list syntax (CIDR, wildcards, IPv6 in any
        // spelling) is the same as everywhere else. Until 3.0.9 this compared
        // REMOTE_ADDR as a string (B114). No screen writes block_ips: only
        // code that filters vigilante_validate_options reaches this.
        if ( Vigilante_IP_Utils::in_list( Vigilante_IP_Utils::get_client_ip(), (array) $blocked_ips ) ) {
            wp_die(
                esc_html__( 'Your comment could not be submitted.', 'vigilante' ),
                esc_html__( 'Comment Blocked', 'vigilante' ),
                array( 'response' => 403, 'back_link' => true )
            );
        }

        return $commentdata;
    }

    /**
     * Apply comment security settings to WordPress options
     */
    public function apply_settings() {
        // Disable pingbacks
        if ( ! empty( $this->options['disable_pingbacks'] ) ) {
            update_option( 'default_pingback_flag', 0 );
        }

        // Disable trackbacks
        if ( ! empty( $this->options['disable_trackbacks'] ) ) {
            update_option( 'default_ping_status', 'closed' );
        }

        // Require moderation
        if ( ! empty( $this->options['require_moderation'] ) ) {
            update_option( 'comment_moderation', 1 );
        }

        // Require name and email
        if ( ! empty( $this->options['require_name_email'] ) ) {
            update_option( 'require_name_email', 1 );
        }

        // Require registration
        if ( ! empty( $this->options['require_registration'] ) ) {
            update_option( 'comment_registration', 1 );
        }
    }

    /**
     * Get spam statistics
     *
     * @return array
     */
    public function get_spam_stats() {
        global $wpdb;

        $stats = array(
            'total_comments'   => 0,
            'approved'         => 0,
            'pending'          => 0,
            'spam'             => 0,
            'trash'            => 0,
        );

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
        $counts = $wpdb->get_results(
            "SELECT comment_approved, COUNT(*) as count FROM {$wpdb->comments} GROUP BY comment_approved",
            ARRAY_A
        );

        foreach ( $counts as $count ) {
            switch ( $count['comment_approved'] ) {
                case '1':
                    $stats['approved'] = absint( $count['count'] );
                    break;
                case '0':
                    $stats['pending'] = absint( $count['count'] );
                    break;
                case 'spam':
                    $stats['spam'] = absint( $count['count'] );
                    break;
                case 'trash':
                    $stats['trash'] = absint( $count['count'] );
                    break;
            }
        }

        $stats['total_comments'] = $stats['approved'] + $stats['pending'] + $stats['spam'] + $stats['trash'];

        return $stats;
    }
}