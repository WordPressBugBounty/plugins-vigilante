<?php
/**
 * Admin Class
 *
 * Handles admin interface and settings page
 *
 * @package Vigilante
 */

// Prevent direct access
if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

// Load AJAX trait
require_once VIGILANTE_ADMIN_DIR . 'class-admin-ajax.php';

// Load promotional banner class
require_once VIGILANTE_INCLUDES_DIR . 'class-ayudawp-promo-banner.php';

/**
 * Class Vigilante_Admin
 *
 * Manages the admin settings interface
 */
class Vigilante_Admin {

    use Vigilante_Admin_Ajax;
    use Vigilante_Admin_Analyzer_Ajax;
    use Vigilante_Admin_Audit_Alerts_Ajax;
    use Vigilante_Admin_Recovery_Ajax;

    /**
     * Accounts of the enforced roles looked at for the list of accounts without the app (#89)
     *
     * @since 3.0.14
     */
    const TOTP_PENDING_SCAN = 300;

    /**
     * Accounts without the app shown in that list at most
     *
     * @since 3.0.14
     */
    const TOTP_PENDING_SHOWN = 50;

    /**
     * Accounts looked at, at most, by the one-time closing of sessions of 3.0.14 (B134)
     *
     * @since 3.0.14
     */
    const TOTP_SESSION_CLOSE_MAX = 2000;

    /**
     * Settings instance
     *
     * @var Vigilante_Settings
     */
    private $settings;

    /**
     * Database instance
     *
     * @var Vigilante_Database
     */
    private $database;

    /**
     * Activity log instance
     *
     * @var Vigilante_Activity_Log
     */
    private $activity_log;

    /**
     * Current tab
     *
     * @var string
     */
    private $current_tab = 'dashboard';

    /**
     * Available tabs
     *
     * @var array
     */
    private $tabs = array();

    /**
     * Where this screen stands on a network, worked out once (3.1.0)
     *
     * @see Vigilante_Admin::screen_context()
     * @var string|null
     */
    private $context = null;

    /**
     * Writes to wp-config.php and to .htaccess that did not happen while saving in this request
     *
     * @since 3.0.6
     * @var array File name => array( 'names' => string[], 'code' => string, 'reason' => string ).
     */
    private $file_write_failures = array();

    /**
     * What wpconfig_write_problem() found, kept for the rest of the request
     *
     * @since 3.0.6
     * @var array|null|false False until it has been worked out.
     */
    private $wpconfig_problem = false;

    /**
     * Forms of the searches of the tables of sites, printed after the tab (3.1.0)
     *
     * Form id => tab. See render_sites_block().
     *
     * @var array
     */
    private $search_forms = array();

    /**
     * Constructor
     *
     * @param Vigilante_Settings     $settings     Settings instance.
     * @param Vigilante_Database     $database     Database instance.
     * @param Vigilante_Activity_Log $activity_log Activity log instance.
     */
    public function __construct( $settings, $database, $activity_log ) {
        $this->settings     = $settings;
        $this->database     = $database;
        $this->activity_log = $activity_log;

        $this->setup_tabs();
        $this->init_hooks();
    }

    /**
     * Setup available tabs
     */
    private function setup_tabs() {
        // The network admin has no Dashboard and no Security Audit: those are
        // of each site, the main site included (R1 and R5 of the 3.1.0
        // sketches). Its first screen is Network sites.
        if ( 'network' === $this->screen_context() ) {
            $this->tabs = array(
                'network-sites'  => __( 'Network sites', 'vigilante' ),
                'firewall'       => __( 'Firewall', 'vigilante' ),
                'headers'        => __( 'Security Headers', 'vigilante' ),
                'login'          => __( 'Login Security', 'vigilante' ),
                'rest-api'       => __( 'REST API', 'vigilante' ),
                'users'          => __( 'User Security', 'vigilante' ),
                'wp-hardening'   => __( 'WP Hardening', 'vigilante' ),
                'file-integrity' => __( 'File Integrity', 'vigilante' ),
                'activity-log'   => __( 'Security Audit', 'vigilante' ),
                'tools'          => __( 'Settings & Tools', 'vigilante' ),
            );
            return;
        }

        $this->tabs = array(
            'dashboard'      => __( 'Dashboard', 'vigilante' ),
            'firewall'       => __( 'Firewall', 'vigilante' ),
            'headers'        => __( 'Security Headers', 'vigilante' ),
            'login'          => __( 'Login Security', 'vigilante' ),
            'rest-api'       => __( 'REST API', 'vigilante' ),
            'users'          => __( 'User Security', 'vigilante' ),
            'wp-hardening'   => __( 'WP Hardening', 'vigilante' ),
            'file-integrity' => __( 'File Integrity', 'vigilante' ),
            'activity-log'   => __( 'Security Audit', 'vigilante' ),
            'tools'          => __( 'Settings & Tools', 'vigilante' ),
        );
    }

    /**
     * Initialize hooks
     */
    private function init_hooks() {
        add_action( 'admin_menu', array( $this, 'add_menu' ) );
        add_action( 'network_admin_menu', array( $this, 'add_network_menu' ) );
        // The report of the migration (R2 of the 3.1.0 sketches).
        add_action( 'network_admin_notices', array( $this, 'show_network_dashboard_report' ) );
        add_action( 'wp_ajax_vigilante_dismiss_migration_report', array( $this, 'dismiss_migration_report' ) );
        add_action( 'admin_post_vigilante_dismiss_migration_report', array( $this, 'dismiss_migration_report' ) );
        add_action( 'wp_ajax_vigilante_confirm_network_2fa', array( $this, 'ajax_confirm_network_two_factor' ) );
        add_action( 'wp_ajax_vigilante_network_sites_table', array( $this, 'ajax_network_sites_table' ) );
        // #11: before any handler of Vigilant runs (3.1.0).
        add_action( 'admin_init', array( $this, 'refuse_when_hidden' ), 1 );
        add_action( 'admin_init', array( $this, 'redirect_submenu_shortcuts' ) );
        add_action( 'admin_init', array( $this, 'register_settings' ) );
        add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
        add_action( 'admin_notices', array( $this, 'show_admin_notices' ) );
        // Self-protection speaks in the network admin too: on a network its
        // files are shared, and the super administrator is who can repair them.
        add_action( 'network_admin_notices', array( $this, 'maybe_show_self_protection_notice' ) );

        // Highlight correct submenu based on active tab
        add_filter( 'submenu_file', array( $this, 'highlight_submenu_tab' ) );

        // Set browser tab title to show plugin name and active tab
        add_filter( 'admin_title', array( $this, 'set_admin_page_title' ), 10, 2 );

        // AJAX handlers
        add_action( 'wp_ajax_vigilante_save_settings', array( $this, 'ajax_save_settings' ) );
        add_action( 'wp_ajax_vigilante_apply_preset', array( $this, 'ajax_apply_preset' ) );
        add_action( 'wp_ajax_vigilante_reset_section', array( $this, 'ajax_reset_section' ) );
        add_action( 'wp_ajax_vigilante_clear_lockouts', array( $this, 'ajax_clear_lockouts' ) );
        add_action( 'wp_ajax_vigilante_clear_logs', array( $this, 'ajax_clear_logs' ) );
        add_action( 'wp_ajax_vigilante_run_scan', array( $this, 'ajax_run_scan' ) );
        add_action( 'wp_ajax_vigilante_clear_scan', array( $this, 'ajax_clear_scan' ) );
        add_action( 'wp_ajax_vigilante_ignore_file', array( $this, 'ajax_ignore_file' ) );
        add_action( 'wp_ajax_vigilante_unignore_file', array( $this, 'ajax_unignore_file' ) );
        add_action( 'wp_ajax_vigilante_bulk_ignore_files', array( $this, 'ajax_bulk_ignore_files' ) );
        add_action( 'wp_ajax_vigilante_bulk_unignore_files', array( $this, 'ajax_bulk_unignore_files' ) );
        add_action( 'wp_ajax_vigilante_clear_ignored', array( $this, 'ajax_clear_ignored' ) );
        add_action( 'wp_ajax_vigilante_ignore_closed_plugin', array( $this, 'ajax_ignore_closed_plugin' ) );
        add_action( 'wp_ajax_vigilante_unignore_closed_plugin', array( $this, 'ajax_unignore_closed_plugin' ) );
        add_action( 'wp_ajax_vigilante_clear_ignored_closed_plugins', array( $this, 'ajax_clear_ignored_closed_plugins' ) );
        add_action( 'wp_ajax_vigilante_approve_critical_file', array( $this, 'ajax_approve_critical_file' ) );
        add_action( 'wp_ajax_vigilante_export_settings', array( $this, 'ajax_export_settings' ) );
        add_action( 'wp_ajax_vigilante_import_settings', array( $this, 'ajax_import_settings' ) );
        add_action( 'wp_ajax_vigilante_get_logs', array( $this, 'ajax_get_logs' ) );
        add_action( 'wp_ajax_vigilante_test_headers', array( $this, 'ajax_test_headers' ) );
        add_action( 'wp_ajax_vigilante_download_files_backup', array( $this, 'ajax_download_files_backup' ) );
        
        // 2FA AJAX handlers
        add_action( 'wp_ajax_vigilante_search_users_2fa', array( $this, 'ajax_search_users_2fa' ) );
        add_action( 'wp_ajax_vigilante_send_2fa_notification', array( $this, 'ajax_send_2fa_notification' ) );
        add_action( 'wp_ajax_vigilante_send_totp_reminder', array( $this, 'ajax_send_totp_reminder' ) );
        add_action( 'wp_ajax_vigilante_search_totp_users', array( $this, 'ajax_search_totp_users' ) );
        add_action( 'wp_ajax_vigilante_reset_totp_users', array( $this, 'ajax_reset_totp_users' ) );
        add_action( 'wp_ajax_vigilante_totp_get_setup', array( $this, 'ajax_totp_get_setup' ) );
        add_action( 'wp_ajax_vigilante_notify_login_url', array( $this, 'ajax_notify_login_url' ) );

        // Password Reset AJAX handlers
        add_action( 'wp_ajax_vigilante_search_users_password_reset', array( $this, 'ajax_search_users_password_reset' ) );
        add_action( 'wp_ajax_vigilante_force_password_reset', array( $this, 'ajax_force_password_reset' ) );
        add_action( 'wp_ajax_vigilante_force_password_reset_all', array( $this, 'ajax_force_password_reset_all' ) );
        add_action( 'wp_ajax_vigilante_force_password_reset_by_role', array( $this, 'ajax_force_password_reset_by_role' ) );

        // User approval AJAX handlers
        add_action( 'wp_ajax_vigilante_approve_user', array( $this, 'ajax_approve_user' ) );
        add_action( 'wp_ajax_vigilante_reject_user', array( $this, 'ajax_reject_user' ) );

        // Session management AJAX handlers
        add_action( 'wp_ajax_vigilante_get_user_sessions', array( $this, 'ajax_get_user_sessions' ) );
        add_action( 'wp_ajax_vigilante_revoke_session', array( $this, 'ajax_revoke_session' ) );
        add_action( 'wp_ajax_vigilante_revoke_all_sessions', array( $this, 'ajax_revoke_all_sessions' ) );

        // Under Attack mode AJAX handlers
        add_action( 'wp_ajax_vigilante_activate_under_attack', array( $this, 'ajax_activate_under_attack' ) );
        add_action( 'wp_ajax_vigilante_deactivate_under_attack', array( $this, 'ajax_deactivate_under_attack' ) );
        add_action( 'wp_ajax_vigilante_under_attack_status', array( $this, 'ajax_under_attack_status' ) );

        // Database backup AJAX handlers
        add_action( 'wp_ajax_vigilante_get_db_tables', array( $this, 'ajax_get_db_tables' ) );
        add_action( 'wp_ajax_vigilante_download_db_backup', array( $this, 'ajax_download_db_backup' ) );

        // Database prefix AJAX handlers
        add_action( 'wp_ajax_vigilante_generate_prefix', array( $this, 'ajax_generate_prefix' ) );
        add_action( 'wp_ajax_vigilante_change_prefix', array( $this, 'ajax_change_prefix' ) );

        // Firewall list management from activity log popup
        add_action( 'wp_ajax_vigilante_add_to_firewall_list', array( $this, 'ajax_add_to_firewall_list' ) );
        add_action( 'wp_ajax_vigilante_unblock_firewall_ip', array( $this, 'ajax_unblock_firewall_ip' ) );

        // Security Analyzer AJAX handlers (v2.1.0)
        add_action( 'wp_ajax_vigilante_analyzer_run', array( $this, 'ajax_analyzer_run' ) );
        add_action( 'wp_ajax_vigilante_analyzer_history', array( $this, 'ajax_analyzer_history' ) );
        add_action( 'wp_ajax_vigilante_analyzer_dismiss_notice', array( $this, 'ajax_analyzer_dismiss_notice' ) );
        add_action( 'wp_ajax_vigilante_analyzer_save_settings', array( $this, 'ajax_analyzer_save_settings' ) );

        // Security Headers settings recovery (2.10.0)
        add_action( 'wp_ajax_vigilante_headers_recovery_restore', array( $this, 'ajax_headers_recovery_restore' ) );
        add_action( 'wp_ajax_vigilante_headers_recovery_undo', array( $this, 'ajax_headers_recovery_undo' ) );
        add_action( 'wp_ajax_vigilante_headers_recovery_dismiss', array( $this, 'ajax_headers_recovery_dismiss' ) );

        // Shared "Send test email" handler — Notification settings, File Integrity, Audit Alerts (v2.8.0)
        add_action( 'wp_ajax_vigilante_send_test_email', array( $this, 'ajax_send_test_email' ) );

        // Run migrations on admin load
        add_action( 'admin_init', array( $this, 'run_migrations' ) );
    }

    /**
     * Run database migrations based on stored version
     */
    public function run_migrations() {
        /*
         * admin-ajax.php fires admin_init before it decides who is asking
         * (wp-admin/admin-ajax.php:45), so until 2.11.10 an anonymous POST to
         * admin-ajax.php with any action ran every pending migration. That is
         * not a read: the migrations rewrite wp-config.php through
         * apply_security_constants(), rewrite the root .htaccess, move user meta
         * of the whole network and can rebuild the file integrity baseline,
         * taking whatever is on disk as approved. Reproduced on 12 sep 2026 with
         * curl and no cookies, and found by the file-by-file review of 2.11.10.
         *
         * Migrations are maintenance for whoever administers the site, so they
         * wait for an administrator to load a screen. Nothing is lost by
         * waiting: every migration is idempotent and version gated.
         */
        if ( ! is_user_logged_in() || ! current_user_can( 'manage_options' ) ) {
            return;
        }

        $db_version = get_option( 'vigilante_db_version', '0' );

        // 1.2.3: Fix IP lists corrupted by sanitize_text_field stripping newlines
        if ( version_compare( $db_version, '1.2.3', '<' ) ) {
            $this->migrate_fix_ip_lists();
            update_option( 'vigilante_db_version', '1.2.3' );
        }

        // 1.3.0: Add request_method column to activity log table
        if ( version_compare( $db_version, '1.3.0', '<' ) ) {
            $this->database->run_migrations();
        }

        // 1.9.0: Re-apply wp-config constants (performance constants removed from managed list)
        if ( version_compare( $db_version, '1.9.0', '<' ) ) {
            if ( $this->settings->is_module_enabled( 'wp_hardening' ) ) {
                require_once VIGILANTE_INCLUDES_DIR . 'class-wpconfig-security.php';
                $wpconfig = new Vigilante_Wpconfig_Security( $this->settings );
                $wpconfig->apply_security_constants();
            }
            update_option( 'vigilante_db_version', '1.9.0' );
        }

        // 1.10.0: Clean up orphaned email fields (centralized notification recipients)
        if ( version_compare( $db_version, '1.10.0', '<' ) ) {
            $this->migrate_cleanup_email_fields();
            update_option( 'vigilante_db_version', '1.10.0' );
        }

        // 1.11.0: Remove stale 'enabled' key from activity_log settings
        // + Convert additional_recipients from string to array
        if ( version_compare( $db_version, '1.11.0', '<' ) ) {
            $options = Vigilante_Settings::get_site_raw( array() );
            $changed = false;

            if ( isset( $options['activity_log']['enabled'] ) ) {
                unset( $options['activity_log']['enabled'] );
                $changed = true;
            }

            // Convert corrupted string to array for additional_recipients
            if ( isset( $options['email']['additional_recipients'] ) && is_string( $options['email']['additional_recipients'] ) ) {
                $raw = trim( $options['email']['additional_recipients'] );
                if ( ! empty( $raw ) ) {
                    $emails = array_filter( array_map( 'trim', preg_split( '/[\r\n,; ]+/', $raw ) ) );
                    $options['email']['additional_recipients'] = array_values( array_filter( $emails, 'is_email' ) );
                } else {
                    $options['email']['additional_recipients'] = array();
                }
                $changed = true;
            }

            if ( $changed ) {
                Vigilante_Settings::put_site_raw( $options );
            }
            update_option( 'vigilante_db_version', '1.11.0' );
        }

        // 1.12.1: Regenerate htaccess (WooCommerce IPN exclusion in bot blocking rule)
        if ( version_compare( $db_version, '1.12.1', '<' ) ) {
            // Asks the single function too since 3.0.7 (B93 a).
            if ( ! empty( $this->settings->get_section( 'firewall' )['block_bad_bots'] ) && Vigilante_Settings::needs_protection_block( $this->settings ) ) {
                require_once VIGILANTE_INCLUDES_DIR . 'class-htaccess-protection.php';
                $htaccess = new Vigilante_Htaccess_Protection( $this->settings );
                $htaccess->apply_rules();
            }
            update_option( 'vigilante_db_version', '1.12.1' );
        }

        // 1.14.0: Generate critical config files baseline (wp-config.php, .htaccess)
        if ( version_compare( $db_version, '1.14.0', '<' ) ) {
            if ( ! class_exists( 'Vigilante_File_Integrity' ) ) {
                require_once VIGILANTE_INCLUDES_DIR . 'class-file-integrity.php';
            }
            $fi = new Vigilante_File_Integrity( $this->settings, $this->database, $this->activity_log );

            /*
             * Only when there is nothing on record. This migration exists to
             * create the baseline that did not exist, never to discard the one
             * the owner approved: rebuilding it from the files takes whatever
             * is on disk right now as approved, so a wp-config.php modified and
             * awaiting review would be blessed in silence.
             *
             * And this is not theory. vigilante_db_version is written on two
             * different scales into the same option: this file counts in plugin
             * versions (2.11.0) and Vigilante_Database counts in schema
             * versions, currently 1.4.0 (class-database.php:322 and :380). For
             * version_compare, 1.4.0 is LOWER than 1.14.0, so any site whose
             * option was last written by the schema runs this migration again.
             * Measured on the Multisite install on 10 sep 2026: one of the three
             * sites was sitting on 1.4.0.
             */
            if ( ! $fi->get_critical_files_baseline() ) {
                $fi->regenerate_all_baselines();
            }

            update_option( 'vigilante_db_version', '1.14.0' );
        }

        // 2.0.0: Move hide_server_signature and remove_fingerprinting_headers
        // from firewall section to security_headers section
        if ( version_compare( $db_version, '2.0.0', '<' ) ) {
            $options = Vigilante_Settings::get_site_raw( array() );
            $changed = false;

            foreach ( array( 'hide_server_signature', 'remove_fingerprinting_headers' ) as $key ) {
                if ( isset( $options['firewall'][ $key ] ) ) {
                    if ( ! isset( $options['security_headers'][ $key ] ) ) {
                        $options['security_headers'][ $key ] = $options['firewall'][ $key ];
                    }
                    unset( $options['firewall'][ $key ] );
                    $changed = true;
                }
            }

            if ( $changed ) {
                Vigilante_Settings::put_site_raw( $options );
            }
            update_option( 'vigilante_db_version', '2.0.0' );
        }

        // 2.6.1: Two things happen here.
        //
        // 1. Re-apply wp-config constants so the block is rewritten with
        //    "if ( ! defined() )" guards around every define(). Without guards,
        //    non-standard setups that pre-define WordPress constants outside
        //    wp-config.php (custom bootstraps that load constants from .env or
        //    similar) hit a fatal "Constant already defined" when wp-config.php
        //    is parsed and reaches our block.
        //
        // 2. Drop the cached Security Check report. The cached "max" per
        //    category was frozen at scan time; with the internal category
        //    bumping from 22 to 28 points (closed_plugins added in 2.6.0),
        //    the cached report would keep displaying 22/22 until the next
        //    full scan. Clearing it forces a fresh scan with the new caps.
        if ( version_compare( $db_version, '2.6.1', '<' ) ) {
            if ( $this->settings->is_module_enabled( 'wp_hardening' ) ) {
                require_once VIGILANTE_INCLUDES_DIR . 'class-wpconfig-security.php';
                $wpconfig = new Vigilante_Wpconfig_Security( $this->settings );
                $wpconfig->apply_security_constants();
            }
            delete_option( 'vigilante_analyzer_last_scan' );

            // Schedule an immediate background scan so the dashboard widget
            // doesn't display "Last scan: never" right after the upgrade.
            // Reuses the same hook the post-Under-Attack flow uses.
            if ( ! wp_next_scheduled( 'vigilante_under_attack_post_scan' ) ) {
                wp_schedule_single_event( time() + 5, 'vigilante_under_attack_post_scan' );
            }

            update_option( 'vigilante_db_version', '2.6.1' );
        }

        // 2.9.3: Regenerate the .htaccess protection block. The bad-bots
        // User-Agent list dropped substring-prone tokens that 403'd
        // legitimate clients (e.g. "rma" matched inside "Performance" and
        // blocked WP Rocket's page fetch), and the blocking rules now honour
        // the firewall IP / User-Agent whitelists as negated exceptions.
        // Existing sites only rewrite the block when Server Protection is
        // saved, so the upgrade has to refresh it once itself (same pattern
        // as the 1.12.1 WooCommerce IPN migration).
        if ( version_compare( $db_version, '2.9.3', '<' ) ) {
            require_once VIGILANTE_INCLUDES_DIR . 'class-htaccess-protection.php';
            $htaccess = new Vigilante_Htaccess_Protection( $this->settings );

            if ( $htaccess->are_rules_active() ) {
                $htaccess->apply_rules();
            }

            update_option( 'vigilante_db_version', '2.9.3' );
        }

        /*
         * 2.9.8: the mixed content handling changes shape. "Upgrade Insecure
         * Requests" becomes a setting of its own, and Fix Mixed Content ships
         * off, where before it shipped on and carried the directive with it.
         * Both have to be written down for sites that are updating, so their
         * pages keep loading exactly what they loaded yesterday.
         *
         * Read the RAW stored options, not get_section(): that one merges the
         * defaults, so a site that never stored the key would be read with the
         * new default and silently lose the behaviour it had. Absent means the
         * site was running on the old default, which was on.
         */
        if ( version_compare( $db_version, '2.9.8', '<' ) ) {
            $raw     = Vigilante_Settings::get_site_raw( array() );
            $stored  = ( is_array( $raw ) && isset( $raw['security_headers'] ) && is_array( $raw['security_headers'] ) ) ? $raw['security_headers'] : array();
            $had_fix = array_key_exists( 'fix_mixed_content', $stored ) ? ! empty( $stored['fix_mixed_content'] ) : true;

            /*
             * Merge, never replace. update_section() overwrites the whole
             * section, so passing just these two keys wiped every other header
             * setting the site had stored (HSTS, CSP, cross-origin policies,
             * the HTTPS switches, Server Identity) and left the screen showing
             * factory defaults while the .htaccess kept serving the old values.
             */
            //
            // This site's own copy, like the other migrations before 3.1.0
            // (see Vigilante_Settings::get_site_raw()). Same write as
            // update_section() made: the section replaced, the rest as stored.
            $raw                     = is_array( $raw ) ? $raw : array();
            $raw['security_headers'] = array_merge(
                $stored,
                array(
                    'fix_mixed_content'         => $had_fix,
                    'upgrade_insecure_requests' => $had_fix,
                )
            );
            Vigilante_Settings::put_site_raw( $raw );
            $this->settings->clear_cache();

            update_option( 'vigilante_db_version', '2.9.8' );
        }

        /*
         * 2.9.9: drop the settings that no code has read for versions.
         *
         * They were carried in the defaults and therefore written into every
         * saved configuration, they show up in an exported configuration, and
         * anyone reading them assumes a feature exists behind them. Removing
         * them from the defaults is not enough: the stored copies survive, so
         * they are swept here too. Nothing reads them, so nothing changes.
         */
        if ( version_compare( $db_version, '2.9.9', '<' ) ) {
            $raw  = Vigilante_Settings::get_site_raw( array() );
            $dead = array(
                'firewall'       => array( 'country_blocking', 'protected_file_extensions' ),
                'file_integrity' => array( 'suspicious_patterns' ),
                'backup'         => array( 'auto_backup', 'backup_before_update' ),
                'advanced'       => array( 'block_author_archives', 'disable_embeds', 'uninstall_cleanup', 'debug_mode' ),
            );

            $changed = false;
            foreach ( $dead as $section => $keys ) {
                if ( ! isset( $raw[ $section ] ) || ! is_array( $raw[ $section ] ) ) {
                    continue;
                }
                foreach ( $keys as $key ) {
                    if ( array_key_exists( $key, $raw[ $section ] ) ) {
                        unset( $raw[ $section ][ $key ] );
                        $changed = true;
                    }
                }
            }

            if ( $changed ) {
                Vigilante_Settings::put_site_raw( $raw );
            }

            update_option( 'vigilante_db_version', '2.9.9' );
        }

        /*
         * 2.11.0: security release (audit of 28 Aug 2026). Runs here and not
         * from Vigilante_Database::needs_update(): this option is shared with
         * that class, and on any updated site it already holds a plugin version
         * (2.9.9 or later), so a bump of DB_VERSION would never fire.
         * create_tables() widens the email code column through dbDelta (varchar
         * 6 to 64, the code is stored hashed since 2.11.0) and purge_for_2_11_0()
         * does what dbDelta cannot: it empties the trusted devices, which were
         * identified by User-Agent until now (S1), and the pending email codes,
         * stored in clear until now (S11). Every remembered device asks for the
         * second factor once more after this update, and the changelog says so.
         */
        if ( version_compare( $db_version, '2.11.0', '<' ) ) {
            $this->database->create_tables();
            $this->database->purge_for_2_11_0();

            update_option( 'vigilante_db_version', '2.11.0' );
        }

        /*
         * 2.11.9: clear the raw .htaccess copies that older versions left in
         * options, on the first admin load after the update. Uninstall already
         * removes them, but that only fires when the plugin is deleted, so a
         * site that keeps the plugin carried them until now. Three stores, each
         * a copy of a file that can hold secrets (a SetEnv token, an
         * Authorization header): the same exposure the wp.org review flagged as
         * 4.4, on the paths its fix did not reach.
         *
         * - vigilante_htaccess_history: up to five raw copies, by design, until
         *   2.11.8. The writer is gone, nothing reads it, so it is deleted.
         * - vigilante_htaccess_backup: the single rollback buffer, normally
         *   cleared in the finally of each write; a copy only lingers if a write
         *   crashed mid-operation. Nothing outside one write reads it, so a
         *   leftover is deleted.
         * - vigilante_htaccess_pre_migration: still read by the header recovery,
         *   but older versions stored the whole file where only our own block is
         *   ever used. Truncated to that block, so the feature keeps working and
         *   nothing outside our markers stays in the option.
         */
        if ( version_compare( $db_version, '2.11.9', '<' ) ) {
            delete_option( 'vigilante_htaccess_history' );
            delete_option( 'vigilante_htaccess_backup' );

            $snapshot = get_option( 'vigilante_htaccess_pre_migration' );
            if ( is_array( $snapshot ) && isset( $snapshot['content'] ) && '' !== (string) $snapshot['content'] ) {
                require_once VIGILANTE_INCLUDES_DIR . 'class-htaccess-recovery.php';
                $block = Vigilante_Htaccess_Recovery::get_raw_block();

                if ( '' === $block ) {
                    delete_option( 'vigilante_htaccess_pre_migration' );
                } elseif ( $block !== $snapshot['content'] ) {
                    $snapshot['content'] = $block;
                    update_option( 'vigilante_htaccess_pre_migration', $snapshot, false );
                }
            }

            update_option( 'vigilante_db_version', '2.11.9' );
        }

        /*
         * 2.11.10: the pending-approval flag becomes one per site on a network.
         * Until 2.11.9 it was a single global user meta, so the queue was shared
         * across the whole network. Moving the key is not enough: the accounts
         * already waiting carry the old key, and reading only the new one would
         * let them log in. So they are moved here, each to the site it belongs
         * to, and the old key is removed only once the new one is written.
         */
        if ( version_compare( $db_version, '2.11.10', '<' ) ) {
            $this->migrate_pending_approval_per_site();

            update_option( 'vigilante_db_version', '2.11.10' );
        }

        /*
         * 3.0.0: self-protection package. This block must stay the LAST one of
         * run_migrations(): every block compares against the same $db_version
         * captured at the top, so the last update_option() that runs is the
         * one that sticks, and on a jump from any older version it has to be
         * this one.
         *
         * 1. Capture the self-integrity anchor (the manifest fingerprint) and
         *    run an inline self-check. It covers every update the old code never
         *    saw through the upgrader hook: from any 2.x, and manual or FTP
         *    uploads. A plain new is enough, the constructor registers no hooks.
         * 2. Drop the cached Security Check report: the Internal category grows
         *    from 30 to 33 points (the self_integrity check), and the cached
         *    report would keep the old denominator until the next full scan.
         *    Same reason and same background refresh as the 2.6.1 block above.
         * 3. Remove Vigilant's own files from the ignore list before that check.
         *    Until 2.11.11 the generic scan listed them like any plugin, and any
         *    administrator could ignore one (after a false alarm while
         *    WordPress.org published new checksums, for example). Kept, those
         *    entries would silence the self-check of those files for good,
         *    PHP included.
         */
        if ( version_compare( $db_version, '3.0.0', '<' ) ) {
            if ( ! class_exists( 'Vigilante_Self_Integrity' ) ) {
                require_once VIGILANTE_INCLUDES_DIR . 'class-self-integrity.php';
            }
            $ignored_files = get_option( 'vigilante_ignored_files', array() );
            if ( is_array( $ignored_files ) && $ignored_files ) {
                $kept_files = array_values(
                    array_filter(
                        $ignored_files,
                        function ( $ignored_file ) {
                            return ! Vigilante_Self_Integrity::is_own_file_path( (string) $ignored_file );
                        }
                    )
                );
                if ( count( $kept_files ) !== count( $ignored_files ) ) {
                    update_option( 'vigilante_ignored_files', $kept_files );
                    if ( $this->activity_log ) {
                        $this->activity_log->log(
                            'system',
                            'self_ignored_files_removed',
                            __( 'Vigilant files were removed from the File Integrity ignore list: self-protection checks them now.', 'vigilante' ),
                            array( 'removed' => count( $ignored_files ) - count( $kept_files ) ),
                            'info'
                        );
                    }
                }
            }
            $self_integrity = new Vigilante_Self_Integrity( $this->settings, $this->activity_log );
            $self_integrity->run_check( 'migration' );

            delete_option( 'vigilante_analyzer_last_scan' );
            if ( ! wp_next_scheduled( 'vigilante_under_attack_post_scan' ) ) {
                wp_schedule_single_event( time() + 5, 'vigilante_under_attack_post_scan' );
            }

            update_option( 'vigilante_db_version', '3.0.0' );
        }

        // 3.0.14: sessions opened with the password alone by accounts that had to
        // use an authenticator app and had not set it up (B134).
        if ( version_compare( $db_version, '3.0.14', '<' ) ) {
            // Marked before the work, not after: on a site with many accounts a
            // request that dies halfway would run it again on every screen and
            // close again the sessions of whoever had already logged in with
            // the emailed code (cross review of 3.0.14). Run once, even if short.
            update_option( 'vigilante_db_version', '3.0.14' );

            // On a network with Vigilant on the main site, the migration of the
            // network configuration closes these sessions once for the whole
            // network, with a mark per account (B144, PLAN 4.5): sessions belong
            // to the account, and this step, run by each site, closed them once
            // per site the account was a member of.
            if ( ! ( is_multisite() && class_exists( 'Vigilante_Network_Config' ) && Vigilante_Network_Config::active_on_main_site() ) ) {
                $this->migrate_close_sessions_without_app();
            }
        }
    }

    /**
     * Close, once, the sessions of the accounts that have to use the app and have not set it up (B134)
     *
     * Until 3.0.13 those accounts logged in with their password alone, so any
     * session they have may have been opened by whoever had the password. From
     * 3.0.14 they log in with a code sent by email, and this closes what they
     * had, once, on the update (decided by Fernando on 18 Nov 2026, after the
     * first blind review of B134). The administrator whose page load runs it
     * keeps the session they are using, or updating could leave them out right
     * away on a site that cannot send email; their other sessions are closed.
     *
     * On a network sessions belong to the account, not to a site, and each site
     * runs its migrations once: an account that is a member of several sites is
     * looked at by each of them, and only while it still has no app.
     *
     * @since 3.0.14
     *
     * @return int Accounts whose sessions were closed.
     */
    private function migrate_close_sessions_without_app() {
        $login_security = $this->settings->get_section( 'login_security' );
        $two_factor     = isset( $login_security['two_factor'] ) && is_array( $login_security['two_factor'] ) ? $login_security['two_factor'] : array();

        if ( empty( $two_factor['enabled'] ) || 'totp' !== ( $two_factor['method'] ?? 'email' ) ) {
            return 0;
        }

        $roles = $this->totp_enforced_roles( $two_factor );
        if ( empty( $roles ) ) {
            return 0;
        }

        $current = get_current_user_id();
        $keep    = wp_get_session_token();
        $closed  = 0;
        // On a network without Vigilant on the main site each site still runs
        // this step, and the mark of B144 stops an account from losing its
        // sessions once per site (3.1.0). A single site keeps it as it was.
        $network = is_multisite();
        $query   = new WP_User_Query(
            array(
                'role__in'    => $roles,
                'fields'      => 'ID',
                'number'      => self::TOTP_SESSION_CLOSE_MAX,
                'orderby'     => 'ID',
                'count_total' => true,
            )
        );
        $short   = (int) $query->get_total() > self::TOTP_SESSION_CLOSE_MAX;

        foreach ( $query->get_results() as $user_id ) {
            $user_id = (int) $user_id;
            if ( $network && get_user_meta( $user_id, Vigilante_Network_Config::SESSIONS_MARK, true ) ) {
                continue;
            }
            if ( null === $this->totp_setup_state( get_userdata( $user_id ) ) ) {
                continue;
            }

            $sessions = WP_Session_Tokens::get_instance( $user_id );
            if ( $user_id === $current && '' !== $keep ) {
                $sessions->destroy_others( $keep );
            } else {
                $sessions->destroy_all();
            }
            if ( $network ) {
                update_user_meta( $user_id, Vigilante_Network_Config::SESSIONS_MARK, time() );
            }
            $closed++;
        }

        if ( $short && $this->activity_log ) {
            $this->activity_log->log(
                'system',
                'sessions_closed_without_app_short',
                sprintf(
                    /* translators: %d: number of accounts looked at */
                    __( 'Only the first %d accounts of the roles that have to use the authenticator app were looked at to close their sessions on the update. Accounts beyond them that have not set up the app keep the sessions they had.', 'vigilante' ),
                    self::TOTP_SESSION_CLOSE_MAX
                ),
                array( 'looked_at' => self::TOTP_SESSION_CLOSE_MAX ),
                'warning'
            );
        }

        if ( $closed && $this->activity_log ) {
            $this->activity_log->log(
                'system',
                'sessions_closed_without_app',
                sprintf(
                    /* translators: %d: number of accounts */
                    _n(
                        'The sessions of %d account that has to use the authenticator app and has not set it up were closed once on the update: it now logs in with a code sent by email.',
                        'The sessions of %d accounts that have to use the authenticator app and have not set it up were closed once on the update: they now log in with a code sent by email.',
                        $closed,
                        'vigilante'
                    ),
                    $closed
                ),
                array( 'accounts' => $closed ),
                'warning'
            );
        }

        return $closed;
    }

    /**
     * Move the pending-approval flag of a network to a key per site
     *
     * Runs once for the whole network, not once per site: the data it moves is
     * global, so the guard is a network option and any site may be the one that
     * does it. On a single site the key does not change and there is nothing to
     * do.
     *
     * Each waiting account goes to its primary site, or to the only site it
     * belongs to; one that belongs to none goes to the main site rather than
     * nowhere, because losing the flag would silently approve it.
     *
     * @since 2.11.10
     */
    private function migrate_pending_approval_per_site() {
        global $wpdb;

        if ( ! is_multisite() ) {
            return;
        }

        if ( get_site_option( 'vigilante_pending_per_site_done' ) ) {
            return;
        }

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- One-off migration of the plugin's own user meta; the meta API has no "list every user with this key".
        $user_ids = $wpdb->get_col(
            $wpdb->prepare( "SELECT DISTINCT user_id FROM {$wpdb->usermeta} WHERE meta_key = %s", 'vigilante_pending_approval' )
        );

        foreach ( (array) $user_ids as $user_id ) {
            $user_id = (int) $user_id;
            if ( ! $user_id ) {
                continue;
            }

            $pending = get_user_meta( $user_id, 'vigilante_pending_approval', true );
            $since   = get_user_meta( $user_id, 'vigilante_pending_since', true );

            /*
             * Every site the account belongs to, not its primary one. The global
             * flag does not say where the registration happened, and the first
             * version of this guessed the primary blog: an account that
             * registered on B while its primary was A came out pending on A and
             * free to log in on B, which is the very site it had never been
             * approved on. Found by the cross review of 2.11.10.
             *
             * Marking every site it belongs to fails closed instead: the account
             * stays blocked wherever it can log in, and shows up in the queue of
             * each of those sites so somebody can actually act on it. An account
             * that belongs to no site goes to the main one rather than nowhere,
             * because losing the flag would silently approve it.
             */
            /*
             * With $all true, because the default leaves out archived, spam and
             * deleted sites (wp-includes/user.php:1113-1117): a site archived on
             * the day this runs would lose the flag, and the account would walk
             * in unapproved the moment it was brought back. Found by the second
             * cross review of 2.11.10.
             */
            $blog_ids = array();

            foreach ( get_blogs_of_user( $user_id, true ) as $blog ) {
                if ( ! empty( $blog->userblog_id ) ) {
                    $blog_ids[] = (int) $blog->userblog_id;
                }
            }

            if ( empty( $blog_ids ) ) {
                $blog_ids[] = (int) get_main_site_id();
            }

            foreach ( array_unique( $blog_ids ) as $blog_id ) {
                $prefix = $wpdb->get_blog_prefix( $blog_id );

                update_user_meta( $user_id, $prefix . 'vigilante_pending_approval', $pending );
                if ( '' !== $since && false !== $since ) {
                    update_user_meta( $user_id, $prefix . 'vigilante_pending_since', $since );
                }
            }

            delete_user_meta( $user_id, 'vigilante_pending_approval' );
            delete_user_meta( $user_id, 'vigilante_pending_since' );
        }

        update_site_option( 'vigilante_pending_per_site_done', 1 );
    }

    /**
     * Migration: Remove orphaned email fields from saved options
     *
     * v1.10.0 centralized notification recipients into email section.
     * Old per-module notify_email fields and dead email section fields
     * are removed to avoid confusion.
     */
    private function migrate_cleanup_email_fields() {
        $options = Vigilante_Settings::get_site_raw( array() );
        $modified = false;

        // Remove orphaned fields from email section
        $dead_email_keys = array( 'enabled', 'from_name', 'from_email', 'admin_email', 'send_activation_email', 'custom_email' );
        if ( isset( $options['email'] ) && is_array( $options['email'] ) ) {
            foreach ( $dead_email_keys as $key ) {
                if ( array_key_exists( $key, $options['email'] ) ) {
                    unset( $options['email'][ $key ] );
                    $modified = true;
                }
            }
            // Ensure new fields exist with defaults
            if ( ! array_key_exists( 'send_to_admin_email', $options['email'] ) ) {
                $options['email']['send_to_admin_email'] = true;
                $modified = true;
            }
            if ( ! array_key_exists( 'additional_recipients', $options['email'] ) ) {
                $options['email']['additional_recipients'] = '';
                $modified = true;
            }
        }

        // Remove notify_email from login_security
        if ( isset( $options['login_security']['notify_email'] ) ) {
            unset( $options['login_security']['notify_email'] );
            $modified = true;
        }

        // Remove notify_email from file_integrity
        if ( isset( $options['file_integrity']['notify_email'] ) ) {
            unset( $options['file_integrity']['notify_email'] );
            $modified = true;
        }

        if ( $modified ) {
            Vigilante_Settings::put_site_raw( $options );
            // Clear settings cache so the plugin uses clean data immediately
            $this->settings->clear_cache();
        }
    }

    /**
     * Migration: Fix IP whitelist/blacklist entries merged into single line
     *
     * Prior to 1.2.3, sanitize_text_field() stripped newlines from textarea data,
     * causing multiple IPs to be stored as a single space-separated string.
     */
    private function migrate_fix_ip_lists() {
        $options = Vigilante_Settings::get_site_raw( array() );
        $fixed   = false;

        foreach ( array( 'ip_whitelist', 'ip_blacklist' ) as $key ) {
            if ( ! empty( $options['firewall'][ $key ] ) && is_array( $options['firewall'][ $key ] ) ) {
                $new_list = array();
                foreach ( $options['firewall'][ $key ] as $entry ) {
                    // Split entries that were joined by spaces
                    $parts = preg_split( '/\s+/', trim( $entry ) );
                    foreach ( $parts as $part ) {
                        $part = trim( $part );
                        if ( '' !== $part ) {
                            $new_list[] = $part;
                        }
                    }
                }
                if ( count( $new_list ) !== count( $options['firewall'][ $key ] ) ) {
                    $options['firewall'][ $key ] = array_unique( $new_list );
                    $fixed = true;
                }
            }
        }

        if ( $fixed ) {
            Vigilante_Settings::put_site_raw( $options );
            // Clear settings cache so changes take effect immediately
            $this->settings->clear_cache();
        }
    }

    /**
     * Where this screen stands on a network
     *
     * - 'network': the network admin of a migrated network, which edits the
     *   network settings (R1 to R4 of the 3.1.0 sketches). An AJAX request says
     *   it comes from there with vigilante_context=network; what it may change
     *   is still decided by Vigilante_Settings::store() and its gates.
     * - 'site': any site of a migrated network, the main site included. The
     *   network settings are shown read-only and only a network administrator
     *   changes them, from the network admin (decision 4 of the plan).
     * - 'normal': a single site, or a network not migrated yet, as in 3.0.x.
     *
     * @since 3.1.0
     *
     * @return string
     */
    public function screen_context() {
        if ( null !== $this->context ) {
            return $this->context;
        }

        $context = 'normal';

        if ( is_multisite() && Vigilante_Settings::network_config_active() ) {
            $context = 'site';

            // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Only says which screen sent the request; every handler checks its own nonce and rights.
            $sent = isset( $_POST['vigilante_context'] ) ? sanitize_key( wp_unslash( $_POST['vigilante_context'] ) ) : '';

            if ( ( is_network_admin() || ( wp_doing_ajax() && 'network' === $sent ) ) && Vigilante_Settings::owns_shared_files() ) {
                $context = 'network';
            }
        }

        $this->context = $context;

        return $context;
    }

    /**
     * The address of a tab of this screen
     *
     * @since 3.1.0
     *
     * @param string $tab Tab id.
     * @return string
     */
    private function tab_url( $tab ) {
        $path = 'admin.php?page=vigilante&tab=' . $tab;

        return 'network' === $this->screen_context() ? network_admin_url( $path ) : admin_url( $path );
    }

    /**
     * Store what a screen of the admin changed, as that screen may change it
     *
     * Every save, reset, preset and import of the admin comes through here. On
     * a site of a migrated network the network settings are not changed, not
     * even by a network administrator on the main site: they are changed from
     * the network admin (decision 4 of the 3.1.0 plan), and the write is
     * refused and reported by Vigilante_Settings::store(). From the network
     * admin, the per-site settings stay as stored, because each site edits its
     * own (R3).
     *
     * @since 3.1.0
     *
     * @param array $options Whole configuration to store.
     * @return bool Whether anything was written.
     */
    private function store_from_screen( $options ) {
        $context = $this->screen_context();

        if ( 'network' === $context ) {
            $options = Vigilante_Settings::with_site_keys_of( $options, Vigilante_Settings::get_stored( array() ) );
        }

        return Vigilante_Settings::store( $options, array( 'site_screen' => 'site' === $context ) );
    }

    /**
     * The network admin menu of a migrated network (R1 of the 3.1.0 sketches)
     *
     * Only on the network that owns the shared files: a secondary network
     * reads the configuration and does not change it.
     *
     * @since 3.1.0
     */
    public function add_network_menu() {
        /*
         * Registered also while the network configuration is not active yet
         * (B153, 3.2.1). The core answers an unregistered page with "The
         * requested page does not exist." in 7.2 (wp-admin/includes/menu.php:378-388)
         * and with "Sorry, you are not allowed to access this page." up to 7.1,
         * before the admin_init where the migration runs
         * (Vigilante_Network_Config::maybe_run_from_admin(); admin.php:184
         * in 7.2), so after an update or a restart the
         * page of the network gave that message until another screen finished
         * the migration. Now this page runs that pass too, and
         * render_settings_page() says so if it is not finished.
         */
        if ( ! Vigilante_Settings::owns_shared_files() ) {
            return;
        }

        add_menu_page(
            __( 'Vigilant', 'vigilante' ),
            __( 'Vigilant', 'vigilante' ),
            'manage_network_options',
            'vigilante',
            array( $this, 'render_settings_page' ),
            'dashicons-shield',
            999
        );

        add_submenu_page(
            'vigilante',
            __( 'Network sites', 'vigilante' ),
            __( 'Network sites', 'vigilante' ),
            'manage_network_options',
            'vigilante',
            array( $this, 'render_settings_page' )
        );
    }

    /**
     * The page of the network while its configuration is being put together
     *
     * Only between an update or a restart and the end of the migration: the
     * page itself runs a pass of it on admin_init, and on most networks that
     * pass finishes it before this point (B153).
     *
     * @since 3.2.1
     */
    private function render_network_config_pending() {
        ?>
        <div class="wrap">
            <h1><?php esc_html_e( 'Vigilant', 'vigilante' ); ?></h1>
            <div class="notice notice-info inline">
                <p><?php esc_html_e( 'Vigilant is still reading the settings of the sites of this network to put together its network configuration. Reload this page in a few seconds.', 'vigilante' ); ?></p>
            </div>
        </div>
        <?php
    }

    /**
     * #11: AJAX and admin-post requests of Vigilant answer as without permission
     *
     * With "Hide Vigilant from site administrators" on, the administrator of a
     * site does not see the menu, and the page itself already answers with the
     * message of WordPress because it is not registered for them (S7). This
     * covers the handlers, except the four of the user's own authenticator
     * app, which the profile page uses, and closing the notice that their own
     * password is about to expire, which they do see (3.1.1, B147).
     *
     * @since 3.1.0
     */
    public function refuse_when_hidden() {
        // A visitor with no session is somebody halfway through logging in
        // (Resend code of the emailed second factor runs as nopriv AJAX): what
        // is hidden from site administrators is not their own login (third
        // blind round of 3.1.0, phase 5: it refused that button to everyone).
        if ( ! is_user_logged_in() || ! Vigilante_Settings::hidden_from_current_user() ) {
            return;
        }

        $doing_post = isset( $GLOBALS['pagenow'] ) && 'admin-post.php' === $GLOBALS['pagenow'];

        if ( ! wp_doing_ajax() && ! $doing_post ) {
            return;
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Only the action name is read, to refuse; nothing is changed.
        $action = isset( $_REQUEST['action'] ) ? sanitize_key( wp_unslash( $_REQUEST['action'] ) ) : '';

        if ( 0 !== strpos( $action, 'vigilante_' ) ) {
            return;
        }

        if ( in_array( $action, array( 'vigilante_totp_get_setup', 'vigilante_totp_verify_setup', 'vigilante_totp_regenerate_backup', 'vigilante_totp_reconfigure', 'vigilante_dismiss_password_notice' ), true ) ) {
            return;
        }

        if ( wp_doing_ajax() ) {
            wp_send_json_error( __( 'Permission denied.', 'vigilante' ), 403 );
        }

        wp_die( esc_html__( 'Sorry, you are not allowed to access this page.', 'vigilante' ), '', array( 'response' => 403 ) );
    }

    /**
     * Add admin menu page in last position
     */
    public function add_menu() {
        // #11: the network administrator hid Vigilant from site administrators.
        if ( Vigilante_Settings::hidden_from_current_user() ) {
            return;
        }

        $menu_title = __( 'Vigilant', 'vigilante' );
        
        // Count pending approvals (separate concern, always red if present)
        $pending_count = $this->get_pending_approvals_count();
        
        // Get security issues with severity
        $security_status = $this->get_security_status_for_badge();

        /*
         * Self-protection: a change to Vigilant own files is the one finding
         * that has to be visible from any screen of WordPress, so it adds to
         * the counter and paints it red. A verified state, a state with fewer
         * references than usual and the check turned off add nothing: a counter
         * that is always on is a counter nobody reads.
         */
        $self_tone = Vigilante_Self_Integrity::tone(
            Vigilante_Self_Integrity::display_state(),
            Vigilante_Self_Integrity::is_on()
        );
        $self_badge      = in_array( $self_tone, array( 'critical', 'off', 'warning' ), true ) ? 1 : 0;

        // Total count for badge
        $total_badge = $pending_count + $security_status['count'] + $self_badge;

        if ( $total_badge > 0 ) {
            // Determine badge color:
            // - Red (awaiting-mod): pending approvals OR critical modules disabled
            // - Orange (update-plugins): only non-critical modules disabled
            if ( $pending_count > 0 || $security_status['has_critical'] || in_array( $self_tone, array( 'critical', 'off' ), true ) ) {
                $badge_class = 'awaiting-mod';
            } else {
                $badge_class = 'update-plugins vigilante-badge-warning';
            }
            
            $menu_title .= sprintf(
                ' <span class="%s count-%d"><span class="pending-count">%d</span></span>',
                esc_attr( $badge_class ),
                $total_badge,
                $total_badge
            );
        }

        add_menu_page(
            __( 'Vigilant', 'vigilante' ),
            $menu_title,
            'manage_options',
            'vigilante',
            array( $this, 'render_settings_page' ),
            'dashicons-shield',
            999
        );

        // Rename auto-generated first submenu to "Dashboard"
        add_submenu_page(
            'vigilante',
            __( 'Dashboard', 'vigilante' ),
            __( 'Dashboard', 'vigilante' ),
            'manage_options',
            'vigilante',
            array( $this, 'render_settings_page' )
        );

        // Security Audit shortcut
        add_submenu_page(
            'vigilante',
            __( 'Security Audit', 'vigilante' ),
            __( 'Security Audit', 'vigilante' ),
            'manage_options',
            'vigilante-activity-log',
            array( $this, 'redirect_to_tab' )
        );

        // File Integrity shortcut, with its own counter when the self-check has
        // something to say: that is the screen that explains it.
        $fi_menu_title = __( 'File Integrity', 'vigilante' );
        if ( $self_badge > 0 ) {
            $fi_menu_title .= sprintf(
                ' <span class="%s count-1"><span class="pending-count">1</span></span>',
                in_array( $self_tone, array( 'critical', 'off' ), true ) ? 'awaiting-mod' : 'update-plugins vigilante-badge-warning'
            );
        }
        add_submenu_page(
            'vigilante',
            __( 'File Integrity', 'vigilante' ),
            $fi_menu_title,
            'manage_options',
            'vigilante-file-integrity',
            array( $this, 'redirect_to_tab' )
        );

        // On the main site of a migrated network, and for network
        // administrators only, a way to the screen of the whole network (R5).
        if ( 'site' === $this->screen_context() && Vigilante_Settings::owns_shared_files() && current_user_can( 'manage_network_options' ) ) {
            add_submenu_page(
                'vigilante',
                __( 'Network sites', 'vigilante' ),
                __( 'Network sites', 'vigilante' ),
                'manage_network_options',
                network_admin_url( 'admin.php?page=vigilante' )
            );
        }
    }

    /**
     * Redirect submenu shortcuts early, before headers are sent
     */
    public function redirect_submenu_shortcuts() {
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Just reading page slug for redirect
        $page = isset( $_GET['page'] ) ? sanitize_key( $_GET['page'] ) : '';

        $tab_map = array(
            'vigilante-activity-log'   => 'activity-log',
            'vigilante-file-integrity' => 'file-integrity',
        );

        if ( isset( $tab_map[ $page ] ) ) {
            // Same fallback as the address itself: wp_safe_redirect() only
            // knows the home host and sent a site whose WordPress lives on a
            // host of its own to the dashboard instead (B67).
            $tab_url = admin_url( 'admin.php?page=vigilante&tab=' . $tab_map[ $page ] );

            add_filter(
                'wp_safe_redirect_fallback',
                static function () use ( $tab_url ) {
                    return $tab_url;
                }
            );

            wp_safe_redirect( $tab_url );
            exit;
        }
    }

    /**
     * Fallback redirect for submenu shortcuts (JS-based)
     */
    public function redirect_to_tab() {
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Just reading page slug for redirect
        $page = isset( $_GET['page'] ) ? sanitize_key( $_GET['page'] ) : '';

        $tab_map = array(
            'vigilante-activity-log'   => 'activity-log',
            'vigilante-file-integrity' => 'file-integrity',
        );

        if ( isset( $tab_map[ $page ] ) ) {
            $url = admin_url( 'admin.php?page=vigilante&tab=' . $tab_map[ $page ] );
            echo '<script>window.location.replace(' . wp_json_encode( esc_url( $url ) ) . ');</script>';
        }
    }

    /**
     * Highlight the correct submenu item based on active tab
     *
     * @param string $submenu_file Current submenu file.
     * @return string
     */
    public function highlight_submenu_tab( $submenu_file ) {
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Reading tab for menu highlight only
        $page = isset( $_GET['page'] ) ? sanitize_key( $_GET['page'] ) : '';
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        $tab  = isset( $_GET['tab'] ) ? sanitize_key( $_GET['tab'] ) : '';

        if ( 'vigilante' !== $page || empty( $tab ) ) {
            return $submenu_file;
        }

        $tab_to_submenu = array(
            'activity-log'   => 'vigilante-activity-log',
            'file-integrity' => 'vigilante-file-integrity',
        );

        if ( isset( $tab_to_submenu[ $tab ] ) ) {
            return $tab_to_submenu[ $tab ];
        }

        return $submenu_file;
    }

    /**
     * Set browser tab title to show plugin name and active tab
     *
     * Changes "Dashboard ‹ Site Name — WordPress" to
     * "Vigilant > Dashboard ‹ Site Name — WordPress"
     *
     * @param string $admin_title Full admin title.
     * @param string $title       Page title from add_menu_page/add_submenu_page.
     * @return string Modified title.
     */
    public function set_admin_page_title( $admin_title, $title ) {
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Reading page slug for title only
        $page = isset( $_GET['page'] ) ? sanitize_key( $_GET['page'] ) : '';

        // Only on Vigilant's own pages, by their slugs: a prefix also renamed
        // the page of any other plugin whose slug starts with "vigilante",
        // such as Vigilante Network Sync (seen in 3.1.0, phase 5).
        if ( ! in_array( $page, array( 'vigilante', 'vigilante-activity-log', 'vigilante-file-integrity' ), true ) ) {
            return $admin_title;
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        $tab = isset( $_GET['tab'] ) ? sanitize_key( $_GET['tab'] ) : 'dashboard';

        if ( isset( $this->tabs[ $tab ] ) ) {
            $tab_label = $this->tabs[ $tab ];
        } else {
            $tab_label = __( 'Dashboard', 'vigilante' );
        }

        $plugin_title = __( 'Vigilant', 'vigilante' ) . ' &rsaquo; ' . $tab_label;

        // Replace the original page title portion
        return str_replace( $title, $plugin_title, $admin_title );
    }

    /**
     * Get count of users pending approval
     *
     * @return int Count of pending users.
     */
    private function get_pending_approvals_count() {
        // Prevent early execution before WordPress is ready
        if ( ! did_action( 'plugins_loaded' ) ) {
            return 0;
        }
        
        /*
         * Counted whether the feature is on or off. An account already waiting
         * stays blocked when it is switched off (see init_enforcement_hooks()),
         * so reporting zero there hid people who cannot log in and whom nobody
         * could see to approve. Found by the cross review of 2.11.10.
         */

        // phpcs:disable WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Limited results in admin context.
        $args = array(
            'meta_key'   => Vigilante_User_Security::site_user_meta_key( 'vigilante_pending_approval' ),
            'meta_value' => '1',
            'fields'     => 'ID',
        );
        // phpcs:enable WordPress.DB.SlowDBQuery.slow_db_query_meta_key, WordPress.DB.SlowDBQuery.slow_db_query_meta_value

        // Same query as Vigilante_User_Security::get_pending_users(), and for the
        // same reason: the meta key already scopes this to the site, and adding
        // core's membership filter on top hid the accounts that have no role yet.
        if ( is_multisite() ) {
            $args['blog_id'] = 0;
        }

        $pending_users = get_users( $args );

        return count( $pending_users );
    }

    /**
     * Whether XML-RPC is blocked, whole or its pingback methods
     *
     * Both levels have to say so: the three-way setting under WP Hardening, read
     * through the module's own resolver, and the WP Hardening module that
     * enforces it. Until 3.0.2 the Dashboard read login_security[disable_xmlrpc],
     * the checkbox that moved to WP Hardening in 2.9.7 and is never written any
     * more, so the score never granted its three points and the recommendation
     * to disable XML-RPC stayed on for good.
     *
     * @since 3.0.2
     *
     * @param array $options Plugin options.
     * @return bool
     */
    private function is_xmlrpc_protected( $options ) {
        return ! empty( $options['modules']['wp_hardening'] )
            && 'none' !== Vigilante_Comment_Security::resolve_xmlrpc_mode( $this->settings );
    }

    /**
     * Calculate comprehensive security score (0-100)
     *
     * The maximum is the same for every site, 129 points. A module that is
     * switched off loses its weight and the points of its details, which stay
     * in the total. Until 3.0.4 the details of a module only counted, on both
     * sides of the fraction, while the module was on: a site with almost
     * everything off kept a middling score, because what it had switched off
     * left the total as well, and switching Security Audit off with no alert
     * configured raised the score.
     *
     * @param array $options Plugin options.
     * @return int Security score.
     */
    private function calculate_security_score( $options ) {
        $score = 0;
        $max_score = 0;

        // Module scores (60 points total)
        $module_weights = array(
            'firewall'          => 10,
            'security_headers'  => 8,
            'login_security'    => 10,
            'rest_api_security' => 6,
            'user_security'     => 8,
            'wp_hardening'      => 8,
            'file_integrity'    => 5,
            'activity_log'      => 5,
        );

        foreach ( $module_weights as $module => $weight ) {
            $max_score += $weight;
            if ( ! empty( $options['modules'][ $module ] ) ) {
                $score += $weight;
            }
        }

        // Firewall details (10 points)
        $max_score += 10;
        if ( ! empty( $options['modules']['firewall'] ) ) {
            $firewall = $options['firewall'] ?? array();
            
            $firewall_checks = array(
                'block_sql_injection',
                'block_xss_attacks',
                'block_bad_query_strings',
                'block_file_inclusion',
                'block_directory_traversal',
            );
            
            $firewall_enabled = 0;
            foreach ( $firewall_checks as $check ) {
                if ( ! empty( $firewall[ $check ] ) ) {
                    $firewall_enabled++;
                }
            }
            $score += min( 10, $firewall_enabled * 2 );
        }

        // Login security details (10 points)
        $max_score += 10;
        if ( ! empty( $options['modules']['login_security'] ) ) {
            $login = $options['login_security'] ?? array();
            
            // Max attempts configured
            if ( isset( $login['max_attempts'] ) && $login['max_attempts'] <= 5 ) {
                $score += 3;
            }
            // XML-RPC blocked, whole or its pingback methods
            if ( $this->is_xmlrpc_protected( $options ) ) {
                $score += 3;
            }
            // 2FA enabled
            if ( ! empty( $login['two_factor']['enabled'] ) ) {
                $score += 4;
            }
        }

        // Security headers details (10 points)
        $max_score += 10;
        if ( ! empty( $options['modules']['security_headers'] ) ) {
            $headers = $options['security_headers'] ?? array();
            
            if ( ! empty( $headers['x_frame_options'] ) ) {
                $score += 2;
            }
            if ( ! empty( $headers['x_content_type_options'] ) ) {
                $score += 2;
            }
            if ( ! empty( $headers['hsts']['enabled'] ) ) {
                $score += 3;
            }
            if ( ! empty( $headers['csp']['enabled'] ) ) {
                $score += 3;
            }
        }

        // User security details (10 points)
        $max_score += 10;
        if ( ! empty( $options['modules']['user_security'] ) ) {
            $user = $options['user_security'] ?? array();
            
            if ( ! empty( $user['block_insecure_usernames'] ) ) {
                $score += 3;
            }
            if ( ! empty( $user['force_strong_passwords'] ) ) {
                $score += 3;
            }
            if ( ! empty( $user['password_expiration']['enabled'] ) ) {
                $score += 2;
            }
            if ( ! empty( $user['email_verification']['enabled'] ) ) {
                $score += 2;
            }
        }

        // Audit alerts details (6 points) - earned only when Security Audit is
        // on, because the alerting layer rides on top of the activity log.
        // Leaving both alert legs off keeps these points unearned.
        $max_score += 6;
        if ( ! empty( $options['modules']['activity_log'] ) ) {
            $alerts = isset( $options['audit_alerts'] ) ? (array) $options['audit_alerts'] : array();
            if ( Vigilante_Audit_Alerts::immediate_is_active( $alerts ) ) {
                $score += 3;
            }
            if ( Vigilante_Audit_Alerts::threshold_is_active( $alerts ) ) {
                $score += 3;
            }
        }

        /*
         * Self-protection (15 points). Having it on is configuration, which is
         * what this card measures; the state of the last check caps the card,
         * because a plugin whose own files were changed is not well configured
         * in any useful sense, whatever the rest of the settings say. The
         * environment block below already mixes measured state into this score
         * (WP_DEBUG, insecure usernames), so the card keeps its meaning.
         */
        $max_score      += 15;
        $self_enabled    = Vigilante_Self_Integrity::is_on();
        $self_tone       = Vigilante_Self_Integrity::tone( Vigilante_Self_Integrity::display_state(), $self_enabled );
        if ( $self_enabled ) {
            $score += 10;
            // The five points are for a check that ran and came out clean: a
            // site that has never checked itself has not earned them. Tasks
            // that Vigilant had to schedule again, while that is only a
            // warning, do not take them away: the files are as clean as they
            // were (Vigilante_Self_Integrity::score_tone()).
            if ( in_array( Vigilante_Self_Integrity::score_tone( Vigilante_Self_Integrity::display_state(), $self_enabled ), array( 'ok', 'info' ), true ) ) {
                $score += 5;
            }
        }

        // Environment checks (8 points) - penalize insecure server configuration
        $max_score += 8;
        $env_score = 8;

        // WP_DEBUG active in production is a security risk (exposes paths, errors)
        if ( defined( 'WP_DEBUG' ) && WP_DEBUG ) {
            $env_score -= 5;
        }

        // Accounts with insecure usernames (targeted by brute force attacks)
        $insecure_admins = $this->get_insecure_admin_usernames();
        if ( ! empty( $insecure_admins ) ) {
            $env_score -= 3;
        }

        $score += max( 0, $env_score );

        $percent = $max_score > 0 ? (int) round( ( $score / $max_score ) * 100 ) : 0;
        if ( in_array( $self_tone, array( 'critical', 'off' ), true ) ) {
            // Same cap and same reason as the Security Check score.
            $percent = min( $percent, Vigilante_Security_Analyzer::SCORE_CAP_ON_TAMPER );
        }
        return $percent;
    }

    /**
     * Recommendation of the Dashboard for a critical self-protection state
     *
     * @param string $kind What the alarm is about, from Vigilante_Self_Integrity::alarm_kind().
     * @return string
     */
    private function self_critical_recommendation( $kind ) {
        if ( 'tasks' === $kind ) {
            return __( 'Something keeps removing Vigilant scheduled tasks: File Integrity says what to look for.', 'vigilante' );
        }
        if ( 'hooks' === $kind ) {
            return __( 'Something removed the hooks of Vigilant self-protection: File Integrity says what to look for.', 'vigilante' );
        }
        return __( 'Vigilant own files have been changed: repair Vigilant from File Integrity before anything else.', 'vigilante' );
    }

    /**
     * Get security recommendations based on current settings
     *
     * @param array $options Plugin options.
     * @return array Array of recommendations.
     */
    private function get_security_recommendations( $options ) {
        $recommendations = array();

        // Self-protection first: if Vigilant itself cannot be trusted, nothing
        // else on this card means much.
        $vg_self_enabled = Vigilante_Self_Integrity::is_on();
        $vg_self_tone    = Vigilante_Self_Integrity::tone( Vigilante_Self_Integrity::display_state(), $vg_self_enabled );
        // Switched off has no setting to turn back on: it takes code on the
        // site, and the recommendation says where to look for it.
        if ( 'off' === $vg_self_tone ) {
            $recommendations[] = array(
                'icon'     => 'warning',
                'priority' => 'critical',
                'tab'      => 'file-integrity',
                // Not "which file": when the filter hooks a function of
                // WordPress, such as __return_false, no file can be named.
                'message'  => __( 'Something on this site switched Vigilant self-protection off by code: File Integrity says how to find it.', 'vigilante' ),
            );
        } elseif ( 'critical' === $vg_self_tone ) {
            $recommendations[] = array(
                'icon'     => 'warning',
                'priority' => 'critical',
                'tab'      => 'file-integrity',
                'message'  => $this->self_critical_recommendation( Vigilante_Self_Integrity::alarm_kind( Vigilante_Self_Integrity::display_state(), $vg_self_enabled ) ),
            );
        } elseif ( 'warning' === $vg_self_tone ) {
            $recommendations[] = array(
                'icon'     => 'shield',
                'priority' => 'high',
                'tab'      => 'file-integrity',
                'message'  => __( 'Vigilant self-protection needs your attention: File Integrity says what it found and what to do.', 'vigilante' ),
            );
        } elseif ( 'none' === $vg_self_tone ) {
            // The score holds back the points of a check that has not run yet,
            // so the card has to say why instead of just showing a lower number.
            $recommendations[] = array(
                'icon'     => 'shield',
                'priority' => 'high',
                'tab'      => 'file-integrity',
                'message'  => __( 'Vigilant has not checked its own files yet: run a scan from File Integrity.', 'vigilante' ),
            );
        }

        // Critical: Firewall disabled
        if ( empty( $options['modules']['firewall'] ) ) {
            $recommendations[] = array(
                'icon'     => 'warning',
                'priority' => 'critical',
                'message'  => __( 'Enable Firewall to protect against common attacks.', 'vigilante' ),
            );
        }

        // An address of the site in the blacklist stops WP-Cron and fails the
        // REST API test of Site Health, and saving the tab now keeps one out,
        // but an entry stored before 3.0.9 or imported stays until somebody
        // says so (B104). The DNS lookup runs only when the list has entries.
        $vg_blacklist = isset( $options['firewall']['ip_blacklist'] ) ? (array) $options['firewall']['ip_blacklist'] : array();
        if ( ! empty( $options['modules']['firewall'] ) && ! empty( $vg_blacklist ) ) {
            // Loaded with the plugin; required here for the harnesses that build
            // this class with only what they need (poc/menores-302.sh).
            if ( ! class_exists( 'Vigilante_IP_Utils' ) ) {
                require_once VIGILANTE_INCLUDES_DIR . 'class-ip-utils.php';
            }
            $vg_own = Vigilante_IP_Utils::entries_matching( $vg_blacklist, Vigilante_IP_Utils::own_site_addresses() );
            if ( ! empty( $vg_own ) ) {
                $recommendations[] = array(
                    'icon'     => 'warning',
                    'priority' => 'critical',
                    'tab'      => 'firewall',
                    'anchor'   => 'field-ip-blacklist',
                    'message'  => sprintf(
                        /* translators: %s: comma separated list of blacklist entries */
                        _n(
                            'The firewall blacklist blocks an address of this site (%s), so WordPress cannot reach itself and WP-Cron and the REST API test of Site Health fail. Remove it in the Firewall tab.',
                            'The firewall blacklist blocks addresses of this site (%s), so WordPress cannot reach itself and WP-Cron and the REST API test of Site Health fail. Remove them in the Firewall tab.',
                            count( $vg_own ),
                            'vigilante'
                        ),
                        implode( ', ', $vg_own )
                    ),
                );
            }
        }

        // A User-Agent blacklist line that normal browsers also send blocks the
        // people who use them (B123). Saving the tab keeps a new one out, but a
        // line stored before 3.0.11 keeps applying until somebody saves the tab,
        // which is the decision: a stored setting is not changed by an update.
        $vg_ua_blacklist = isset( $options['firewall']['ua_blacklist'] ) ? (array) $options['firewall']['ua_blacklist'] : array();
        if ( ! empty( $options['modules']['firewall'] ) && ! empty( $vg_ua_blacklist ) ) {
            if ( ! class_exists( 'Vigilante_UA_Utils' ) ) {
                require_once VIGILANTE_INCLUDES_DIR . 'class-ua-utils.php';
            }
            $vg_ua_people = Vigilante_UA_Utils::stored_lines_blocking_people( $vg_ua_blacklist );
            if ( ! empty( $vg_ua_people ) ) {
                $recommendations[] = array(
                    'icon'     => 'warning',
                    'priority' => 'critical',
                    'tab'      => 'firewall',
                    'anchor'   => 'field-ua-blacklist',
                    'message'  => sprintf(
                        /* translators: %s: comma separated list of User-Agent blacklist lines */
                        _n(
                            'The User-Agent blacklist has a line that normal browsers or WordPress itself also send (%s), so it blocks real visitors or the site. Review it in the Firewall tab, and block the IP of the bot you meant to stop.',
                            'The User-Agent blacklist has lines that normal browsers or WordPress itself also send (%s), so they block real visitors or the site. Review them in the Firewall tab, and block the IP of the bots you meant to stop.',
                            count( $vg_ua_people ),
                            'vigilante'
                        ),
                        implode( ', ', array_map( array( 'Vigilante_UA_Utils', 'short' ), wp_list_pluck( $vg_ua_people, 'line' ) ) )
                    ),
                );
            }
        }

        // Critical: Login security disabled
        if ( empty( $options['modules']['login_security'] ) ) {
            $recommendations[] = array(
                'icon'     => 'warning',
                'priority' => 'critical',
                'message'  => __( 'Enable Login Security to prevent brute force attacks.', 'vigilante' ),
            );
        }

        // High: Security headers disabled
        if ( empty( $options['modules']['security_headers'] ) ) {
            $recommendations[] = array(
                'icon'     => 'admin-generic',
                'priority' => 'high',
                'message'  => __( 'Enable Security Headers to protect against clickjacking and XSS.', 'vigilante' ),
            );
        }

        // High: User security disabled
        if ( empty( $options['modules']['user_security'] ) ) {
            $recommendations[] = array(
                'icon'     => 'admin-users',
                'priority' => 'high',
                'message'  => __( 'Enable User Security to enforce password policies and username protection.', 'vigilante' ),
            );
        }

        // High: 2FA not enabled (only if login security is active)
        $login = $options['login_security'] ?? array();
        if ( ! empty( $options['modules']['login_security'] ) && empty( $login['two_factor']['enabled'] ) ) {
            $recommendations[] = array(
                'icon'     => 'shield',
                'priority' => 'high',
                'message'  => __( 'Enable Two-Factor Authentication for enhanced login security.', 'vigilante' ),
                'tab'      => 'login',
            );
        }

        // Medium: REST API security disabled
        if ( empty( $options['modules']['rest_api_security'] ) ) {
            $recommendations[] = array(
                'icon'     => 'rest-api',
                'priority' => 'medium',
                'message'  => __( 'Enable REST API Security to control API access and prevent enumeration.', 'vigilante' ),
            );
        }

        // Medium: WP Hardening disabled
        if ( empty( $options['modules']['wp_hardening'] ) ) {
            $recommendations[] = array(
                'icon'     => 'lock',
                'priority' => 'medium',
                'message'  => __( 'Enable WP Hardening to remove version info and protect core files.', 'vigilante' ),
            );
        }

        // Medium: File integrity disabled
        if ( empty( $options['modules']['file_integrity'] ) ) {
            $recommendations[] = array(
                'icon'     => 'media-text',
                'priority' => 'medium',
                'message'  => __( 'Enable File Integrity to detect unauthorized file changes.', 'vigilante' ),
            );
        }

        // Medium: Security Audit disabled
        if ( empty( $options['modules']['activity_log'] ) ) {
            $recommendations[] = array(
                'icon'     => 'list-view',
                'priority' => 'medium',
                'message'  => __( 'Enable Security Audit to track security events.', 'vigilante' ),
            );
        }

        // Low: XML-RPC enabled (only if login security is active)
        if ( ! empty( $options['modules']['login_security'] ) && ! $this->is_xmlrpc_protected( $options ) ) {
            $recommendations[] = array(
                'icon'     => 'info',
                'priority' => 'low',
                'message'  => __( 'Disable XML-RPC if not needed (reduces attack surface).', 'vigilante' ),
                'tab'      => 'wp-hardening',
            );
        }

        // Low: Strong passwords not enforced (only if user security is active)
        $user = $options['user_security'] ?? array();
        if ( ! empty( $options['modules']['user_security'] ) && empty( $user['force_strong_passwords'] ) ) {
            $recommendations[] = array(
                'icon'     => 'admin-users',
                'priority' => 'low',
                'message'  => __( 'Enforce strong passwords for all users.', 'vigilante' ),
                'tab'      => 'users',
            );
        }

        // High: WP_DEBUG active in production (regardless of Vigilante settings)
        if ( defined( 'WP_DEBUG' ) && WP_DEBUG ) {
            $recommendations[] = array(
                'icon'     => 'warning',
                'priority' => 'high',
                'message'  => __( 'WP_DEBUG is active. Debug mode exposes sensitive information and should be disabled in production.', 'vigilante' ),
                'tab'      => 'wp-hardening',
            );
        }

        // Low: Users with display name matching login username (only if user security active)
        if ( ! empty( $options['modules']['user_security'] ) ) {
            $exposed_users = $this->get_users_with_exposed_login();
            if ( ! empty( $exposed_users ) ) {
                $recommendations[] = array(
                    'icon'     => 'admin-users',
                    'priority' => 'low',
                    'message'  => sprintf(
                        /* translators: %s: Comma-separated list of usernames */
                        __( 'These users have their login username as display name (publicly visible): %s.', 'vigilante' ),
                        implode( ', ', $exposed_users )
                    ),
                    'tab'      => 'users',
                );
            }
        }

        // High: Accounts with insecure usernames (regardless of module status)
        $insecure_admins = $this->get_insecure_admin_usernames();
        if ( ! empty( $insecure_admins ) ) {
            $recommendations[] = array(
                'icon'     => 'warning',
                'priority' => 'high',
                'message'  => sprintf(
                    /* translators: %s: Comma-separated list of usernames */
                    __( 'Insecure usernames detected: %s. These are commonly targeted in brute force attacks. Create new accounts with unique usernames and remove these.', 'vigilante' ),
                    implode( ', ', $insecure_admins )
                ),
            );
        }

        // Critical: Closed or removed plugins detected by the daily check.
        // Reads from the cached state map populated by Vigilante_Plugin_Status, so
        // there is no extra HTTP call here. Ignored slugs are filtered out so the
        // recommendation respects the user's per-slug Ignore decisions.
        if ( ! empty( $options['modules']['file_integrity'] ) && ! empty( $options['file_integrity']['check_closed_plugins'] ) ) {
            if ( ! class_exists( 'Vigilante_Plugin_Status' ) ) {
                require_once VIGILANTE_INCLUDES_DIR . 'class-plugin-status.php';
            }
            $closed_checker = new Vigilante_Plugin_Status( $this->settings, $this->activity_log );
            $closed_active  = $closed_checker->get_closed_plugins();
            if ( ! empty( $closed_active ) ) {
                $names = array();
                foreach ( $closed_active as $slug => $entry ) {
                    $names[] = isset( $entry['name'] ) ? $entry['name'] : $slug;
                }
                $recommendations[] = array(
                    'icon'     => 'warning',
                    'priority' => 'critical',
                    'message'  => sprintf(
                        /* translators: 1: count, 2: comma-separated plugin names */
                        _n(
                            '%1$d closed plugin detected on this site: %2$s. Closures in WordPress.org usually indicate malware, security issues or supply chain compromises. Uninstall and replace as soon as possible.',
                            '%1$d closed plugins detected on this site: %2$s. Closures in WordPress.org usually indicate malware, security issues or supply chain compromises. Uninstall and replace as soon as possible.',
                            count( $closed_active ),
                            'vigilante'
                        ),
                        count( $closed_active ),
                        implode( ', ', $names )
                    ),
                    'tab'      => 'file-integrity',
                );
            }
        }

        // Medium: Security Audit is on but no audit alert is configured. The
        // alerting layer only makes sense while the activity log is running.
        if ( ! empty( $options['modules']['activity_log'] ) ) {
            $alerts = isset( $options['audit_alerts'] ) ? (array) $options['audit_alerts'] : array();
            if ( ! Vigilante_Audit_Alerts::has_active_alerts( $alerts ) ) {
                $recommendations[] = array(
                    'icon'     => 'email-alt',
                    'priority' => 'medium',
                    'message'  => __( 'Set up Audit Alerts to get an email when something important happens (a new admin, a closed plugin, or an attack in progress).', 'vigilante' ),
                    'tab'      => 'activity-log',
                );
            }
        }

        // A wp-config.php that cannot be changed leaves WP Hardening settings
        // out of force, and this card counts them as set. It names them and
        // the tab they are in.
        $vg_wpconfig_problem = $this->wpconfig_write_problem();
        if ( null !== $vg_wpconfig_problem && $vg_wpconfig_problem['pending'] ) {
            $recommendations[] = array(
                'icon'     => 'warning',
                'priority' => 'high',
                'message'  => $this->wpconfig_recommendation( $vg_wpconfig_problem ),
                'tab'      => 'wp-hardening',
            );
        }

        // Sort by priority
        $priority_order = array( 'critical' => 0, 'high' => 1, 'medium' => 2, 'low' => 3 );
        usort( $recommendations, function( $a, $b ) use ( $priority_order ) {
            return ( $priority_order[ $a['priority'] ] ?? 99 ) - ( $priority_order[ $b['priority'] ] ?? 99 );
        } );

        return $recommendations;
    }

    /**
     * Get users whose display name matches their login username
     *
     * Limited to administrators and editors for performance and relevance.
     * Cached with transient to avoid repeated queries on every dashboard load.
     *
     * @return array Array of usernames with exposed login.
     */
    private function get_users_with_exposed_login() {
        $cache_key = 'vigilante_exposed_display_names';
        $cached = get_transient( $cache_key );

        if ( false !== $cached ) {
            return $cached;
        }

        $exposed = array();
        $users = get_users( array(
            'role__in' => array( 'administrator', 'editor' ),
            'fields'   => array( 'ID', 'user_login', 'display_name' ),
        ) );

        foreach ( $users as $user ) {
            if ( strcasecmp( $user->display_name, $user->user_login ) === 0 ) {
                $exposed[] = $user->user_login;
            }
        }

        // Cache for 12 hours
        set_transient( $cache_key, $exposed, 12 * HOUR_IN_SECONDS );

        return $exposed;
    }

    /**
     * Get accounts with insecure usernames
     *
     * Checks for common default usernames that are targeted by brute force attacks.
     * Detects any user regardless of role (consistent with username creation blocking).
     * Uses WordPress object cache via get_user_by() so no transient needed.
     *
     * @return array Array of insecure usernames found.
     */
    private function get_insecure_admin_usernames() {
        $priority_usernames = array( 'admin', 'administrator', 'root', 'test', 'user', 'guest', 'info', 'sysadmin', 'webmaster' );
        $found = array();

        foreach ( $priority_usernames as $username ) {
            $user = get_user_by( 'login', $username );
            if ( $user ) {
                $found[] = $username;
            }
        }

        return $found;
    }

    /**
     * Get security status for menu badge
     * 
     * Returns count of disabled modules and whether there are critical issues.
     * Critical = Firewall or Login Security disabled.
     *
     * @return array Array with 'count' and 'has_critical'.
     */
    public function get_security_status_for_badge() {
        $options = $this->settings->get_all_options();
        $modules = $options['modules'] ?? array();
        
        // Count disabled modules
        $disabled_count = 0;
        $has_critical = false;
        
        // Critical modules - if disabled, badge is red
        $critical_modules = array( 'firewall', 'login_security' );
        
        foreach ( $modules as $module => $enabled ) {
            // Handle both boolean and string values ('1', '0', true, false)
            $is_enabled = filter_var( $enabled, FILTER_VALIDATE_BOOLEAN );
            
            if ( ! $is_enabled ) {
                $disabled_count++;
                
                // Check if this is a critical module
                if ( in_array( $module, $critical_modules, true ) ) {
                    $has_critical = true;
                }
            }
        }
        
        return array(
            'count'        => $disabled_count,
            'has_critical' => $has_critical,
        );
    }

    /**
     * Get count of security issues for menu badge (deprecated, use get_security_status_for_badge)
     *
     * @return int Count of critical/high issues.
     */
    public function get_security_issues_count() {
        $status = $this->get_security_status_for_badge();
        return $status['count'];
    }

    /**
     * Register settings
     */
    public function register_settings() {
        /*
         * The sanitize callback only, on the same hook and with the same
         * arguments register_setting() gave it, so every write of the option
         * from the admin is validated exactly as before. Until 3.0.14 this was
         * register_setting( 'vigilante_options', ... ), which also put the
         * option in an options group that options.php accepts: a door to write
         * the whole option that the plugin never used, kept closed only because
         * no screen printed the nonce it needs (D2 of the 2.11.8 review). Every
         * writer goes through Vigilante_Settings::store() since 3.1.0, so the
         * group goes.
         */
        add_filter( 'sanitize_option_' . Vigilante_Settings::OPTION_NAME, array( $this->settings, 'validate_options' ) );
    }

    /**
     * Index behind the settings search box.
     *
     * Each entry points at one settings row. The search matches on the label,
     * on its English original and on 'keywords', which are extra terms someone
     * might type instead of the label itself.
     *
     * Those keywords are wrapped in _x() with the context "settings search
     * keywords" so every locale can supply its own: the source strings are in
     * English, and a Spanish user typing "contrasena" or a German one typing
     * "Kennwort" only reaches the password settings if that locale translated
     * them. Translators can add, drop or replace terms freely, one per space;
     * they are never displayed, only matched against what the user types.
     *
     * The list is maintained by hand, so a new settings row needs an entry here
     * or it cannot be found. It had drifted to 68 of 131 rows before 2.9.7.
     *
     * Each screen gets only what it shows (3.1.0). An entry whose tab this
     * screen does not have is left out, so the Network sites entries only
     * reach the network admin and the Dashboard ones never do. A row that only
     * some screens paint says which in 'screens', the values of
     * screen_context(); without it, the entry is offered on every screen that
     * has its tab. 'own_login_form' marks a row that a subsite whose login
     * screen is closed does not paint. Neither key reaches the script.
     *
     * One entry per row, named as the row reads on screen. Another name people
     * may search for goes into that row's keywords, never into an entry of its
     * own: until 3.1.0 eleven entries named rows with other words ("Password
     * strength" for Enforce Strong Passwords) and showed a name that is nowhere
     * on the page. Their old names stay as keywords, added as the strings they
     * already were, so no translation is lost.
     *
     * @return array
     */
    private function get_search_index() {
        $context = $this->screen_context();
        $index   = array(
            // Firewall - Main
            array( 'tab' => 'firewall', 'tab_label' => __( 'Firewall', 'vigilante' ), 'section' => __( 'Firewall Protection', 'vigilante' ), 'anchor' => 'vigilante-section-firewall-main', 'label' => __( 'Block bad bots', 'vigilante' ), 'label_en' => 'Block bad bots', 'keywords' => _x( 'block bad bots blocking blocked deny malicious harmful bot crawler crawlers spider scraper robots', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'firewall', 'tab_label' => __( 'Firewall', 'vigilante' ), 'section' => __( 'Firewall Protection', 'vigilante' ), 'anchor' => 'vigilante-section-firewall-main', 'label' => __( 'Rate limiting', 'vigilante' ), 'label_en' => 'Rate limiting', 'keywords' => _x( 'rate limiting throttle flood burst limit limits', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'firewall', 'tab_label' => __( 'Firewall', 'vigilante' ), 'section' => __( 'Firewall Protection', 'vigilante' ), 'anchor' => 'vigilante-section-firewall-main', 'label' => __( 'IP Whitelist', 'vigilante' ), 'label_en' => 'IP Whitelist', 'keywords' => _x( 'ip whitelist ips address addresses cidr ipv4 ipv6 allowlist allowed trusted', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'firewall', 'tab_label' => __( 'Firewall', 'vigilante' ), 'section' => __( 'Firewall Protection', 'vigilante' ), 'anchor' => 'vigilante-section-firewall-main', 'label' => __( 'IP Blacklist', 'vigilante' ), 'label_en' => 'IP Blacklist', 'keywords' => _x( 'ip blacklist ips address addresses cidr ipv4 ipv6 blocklist denylist banned', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'firewall', 'tab_label' => __( 'Firewall', 'vigilante' ), 'section' => __( 'Firewall Protection', 'vigilante' ), 'anchor' => 'vigilante-section-firewall-main', 'label' => __( 'User-Agents not treated as bots', 'vigilante' ), 'label_en' => 'User-Agents not treated as bots', 'keywords' => _x( 'user-agent whitelist ua useragent browser allowlist allowed trusted user', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'firewall', 'tab_label' => __( 'Firewall', 'vigilante' ), 'section' => __( 'Firewall Protection', 'vigilante' ), 'anchor' => 'vigilante-section-firewall-main', 'label' => __( 'User-Agent Blacklist', 'vigilante' ), 'label_en' => 'User-Agent Blacklist', 'keywords' => _x( 'user-agent blacklist ua useragent browser blocklist denylist banned user', 'settings search keywords', 'vigilante' ) ),
            // Firewall - Server Protection
            array( 'tab' => 'firewall', 'tab_label' => __( 'Firewall', 'vigilante' ), 'section' => __( 'Server Protection', 'vigilante' ), 'anchor' => 'vigilante-section-firewall-server', 'label' => __( 'Directory Browsing', 'vigilante' ), 'label_en' => 'Directory Browsing', 'keywords' => _x( 'directory browsing folder folders listing indexing index', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'firewall', 'tab_label' => __( 'Firewall', 'vigilante' ), 'section' => __( 'Server Protection', 'vigilante' ), 'anchor' => 'vigilante-section-firewall-server', 'label' => __( 'Protect wp-config.php', 'vigilante' ), 'label_en' => 'Protect wp-config.php', 'keywords' => _x( 'protect wp-config php protection secure lock', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'firewall', 'tab_label' => __( 'Firewall', 'vigilante' ), 'section' => __( 'Server Protection', 'vigilante' ), 'anchor' => 'vigilante-section-firewall-server', 'label' => __( 'Protect wp-includes', 'vigilante' ), 'label_en' => 'Protect wp-includes', 'keywords' => _x( 'protect wp-includes protection secure lock', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'firewall', 'tab_label' => __( 'Firewall', 'vigilante' ), 'section' => __( 'Server Protection', 'vigilante' ), 'anchor' => 'vigilante-section-firewall-server', 'label' => __( 'PHP in Uploads', 'vigilante' ), 'label_en' => 'PHP in Uploads', 'keywords' => _x( 'php in uploads media upload', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'firewall', 'tab_label' => __( 'Firewall', 'vigilante' ), 'section' => __( 'Server Protection', 'vigilante' ), 'anchor' => 'vigilante-section-firewall-server', 'label' => __( 'Update Folders', 'vigilante' ), 'label_en' => 'Update Folders', 'keywords' => _x( 'update upgrade folder upgrade-temp-backup temp backup setup-config core', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'firewall', 'tab_label' => __( 'Firewall', 'vigilante' ), 'section' => __( 'Server Protection', 'vigilante' ), 'anchor' => 'vigilante-section-firewall-server', 'label' => __( 'Sensitive Files', 'vigilante' ), 'label_en' => 'Sensitive Files', 'keywords' => _x( 'sensitive files private secret file log', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'firewall', 'tab_label' => __( 'Firewall', 'vigilante' ), 'section' => __( 'Server Protection', 'vigilante' ), 'anchor' => 'vigilante-section-firewall-server', 'label' => __( 'Limit HTTP Methods', 'vigilante' ), 'label_en' => 'Limit HTTP Methods', 'keywords' => _x( 'limit http methods', 'settings search keywords', 'vigilante' ) ),
            // Security Headers
            array( 'tab' => 'headers', 'tab_label' => __( 'Security Headers', 'vigilante' ), 'section' => __( 'Security Headers', 'vigilante' ), 'anchor' => 'vigilante-section-headers-main', 'label' => __( 'X-Frame-Options', 'vigilante' ), 'label_en' => 'X-Frame-Options', 'keywords' => _x( 'x-frame-options headers', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'headers', 'tab_label' => __( 'Security Headers', 'vigilante' ), 'section' => __( 'Security Headers', 'vigilante' ), 'anchor' => 'vigilante-section-headers-main', 'label' => __( 'X-Content-Type-Options', 'vigilante' ), 'label_en' => 'X-Content-Type-Options', 'keywords' => _x( 'x-content-type-options content headers', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'headers', 'tab_label' => __( 'Security Headers', 'vigilante' ), 'section' => __( 'Security Headers', 'vigilante' ), 'anchor' => 'vigilante-section-headers-main', 'label' => __( 'Referrer-Policy', 'vigilante' ), 'label_en' => 'Referrer-Policy', 'keywords' => _x( 'referrer-policy headers', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'headers', 'tab_label' => __( 'Security Headers', 'vigilante' ), 'section' => __( 'HSTS', 'vigilante' ), 'anchor' => 'vigilante-section-headers-main', 'label' => __( 'HSTS', 'vigilante' ), 'label_en' => 'HSTS', 'keywords' => _x( 'hsts strict transport security ssl tls https headers', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'headers', 'tab_label' => __( 'Security Headers', 'vigilante' ), 'section' => __( 'Content Security Policy', 'vigilante' ), 'anchor' => 'vigilante-section-headers-main', 'label' => __( 'Content Security Policy', 'vigilante' ), 'label_en' => 'Content Security Policy', 'keywords' => _x( 'content security policy csp xss headers', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'headers', 'tab_label' => __( 'Security Headers', 'vigilante' ), 'section' => __( 'Server Identity', 'vigilante' ), 'anchor' => 'vigilante-section-headers-main', 'label' => __( 'Server Signature', 'vigilante' ), 'label_en' => 'Server Signature', 'keywords' => _x( 'server signature fingerprint banner', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'headers', 'tab_label' => __( 'Security Headers', 'vigilante' ), 'section' => __( 'Server Identity', 'vigilante' ), 'anchor' => 'vigilante-section-headers-main', 'label' => __( 'Remove Fingerprinting Headers', 'vigilante' ), 'label_en' => 'Remove Fingerprinting Headers', 'keywords' => _x( 'remove fingerprinting headers fingerprint banner header http', 'settings search keywords', 'vigilante' ) ),
            // Security Headers - Cross-Origin Policies
            array( 'tab' => 'headers', 'tab_label' => __( 'Security Headers', 'vigilante' ), 'section' => __( 'Cross-Origin Policies', 'vigilante' ), 'anchor' => 'vigilante-section-headers-cross-origin', 'label' => __( 'Cross-Origin-Opener-Policy (COOP)', 'vigilante' ), 'label_en' => 'Cross-Origin-Opener-Policy (COOP)', 'keywords' => _x( 'coop cross-origin opener policy popup popups window opener tag assistant google isolation browsing context headers', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'headers', 'tab_label' => __( 'Security Headers', 'vigilante' ), 'section' => __( 'Cross-Origin Policies', 'vigilante' ), 'anchor' => 'vigilante-section-headers-cross-origin', 'label' => __( 'Cross-Origin-Embedder-Policy (COEP)', 'vigilante' ), 'label_en' => 'Cross-Origin-Embedder-Policy (COEP)', 'keywords' => _x( 'coep cross-origin embedder policy require-corp credentialless embed embeds iframe fonts headers', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'headers', 'tab_label' => __( 'Security Headers', 'vigilante' ), 'section' => __( 'Cross-Origin Policies', 'vigilante' ), 'anchor' => 'vigilante-section-headers-cross-origin', 'label' => __( 'Cross-Origin-Resource-Policy (CORP)', 'vigilante' ), 'label_en' => 'Cross-Origin-Resource-Policy (CORP)', 'keywords' => _x( 'corp cross-origin resource policy hotlink hotlinking cdn images assets headers', 'settings search keywords', 'vigilante' ) ),
            // Login Security
            array( 'tab' => 'login', 'tab_label' => __( 'Login Security', 'vigilante' ), 'section' => __( 'Login Protection', 'vigilante' ), 'anchor' => 'vigilante-section-login-main', 'label' => __( 'Two-Factor Authentication', 'vigilante' ), 'label_en' => 'Two-Factor Authentication', 'keywords' => _x( 'two-factor authentication 2fa mfa otp totp authenticator', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'login', 'tab_label' => __( 'Login Security', 'vigilante' ), 'section' => __( 'Login Protection', 'vigilante' ), 'anchor' => 'vigilante-section-login-main', 'label' => __( '2FA', 'vigilante' ), 'label_en' => '2FA', 'keywords' => _x( '2fa two-factor mfa otp totp authenticator', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'login', 'tab_label' => __( 'Login Security', 'vigilante' ), 'section' => __( 'Login Protection', 'vigilante' ), 'anchor' => 'vigilante-section-login-main', 'label' => __( 'Lockout', 'vigilante' ), 'label_en' => 'Lockout', 'keywords' => _x( 'lockout lock ban block login', 'settings search keywords', 'vigilante' ) ),
            // REST API
            array( 'tab' => 'rest-api', 'tab_label' => __( 'REST API', 'vigilante' ), 'section' => __( 'REST API Security', 'vigilante' ), 'anchor' => 'vigilante-section-rest-api-main', 'label' => __( 'Access Mode', 'vigilante' ), 'label_en' => 'Access Mode', 'keywords' => _x( 'access mode rest api', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'rest-api', 'tab_label' => __( 'REST API', 'vigilante' ), 'section' => __( 'REST API Security', 'vigilante' ), 'anchor' => 'vigilante-section-rest-api-main', 'label' => __( 'Block User Enumeration', 'vigilante' ), 'label_en' => 'Block User Enumeration', 'keywords' => _x( 'block user enumeration blocking blocked deny users account author slug', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'rest-api', 'tab_label' => __( 'REST API', 'vigilante' ), 'section' => __( 'REST API Security', 'vigilante' ), 'anchor' => 'vigilante-section-rest-api-main', 'label' => __( 'Disable JSONP', 'vigilante' ), 'label_en' => 'Disable JSONP', 'keywords' => _x( 'disable jsonp', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'rest-api', 'tab_label' => __( 'REST API', 'vigilante' ), 'section' => __( 'REST API Security', 'vigilante' ), 'anchor' => 'vigilante-section-rest-api-main', 'label' => __( 'Plugin Compatibility', 'vigilante' ), 'label_en' => 'Plugin Compatibility', 'keywords' => _x( 'plugin compatibility woocommerce contact form 7 gravity forms wpforms elementor jetpack ayudawp summaries share buttons consent cookies authenticated visitors aawp amazon', 'settings search keywords', 'vigilante' ) ),
            // User Security
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Admin monitoring', 'vigilante' ), 'anchor' => 'vigilante-section-users-admin-monitoring', 'label' => __( 'Admin monitoring', 'vigilante' ), 'label_en' => 'Admin monitoring', 'keywords' => _x( 'admin monitoring administrator administrators', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Registration approval', 'vigilante' ), 'anchor' => 'vigilante-section-users-registration', 'label' => __( 'Registration approval', 'vigilante' ), 'label_en' => 'Registration approval', 'keywords' => _x( 'registration approval signup register approve moderate', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Session limits', 'vigilante' ), 'anchor' => 'vigilante-section-users-sessions', 'label' => __( 'Session limits', 'vigilante' ), 'label_en' => 'Session limits', 'keywords' => _x( 'session limits sessions concurrent', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Password expiration', 'vigilante' ), 'anchor' => 'vigilante-section-users-password-exp', 'label' => __( 'Password expiration', 'vigilante' ), 'label_en' => 'Password expiration', 'keywords' => _x( 'password expiration passwords credentials expiry expire caducity', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Email verification', 'vigilante' ), 'anchor' => 'vigilante-section-users-email-verify', 'label' => __( 'Email verification', 'vigilante' ), 'label_en' => 'Email verification', 'keywords' => _x( 'email verification mail notification notify verify confirm', 'settings search keywords', 'vigilante' ) ),
            // WP Hardening
            array( 'tab' => 'wp-hardening', 'tab_label' => __( 'WP Hardening', 'vigilante' ), 'section' => __( 'Database Hardening', 'vigilante' ), 'anchor' => 'vigilante-section-hardening-database', 'label' => __( 'Database Hardening', 'vigilante' ), 'label_en' => 'Database Hardening', 'keywords' => _x( 'database hardening db mysql tables', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'wp-hardening', 'tab_label' => __( 'WP Hardening', 'vigilante' ), 'section' => __( 'Database Hardening', 'vigilante' ), 'anchor' => 'vigilante-section-hardening-database', 'label' => __( 'Database prefix', 'vigilante' ), 'label_en' => 'Database prefix', 'keywords' => _x( 'database prefix db mysql tables table', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'wp-hardening', 'tab_label' => __( 'WP Hardening', 'vigilante' ), 'section' => __( 'wp-config.php Security', 'vigilante' ), 'anchor' => 'vigilante-section-hardening-wpconfig', 'label' => __( 'Force SSL Admin', 'vigilante' ), 'label_en' => 'Force SSL Admin', 'keywords' => _x( 'force ssl admin bruteforce administrator administrators tls https', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'wp-hardening', 'tab_label' => __( 'WP Hardening', 'vigilante' ), 'section' => __( 'wp-config.php Security', 'vigilante' ), 'anchor' => 'field-disable-wp-cron', 'label' => __( 'Disable WP Cron', 'vigilante' ), 'label_en' => 'Disable WP Cron', 'keywords' => _x( 'disable wp cron scheduled tasks wp-cron', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'wp-hardening', 'tab_label' => __( 'WP Hardening', 'vigilante' ), 'section' => __( 'Comment Security', 'vigilante' ), 'anchor' => 'vigilante-section-hardening-comments', 'label' => __( 'Comment Security', 'vigilante' ), 'label_en' => 'Comment Security', 'keywords' => _x( 'comment security comments spam honeypot url', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'wp-hardening', 'tab_label' => __( 'WP Hardening', 'vigilante' ), 'section' => __( 'Header Cleanup', 'vigilante' ), 'anchor' => 'vigilante-section-hardening-headers', 'label' => __( 'Header Cleanup', 'vigilante' ), 'label_en' => 'Header Cleanup', 'keywords' => _x( 'header cleanup headers http meta generator rsd wlwmanifest', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'wp-hardening', 'tab_label' => __( 'WP Hardening', 'vigilante' ), 'section' => __( 'Header Cleanup', 'vigilante' ), 'anchor' => 'field-remove-wp-version-assets', 'label' => __( 'Remove version from assets', 'vigilante' ), 'label_en' => 'Remove version from assets', 'keywords' => _x( 'remove version from assets', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'wp-hardening', 'tab_label' => __( 'WP Hardening', 'vigilante' ), 'section' => __( 'Header Cleanup', 'vigilante' ), 'anchor' => 'vigilante-section-hardening-xmlrpc', 'label' => __( 'Disable XML-RPC', 'vigilante' ), 'label_en' => 'Disable XML-RPC', 'keywords' => _x( 'disable xml-rpc xmlrpc rpc remote jetpack app pingback trackback', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'wp-hardening', 'tab_label' => __( 'WP Hardening', 'vigilante' ), 'section' => __( 'RSS Feed Settings', 'vigilante' ), 'anchor' => 'vigilante-section-hardening-rss', 'label' => __( 'RSS Feed Settings', 'vigilante' ), 'label_en' => 'RSS Feed Settings', 'keywords' => _x( 'rss feed settings feeds atom', 'settings search keywords', 'vigilante' ) ),
            // File Integrity
            array( 'tab' => 'file-integrity', 'tab_label' => __( 'File Integrity', 'vigilante' ), 'section' => __( 'File Integrity Monitoring', 'vigilante' ), 'anchor' => 'vigilante-section-fi-monitoring', 'label' => __( 'File Integrity Monitoring', 'vigilante' ), 'label_en' => 'File Integrity Monitoring', 'keywords' => _x( 'file integrity monitoring files checksum checksums tamper', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'file-integrity', 'tab_label' => __( 'File Integrity', 'vigilante' ), 'section' => __( 'File Integrity Monitoring', 'vigilante' ), 'anchor' => 'vigilante-section-fi-monitoring', 'label' => __( 'Instant alert', 'vigilante' ), 'label_en' => 'Instant alert', 'keywords' => _x( 'instant alert alerts notification warning email', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'file-integrity', 'tab_label' => __( 'File Integrity', 'vigilante' ), 'section' => __( 'Vigilant self-protection', 'vigilante' ), 'anchor' => 'vigilante-section-fi-self', 'label' => __( 'Vigilant self-protection', 'vigilante' ), 'label_en' => 'Vigilant self-protection', 'keywords' => _x( 'self protection selfprotection self-check autoproteccion manifest sha256 checksums tampering tampered repair reinstall own files guardian integrity of the plugin', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'file-integrity', 'tab_label' => __( 'File Integrity', 'vigilante' ), 'section' => __( 'Ignored Files', 'vigilante' ), 'anchor' => 'vigilante-section-fi-ignored', 'label' => __( 'Ignored Files', 'vigilante' ), 'label_en' => 'Ignored Files', 'keywords' => _x( 'ignored files file exclude', 'settings search keywords', 'vigilante' ) ),
            // Security Audit
            array( 'tab' => 'activity-log', 'tab_label' => __( 'Security Audit', 'vigilante' ), 'section' => __( 'Security Audit Settings', 'vigilante' ), 'anchor' => 'vigilante-section-audit-settings', 'label' => __( 'Retention', 'vigilante' ), 'label_en' => 'Retention', 'keywords' => _x( 'retention keep days storage log', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'activity-log', 'tab_label' => __( 'Security Audit', 'vigilante' ), 'section' => __( 'Security Audit Settings', 'vigilante' ), 'anchor' => 'vigilante-section-audit-settings', 'label' => __( 'Events to Log', 'vigilante' ), 'label_en' => 'Events to Log', 'keywords' => _x( 'events to log', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'activity-log', 'tab_label' => __( 'Security Audit', 'vigilante' ), 'section' => __( 'Security Audit Settings', 'vigilante' ), 'anchor' => 'vigilante-section-audit-settings', 'label' => __( 'Option Tracking', 'vigilante' ), 'label_en' => 'Option Tracking', 'keywords' => _x( 'option tracking', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'activity-log', 'tab_label' => __( 'Security Audit', 'vigilante' ), 'section' => __( 'Security Audit Settings', 'vigilante' ), 'anchor' => 'vigilante-section-audit-settings', 'label' => __( 'Exclusions', 'vigilante' ), 'label_en' => 'Exclusions', 'keywords' => _x( 'exclusions roles ip', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'activity-log', 'tab_label' => __( 'Security Audit', 'vigilante' ), 'section' => __( 'Audit Alerts', 'vigilante' ), 'anchor' => 'vigilante-section-audit-alerts', 'label' => __( 'Audit Alerts', 'vigilante' ), 'label_en' => 'Audit Alerts', 'keywords' => _x( 'audit alerts email mail warning critical', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'activity-log', 'tab_label' => __( 'Security Audit', 'vigilante' ), 'section' => __( 'Audit Alerts', 'vigilante' ), 'anchor' => 'field-audit-alerts-immediate', 'label' => __( 'Immediate alerts', 'vigilante' ), 'label_en' => 'Immediate alerts', 'keywords' => _x( 'immediate alerts email mail critical warning', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'activity-log', 'tab_label' => __( 'Security Audit', 'vigilante' ), 'section' => __( 'Audit Alerts', 'vigilante' ), 'anchor' => 'field-audit-alerts-threshold', 'label' => __( 'Threshold alerts', 'vigilante' ), 'label_en' => 'Threshold alerts', 'keywords' => _x( 'threshold alerts email mail login', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'activity-log', 'tab_label' => __( 'Security Audit', 'vigilante' ), 'section' => __( 'Recent Activity', 'vigilante' ), 'anchor' => 'vigilante-section-audit-recent', 'label' => __( 'Recent Activity', 'vigilante' ), 'label_en' => 'Recent Activity', 'keywords' => _x( 'recent activity log', 'settings search keywords', 'vigilante' ) ),
            // Settings & Tools
            array( 'tab' => 'tools', 'tab_label' => __( 'Settings & Tools', 'vigilante' ), 'section' => __( 'Notification settings', 'vigilante' ), 'anchor' => 'vigilante-section-tools-notifications', 'label' => __( 'Notification settings', 'vigilante' ), 'label_en' => 'Notification settings', 'keywords' => _x( 'notification settings email', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'tools', 'tab_label' => __( 'Settings & Tools', 'vigilante' ), 'section' => __( 'Notification settings', 'vigilante' ), 'anchor' => 'vigilante-section-tools-notifications', 'label' => __( 'Additional Recipients', 'vigilante' ), 'label_en' => 'Additional Recipients', 'keywords' => _x( 'additional recipients email recipient', 'settings search keywords', 'vigilante' ), 'screens' => array( 'normal', 'site' ) ),
            array( 'tab' => 'tools', 'tab_label' => __( 'Settings & Tools', 'vigilante' ), 'section' => __( 'Tools', 'vigilante' ), 'anchor' => 'vigilante-section-tools-main', 'label' => __( 'Export Settings', 'vigilante' ), 'label_en' => 'Export Settings', 'keywords' => _x( 'export settings json', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'tools', 'tab_label' => __( 'Settings & Tools', 'vigilante' ), 'section' => __( 'Tools', 'vigilante' ), 'anchor' => 'vigilante-section-tools-main', 'label' => __( 'Import Settings', 'vigilante' ), 'label_en' => 'Import Settings', 'keywords' => _x( 'import settings json', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'tools', 'tab_label' => __( 'Settings & Tools', 'vigilante' ), 'section' => __( 'Tools', 'vigilante' ), 'anchor' => 'vigilante-section-tools-main', 'label' => __( 'Reset to Defaults', 'vigilante' ), 'label_en' => 'Reset to Defaults', 'keywords' => _x( 'reset to defaults', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'tools', 'tab_label' => __( 'Settings & Tools', 'vigilante' ), 'section' => __( 'Tools', 'vigilante' ), 'anchor' => 'vigilante-section-tools-main', 'label' => __( 'Download Config Backup', 'vigilante' ), 'label_en' => 'Download Config Backup', 'keywords' => _x( 'create backup', 'settings search keywords', 'vigilante' ) . ' ' . __( 'Create Backup', 'vigilante' ) ),
            array( 'tab' => 'tools', 'tab_label' => __( 'Settings & Tools', 'vigilante' ), 'section' => __( 'Tools', 'vigilante' ), 'anchor' => 'vigilante-section-tools-main', 'label' => __( 'Database Backup', 'vigilante' ), 'label_en' => 'Database Backup', 'keywords' => _x( 'database backup db mysql tables', 'settings search keywords', 'vigilante' ) ),
            // Entradas anadidas en la 2.9.7 tras comprobar que el indice cubria 68 de
            // las 131 filas de ajustes: buscar XML-RPC, por ejemplo, no devolvia nada.
            // El indice se mantiene a mano, asi que al anadir una fila de ajustes hay
            // que anadirla tambien aqui.
            array( 'tab' => 'tools', 'tab_label' => __( 'Settings & Tools', 'vigilante' ), 'section' => __( 'Notification settings', 'vigilante' ), 'anchor' => 'vigilante-section-tools-notifications', 'label' => __( 'WordPress Admin Email', 'vigilante' ), 'label_en' => 'WordPress Admin Email', 'keywords' => _x( 'wordpress admin email administrator administrators mail notification notify', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'tools', 'tab_label' => __( 'Settings & Tools', 'vigilante' ), 'section' => __( 'Notification settings', 'vigilante' ), 'anchor' => 'vigilante-section-tools-notifications', 'label' => __( 'Plugin Deactivation', 'vigilante' ), 'label_en' => 'Plugin Deactivation', 'keywords' => _x( 'plugin deactivation', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'firewall', 'tab_label' => __( 'Firewall', 'vigilante' ), 'section' => __( 'Firewall Protection', 'vigilante' ), 'anchor' => 'vigilante-section-firewall-main', 'label' => __( 'Block Bad Query Strings', 'vigilante' ), 'label_en' => 'Block Bad Query Strings', 'keywords' => _x( 'block bad query strings blocking blocked deny malicious harmful', 'settings search keywords', 'vigilante' ) . ' ' . __( 'Block malicious requests', 'vigilante' ) ),
            array( 'tab' => 'firewall', 'tab_label' => __( 'Firewall', 'vigilante' ), 'section' => __( 'Firewall Protection', 'vigilante' ), 'anchor' => 'vigilante-section-firewall-main', 'label' => __( 'SQL Injection Protection', 'vigilante' ), 'label_en' => 'SQL Injection Protection', 'keywords' => _x( 'sql injection protection', 'settings search keywords', 'vigilante' ) . ' ' . __( 'Block malicious requests', 'vigilante' ) ),
            array( 'tab' => 'firewall', 'tab_label' => __( 'Firewall', 'vigilante' ), 'section' => __( 'Firewall Protection', 'vigilante' ), 'anchor' => 'vigilante-section-firewall-main', 'label' => __( 'XSS Protection', 'vigilante' ), 'label_en' => 'XSS Protection', 'keywords' => _x( 'xss protection', 'settings search keywords', 'vigilante' ) . ' ' . __( 'Block malicious requests', 'vigilante' ) ),
            array( 'tab' => 'firewall', 'tab_label' => __( 'Firewall', 'vigilante' ), 'section' => __( 'Firewall Protection', 'vigilante' ), 'anchor' => 'vigilante-section-firewall-main', 'label' => __( 'File Inclusion Protection', 'vigilante' ), 'label_en' => 'File Inclusion Protection', 'keywords' => _x( 'file inclusion protection files', 'settings search keywords', 'vigilante' ) . ' ' . __( 'Block malicious requests', 'vigilante' ) ),
            array( 'tab' => 'firewall', 'tab_label' => __( 'Firewall', 'vigilante' ), 'section' => __( 'Firewall Protection', 'vigilante' ), 'anchor' => 'vigilante-section-firewall-main', 'label' => __( 'Directory Traversal Protection', 'vigilante' ), 'label_en' => 'Directory Traversal Protection', 'keywords' => _x( 'directory traversal protection folder folders', 'settings search keywords', 'vigilante' ) . ' ' . __( 'Block malicious requests', 'vigilante' ) ),
            array( 'tab' => 'firewall', 'tab_label' => __( 'Firewall', 'vigilante' ), 'section' => __( 'Firewall Protection', 'vigilante' ), 'anchor' => 'vigilante-section-firewall-main', 'label' => __( 'Enable Rate Limiting', 'vigilante' ), 'label_en' => 'Enable Rate Limiting', 'keywords' => _x( 'enable rate limiting throttle flood burst limit limits', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'firewall', 'tab_label' => __( 'Firewall', 'vigilante' ), 'section' => __( 'Firewall Protection', 'vigilante' ), 'anchor' => 'vigilante-section-firewall-main', 'label' => __( 'Requests per Minute', 'vigilante' ), 'label_en' => 'Requests per Minute', 'keywords' => _x( 'requests per minute request traffic', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'firewall', 'tab_label' => __( 'Firewall', 'vigilante' ), 'section' => __( 'Firewall Protection', 'vigilante' ), 'anchor' => 'vigilante-section-firewall-main', 'label' => __( 'Block Duration (seconds)', 'vigilante' ), 'label_en' => 'Block Duration (seconds)', 'keywords' => _x( 'block duration seconds blocking blocked deny', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'firewall', 'tab_label' => __( 'Firewall', 'vigilante' ), 'section' => __( 'Firewall Protection', 'vigilante' ), 'anchor' => 'vigilante-section-firewall-main', 'label' => __( 'Progressive Blocking', 'vigilante' ), 'label_en' => 'Progressive Blocking', 'keywords' => _x( 'progressive blocking', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'firewall', 'tab_label' => __( 'Firewall', 'vigilante' ), 'section' => __( 'Firewall Protection', 'vigilante' ), 'anchor' => 'vigilante-section-firewall-main', 'label' => __( 'Maximum Block Duration', 'vigilante' ), 'label_en' => 'Maximum Block Duration', 'keywords' => _x( 'maximum block duration blocking blocked deny', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'firewall', 'tab_label' => __( 'Firewall', 'vigilante' ), 'section' => __( 'Firewall Protection', 'vigilante' ), 'anchor' => 'vigilante-section-firewall-main', 'label' => __( 'Visitor IP detection', 'vigilante' ), 'label_en' => 'Visitor IP detection', 'keywords' => _x( 'visitor ip detection ips address addresses cidr ipv4 ipv6', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'login', 'tab_label' => __( 'Login Security', 'vigilante' ), 'section' => __( 'Login Protection', 'vigilante' ), 'anchor' => 'vigilante-section-login-main', 'label' => __( 'Max Login Attempts', 'vigilante' ), 'label_en' => 'Max Login Attempts', 'keywords' => _x( 'max login attempts signin log-in access tries retries', 'settings search keywords', 'vigilante' ) . ' ' . __( 'Failed login attempts', 'vigilante' ) . ' ' . _x( 'failed login attempts signin log-in access tries retries', 'settings search keywords', 'vigilante' ) . ' ' . __( 'Brute force protection', 'vigilante' ) . ' ' . _x( 'brute force protection bruteforce login', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'login', 'tab_label' => __( 'Login Security', 'vigilante' ), 'section' => __( 'Login Protection', 'vigilante' ), 'anchor' => 'vigilante-section-login-main', 'label' => __( 'Lockout Duration', 'vigilante' ), 'label_en' => 'Lockout Duration', 'keywords' => _x( 'lockout duration lock ban block', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'login', 'tab_label' => __( 'Login Security', 'vigilante' ), 'section' => __( 'Login Protection', 'vigilante' ), 'anchor' => 'vigilante-section-login-main', 'label' => __( 'Progressive Lockout', 'vigilante' ), 'label_en' => 'Progressive Lockout', 'keywords' => _x( 'progressive lockout lock ban block', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'login', 'tab_label' => __( 'Login Security', 'vigilante' ), 'section' => __( 'Login Protection', 'vigilante' ), 'anchor' => 'vigilante-section-login-main', 'label' => __( 'Hide Login Errors', 'vigilante' ), 'label_en' => 'Hide Login Errors', 'keywords' => _x( 'hide login errors signin log-in access error debug log', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'login', 'tab_label' => __( 'Login Security', 'vigilante' ), 'section' => __( 'Login Protection', 'vigilante' ), 'anchor' => 'vigilante-section-login-main', 'label' => __( 'Disable Application Passwords', 'vigilante' ), 'label_en' => 'Disable Application Passwords', 'keywords' => _x( 'disable application passwords password credentials', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'login', 'tab_label' => __( 'Login Security', 'vigilante' ), 'section' => __( 'Login Protection', 'vigilante' ), 'anchor' => 'vigilante-section-login-main', 'label' => __( 'Login URL Slug', 'vigilante' ), 'label_en' => 'Login URL Slug', 'keywords' => _x( 'login url slug signin log-in access path', 'settings search keywords', 'vigilante' ) . ' ' . __( 'Custom login URL', 'vigilante' ) . ' ' . _x( 'custom login url signin log-in access slug', 'settings search keywords', 'vigilante' ), 'screens' => array( 'normal', 'site' ) ),
            array( 'tab' => 'login', 'tab_label' => __( 'Login Security', 'vigilante' ), 'section' => __( 'Login Protection', 'vigilante' ), 'anchor' => 'vigilante-section-login-main', 'label' => __( 'Notify users', 'vigilante' ), 'label_en' => 'Notify users', 'keywords' => _x( 'notify users notification alert email user accounts', 'settings search keywords', 'vigilante' ), 'screens' => array( 'normal', 'site' ), 'own_login_form' => true ),
            array( 'tab' => 'login', 'tab_label' => __( 'Login Security', 'vigilante' ), 'section' => __( 'Login Protection', 'vigilante' ), 'anchor' => 'vigilante-section-login-main', 'label' => __( 'Notify on Lockout', 'vigilante' ), 'label_en' => 'Notify on Lockout', 'keywords' => _x( 'notify on lockout notification alert email lock ban block', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'login', 'tab_label' => __( 'Login Security', 'vigilante' ), 'section' => __( 'Login Protection', 'vigilante' ), 'anchor' => 'vigilante-section-login-main', 'label' => __( 'Notify on Admin Login', 'vigilante' ), 'label_en' => 'Notify on Admin Login', 'keywords' => _x( 'notify on admin login notification alert email administrator administrators signin log-in access', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'login', 'tab_label' => __( 'Login Security', 'vigilante' ), 'section' => __( 'Login Protection Status', 'vigilante' ), 'anchor' => 'vigilante-section-login-main', 'label' => __( 'Current settings', 'vigilante' ), 'label_en' => 'Current settings', 'keywords' => _x( 'current settings', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'login', 'tab_label' => __( 'Login Security', 'vigilante' ), 'section' => __( 'Login Protection Status', 'vigilante' ), 'anchor' => 'vigilante-section-login-main', 'label' => __( 'Blocked IPs', 'vigilante' ), 'label_en' => 'Blocked IPs', 'keywords' => _x( 'blocked ips', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'login', 'tab_label' => __( 'Login Security', 'vigilante' ), 'section' => __( 'Login Protection Status', 'vigilante' ), 'anchor' => 'vigilante-section-login-main', 'label' => __( 'Enable 2FA', 'vigilante' ), 'label_en' => 'Enable 2FA', 'keywords' => _x( 'enable 2fa two-factor mfa otp totp authenticator', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'login', 'tab_label' => __( 'Login Security', 'vigilante' ), 'section' => __( 'Login Protection Status', 'vigilante' ), 'anchor' => 'vigilante-section-login-main', 'label' => __( 'Verification method', 'vigilante' ), 'label_en' => 'Verification method', 'keywords' => _x( 'verification method verify confirm', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'login', 'tab_label' => __( 'Login Security', 'vigilante' ), 'section' => __( 'Login Protection Status', 'vigilante' ), 'anchor' => 'vigilante-section-login-main', 'label' => __( 'Enforce for roles', 'vigilante' ), 'label_en' => 'Enforce for roles', 'keywords' => _x( 'enforce for roles role capabilities', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'login', 'tab_label' => __( 'Login Security', 'vigilante' ), 'section' => __( 'Login Protection Status', 'vigilante' ), 'anchor' => 'vigilante-section-login-main', 'label' => __( 'Exclude specific users', 'vigilante' ), 'label_en' => 'Exclude specific users', 'keywords' => _x( 'exclude specific users user accounts', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'login', 'tab_label' => __( 'Login Security', 'vigilante' ), 'section' => __( 'Login Protection Status', 'vigilante' ), 'anchor' => 'vigilante-section-login-main', 'label' => __( 'Remember device', 'vigilante' ), 'label_en' => 'Remember device', 'keywords' => _x( 'remember device', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'login', 'tab_label' => __( 'Login Security', 'vigilante' ), 'section' => __( 'Login Protection Status', 'vigilante' ), 'anchor' => 'vigilante-section-login-main', 'label' => __( 'Grace period', 'vigilante' ), 'label_en' => 'Grace period', 'keywords' => _x( 'grace period', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'login', 'tab_label' => __( 'Login Security', 'vigilante' ), 'section' => __( 'Login Protection Status', 'vigilante' ), 'anchor' => 'vigilante-section-login-main', 'label' => __( 'Email sender name', 'vigilante' ), 'label_en' => 'Email sender name', 'keywords' => _x( 'email sender name mail notification notify names', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'login', 'tab_label' => __( 'Login Security', 'vigilante' ), 'section' => __( 'Login Protection Status', 'vigilante' ), 'anchor' => 'vigilante-section-login-main', 'label' => __( 'Reset user TOTP', 'vigilante' ), 'label_en' => 'Reset user TOTP', 'keywords' => _x( 'reset user totp users account 2fa authenticator app', 'settings search keywords', 'vigilante' ), 'screens' => array( 'normal', 'network' ) ),
            array( 'tab' => 'login', 'tab_label' => __( 'Login Security', 'vigilante' ), 'section' => __( 'Login Protection Status', 'vigilante' ), 'anchor' => 'vigilante-section-login-main', 'label' => __( 'Notify on enable', 'vigilante' ), 'label_en' => 'Notify on enable', 'keywords' => _x( 'notify on enable notification alert email', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'headers', 'tab_label' => __( 'Security Headers', 'vigilante' ), 'section' => __( 'Security Headers', 'vigilante' ), 'anchor' => 'vigilante-section-headers-main', 'label' => __( 'Enable CSP', 'vigilante' ), 'label_en' => 'Enable CSP', 'keywords' => _x( 'enable csp content security policy', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'headers', 'tab_label' => __( 'Security Headers', 'vigilante' ), 'section' => __( 'Security Headers', 'vigilante' ), 'anchor' => 'vigilante-section-headers-main', 'label' => __( 'Report Only Mode', 'vigilante' ), 'label_en' => 'Report Only Mode', 'keywords' => _x( 'report only mode', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'headers', 'tab_label' => __( 'Security Headers', 'vigilante' ), 'section' => __( 'Security Headers', 'vigilante' ), 'anchor' => 'vigilante-section-headers-main', 'label' => __( 'Redirect HTTP to HTTPS', 'vigilante' ), 'label_en' => 'Redirect HTTP to HTTPS', 'keywords' => _x( 'redirect http to https redirection forward ssl tls secure', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'headers', 'tab_label' => __( 'Security Headers', 'vigilante' ), 'section' => __( 'Security Headers', 'vigilante' ), 'anchor' => 'vigilante-section-headers-main', 'label' => __( 'Fix Mixed Content', 'vigilante' ), 'label_en' => 'Fix Mixed Content', 'keywords' => _x( 'fix mixed content insecure http', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'headers', 'tab_label' => __( 'Security Headers', 'vigilante' ), 'section' => __( 'Security Headers', 'vigilante' ), 'anchor' => 'field-upgrade-insecure-requests', 'label' => __( 'Upgrade Insecure Requests', 'vigilante' ), 'label_en' => 'Upgrade Insecure Requests', 'keywords' => _x( 'upgrade insecure requests mixed content csp https external resources', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'headers', 'tab_label' => __( 'Security Headers', 'vigilante' ), 'section' => __( 'Security Headers', 'vigilante' ), 'anchor' => 'vigilante-section-headers-main', 'label' => __( 'Rewrite Site Address on Activation', 'vigilante' ), 'label_en' => 'Rewrite Site Address on Activation', 'keywords' => _x( 'rewrite site address on activation', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'headers', 'tab_label' => __( 'Security Headers', 'vigilante' ), 'section' => __( 'Security Headers', 'vigilante' ), 'anchor' => 'vigilante-section-headers-main', 'label' => __( 'Enable HSTS', 'vigilante' ), 'label_en' => 'Enable HSTS', 'keywords' => _x( 'enable hsts strict transport security', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'headers', 'tab_label' => __( 'Security Headers', 'vigilante' ), 'section' => __( 'Security Headers', 'vigilante' ), 'anchor' => 'vigilante-section-headers-main', 'label' => __( 'Max Age', 'vigilante' ), 'label_en' => 'Max Age', 'keywords' => _x( 'max age', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'headers', 'tab_label' => __( 'Security Headers', 'vigilante' ), 'section' => __( 'Security Headers', 'vigilante' ), 'anchor' => 'vigilante-section-headers-main', 'label' => __( 'Include Subdomains', 'vigilante' ), 'label_en' => 'Include Subdomains', 'keywords' => _x( 'include subdomains', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Username & password protection', 'vigilante' ), 'anchor' => 'vigilante-section-users-password', 'label' => __( 'Block Insecure Usernames', 'vigilante' ), 'label_en' => 'Block Insecure Usernames', 'keywords' => _x( 'block insecure usernames blocking blocked deny weak unsafe', 'settings search keywords', 'vigilante' ) . ' ' . __( 'Username protection', 'vigilante' ) . ' ' . _x( 'username protection admin', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Username & password protection', 'vigilante' ), 'anchor' => 'vigilante-section-users-password', 'label' => __( 'Enforce Strong Passwords', 'vigilante' ), 'label_en' => 'Enforce Strong Passwords', 'keywords' => _x( 'enforce strong passwords complexity password credentials', 'settings search keywords', 'vigilante' ) . ' ' . __( 'Password strength', 'vigilante' ) . ' ' . _x( 'password strength passwords credentials', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Username & password protection', 'vigilante' ), 'anchor' => 'vigilante-section-users-password', 'label' => __( 'Minimum Password Length', 'vigilante' ), 'label_en' => 'Minimum Password Length', 'keywords' => _x( 'minimum password length passwords credentials characters', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Username & password protection', 'vigilante' ), 'anchor' => 'vigilante-section-users-password', 'label' => __( 'Password Requirements', 'vigilante' ), 'label_en' => 'Password Requirements', 'keywords' => _x( 'password requirements passwords credentials', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Username & password protection', 'vigilante' ), 'anchor' => 'vigilante-section-users-password', 'label' => __( 'Apply Password Rules To', 'vigilante' ), 'label_en' => 'Apply Password Rules To', 'keywords' => _x( 'apply password rules to passwords credentials', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Username & password protection', 'vigilante' ), 'anchor' => 'vigilante-section-users-password', 'label' => __( 'Block Author Scanning', 'vigilante' ), 'label_en' => 'Block Author Scanning', 'keywords' => _x( 'block author scanning blocking blocked deny authors enumeration probing', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Username & password protection', 'vigilante' ), 'anchor' => 'vigilante-section-users-password', 'label' => __( 'Display Name Protection', 'vigilante' ), 'label_en' => 'Display Name Protection', 'keywords' => _x( 'display name protection public visible names', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Admin monitoring', 'vigilante' ), 'anchor' => 'vigilante-section-users-admin-monitoring', 'label' => __( 'New Administrator Alert', 'vigilante' ), 'label_en' => 'New Administrator Alert', 'keywords' => _x( 'new administrator alert alerts notification warning', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Admin monitoring', 'vigilante' ), 'anchor' => 'vigilante-section-users-admin-monitoring', 'label' => __( 'Admin Email Change Alert', 'vigilante' ), 'label_en' => 'Admin Email Change Alert', 'keywords' => _x( 'admin email change alert administrator administrators mail notification notify alerts warning', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Admin monitoring', 'vigilante' ), 'anchor' => 'vigilante-section-users-admin-monitoring', 'label' => __( 'Permission Elevation Alert', 'vigilante' ), 'label_en' => 'Permission Elevation Alert', 'keywords' => _x( 'permission elevation alert alerts notification warning', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Admin monitoring', 'vigilante' ), 'anchor' => 'vigilante-section-users-admin-monitoring', 'label' => __( 'Admin Password Change Alert', 'vigilante' ), 'label_en' => 'Admin Password Change Alert', 'keywords' => _x( 'admin password change alert administrator administrators passwords credentials alerts notification warning', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Registration approval', 'vigilante' ), 'anchor' => 'vigilante-section-users-registration', 'label' => __( 'Enable Registration Approval', 'vigilante' ), 'label_en' => 'Enable Registration Approval', 'keywords' => _x( 'enable registration approval signup register approve moderate', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Registration approval', 'vigilante' ), 'anchor' => 'vigilante-section-users-registration', 'label' => __( 'Notify Admin', 'vigilante' ), 'label_en' => 'Notify Admin', 'keywords' => _x( 'notify admin notification alert email administrator administrators', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Registration approval', 'vigilante' ), 'anchor' => 'vigilante-section-users-registration', 'label' => __( 'Auto-reject After', 'vigilante' ), 'label_en' => 'Auto-reject After', 'keywords' => _x( 'auto-reject after', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Session limits', 'vigilante' ), 'anchor' => 'vigilante-section-users-sessions', 'label' => __( 'Enable Session Limits', 'vigilante' ), 'label_en' => 'Enable Session Limits', 'keywords' => _x( 'enable session limits sessions concurrent', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Session limits', 'vigilante' ), 'anchor' => 'vigilante-section-users-sessions', 'label' => __( 'Maximum Sessions', 'vigilante' ), 'label_en' => 'Maximum Sessions', 'keywords' => _x( 'maximum sessions session concurrent', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Session limits', 'vigilante' ), 'anchor' => 'vigilante-section-users-sessions', 'label' => __( 'When Limit Exceeded', 'vigilante' ), 'label_en' => 'When Limit Exceeded', 'keywords' => _x( 'when limit exceeded', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Session limits', 'vigilante' ), 'anchor' => 'vigilante-section-users-sessions', 'label' => __( 'Exclude Administrators', 'vigilante' ), 'label_en' => 'Exclude Administrators', 'keywords' => _x( 'exclude administrators', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Password expiration', 'vigilante' ), 'anchor' => 'vigilante-section-users-password-exp', 'label' => __( 'Enable Password Expiration', 'vigilante' ), 'label_en' => 'Enable Password Expiration', 'keywords' => _x( 'enable password expiration passwords credentials expiry expire caducity', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Password expiration', 'vigilante' ), 'anchor' => 'vigilante-section-users-password-exp', 'label' => __( 'Expire After', 'vigilante' ), 'label_en' => 'Expire After', 'keywords' => _x( 'expire after', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Password expiration', 'vigilante' ), 'anchor' => 'vigilante-section-users-password-exp', 'label' => __( 'Warning Period', 'vigilante' ), 'label_en' => 'Warning Period', 'keywords' => _x( 'warning period', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Password expiration', 'vigilante' ), 'anchor' => 'vigilante-section-users-password-exp', 'label' => __( 'Password History', 'vigilante' ), 'label_en' => 'Password History', 'keywords' => _x( 'password history passwords credentials reuse previous', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Password expiration', 'vigilante' ), 'anchor' => 'vigilante-section-users-password-exp', 'label' => __( 'Email Reminder', 'vigilante' ), 'label_en' => 'Email Reminder', 'keywords' => _x( 'email reminder mail notification notify', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Password expiration', 'vigilante' ), 'anchor' => 'vigilante-section-users-password-exp', 'label' => __( 'Affected Roles', 'vigilante' ), 'label_en' => 'Affected Roles', 'keywords' => _x( 'affected roles role capabilities', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Password expiration', 'vigilante' ), 'anchor' => 'vigilante-section-users-password-exp', 'label' => __( 'Exclude specific users', 'vigilante' ), 'label_en' => 'Exclude specific users', 'keywords' => _x( 'exclude specific users user accounts', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Email verification', 'vigilante' ), 'anchor' => 'vigilante-section-users-email-verify', 'label' => __( 'Enable Email Verification', 'vigilante' ), 'label_en' => 'Enable Email Verification', 'keywords' => _x( 'enable email verification mail notification notify verify confirm', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Email verification', 'vigilante' ), 'anchor' => 'vigilante-section-users-email-verify', 'label' => __( 'Link Expiration', 'vigilante' ), 'label_en' => 'Link Expiration', 'keywords' => _x( 'link expiration expiry expire caducity', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Email verification', 'vigilante' ), 'anchor' => 'vigilante-section-users-email-verify', 'label' => __( 'Allow Resend', 'vigilante' ), 'label_en' => 'Allow Resend', 'keywords' => _x( 'allow resend', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'users', 'tab_label' => __( 'User Security', 'vigilante' ), 'section' => __( 'Email verification', 'vigilante' ), 'anchor' => 'vigilante-section-users-email-verify', 'label' => __( 'Auto-delete Unverified', 'vigilante' ), 'label_en' => 'Auto-delete Unverified', 'keywords' => _x( 'auto-delete unverified', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'wp-hardening', 'tab_label' => __( 'WP Hardening', 'vigilante' ), 'section' => __( 'Database Hardening', 'vigilante' ), 'anchor' => 'vigilante-section-hardening-database', 'label' => __( 'Current prefix', 'vigilante' ), 'label_en' => 'Current prefix', 'keywords' => _x( 'current prefix database db table tables mysql', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'wp-hardening', 'tab_label' => __( 'WP Hardening', 'vigilante' ), 'section' => __( 'Database Hardening', 'vigilante' ), 'anchor' => 'vigilante-section-hardening-database', 'label' => __( 'New prefix', 'vigilante' ), 'label_en' => 'New prefix', 'keywords' => _x( 'new prefix database db table tables mysql', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'wp-hardening', 'tab_label' => __( 'WP Hardening', 'vigilante' ), 'section' => __( 'wp-config.php Security', 'vigilante' ), 'anchor' => 'vigilante-section-hardening-wpconfig', 'label' => __( 'Disable File Editor', 'vigilante' ), 'label_en' => 'Disable File Editor', 'keywords' => _x( 'disable file editor files edit editing', 'settings search keywords', 'vigilante' ) . ' ' . __( 'Disable file editing', 'vigilante' ) . ' ' . _x( 'disable file editing files editor edit', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'wp-hardening', 'tab_label' => __( 'WP Hardening', 'vigilante' ), 'section' => __( 'wp-config.php Security', 'vigilante' ), 'anchor' => 'vigilante-section-hardening-wpconfig', 'label' => __( 'Disable File Modifications', 'vigilante' ), 'label_en' => 'Disable File Modifications', 'keywords' => _x( 'disable file modifications files modify install update', 'settings search keywords', 'vigilante' ) . ' ' . __( 'Disable plugin/theme installation', 'vigilante' ) . ' ' . _x( 'disable plugin theme installation install', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'wp-hardening', 'tab_label' => __( 'WP Hardening', 'vigilante' ), 'section' => __( 'wp-config.php Security', 'vigilante' ), 'anchor' => 'vigilante-section-hardening-wpconfig', 'label' => __( 'Hide PHP errors from visitors', 'vigilante' ), 'label_en' => 'Hide PHP errors from visitors', 'keywords' => _x( 'hide php errors from visitors error debug log', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'wp-hardening', 'tab_label' => __( 'WP Hardening', 'vigilante' ), 'section' => __( 'XML-RPC', 'vigilante' ), 'anchor' => 'vigilante-section-hardening-xmlrpc', 'label' => __( 'XML-RPC access', 'vigilante' ), 'label_en' => 'XML-RPC access', 'keywords' => _x( 'xml-rpc access xmlrpc rpc remote jetpack app', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'wp-hardening', 'tab_label' => __( 'WP Hardening', 'vigilante' ), 'section' => __( 'Comment Security', 'vigilante' ), 'anchor' => 'vigilante-section-hardening-comments', 'label' => __( 'Disable Pingbacks', 'vigilante' ), 'label_en' => 'Disable Pingbacks', 'keywords' => _x( 'disable pingbacks pingback ping', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'wp-hardening', 'tab_label' => __( 'WP Hardening', 'vigilante' ), 'section' => __( 'Comment Security', 'vigilante' ), 'anchor' => 'vigilante-section-hardening-comments', 'label' => __( 'Disable Trackbacks', 'vigilante' ), 'label_en' => 'Disable Trackbacks', 'keywords' => _x( 'disable trackbacks trackback ping', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'wp-hardening', 'tab_label' => __( 'WP Hardening', 'vigilante' ), 'section' => __( 'Comment Security', 'vigilante' ), 'anchor' => 'vigilante-section-hardening-comments', 'label' => __( 'Require Moderation', 'vigilante' ), 'label_en' => 'Require Moderation', 'keywords' => _x( 'require moderation moderate approve', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'wp-hardening', 'tab_label' => __( 'WP Hardening', 'vigilante' ), 'section' => __( 'Comment Security', 'vigilante' ), 'anchor' => 'vigilante-section-hardening-comments', 'label' => __( 'Close Old Comments', 'vigilante' ), 'label_en' => 'Close Old Comments', 'keywords' => _x( 'close old comments comment discussion', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'wp-hardening', 'tab_label' => __( 'WP Hardening', 'vigilante' ), 'section' => __( 'Comment Security', 'vigilante' ), 'anchor' => 'vigilante-section-hardening-comments', 'label' => __( 'Honeypot Protection', 'vigilante' ), 'label_en' => 'Honeypot Protection', 'keywords' => _x( 'honeypot protection spam bots trap', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'wp-hardening', 'tab_label' => __( 'WP Hardening', 'vigilante' ), 'section' => __( 'Header Cleanup', 'vigilante' ), 'anchor' => 'vigilante-section-hardening-headers', 'label' => __( 'Remove Generator', 'vigilante' ), 'label_en' => 'Remove Generator', 'keywords' => _x( 'remove generator version meta', 'settings search keywords', 'vigilante' ) . ' ' . __( 'Remove WordPress version', 'vigilante' ) . ' ' . _x( 'remove wordpress version generator meta', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'wp-hardening', 'tab_label' => __( 'WP Hardening', 'vigilante' ), 'section' => __( 'Header Cleanup', 'vigilante' ), 'anchor' => 'vigilante-section-hardening-headers', 'label' => __( 'Remove RSD Link', 'vigilante' ), 'label_en' => 'Remove RSD Link', 'keywords' => _x( 'remove rsd link discovery', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'wp-hardening', 'tab_label' => __( 'WP Hardening', 'vigilante' ), 'section' => __( 'Header Cleanup', 'vigilante' ), 'anchor' => 'vigilante-section-hardening-headers', 'label' => __( 'Remove WLW Manifest', 'vigilante' ), 'label_en' => 'Remove WLW Manifest', 'keywords' => _x( 'remove wlw manifest wlwmanifest', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'wp-hardening', 'tab_label' => __( 'WP Hardening', 'vigilante' ), 'section' => __( 'Header Cleanup', 'vigilante' ), 'anchor' => 'vigilante-section-hardening-headers', 'label' => __( 'Remove Shortlink', 'vigilante' ), 'label_en' => 'Remove Shortlink', 'keywords' => _x( 'remove shortlink link', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'wp-hardening', 'tab_label' => __( 'WP Hardening', 'vigilante' ), 'section' => __( 'Header Cleanup', 'vigilante' ), 'anchor' => 'vigilante-section-hardening-headers', 'label' => __( 'Remove REST API Link', 'vigilante' ), 'label_en' => 'Remove REST API Link', 'keywords' => _x( 'remove rest api link json endpoint', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'wp-hardening', 'tab_label' => __( 'WP Hardening', 'vigilante' ), 'section' => __( 'RSS Feed Settings', 'vigilante' ), 'anchor' => 'vigilante-section-hardening-rss', 'label' => __( 'Disable Feeds', 'vigilante' ), 'label_en' => 'Disable Feeds', 'keywords' => _x( 'disable feeds feed rss atom syndication', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'wp-hardening', 'tab_label' => __( 'WP Hardening', 'vigilante' ), 'section' => __( 'RSS Feed Settings', 'vigilante' ), 'anchor' => 'vigilante-section-hardening-rss', 'label' => __( 'Disable If No Content', 'vigilante' ), 'label_en' => 'Disable If No Content', 'keywords' => _x( 'disable if no content', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'wp-hardening', 'tab_label' => __( 'WP Hardening', 'vigilante' ), 'section' => __( 'RSS Feed Settings', 'vigilante' ), 'anchor' => 'vigilante-section-hardening-rss', 'label' => __( 'Remove Feed Version', 'vigilante' ), 'label_en' => 'Remove Feed Version', 'keywords' => _x( 'remove feed version feeds rss atom', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'activity-log', 'tab_label' => __( 'Security Audit', 'vigilante' ), 'section' => __( 'Audit Alerts', 'vigilante' ), 'anchor' => 'vigilante-section-audit-alerts', 'label' => __( 'Alert on severity', 'vigilante' ), 'label_en' => 'Alert on severity', 'keywords' => _x( 'alert on severity alerts notification warning level critical', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'activity-log', 'tab_label' => __( 'Security Audit', 'vigilante' ), 'section' => __( 'Audit Alerts', 'vigilante' ), 'anchor' => 'vigilante-section-audit-alerts', 'label' => __( 'Time window', 'vigilante' ), 'label_en' => 'Time window', 'keywords' => _x( 'time window', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'activity-log', 'tab_label' => __( 'Security Audit', 'vigilante' ), 'section' => __( 'Audit Alerts', 'vigilante' ), 'anchor' => 'vigilante-section-audit-alerts', 'label' => __( 'Thresholds per category', 'vigilante' ), 'label_en' => 'Thresholds per category', 'keywords' => _x( 'thresholds per category threshold limit', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'activity-log', 'tab_label' => __( 'Security Audit', 'vigilante' ), 'section' => __( 'Audit Alerts', 'vigilante' ), 'anchor' => 'vigilante-section-audit-alerts', 'label' => __( 'Recipients', 'vigilante' ), 'label_en' => 'Recipients', 'keywords' => _x( 'recipients email recipient', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'file-integrity', 'tab_label' => __( 'File Integrity', 'vigilante' ), 'section' => __( 'File Integrity Monitoring', 'vigilante' ), 'anchor' => 'vigilante-section-fi-monitoring', 'label' => __( 'Automatic Scans', 'vigilante' ), 'label_en' => 'Automatic Scans', 'keywords' => _x( 'automatic scans scan scanning', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'file-integrity', 'tab_label' => __( 'File Integrity', 'vigilante' ), 'section' => __( 'File Integrity Monitoring', 'vigilante' ), 'anchor' => 'vigilante-section-fi-monitoring', 'label' => __( 'Scan Frequency', 'vigilante' ), 'label_en' => 'Scan Frequency', 'keywords' => _x( 'scan frequency scans scanning check', 'settings search keywords', 'vigilante' ) . ' ' . __( 'Scan schedule', 'vigilante' ) . ' ' . _x( 'scan schedule scans scanning check cron', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'file-integrity', 'tab_label' => __( 'File Integrity', 'vigilante' ), 'section' => __( 'File Integrity Monitoring', 'vigilante' ), 'anchor' => 'vigilante-section-fi-monitoring', 'label' => __( 'Email Notifications', 'vigilante' ), 'label_en' => 'Email Notifications', 'keywords' => _x( 'email notifications mail notification notify', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'file-integrity', 'tab_label' => __( 'File Integrity', 'vigilante' ), 'section' => __( 'File Integrity Monitoring', 'vigilante' ), 'anchor' => 'vigilante-section-fi-monitoring', 'label' => __( 'Test email', 'vigilante' ), 'label_en' => 'Test email', 'keywords' => _x( 'test email mail notification notify', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'file-integrity', 'tab_label' => __( 'File Integrity', 'vigilante' ), 'section' => __( 'File Integrity Monitoring', 'vigilante' ), 'anchor' => 'vigilante-section-fi-monitoring', 'label' => __( 'Scan Scope', 'vigilante' ), 'label_en' => 'Scan Scope', 'keywords' => _x( 'scan scope scans scanning check', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'file-integrity', 'tab_label' => __( 'File Integrity', 'vigilante' ), 'section' => __( 'File Integrity Monitoring', 'vigilante' ), 'anchor' => 'vigilante-section-fi-monitoring', 'label' => __( 'Excluded Paths', 'vigilante' ), 'label_en' => 'Excluded Paths', 'keywords' => _x( 'excluded paths exclude exclusions ignore ignored path folder folders', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'file-integrity', 'tab_label' => __( 'File Integrity', 'vigilante' ), 'section' => __( 'File Integrity Monitoring', 'vigilante' ), 'anchor' => 'vigilante-section-fi-monitoring', 'label' => __( 'Excluded Extensions', 'vigilante' ), 'label_en' => 'Excluded Extensions', 'keywords' => _x( 'excluded extensions exclude exclusions ignore ignored extension filetype', 'settings search keywords', 'vigilante' ) ),
            // Entradas de la 3.1.0 (19 nov 2026), medidas contra lo que pinta cada pantalla con
            // recursos/3.1.0/buscador/medir-buscador.sh. Las dos primeras faltaban desde antes:
            // el arnés de la 2.9.9 no lee una fila con <label> dentro ni una cadena entre comillas dobles.
            array( 'tab' => 'firewall', 'tab_label' => __( 'Firewall', 'vigilante' ), 'section' => __( 'Firewall Protection', 'vigilante' ), 'anchor' => 'vigilante-section-firewall-main', 'label' => __( 'Trusted proxy IPs', 'vigilante' ), 'label_en' => 'Trusted proxy IPs', 'keywords' => _x( 'trusted proxy proxies reverse load balancer cdn cloudflare x-forwarded-for forwarded real client ip ips header', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'activity-log', 'tab_label' => __( 'Security Audit', 'vigilante' ), 'section' => __( 'Audit Alerts', 'vigilante' ), 'anchor' => 'vigilante-section-audit-alerts', 'label' => __( "Don't repeat alerts", 'vigilante' ), 'label_en' => 'Don\'t repeat alerts', 'keywords' => _x( 'repeat repeated duplicate alerts alert cooldown wait once email emails notification', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'login', 'tab_label' => __( 'Login Security', 'vigilante' ), 'section' => __( 'Two-Factor Authentication (2FA)', 'vigilante' ), 'anchor' => 'vigilante-section-login-2fa', 'label' => __( 'Accounts without the app', 'vigilante' ), 'label_en' => 'Accounts without the app', 'keywords' => _x( 'accounts without app pending setup set up totp authenticator 2fa two-factor users not configured', 'settings search keywords', 'vigilante' ), 'screens' => array( 'normal', 'network' ) ),
            array( 'tab' => 'login', 'tab_label' => __( 'Login Security', 'vigilante' ), 'section' => __( 'Login Protection', 'vigilante' ), 'anchor' => 'vigilante-subsite-login', 'label' => __( 'Subsite login', 'vigilante' ), 'label_en' => 'Subsite login', 'keywords' => _x( 'subsite subsites login closed open status wp-login 404 main site network sign in', 'settings search keywords', 'vigilante' ), 'screens' => array( 'network' ) ),
            array( 'tab' => 'tools', 'tab_label' => __( 'Settings & Tools', 'vigilante' ), 'section' => __( 'Site administrators', 'vigilante' ), 'anchor' => 'vigilante-section-tools-network', 'label' => __( 'Hide Vigilant', 'vigilante' ), 'label_en' => 'Hide Vigilant', 'keywords' => _x( 'hide vigilant site administrators subsite admins menu hidden invisible network', 'settings search keywords', 'vigilante' ), 'screens' => array( 'network' ) ),
            // Dashboard of a single site or of a network not migrated yet. On a migrated network
            // the presets and Under Attack are in Network sites, and the modules show read-only.
            array( 'tab' => 'dashboard', 'tab_label' => __( 'Dashboard', 'vigilante' ), 'section' => __( 'Security Modules', 'vigilante' ), 'anchor' => 'vigilante-section-dashboard-modules', 'label' => __( 'Security Modules', 'vigilante' ), 'label_en' => 'Security Modules', 'keywords' => _x( 'security modules module switch switches toggle enable disable turn on off', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'dashboard', 'tab_label' => __( 'Dashboard', 'vigilante' ), 'section' => __( 'Quick Configuration Presets', 'vigilante' ), 'anchor' => 'vigilante-section-presets', 'label' => __( 'Quick Configuration Presets', 'vigilante' ), 'label_en' => 'Quick Configuration Presets', 'keywords' => _x( 'presets preset standard maximum security recommended quick setup', 'settings search keywords', 'vigilante' ), 'screens' => array( 'normal' ) ),
            array( 'tab' => 'dashboard', 'tab_label' => __( 'Dashboard', 'vigilante' ), 'section' => __( 'Quick Configuration Presets', 'vigilante' ), 'anchor' => 'vigilante-section-dashboard-under-attack', 'label' => __( 'Under Attack', 'vigilante' ), 'label_en' => 'Under Attack', 'keywords' => _x( 'under attack mode emergency challenge ddos flood lockdown', 'settings search keywords', 'vigilante' ), 'screens' => array( 'normal' ) ),
            // Network sites, only in the network admin of a migrated network (its tab exists nowhere else).
            array( 'tab' => 'network-sites', 'tab_label' => __( 'Network sites', 'vigilante' ), 'section' => __( 'Vigilant configuration', 'vigilante' ), 'anchor' => 'vigilante-section-network-configuration', 'label' => __( 'Vigilant configuration', 'vigilante' ), 'label_en' => 'Vigilant configuration', 'keywords' => _x( 'configuration level percent percentage score settings switched on', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'network-sites', 'tab_label' => __( 'Network sites', 'vigilante' ), 'section' => __( 'Security Modules', 'vigilante' ), 'anchor' => 'vigilante-section-network-modules', 'label' => __( 'Security Modules', 'vigilante' ), 'label_en' => 'Security Modules', 'keywords' => _x( 'security modules module switch switches toggle enable disable turn on off', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'network-sites', 'tab_label' => __( 'Network sites', 'vigilante' ), 'section' => __( 'Quick Configuration Presets', 'vigilante' ), 'anchor' => 'vigilante-section-presets', 'label' => __( 'Quick Configuration Presets', 'vigilante' ), 'label_en' => 'Quick Configuration Presets', 'keywords' => _x( 'presets preset standard maximum security recommended quick setup', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'network-sites', 'tab_label' => __( 'Network sites', 'vigilante' ), 'section' => __( 'Quick Configuration Presets', 'vigilante' ), 'anchor' => 'vigilante-section-dashboard-under-attack', 'label' => __( 'Under Attack', 'vigilante' ), 'label_en' => 'Under Attack', 'keywords' => _x( 'under attack mode emergency challenge ddos flood lockdown', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'network-sites', 'tab_label' => __( 'Network sites', 'vigilante' ), 'section' => __( 'Automatic weekly scan', 'vigilante' ), 'anchor' => 'vigilante-section-network-weekly', 'label' => __( 'Automatic weekly scan', 'vigilante' ), 'label_en' => 'Automatic weekly scan', 'keywords' => _x( 'automatic weekly scan security check analyzer schedule report email', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'network-sites', 'tab_label' => __( 'Network sites', 'vigilante' ), 'section' => __( 'Sites of the network', 'vigilante' ), 'anchor' => 'vigilante-section-network-sites', 'label' => __( 'Sites of the network', 'vigilante' ), 'label_en' => 'Sites of the network', 'keywords' => _x( 'sites subsites network table list security check score grade search', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'network-sites', 'tab_label' => __( 'Network sites', 'vigilante' ), 'section' => __( 'Blocked IPs', 'vigilante' ), 'anchor' => 'vigilante-section-network-blocks', 'label' => __( 'Blocked IPs', 'vigilante' ), 'label_en' => 'Blocked IPs', 'keywords' => _x( 'blocked ips ip blocks lockouts locked banned addresses', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'network-sites', 'tab_label' => __( 'Network sites', 'vigilante' ), 'section' => __( 'File Integrity', 'vigilante' ), 'anchor' => 'vigilante-section-network-integrity', 'label' => __( 'File Integrity', 'vigilante' ), 'label_en' => 'File Integrity', 'keywords' => _x( 'file integrity scan changed modified files core plugins themes', 'settings search keywords', 'vigilante' ) ),
            array( 'tab' => 'network-sites', 'tab_label' => __( 'Network sites', 'vigilante' ), 'section' => __( 'Scheduled tasks', 'vigilante' ), 'anchor' => 'vigilante-section-network-tasks', 'label' => __( 'Scheduled tasks', 'vigilante' ), 'label_en' => 'Scheduled tasks', 'keywords' => _x( 'scheduled tasks task cron wp-cron server cron jobs', 'settings search keywords', 'vigilante' ) ),
        );

        $closed  = null;
        $offered = array();
        foreach ( $index as $entry ) {
            if ( ! isset( $this->tabs[ $entry['tab'] ] ) ) {
                continue;
            }
            if ( isset( $entry['screens'] ) && ! in_array( $context, $entry['screens'], true ) ) {
                continue;
            }
            if ( ! empty( $entry['own_login_form'] ) ) {
                if ( null === $closed ) {
                    $closed = 'network' !== $context && is_multisite() && Vigilante_Login_Security::subsite_login_closed();
                }
                if ( $closed ) {
                    continue;
                }
            }
            unset( $entry['screens'], $entry['own_login_form'] );
            $offered[] = $entry;
        }

        return $offered;
    }

    /**
     * Enqueue admin assets
     *
     * @param string $hook Current admin page.
     */
    public function enqueue_assets( $hook ) {
        // toplevel_page_vigilante for top-level menu page; WordPress adds
        // -network to the hook of the same page in the network admin (3.1.0).
        if ( 'toplevel_page_vigilante' !== $hook && 'toplevel_page_vigilante-network' !== $hook ) {
            return;
        }

        wp_enqueue_style(
            'vigilante-admin',
            VIGILANTE_ASSETS_URL . 'css/admin.css',
            array(),
            VIGILANTE_VERSION
        );

        wp_enqueue_script(
            'vigilante-admin',
            VIGILANTE_ASSETS_URL . 'js/admin.js',
            array( 'jquery' ),
            VIGILANTE_VERSION,
            true
        );

        wp_localize_script( 'vigilante-admin', 'vigilanteAdmin', array(
            'ajaxUrl'       => admin_url( 'admin-ajax.php' ),
            // Which screen sends the AJAX requests: 'network' marks the network
            // admin, whose saves go to the network settings (3.1.0).
            'context'       => $this->screen_context(),
            // In the network admin, the network's own File Integrity, which has the same box (3.1.0).
            'selfBoxUrl'          => esc_url( $this->tab_url( 'file-integrity' ) . '#vigilante-section-fi-self' ),
            'nonce'         => wp_create_nonce( 'vigilante_admin_nonce' ),
            'currentUserId' => get_current_user_id(),
            'logoutUrl'     => wp_logout_url( wp_login_url() ),
            // The search builds its links on this, so in the network admin it is the
            // network admin: with admin_url() every result left it for the main site.
            'adminUrl'      => 'network' === $this->screen_context() ? network_admin_url( 'admin.php?page=vigilante' ) : admin_url( 'admin.php?page=vigilante' ),
            'searchIndex'   => $this->get_search_index(),
            // The scan repaints this table from JavaScript, so the same gate
            // has to travel with it or half the screen keeps the dead button.
            'approvalLocked' => $this->critical_approval_locked(),
            'underAttack'   => array(
                'active'    => ( new Vigilante_Under_Attack( $this->settings, $this->activity_log ) )->is_active(),
                'remaining' => ( new Vigilante_Under_Attack( $this->settings, $this->activity_log ) )->get_remaining_time(),
            ),
            'strings'       => array(
                'saving'              => __( 'Saving...', 'vigilante' ),
                'sendingTest'         => __( 'Sending...', 'vigilante' ),
                'saved'               => __( 'Settings saved', 'vigilante' ),
                'error'               => __( 'Error saving settings', 'vigilante' ),
                'confirm'             => __( 'Are you sure?', 'vigilante' ),
                'ownIpCopied'         => __( 'Copied', 'vigilante' ),
                'ownIpCopyFailed'     => __( 'It could not be copied: select the address and copy it by hand.', 'vigilante' ),
                'ownIpConfirmAdd'     => $this->own_ip_confirm_text(),
                'ownIpPendingSave'    => 'site' === $this->screen_context()
                    ? __( 'Your IP address is in the IP Whitelist above, but it is not saved yet: click Save site settings to apply it.', 'vigilante' )
                    : __( 'Your IP address is in the IP Whitelist above, but it is not saved yet: click Save Settings to apply it.', 'vigilante' ),
                'ownIpAlreadyListed'  => __( 'Your IP address is already in the IP Whitelist.', 'vigilante' ),
                'reminderSent'        => __( 'Sent', 'vigilante' ),
                'reminderFailed'      => __( 'It could not be sent.', 'vigilante' ),
                'scanning'            => __( 'Scanning...', 'vigilante' ),
                'scanComplete'        => __( 'Scan complete', 'vigilante' ),
                'loading'             => __( 'Loading...', 'vigilante' ),
                'searching'           => __( 'Searching...', 'vigilante' ),
                'noUsersFound'        => __( 'No users found', 'vigilante' ),
                'sending'             => __( 'Sending...', 'vigilante' ),
                'sendNotification'    => __( 'Send notification now', 'vigilante' ),
                'notificationsSent'   => __( 'notifications sent', 'vigilante' ),
                'skipped'             => __( 'skipped', 'vigilante' ),
                'failed'              => __( 'failed', 'vigilante' ),
                'customConfig'        => __( 'Custom Configuration', 'vigilante' ),
                // Header tester strings
                'testHeaders'         => __( 'Test Headers', 'vigilante' ),
                'testing'             => __( 'Testing...', 'vigilante' ),
                'score'               => __( 'Score', 'vigilante' ),
                'enabledHeaders'      => __( 'Passed', 'vigilante' ),
                'missingHeaders'      => __( 'Failing', 'vigilante' ),
                'headersMeasured'     => __( 'Measured right now on the home page of the site, with the same checks as Security Check.', 'vigilante' ),
                'warnings'            => __( 'Warnings', 'vigilante' ),
                // File integrity scan results strings
                'scanResults'         => __( 'Scan Results', 'vigilante' ),
                'ok'                  => __( 'OK', 'vigilante' ),
                'modified'            => __( 'Modified', 'vigilante' ),
                'suspicious'          => __( 'Suspicious', 'vigilante' ),
                'totalScanned'        => __( 'Total Scanned', 'vigilante' ),
                'suspiciousFiles'     => __( 'Suspicious Files', 'vigilante' ),
                'suspiciousWarning'   => __( 'Files that can run code where none is expected, or that contain code written the way malware hides itself. Real infections show up here, and so do harmless files that plugins generate. Check the path and the reason before acting.', 'vigilante' ),
                'file'                => __( 'File', 'vigilante' ),
                'reason'              => __( 'Reason', 'vigilante' ),
                'type'                => __( 'Type', 'vigilante' ),
                'unknown'             => __( 'Unknown', 'vigilante' ),
                'selfType'            => __( 'Vigilant (self)', 'vigilante' ),
                'logWhatHappened'     => __( 'What happened', 'vigilante' ),
                'logWhatItMeans'      => __( 'What it means', 'vigilante' ),
                'logWhatToDo'         => __( 'What to do', 'vigilante' ),
                'logSelfSeeDetails'   => __( 'Open File Integrity for the full detail', 'vigilante' ),
                'modifiedFiles'       => __( 'Modified Files', 'vigilante' ),
                'modifiedDescription' => __( 'These files do not match the copy WordPress.org publishes for the installed version.', 'vigilante' ),
                'extraFiles'          => __( 'Extra Files', 'vigilante' ),
                'uncheckedTexts'      => Vigilante_File_Integrity::unchecked_texts(),
                'extra'               => __( 'Extra', 'vigilante' ),
                'ignored'             => __( 'Ignored', 'vigilante' ),
                'extraDescription'    => __( 'Files that are not part of WordPress, or of the plugin or theme they sit in. Many are legitimate, and an injected file looks the same from here, so confirm where each one comes from.', 'vigilante' ),
                'actions'             => __( 'Actions', 'vigilante' ),
                'ignore'              => __( 'Ignore', 'vigilante' ),
                'ignoring'            => __( 'Ignoring...', 'vigilante' ),
                'fileIgnored'         => __( 'File ignored as it is now. If it changes, it will show again.', 'vigilante' ),
                'fileUnignored'       => __( 'File removed from ignored list.', 'vigilante' ),
                'confirmClearIgnored' => self::clear_ignored_confirm(),
                'confirmClearIgnoredOne'  => __( 'Stop ignoring the only file on the list? Its findings will appear in scan results again.', 'vigilante' ),
                /* translators: %d: number of files on the ignore list, two or more. */
                'confirmClearIgnoredMany' => __( 'Stop ignoring all %d files on the list, not only the selected ones? Their findings will appear in scan results again.', 'vigilante' ),
                'clearIgnoredOne'     => __( 'Stop ignoring the only file', 'vigilante' ),
                /* translators: %d: number of files on the ignore list, two or more. */
                'clearIgnoredMany'    => __( 'Stop ignoring all %d files', 'vigilante' ),
                'ignoredSummaryNone'  => __( 'None', 'vigilante' ),
                'stopIgnoring'        => __( 'Stop ignoring', 'vigilante' ),
                'stopIgnoringSelected' => __( 'Stop ignoring selected', 'vigilante' ),
                'ignoredSummaryOne'   => __( '1 file', 'vigilante' ),
                /* translators: %d: number of files being ignored, two or more. */
                'ignoredSummaryMany'  => __( '%d files', 'vigilante' ),
                'ignoredCleared'      => __( 'Ignored files list cleared. Page will reload...', 'vigilante' ),
                'selectAll'           => __( 'Select all', 'vigilante' ),
                'bulkIgnoreSelected'  => __( 'Ignore selected', 'vigilante' ),
                'bulkNoSelection'     => __( 'Select at least one file first.', 'vigilante' ),
                'bulkConfirmIgnore'   => __( 'Ignore the selected files as they are now? They will be hidden from scan results until they change or you remove them from the ignored list.', 'vigilante' ),
                'bulkConfirmUnignore' => __( 'Remove the selected files from the ignored list? They will appear in scan results again.', 'vigilante' ),
                // With the count, which takes in what is selected on other pages.
                'bulkConfirmIgnoreOne'    => __( 'Ignore the selected file as it is now? It will be hidden from scan results until it changes or you remove it from the ignored list.', 'vigilante' ),
                /* translators: %d: number of files selected, on every page of the table, two or more. */
                'bulkConfirmIgnoreMany'   => __( 'Ignore the %d selected files as they are now? They will be hidden from scan results until they change or you remove them from the ignored list.', 'vigilante' ),
                'bulkConfirmUnignoreOne'  => __( 'Stop ignoring the selected file? It will appear in scan results again.', 'vigilante' ),
                /* translators: %d: number of files selected, on every page of the table, two or more. */
                'bulkConfirmUnignoreMany' => __( 'Stop ignoring the %d selected files? They will appear in scan results again.', 'vigilante' ),
                'bulkProcessing'      => __( 'Processing...', 'vigilante' ),
                /* translators: %d: number of files selected for bulk action. */
                'bulkSelectedCount'   => __( '%d selected', 'vigilante' ),
                'allClear'            => __( 'Good job! Nothing to report in the files that were checked.', 'vigilante' ),
                'criticalConfigTitle' => __( 'Critical config files modified', 'vigilante' ),
                'criticalConfigDesc'  => __( 'These files changed since you last approved them. They are a common target for code injection, and they are also rewritten by cache, security and redirection plugins, often on every update. Review the changes and approve them if they belong to something you use: approving records the current content as the reference and does not touch the file. Vigilant\'s own blocks are excluded from this check, and Vigilant never restores these files by itself.', 'vigilante' ),
                'approve'             => __( 'Approve', 'vigilante' ),
                'approving'           => __( 'Approving...', 'vigilante' ),
                'approvalLockedNotice' => $this->critical_approval_notice(),
                'criticalApproved'    => __( 'Change approved. Next scan will use the current state as baseline.', 'vigilante' ),
                'reviewChanges'       => __( 'Review changes', 'vigilante' ),
                'hideChanges'         => __( 'Hide changes', 'vigilante' ),
                'changes'             => __( 'Changes', 'vigilante' ),
                'diffUnavailable'     => __( 'Diff not available for this file (baseline was created before diff tracking was added). Approve to enable diff on future changes.', 'vigilante' ),
                'diffNetwork'         => __( 'This file belongs to the whole network, so its line changes are only shown to network administrators, on the main site.', 'vigilante' ),
                'diffRescan'          => __( 'Run a new scan to see the line changes of this file.', 'vigilante' ),
                'diffRedaction'       => __( 'The line changes of this file are not shown because a value in it could not be hidden safely. The change itself is still detected.', 'vigilante' ),
                // The Secrets API drop-in (3.0.13), from its single source.
                'dropinAppeared'      => Vigilante_File_Integrity::secrets_dropin_texts()['appeared'],
                'dropinChanged'       => Vigilante_File_Integrity::secrets_dropin_texts()['changed'],
                'dropinRekeyed'       => Vigilante_File_Integrity::secrets_dropin_texts()['rekeyed'],
                'dropinRemoved'       => Vigilante_File_Integrity::secrets_dropin_texts()['removed'],
                'dropinLoaded'        => Vigilante_File_Integrity::secrets_dropin_texts()['loaded'],
                'dropinNotLoaded'     => Vigilante_File_Integrity::secrets_dropin_texts()['not_loaded'],
                'dropinNotKept'       => Vigilante_File_Integrity::secrets_dropin_texts()['not_kept'],
                'diffEmpty'           => __( 'No line-level changes detected (may be whitespace or reordering).', 'vigilante' ),
                'diffLines'           => __( 'lines', 'vigilante' ),
                // Under Attack mode strings
                'underAttackConfirmActivate'   => __( 'Activate Under Attack mode? All visitors will see a verification page for the next 4 hours.', 'vigilante' ),
                'underAttackConfirmDeactivate' => __( 'Deactivate Under Attack mode?', 'vigilante' ),
                'underAttackActivating'        => __( 'Activating...', 'vigilante' ),
                'underAttackDeactivating'      => __( 'Deactivating...', 'vigilante' ),
                // Database backup strings
                'dbBackupDownloading'          => __( 'Generating backup...', 'vigilante' ),
                'dbBackupNoTables'             => __( 'Please select at least one table.', 'vigilante' ),
                'dbBackupSuccess'              => __( 'Database backup downloaded successfully.', 'vigilante' ),
                // Firewall unblock
                'confirmUnblockIp'             => __( 'Unblock this IP from firewall rate limiting?', 'vigilante' ),
                // Database prefix strings
                'dbPrefixConfirm'              => __( 'This operation will change your database prefix. It is irreversible. Make sure you have a current database backup before proceeding.', 'vigilante' ),
                'dbPrefixChanging'             => __( 'Changing prefix...', 'vigilante' ),
                'dbPrefixSuccess'              => __( 'Database prefix changed successfully. The page will reload now.', 'vigilante' ),
                'dbPrefixCheckbox'             => __( 'You must confirm that you have a database backup.', 'vigilante' ),
                /* translators: 1: Hours, 2: Minutes */
                'underAttackRemaining'         => __( '%1$dh %2$dm remaining', 'vigilante' ),
                'underAttackLabel'             => __( 'Under Attack', 'vigilante' ),
                'standardLabel'                => __( 'Standard', 'vigilante' ),
                'maximumLabel'                 => __( 'Maximum Security', 'vigilante' ),
                'deactivate'                   => __( 'Deactivate', 'vigilante' ),
                'underAttackActivate'          => __( 'Activate for 4 hours', 'vigilante' ),
                // Settings strings
                'saveSettings'                 => __( 'Save Settings', 'vigilante' ),
                'settingsResetDefaults'        => __( 'Settings reset to defaults.', 'vigilante' ),
                'confirmOverwrite'             => __( 'This will overwrite your current settings.', 'vigilante' ),
                'importFailed'                 => __( 'Could not import settings. Check the file and try again.', 'vigilante' ),
                /* translators: 1: tests passed, 2: total tests in this category */
                'testsCounter'                 => __( '%1$d/%2$d tests', 'vigilante' ),
                'confirmResetAll'              => __( 'This will reset ALL settings to defaults.', 'vigilante' ),
                'couldNotDetermineSection'     => __( 'Could not determine section.', 'vigilante' ),
                'confirmResetSection'          => __( 'Reset this section to default values? This cannot be undone.', 'vigilante' ),
                'sectionResetDefaults'         => __( 'Section reset to defaults.', 'vigilante' ),
                /* translators: %s: preset name */
                'confirmApplyPreset'           => __( 'Apply the "%s" preset?', 'vigilante' ),
                // Scan strings
                'scanFailed'                   => __( 'Scan failed', 'vigilante' ),
                /* translators: %s: error message */
                'scanError'                    => __( 'Scan error: %s', 'vigilante' ),
                // B140 (3.0.14): a scan the button could not finish leaves the
                // previous result on screen, so the notice stays and says so.
                /* translators: %s: date and time of the last scan that finished. */
                'scanKeptPrevious'             => __( 'What you see below is still the previous scan, from %s.', 'vigilante' ),
                'scanKeptNone'                 => __( 'No scan has finished on this site yet.', 'vigilante' ),
                'runScanNow'                   => __( 'Run Scan Now', 'vigilante' ),
                'confirmClearScan'             => __( 'Are you sure you want to clear all scan results?', 'vigilante' ),
                'clearing'                     => __( 'Clearing...', 'vigilante' ),
                'scanResultsCleared'           => __( 'Scan results cleared. Page will reload...', 'vigilante' ),
                'failedClearResults'           => __( 'Failed to clear results', 'vigilante' ),
                /* translators: %s: error message */
                'ajaxError'                    => __( 'AJAX Error: %s', 'vigilante' ),
                // Activity log popup strings
                'logRequest'                   => __( 'Request', 'vigilante' ),
                'logDate'                      => __( 'Date', 'vigilante' ),
                'logMethod'                    => __( 'Method', 'vigilante' ),
                'logType'                      => __( 'Type', 'vigilante' ),
                'logAction'                    => __( 'Action', 'vigilante' ),
                'logSeverity'                  => __( 'Severity', 'vigilante' ),
                'logMessage'                   => __( 'Message', 'vigilante' ),
                'logRequestUri'                => __( 'Address', 'vigilante' ),
                'logClient'                    => __( 'Client', 'vigilante' ),
                'logUser'                      => __( 'User', 'vigilante' ),
                'logIpAddress'                 => __( 'IP Address', 'vigilante' ),
                'logUserAgent'                 => __( 'User Agent', 'vigilante' ),
                // Each button names what it acts on (since 3.0.8): with a plain
                // Whitelist and Blacklist next to IP: and UA:, people blacklisted
                // a User Agent taking it for the IP.
                'logWhitelistIp'               => __( 'Whitelist this IP', 'vigilante' ),
                'logBlacklistIp'               => __( 'Blacklist this IP', 'vigilante' ),
                'logWhitelistUa'               => __( 'Whitelist this User Agent', 'vigilante' ),
                'logInWhitelist'               => __( 'In whitelist', 'vigilante' ),
                'logInBlacklist'               => __( 'In blacklist', 'vigilante' ),
                // Since 3.0.11 the User-Agent group has no blacklist button: a
                // line taken from a bot that copies a browser blocked everybody
                // who uses that browser (B123). The lists are matched as the
                // firewall matches them, and the line that matched is named.
                /* translators: %s: the list line that matches, e.g. "Macintosh". */
                'logInWhitelistLine'           => __( 'In whitelist, by the line %s', 'vigilante' ),
                /* translators: %s: the list line that matches, e.g. "Macintosh". */
                'logInBlacklistLine'           => __( 'In blacklist, by the line %s', 'vigilante' ),
                'logMatchedLine'               => __( 'Matching line', 'vigilante' ),
                'logMatchedLineList'           => __( 'from the User-Agent blacklist', 'vigilante' ),
                'logUaNoBlacklist'             => __( 'To block whoever sent this request, blacklist its IP. The name of a bot that says who it is can go in the User-Agent blacklist of the Firewall tab.', 'vigilante' ),
                // Collapsible sections (3.0.12, #87).
                'foldToggle'                   => __( 'Show or hide this section', 'vigilante' ),
                /* translators: 1: switches that are enabled, 2: switches in the section. */
                'foldOnOf'                     => __( '%1$d of %2$d enabled', 'vigilante' ),
                'foldAllOff'                   => __( 'All disabled', 'vigilante' ),
                'foldEntriesNone'              => __( 'No entries', 'vigilante' ),
                'foldEntriesOne'               => __( '1 entry', 'vigilante' ),
                /* translators: %d: number of lines in the lists of a section, two or more. */
                'foldEntriesMany'              => __( '%d entries', 'vigilante' ),
                'foldPendingNone'              => __( 'None pending', 'vigilante' ),
                'foldPendingOne'               => __( '1 pending', 'vigilante' ),
                /* translators: %d: number of registrations waiting for approval. */
                'foldPendingMany'              => __( '%d pending', 'vigilante' ),
                'foldWarningOne'               => __( '1 warning', 'vigilante' ),
                /* translators: %d: number of warnings, two or more. */
                'foldWarningMany'              => __( '%d warnings', 'vigilante' ),
                'foldErrorOne'                 => __( '1 error', 'vigilante' ),
                /* translators: %d: number of errors, two or more. */
                'foldErrorMany'                => __( '%d errors', 'vigilante' ),
                // Same strings as the section index of Visibility (native-aeo-pack),
                // so the plugins of the family read alike.
                'foldIndexTitle'               => __( 'Sections', 'vigilante' ),
                'foldOpenAll'                  => __( 'Open all', 'vigilante' ),
                'foldCloseAll'                 => __( 'Close all', 'vigilante' ),
                'foldGoTo'                     => __( 'Go to a section', 'vigilante' ),
                'foldSectionOff'               => __( 'Switched off', 'vigilante' ),
                'logAdded'                     => __( 'Added!', 'vigilante' ),
                'logErrorAddingToList'         => __( 'Error adding to list', 'vigilante' ),
                'logRequestFailed'             => __( 'Request failed', 'vigilante' ),
                // Activity log table strings
                'noLogEntries'                 => __( 'No log entries found.', 'vigilante' ),
                'view'                         => __( 'View', 'vigilante' ),
                'confirmClearLogs'             => __( 'This will delete all audit logs.', 'vigilante' ),
                // Export logs strings
                'exporting'                    => __( 'Exporting...', 'vigilante' ),
                /* translators: %d: number of entries */
                'logsExported'                 => __( 'Logs exported (%d entries)', 'vigilante' ),
                'noLogsToExport'               => __( 'No logs to export', 'vigilante' ),
                'exportFailed'                 => __( 'Export failed', 'vigilante' ),
                'exportLogs'                   => __( 'Export Logs', 'vigilante' ),
                // Backup strings
                'createBackupNow'              => __( 'Download Backup', 'vigilante' ),
                'downloadBackup'               => __( 'Download Backup (.zip)', 'vigilante' ),
                /* translators: 1: table count, 2: human-readable size */
                'dbTablesTotal'                => __( '%1$d tables total (%2$s)', 'vigilante' ),
                /* translators: 1: selected count, 2: human-readable size */
                'dbTablesSelected'             => __( '%1$d tables selected (%2$s)', 'vigilante' ),
                // Settings search strings
                'searchNoResults'              => __( 'No matching settings found.', 'vigilante' ),
                /* translators: %d: number of results that did not fit in the list. */
                'searchMoreResults'            => __( '%d more results. Refine the search to see them.', 'vigilante' ),
                // Activity log label maps for JS rendering
                'eventTypeLabels'              => array(
                    'login'    => __( 'Login', 'vigilante' ),
                    '2fa'      => __( 'Two-factor', 'vigilante' ),
                    'user'     => __( 'User', 'vigilante' ),
                    'content'  => __( 'Content', 'vigilante' ),
                    'plugin'   => __( 'Plugin', 'vigilante' ),
                    'theme'    => __( 'Theme', 'vigilante' ),
                    'settings' => __( 'Settings', 'vigilante' ),
                    'comment'  => __( 'Comment', 'vigilante' ),
                    'media'    => __( 'Media', 'vigilante' ),
                    'firewall' => __( 'Firewall', 'vigilante' ),
                    'file'     => __( 'File', 'vigilante' ),
                    'security' => __( 'Security', 'vigilante' ),
                    'system'   => __( 'System', 'vigilante' ),
                ),
                'severityLabels'               => array(
                    'info'     => __( 'Info', 'vigilante' ),
                    'warning'  => __( 'Warning', 'vigilante' ),
                    'critical' => __( 'Critical', 'vigilante' ),
                ),
                // Password reset strings
                'noUsersFoundSearch'           => __( 'No users found', 'vigilante' ),
                /* translators: %d: number of users */
                'confirmForceReset'            => __( 'Force password reset for %d user(s)? A password reset email will be sent to each user.', 'vigilante' ),
                'warningResettingSelf'         => __( 'WARNING: You are including yourself. Your session will end and you will need to set a new password.', 'vigilante' ),
                'processing'                   => __( 'Processing...', 'vigilante' ),
                'anErrorOccurred'              => __( 'An error occurred', 'vigilante' ),
                'forceResetSelected'           => __( 'Force Reset for Selected Users', 'vigilante' ),
                'confirmForceResetAll'         => __( 'This will force ALL users to reset their password. All users will receive a password reset email. Are you sure you want to continue?', 'vigilante' ),
                'warningResettingSelfAll'      => __( 'WARNING: You are including yourself. Your session will end immediately.', 'vigilante' ),
                'forceResetAll'                => __( 'Force Reset for ALL Users', 'vigilante' ),
                // Role-based password reset strings
                /* translators: %d: number of users */
                'confirmForceResetByRole'      => __( 'Force password reset for %d user(s) with the selected roles? A password reset email will be sent to each user.', 'vigilante' ),
                'noRolesSelected'              => __( 'Please select at least one role.', 'vigilante' ),
                'forceResetByRole'             => __( 'Force Reset for Selected Roles', 'vigilante' ),
                // User approval strings
                'confirmApprove'               => __( 'Approve this user?', 'vigilante' ),
                'approve'                      => __( 'Approve', 'vigilante' ),
                'rejectReason'                 => __( 'Enter rejection reason (optional):', 'vigilante' ),
                'reject'                       => __( 'Reject', 'vigilante' ),
                'noPending'                    => __( 'No pending registrations.', 'vigilante' ),
                // Session management strings
                'confirmRevoke'                => __( 'Revoke this session?', 'vigilante' ),
                'confirmRevokeAll'             => __( 'Revoke all other sessions?', 'vigilante' ),
                'revokeOthers'                 => __( 'Revoke All Other Sessions', 'vigilante' ),
                'confirmRevokeAllUser'         => __( 'Revoke ALL sessions for this user? They will be logged out everywhere.', 'vigilante' ),
                'sessionsFor'                  => __( 'Sessions for:', 'vigilante' ),
                'noSessions'                   => __( 'No active sessions', 'vigilante' ),
                'revoke'                       => __( 'Revoke', 'vigilante' ),
                'noUsers'                      => __( 'No users found', 'vigilante' ),
                // Time ago strings
                'timeYear'                     => __( 'year', 'vigilante' ),
                'timeYears'                    => __( 'years', 'vigilante' ),
                'timeMonth'                    => __( 'month', 'vigilante' ),
                'timeMonths'                   => __( 'months', 'vigilante' ),
                'timeDay'                      => __( 'day', 'vigilante' ),
                'timeDays'                     => __( 'days', 'vigilante' ),
                'timeHour'                     => __( 'hour', 'vigilante' ),
                'timeHours'                    => __( 'hours', 'vigilante' ),
                'timeMinute'                   => __( 'minute', 'vigilante' ),
                'timeMinutes'                  => __( 'minutes', 'vigilante' ),
                /* translators: %1$d: count, %2$s: time unit */
                'timeAgo'                      => __( '%1$d %2$s ago', 'vigilante' ),
                'justNow'                      => __( 'Just now', 'vigilante' ),
                // Pagination strings
                /* translators: 1: first item number, 2: last item number, 3: total items */
                'paginationOf'                 => __( '%1$d–%2$d of %3$d', 'vigilante' ),
                'paginationEmpty'              => __( '0 items', 'vigilante' ),
                // Security Analyzer strings
                'analyzerFastPhase'            => __( 'Running fast checks…', 'vigilante' ),
                'analyzerSlowPhase'            => __( 'Running remote checks…', 'vigilante' ),
                'analyzerScanComplete'         => __( 'Security scan complete.', 'vigilante' ),
                'analyzerScanFailed'           => __( 'Security scan failed.', 'vigilante' ),
                'analyzerShowDetails'          => __( 'Show detailed breakdown', 'vigilante' ),
                'analyzerHideDetails'          => __( 'Hide detailed breakdown', 'vigilante' ),
                'analyzerGoToSetting'          => __( 'Go to setting', 'vigilante' ),
                'analyzerSettingsSaved'        => __( 'Analyzer settings saved.', 'vigilante' ),
                'analyzerLastScanJustNow'      => __( 'Last scan just now', 'vigilante' ),
                'analyzerQualityExcellent'     => __( 'Excellent', 'vigilante' ),
                'analyzerQualityGood'          => __( 'Good', 'vigilante' ),
                'analyzerQualityFair'          => __( 'Fair', 'vigilante' ),
                'analyzerQualityPoor'          => __( 'Poor', 'vigilante' ),
                'analyzerQualityCritical'      => __( 'Critical', 'vigilante' ),
                'analyzerNotMeasured'          => __( 'Not measured', 'vigilante' ),
                'analyzerLearnMore'            => __( 'Learn more', 'vigilante' ),
                'analyzerInfoAllClear'         => __( 'All clear', 'vigilante' ),
                /* translators: %d: number of findings in an info-only category */
                'analyzerInfoFindings'         => __( '%d findings', 'vigilante' ),
            ),
        ) );

        // 2FA Admin assets
        wp_enqueue_style(
            'vigilante-2fa-admin',
            VIGILANTE_ASSETS_URL . 'css/two-factor-admin.css',
            array( 'vigilante-admin' ),
            VIGILANTE_VERSION
        );

        wp_enqueue_script(
            'vigilante-2fa-admin',
            VIGILANTE_ASSETS_URL . 'js/two-factor-admin.js',
            array( 'jquery', 'vigilante-admin' ),
            VIGILANTE_VERSION,
            true
        );
    }

    /**
     * Show admin notices
     */
    /**
     * Self-protection notice.
     *
     * A change to Vigilant own files is shown on every admin screen, because
     * waiting for someone to open the plugin is exactly what an attacker who
     * patched it would want. A warning is shown only on Vigilant screens, so
     * the notice that matters is not diluted. Neither is dismissible, both are
     * for administrators only, and on a network the steps depend on whether
     * the person can install plugins at all.
     */
    public function maybe_show_self_protection_notice() {
        if ( ! current_user_can( 'manage_options' ) ) {
            return;
        }
        $summary = $this->self_integrity_summary();
        $tone    = $summary['tone'];
        if ( ! in_array( $tone, array( 'critical', 'off', 'warning' ), true ) ) {
            return;
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Reading the screen slug to decide where a notice is shown; no action taken.
        $page         = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : '';
        $on_vigilante = ( 0 === strpos( $page, 'vigilante' ) );
        if ( 'warning' === $tone && ! $on_vigilante ) {
            return;
        }
        $alarma = in_array( $tone, array( 'critical', 'off' ), true );

        // This notice is also shown on every screen of the network admin, where
        // the link stays in it (3.1.0).
        $link    = $this->tab_url( 'file-integrity' ) . '#vigilante-section-fi-self';
        $network = is_multisite() && ! current_user_can( 'update_plugins' );
        ?>
        <div class="notice notice-<?php echo $alarma ? 'error' : 'warning'; ?> vigilante-self-notice">
            <p class="vigilante-self-notice-title">
                <span class="dashicons dashicons-shield" aria-hidden="true"></span>
                <strong>
                    <?php
                    if ( 'critical' === $tone && in_array( $summary['kind'], array( 'tasks', 'hooks' ), true ) ) {
                        echo esc_html( $this->self_integrity_headline( $tone, $summary['state'] ) );
                    } elseif ( 'critical' === $tone ) {
                        esc_html_e( 'Vigilant detected changes in its own files', 'vigilante' );
                    } elseif ( 'off' === $tone ) {
                        esc_html_e( 'Vigilant self-protection is switched off by code', 'vigilante' );
                    } else {
                        echo esc_html( $this->self_integrity_headline( $tone, $summary['state'] ) );
                    }
                    ?>
                </strong>
            </p>
            <p class="vigilante-self-notice-text">
                <span>
                    <?php
                    if ( 'critical' === $tone && ! empty( $summary['tasks'] ) ) {
                        esc_html_e( 'Vigilant scheduled them again each time, but something keeps removing them. File Integrity says what to look for.', 'vigilante' );
                    } elseif ( 'critical' === $tone && 'hooks' === $summary['kind'] ) {
                        esc_html_e( 'Code on this site removed hooks that run the self-check of Vigilant. File Integrity says which ones and what to look for.', 'vigilante' );
                    } elseif ( 'critical' === $tone ) {
                        esc_html_e( 'Your security plugin may have been tampered with, and while that is true nothing it reports can be trusted.', 'vigilante' );
                    } elseif ( 'off' === $tone ) {
                        esc_html_e( 'Nothing is checking that Vigilant own files are intact. File Integrity says how to find what switches it off.', 'vigilante' );
                    } else {
                        esc_html_e( 'File Integrity says what was found, what it means and what to do about it.', 'vigilante' );
                    }
                    // Repairing is for a case about the files: tasks, removed
                    // hooks and a filter are not repaired with a clean copy.
                    if ( $network && ! empty( $summary['about_files'] ) ) {
                        echo ' ' . esc_html__( 'Only your network administrator can repair Vigilant, because its files are shared by every site in the network. Let them know.', 'vigilante' );
                    }
                    ?>
                </span>
                <?php
                /*
                 * One button, on the same line as the text it belongs to, and it
                 * leads to the whole story. Repairing from a notice, without
                 * seeing which files, what it means and what it will do, is
                 * asking someone to fix what they have not read: the repair
                 * button lives in the card, after all that.
                 */
                ?>
                <a class="button button-primary button-small" href="<?php echo esc_url( $link ); ?>">
                    <?php esc_html_e( 'See what to do', 'vigilante' ); ?>
                </a>
            </p>
        </div>
        <?php
    }

    public function show_admin_notices() {
        if ( Vigilante_Settings::hidden_from_current_user() ) {
            return;
        }

        $this->maybe_show_self_protection_notice();

        // Activation notice
        if ( get_transient( 'vigilante_activated' ) ) {
            ?>
            <div class="notice notice-success is-dismissible vigilante-activation-notice">
                <p>
                    <span class="dashicons dashicons-shield vigilante-notice-icon"></span>
                    <strong><?php esc_html_e( 'Vigilant activated successfully!', 'vigilante' ); ?></strong>
                    <?php esc_html_e( 'Security protection is now active.', 'vigilante' ); ?>
                    <a href="<?php echo esc_url( admin_url( 'admin.php?page=vigilante' ) ); ?>">
                        <?php esc_html_e( 'Configure settings', 'vigilante' ); ?>
                    </a>
                </p>
            </div>
            <?php
            delete_transient( 'vigilante_activated' );
        }

        // Under Attack mode notice (non-dismissible, shown on all admin pages)
        $ua_status = Vigilante_Settings::task_option_get( Vigilante_Under_Attack::OPTION_NAME, array() );
        if ( ! empty( $ua_status['active'] ) ) {
            $ua_remaining = ( $ua_status['activated_at'] + $ua_status['duration'] ) - time();
            if ( $ua_remaining > 0 ) {
                $ua_hours = floor( $ua_remaining / 3600 );
                $ua_mins  = floor( ( $ua_remaining % 3600 ) / 60 );
                $dashboard_url = admin_url( 'admin.php?page=vigilante' );
                ?>
                <div class="notice notice-warning vigilante-ua-notice">
                    <p>
                        <span class="dashicons dashicons-shield"></span>
                        <strong><?php esc_html_e( 'Under Attack mode is active', 'vigilante' ); ?></strong>
                        &mdash;
                        <?php
                        printf(
                            /* translators: 1: Hours, 2: Minutes */
                            esc_html__( '%1$dh %2$dm remaining.', 'vigilante' ),
                            absint( $ua_hours ),
                            absint( $ua_mins )
                        );
                        ?>
                        <a href="<?php echo esc_url( $dashboard_url ); ?>">
                            <?php esc_html_e( 'Go to Vigilant dashboard', 'vigilante' ); ?>
                        </a>
                    </p>
                    <p>
                        <em><?php esc_html_e( 'Vigilant has applied the Maximum preset plus extra hardening on top of your previous configuration. Any changes you make to Vigilant settings while this mode is active will be reverted when it ends.', 'vigilante' ); ?></em>
                    </p>
                    <?php
                    // The cache-bypass rules could not be written (a host where
                    // WordPress cannot write files by itself, a held lock, a
                    // failed read-back): show them, so they can be added by hand.
                    $ua_instance = new Vigilante_Under_Attack( $this->settings, $this->activity_log );
                    if ( $ua_instance->cache_rules_missing() ) :
                        ?>
                        <p>
                            <strong><?php esc_html_e( 'The cache-bypass rules could not be written to your .htaccess.', 'vigilante' ); ?></strong>
                            <?php esc_html_e( 'Without them a page cache may keep serving stored pages during the attack. Add this block at the top of the .htaccess in your site root (the activity log records why it was not written):', 'vigilante' ); ?>
                        </p>
                        <textarea readonly rows="9" class="large-text code" onclick="this.select();"><?php echo esc_textarea( Vigilante_Under_Attack::get_cache_bypass_block() ); ?></textarea>
                    <?php endif; ?>
                </div>
                <?php
            }
        }

        // Proxy/CDN detection: if IP detection is set to "direct" but requests
        // arrive with a forwarded-for header carrying a different valid IP, the
        // site is very likely behind a proxy/CDN that has not been declared, so
        // the firewall is seeing the proxy IP for every visitor. Guide the admin.
        //
        // Two deliberate silencers (2.9.2):
        // - A loopback forwarded IP (::1 / 127.x) means the person browsing IS
        //   the machine itself: that only happens in local development stacks
        //   (Local's nginx router, Docker...), never behind a production
        //   proxy/CDN, so the notice would be pure noise there.
        // - The notice is dismissible and the dismissal persists site-wide via
        //   the vigilante_dismissed_notices option (the admin evaluated it and
        //   decided; nagging forever helps nobody).
        $dismissed_notices = get_option( 'vigilante_dismissed_notices', array() );
        if (
            current_user_can( 'manage_options' )
            && '' === Vigilante_IP_Utils::trusted_proxy_header()
            && ! isset( $dismissed_notices['proxy_detection'] )
        ) {
            $remote   = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
            $detected = '';
            foreach ( Vigilante_IP_Utils::trusted_header_map() as $proxy_label => $server_key ) {
                if ( empty( $_SERVER[ $server_key ] ) ) {
                    continue;
                }
                $candidate = sanitize_text_field( wp_unslash( $_SERVER[ $server_key ] ) );
                if ( false !== strpos( $candidate, ',' ) ) {
                    $parts     = explode( ',', $candidate );
                    $candidate = trim( $parts[0] );
                }
                // A proxy that writes the port ("203.0.113.7:51234", Azure App
                // Service) is still a proxy: until 3.0.9 this notice never showed
                // there (B113).
                $candidate = Vigilante_IP_Utils::strip_port( $candidate );
                if ( ! filter_var( $candidate, FILTER_VALIDATE_IP ) || $candidate === $remote ) {
                    continue;
                }
                // Loopback forwarded IP = local development, not a real proxy.
                if ( '::1' === $candidate || 0 === strpos( $candidate, '127.' ) ) {
                    continue;
                }
                $detected = $proxy_label;
                break;
            }

            if ( '' !== $detected ) {
                $firewall_url   = admin_url( 'admin.php?page=vigilante&tab=firewall' );
                $detail_message = sprintf(
                    /* translators: %s: detected forwarded header name wrapped in a code tag. */
                    esc_html__( 'Requests are arriving with a %s header, but visitor IP detection is set to direct connection. The firewall is reading the proxy address instead of the real visitor IP, which affects the IP lists and rate limiting.', 'vigilante' ),
                    '<code>' . esc_html( strtoupper( $detected ) ) . '</code>'
                );
                ?>
                <div class="notice notice-warning is-dismissible vigilante-proxy-notice">
                    <p>
                        <span class="dashicons dashicons-shield"></span>
                        <strong><?php esc_html_e( 'Vigilant: this site looks like it is behind a proxy or CDN', 'vigilante' ); ?></strong>
                    </p>
                    <p><?php echo wp_kses_post( $detail_message ); ?></p>
                    <p>
                        <a href="<?php echo esc_url( $firewall_url ); ?>" class="button button-secondary">
                            <?php esc_html_e( 'Set your proxy in Firewall settings', 'vigilante' ); ?>
                        </a>
                    </p>
                </div>
                <script>
                jQuery( function ( $ ) {
                    $( document ).on( 'click', '.vigilante-proxy-notice .notice-dismiss', function () {
                        $.post( ajaxurl, {
                            action: 'vigilante_dismiss_notice',
                            notice_id: 'proxy_detection',
                            nonce: <?php echo wp_json_encode( wp_create_nonce( 'vigilante_dismiss_notice' ) ); ?>
                        } );
                    } );
                } );
                </script>
                <?php
            }
        }
    }

    /**
     * Render settings page
     */
    public function render_settings_page() {
        if ( is_network_admin() ) {
            // The context may have been read before the migration pass of
            // admin_init switched the network configuration on.
            $this->context = null;

            if ( ! Vigilante_Settings::network_config_active() ) {
                $this->render_network_config_pending();
                return;
            }
        }

        $this->setup_tabs();
        $first = 'network' === $this->screen_context() ? 'network-sites' : 'dashboard';

        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        $this->current_tab = isset( $_GET['tab'] ) ? sanitize_key( $_GET['tab'] ) : $first;

        if ( ! array_key_exists( $this->current_tab, $this->tabs ) ) {
            $this->current_tab = $first;
        }
        ?>
        <div class="wrap vigilante-admin-wrap vigilante-context-<?php echo esc_attr( $this->screen_context() ); ?>">
            <div class="vigilante-header-row">
                <h1 class="vigilante-page-title">
                    <img src="<?php echo esc_url( VIGILANTE_ASSETS_URL . 'images/icon.png' ); ?>" alt="Vigilante" class="vigilante-title-icon">
                    <?php esc_html_e( 'Vigilant', 'vigilante' ); ?>
                    <span class="vigilante-version">v<?php echo esc_html( VIGILANTE_VERSION ); ?></span>
                </h1>
                <div class="vigilante-search-wrapper">
                    <div class="vigilante-search-input-wrap">
                        <span class="vigilante-search-icon dashicons dashicons-search" aria-hidden="true"></span>
                        <input type="search" id="vigilante-settings-search" class="vigilante-settings-search" aria-label="<?php esc_attr_e( 'Search settings', 'vigilante' ); ?>" placeholder="<?php esc_attr_e( 'Search settings…', 'vigilante' ); ?>" autocomplete="off">
                        <span class="vigilante-search-shortcut" aria-hidden="true">/</span>
                    </div>
                    <div id="vigilante-settings-search-results" class="vigilante-search-results" hidden role="listbox"></div>
                </div>
            </div>

            <?php if ( is_multisite() && ! Vigilante_Settings::network_config_active() && ! Vigilante_Network_Config::active_on_main_site() ) : // S7: every administrator of the site sees it. ?>
            <div class="notice notice-warning inline vigilante-no-main-notice">
                <p><?php esc_html_e( 'Vigilant is not active on the main site of this network, so there is no network configuration yet. This site keeps its own settings until a network administrator activates Vigilant there.', 'vigilante' ); ?></p>
            </div>
            <?php endif; ?>

            <?php $this->render_tabs(); ?>

            <div class="vigilante-content">
                <div class="vigilante-main">
                    <?php $this->render_tab_content(); ?>
                </div>
                <?php
                // The forms of the searches of the tables of sites, outside any
                // form of the settings (render_sites_block()).
                foreach ( $this->search_forms as $vg_form => $vg_tab ) :
                    ?>
                <form id="<?php echo esc_attr( $vg_form ); ?>" class="vigilante-sites-search-form" method="get" action="<?php echo esc_url( network_admin_url( 'admin.php' ) ); ?>" data-tab="<?php echo esc_attr( $vg_tab ); ?>" hidden></form>
                <?php endforeach; ?>
                <div class="vigilante-sidebar">
                    <?php $this->render_sidebar(); ?>
                </div>
            </div>
        </div>
        <?php
    }

    /**
     * Render tabs navigation
     */
    private function render_tabs() {
        $options = $this->settings->get_all_options();
        
        // Map tabs to modules
        $tab_to_module = array(
            'firewall'       => 'firewall',
            'headers'        => 'security_headers',
            'login'          => 'login_security',
            'rest-api'       => 'rest_api_security',
            'users'          => 'user_security',
            'wp-hardening'   => 'wp_hardening',
            'file-integrity' => 'file_integrity',
            'activity-log'   => 'activity_log',
        );
        ?>
        <nav class="nav-tab-wrapper vigilante-nav-tabs">
            <?php foreach ( $this->tabs as $tab_id => $tab_name ) : 
                $is_disabled = false;
                $module = isset( $tab_to_module[ $tab_id ] ) ? $tab_to_module[ $tab_id ] : null;
                if ( $module && empty( $options['modules'][ $module ] ) ) {
                    $is_disabled = true;
                }
                $is_network = $this->tab_is_network_only( $tab_id );
                if ( $is_disabled ) {
                    $vg_tab_title = __( 'Module Disabled', 'vigilante' );
                } elseif ( $is_network && current_user_can( 'manage_network_options' ) ) {
                    $vg_tab_title = __( 'Everything on this tab belongs to the network: change it in Network Admin › Vigilant.', 'vigilante' );
                } elseif ( $is_network ) {
                    $vg_tab_title = __( 'Everything on this tab belongs to the network: only a network administrator can change it.', 'vigilante' );
                } else {
                    $vg_tab_title = '';
                }
                ?>
                <a href="<?php echo esc_url( $this->tab_url( $tab_id ) ); ?>"
                   class="nav-tab <?php echo $this->current_tab === $tab_id ? 'nav-tab-active' : ''; ?> <?php echo $is_disabled ? 'vigilante-tab-disabled' : ''; ?> <?php echo $is_network ? 'vigilante-tab-network' : ''; ?>"
                   <?php if ( '' !== $vg_tab_title ) : ?>title="<?php echo esc_attr( $vg_tab_title ); ?>"<?php endif; ?>>
                    <?php echo esc_html( $tab_name ); ?>
                    <?php if ( $is_network ) : ?><span class="vigilante-tab-network-icon dashicons dashicons-networking" aria-hidden="true"></span><?php endif; ?>
                    <?php if ( $is_disabled ) : ?><span class="vigilante-tab-off">OFF</span><?php endif; ?>
                </a>
            <?php endforeach; ?>
        </nav>
        <?php
    }

    /**
     * Render current tab content
     */
    private function render_tab_content() {
        $method = 'render_tab_' . str_replace( '-', '_', $this->current_tab );

        if ( 'dashboard' !== $this->current_tab ) {
            $this->render_scope_notice();
        }

        if ( method_exists( $this, $method ) ) {
            $this->$method();
        } else {
            $this->render_tab_coming_soon();
        }
    }

    /**
     * Render coming soon placeholder
     */
    private function render_tab_coming_soon() {
        ?>
        <div class="vigilante-settings-section">
            <h2><?php esc_html_e( 'Coming Soon', 'vigilante' ); ?></h2>
            <p><?php esc_html_e( 'This section is under development.', 'vigilante' ); ?></p>
        </div>
        <?php
    }

    /**
     * Values to display for a section that this site does not control
     *
     * On a subsite the stored options are its own copy, which nothing acts on:
     * wp-config.php and .htaccess are written from the main site. Painting the
     * local copy describes a configuration that is not running, so a subsite
     * admin sees a box ticked here and the constant absent from the file, or the
     * other way round. Read the main site's values instead, which are the ones in
     * force, and fall back to the local ones if they cannot be read.
     *
     * @since 2.9.8
     *
     * @param string $section Settings section.
     * @return array
     */
    private function get_section_for_display( $section ) {
        $local = $this->settings->get_section( $section );

        // On a migrated network the stored configuration is already the
        // network's with this site's own settings on top (3.1.0).
        if ( ! $this->legacy_shared_lock() ) {
            return $local;
        }

        // shared_files_locked() is only true on multisite, where get_blog_option() exists.
        $main = Vigilante_Settings::get_main_stored();

        if ( ! is_array( $main ) || empty( $main[ $section ] ) || ! is_array( $main[ $section ] ) ) {
            return $local;
        }

        return wp_parse_args( $main[ $section ], $local );
    }

    /**
     * Whether the sections that write wp-config.php and .htaccess are read-only here
     *
     * True on a network when this is not the main site, or the user is not a
     * network administrator. See Vigilante_Settings::can_write_shared_files().
     *
     * @since 2.9.8
     *
     * @return bool
     */
    private function shared_files_locked() {
        return ! Vigilante_Settings::can_write_shared_files();
    }

    /**
     * Whether this is the main site and the user cannot change what it builds the shared files from
     *
     * See Vigilante_Settings::get_main_site_file_settings(). On a subsite those
     * settings only act on that site, so they are never locked there.
     *
     * @since 2.11.6
     *
     * @return bool
     */
    private function main_site_files_locked() {
        return $this->shared_files_locked() && Vigilante_Settings::owns_shared_files();
    }

    /**
     * Whether the 3.0.x lock of the shared file sections applies on this screen
     *
     * On a network not migrated yet the sections that build wp-config.php and
     * .htaccess are dimmed and inert for whoever cannot change those files,
     * with a notice in each. On a migrated network that is replaced by the
     * read-only network settings and the single notice of the tab
     * (network_field_locked(), S1 of the 3.1.0 sketches), and painting both
     * would dim twice and say it twice.
     *
     * @since 3.1.0
     *
     * @return bool
     */
    private function legacy_shared_lock() {
        return 'normal' === $this->screen_context() && $this->shared_files_locked();
    }

    /**
     * Whether a tab has nothing of this site on this screen
     *
     * On a site of a migrated network (the main site included), render_tabs()
     * dims these tabs and says why, the way VigIA dims a tab it cedes, so
     * nobody opens them to find every field read-only. They still open.
     * Measured on demo1 of a migrated network on 4 Dec 2026: Security Headers
     * and REST API print no field of the site (the Test button of Security
     * Headers only measures); WordPress Hardening neither, and its database
     * prefix changes only from the main site with network rights
     * (Vigilante_Database_Prefix::can_change_prefix()); Users only has the
     * account tools, which need network rights (user_actions_locked()).
     *
     * @since 3.2.0
     *
     * @param string $tab_id Tab id.
     * @return bool
     */
    private function tab_is_network_only( $tab_id ) {
        if ( 'site' !== $this->screen_context() ) {
            return false;
        }

        switch ( $tab_id ) {
            case 'headers':
            case 'rest-api':
                return true;
            case 'users':
                return $this->user_actions_locked();
            case 'wp-hardening':
                return is_wp_error( ( new Vigilante_Database_Prefix() )->can_change_prefix() );
        }

        return false;
    }

    /**
     * Whether the login address of the main site is locked on this screen
     *
     * On a network not migrated yet, for an administrator of the main site
     * without network rights, where the login screen of the subsites can be
     * closed: that address is where they all sign in (L4 of the 3.1.0
     * sketches). See Vigilante_Settings::get_main_site_file_settings().
     *
     * @since 3.1.0
     *
     * @return bool
     */
    private function main_login_url_locked() {
        $main = Vigilante_Settings::get_main_site_file_settings();

        return $this->legacy_shared_lock() && Vigilante_Settings::owns_shared_files()
            && isset( $main['login_security'] ) && in_array( 'custom_login_url', $main['login_security'], true );
    }

    /**
     * Why the Login Security switch of the main site is locked (L4 of the 3.1.0 sketches)
     *
     * Under the switch and as the answer of the switch handler, which refuses
     * it the same way.
     *
     * @since 3.1.0
     *
     * @return string
     */
    private static function login_module_lock_note() {
        return __( 'On the main site of this network, the login screen of the subsites depends on this module, so only a network administrator can switch it.', 'vigilante' );
    }

    /**
     * The label that says whose a setting is, on a network (3.1.0)
     *
     * Network: one value for every site, changed in the network admin. This
     * site: the site's own. Each site: in the network admin, a setting every
     * site keeps for itself. Nothing on a single site or a network not
     * migrated yet. Labels of S1 and R3 of the 3.1.0 sketches.
     *
     * In the network admin everything is the network's, so "Network" says
     * nothing there and is not printed; only "Each site" marks what is not
     * (Fernando, 19 Nov 2026, on the first review in a browser). On a site
     * it stays: it is what says which settings that site cannot change.
     *
     * @since 3.1.0
     *
     * @param string $scope 'network', 'site' or 'each'.
     */
    private function render_scope_badge( $scope ) {
        $context = $this->screen_context();

        if ( 'normal' === $context ) {
            return;
        }

        if ( 'site' === $scope && 'network' === $context ) {
            $scope = 'each';
        }

        if ( 'network' === $scope && 'network' === $context ) {
            return;
        }

        $labels = array(
            'network' => array( __( 'Network', 'vigilante' ), 'networking' ),
            'site'    => array( __( 'This site', 'vigilante' ), 'admin-home' ),
            'each'    => array( __( 'Each site', 'vigilante' ), 'admin-multisite' ),
        );

        if ( ! isset( $labels[ $scope ] ) ) {
            return;
        }

        printf(
            '<span class="vigilante-scope-badge vigilante-scope-badge--%1$s"><span class="dashicons dashicons-%2$s" aria-hidden="true"></span>%3$s</span>',
            esc_attr( $scope ),
            esc_attr( $labels[ $scope ][1] ),
            esc_html( $labels[ $scope ][0] )
        );
    }

    /**
     * The one notice of a tab of a site of a migrated network (S1 of the 3.1.0 sketches)
     *
     * Replaces the notice that each locked section carried in 3.0.x.
     *
     * @since 3.1.0
     */
    private function render_scope_notice() {
        if ( 'site' !== $this->screen_context() ) {
            return;
        }
        ?>
        <div class="notice notice-info inline vigilante-scope-notice">
            <?php if ( current_user_can( 'manage_network_options' ) ) : // G1: the same notice, with the place where they are changed. ?>
            <p>
                <?php
                printf(
                    /* translators: %s: link to the Vigilant screens of the network admin */
                    esc_html__( 'Settings marked Network apply to every site and only a network administrator can change them, in %s. Settings marked This site belong to this site only.', 'vigilante' ),
                    '<a href="' . esc_url( network_admin_url( 'admin.php?page=vigilante' ) ) . '">' . esc_html__( 'Network Admin › Vigilant', 'vigilante' ) . '</a>'
                );
                ?>
            </p>
            <?php else : ?>
            <p><?php esc_html_e( 'Settings marked Network apply to every site and only a network administrator can change them. Settings marked This site belong to this site only.', 'vigilante' ); ?></p>
            <?php endif; ?>
        </div>
        <?php
    }

    /**
     * The confirmation of "Add your IP address to the IP Whitelist" (S2, B145)
     *
     * Shorter everywhere since 3.1.0, and true for each kind of site: on a
     * subsite the list only exempts from the checks that run in PHP, because
     * the server rules in .htaccess are the network's and use the main site's
     * list.
     *
     * @since 3.1.0
     *
     * @return string
     */
    private function own_ip_confirm_text() {
        if ( ! is_multisite() ) {
            /* translators: %s: the IP address of the current administrator */
            return __( 'Add %s to the IP Whitelist? It will skip every firewall check, rate limiting included. Save the settings to apply it.', 'vigilante' );
        }

        if ( Vigilante_Settings::owns_shared_files() ) {
            /* translators: %s: the IP address of the current administrator */
            return __( 'Add %s to this site\'s IP Whitelist? It will skip the firewall checks on this site, rate limiting included, and the server rules of the whole network. Save the settings to apply it.', 'vigilante' );
        }

        /* translators: %s: the IP address of the current administrator */
        return __( 'Add %s to this site\'s IP Whitelist? It will skip the PHP firewall checks on this site, rate limiting included, but not the server rules, which use the main site\'s list. Save the settings to apply it.', 'vigilante' );
    }

    /**
     * What the save button of a form says on this screen
     *
     * Each screen says what it saves (R3 and S1 of the 3.1.0 sketches).
     *
     * @since 3.1.0
     *
     * @return string
     */
    private function save_button_label() {
        $context = $this->screen_context();

        if ( 'network' === $context ) {
            return __( 'Save network settings', 'vigilante' );
        }

        if ( 'site' === $context ) {
            return __( 'Save site settings', 'vigilante' );
        }

        return __( 'Save Settings', 'vigilante' );
    }

    /**
     * The save and reset buttons at the foot of a settings form
     *
     * On a site of a migrated network a form saves only the site's own
     * settings, and only four forms have a field for one: the IP and
     * User-Agent lists, the login address, the addresses left out of the
     * Security Audit and the extra alert recipients. The other forms are read-
     * only there, so they get no button (S4). Reset to Defaults is not offered
     * on a site either: what it could reset there are lists, and resetting
     * keeps lists, so it would do nothing (S1, the S14 pattern).
     *
     * @since 3.1.0
     *
     * @param string $section The form's section of vigilante_options.
     */
    private function render_form_buttons( $section ) {
        $context = $this->screen_context();

        if ( 'site' === $context && ! in_array( $section, array( 'firewall', 'login_security', 'activity_log', 'email' ), true ) ) {
            return;
        }

        // A closed subsite has no field of its own left on this form: its login
        // URL gives way to the address of the main site (L2, phase 4).
        if ( 'site' === $context && 'login_security' === $section && Vigilante_Login_Security::subsite_login_closed() ) {
            return;
        }

        $label = $this->save_button_label();
        ?>
        <p class="submit vigilante-submit-buttons">
            <button type="submit" class="button button-primary vigilante-save-btn" data-original-text="<?php echo esc_attr( $label ); ?>">
                <?php echo esc_html( $label ); ?>
            </button>
            <?php if ( 'site' !== $context ) : ?>
            <button type="button" class="button vigilante-reset-section-btn" data-original-text="<?php esc_attr_e( 'Reset to Defaults', 'vigilante' ); ?>">
                <?php esc_html_e( 'Reset to Defaults', 'vigilante' ); ?>
            </button>
            <?php endif; ?>
        </p>
        <?php
    }

    /**
     * Whether this user may not clear the main site's Security Audit (H4)
     *
     * On a network the main site's log is where the actions of the network
     * administrator are recorded, so clearing it takes network rights; its
     * retention is a network setting since 3.1.0. Written with both calls in
     * plain sight for the surface inventory (class-robots-txt.php:650 recipe).
     *
     * @since 3.1.0
     *
     * @return bool
     */
    private function main_log_locked() {
        return is_multisite() && Vigilante_Settings::owns_shared_files() && ! current_user_can( 'manage_network_options' );
    }

    /**
     * Whether a field is a network setting seen from a site, and so read-only
     *
     * On a site of a migrated network, the main site included, only the
     * per-site settings are edited (Vigilante_Settings::get_site_keys()); the
     * rest is the network's, and only the network admin changes it (decision 4
     * of the 3.1.0 plan). The forms print disabled() with this for every field,
     * so a disabled control is not sent and a save of the site's own lists
     * does not look like an attempt to change the network. What is stored is
     * still decided by Vigilante_Settings::store().
     *
     * @since 3.1.0
     *
     * @param string $name Field name as the form prints it.
     * @return bool
     */
    public function network_field_locked( $name ) {
        if ( 'site' !== $this->screen_context() ) {
            return false;
        }

        if ( ! Vigilante_Settings::is_site_field( $name ) ) {
            return true;
        }

        // A per-site setting this user may not write here: on the main site
        // the two whitelists also build the .htaccess rules of every site, so
        // they still need network rights there (R3).
        $path = str_replace( array( '][', '[', ']' ), array( '.', '.', '' ), preg_replace( '/\[\]$/', '', (string) $name ) );

        return ! Vigilante_Settings::may_write_site_key( $path );
    }

    /**
     * The roles this site asks for a second factor, read the way the login reads them
     *
     * Vigilante_Settings::two_factor_site_requires(): administrator and editor
     * when the setting is missing, and nobody when it is an empty list. The list
     * of accounts without the app and the closing of sessions used to start from
     * administrator alone in both cases (cross review of 3.0.14).
     *
     * @since 3.0.14
     *
     * @param array $two_factor The two_factor settings of this site.
     * @return string[]
     */
    private function totp_enforced_roles( $two_factor ) {
        if ( ! isset( $two_factor['enforced_roles'] ) ) {
            return array( 'administrator', 'editor' );
        }

        return array_values( array_filter( (array) $two_factor['enforced_roles'], 'is_string' ) );
    }

    /**
     * Where an account stands with the authenticator app it has to set up, or null when it does not have to
     *
     * Asked the way the login asks: a second factor is required of the account,
     * every site that asks wants an app (Vigilante_Settings::two_factor_app_setup_due())
     * and it has no enrolment. Shared by the list of the 2FA tab and by the
     * handler of its Send reminder button, so the button can only reach an
     * account the list would show (#89, 3.0.14).
     *
     * @since 3.0.14
     *
     * @param WP_User|false|null $user The account.
     * @return array|null { string state: expired, grace or not_started; int ends: end of the grace period, 0 when it has not started }
     */
    private function totp_setup_state( $user ) {
        if ( ! ( $user instanceof WP_User ) || ! $user->ID ) {
            return null;
        }

        if ( ! Vigilante_Settings::two_factor_required_for( $user ) || ! Vigilante_Settings::two_factor_app_setup_due( $user ) ) {
            return null;
        }

        $row = $this->database->get_totp_data( $user->ID );
        if ( $row && ! empty( $row['is_configured'] ) ) {
            return null;
        }

        // The grace period starts at the first login that completes.
        if ( ! $row || empty( $row['grace_period_expires'] ) ) {
            return array(
                'state' => 'not_started',
                'ends'  => 0,
            );
        }

        $ends = (int) strtotime( $row['grace_period_expires'] );

        return array(
            'state' => $ends > time() ? 'grace' : 'expired',
            'ends'  => $ends,
        );
    }

    /**
     * The accounts that have to use the authenticator app and have not set it up (#89)
     *
     * Asked by Marco in the support forum: the administrator could not see which
     * accounts were in that situation, nor when their grace period ended. The
     * accounts of the enforced roles of this site are looked at, the first
     * TOTP_PENDING_SCAN of them by login. All the ones found are put in order,
     * the ones whose grace period has ended first, then the ones still in it by
     * the date it ends, then the ones that have not logged in yet, and the first
     * TOTP_PENDING_SHOWN are listed: the most urgent, whatever their login.
     * Measured on 18 Nov 2026 with 300 such editors: 33 ms and 305 queries on a
     * single site.
     *
     * @since 3.0.14
     *
     * @param array $two_factor The two_factor settings of this site.
     * @return array { array rows, int more: not shown, array counts by state, bool capped: not every account was looked at, int checked }
     */
    private function totp_accounts_without_app( $two_factor ) {
        $result = array(
            'rows'    => array(),
            'more'    => 0,
            'counts'  => array(
                'expired'     => 0,
                'grace'       => 0,
                'not_started' => 0,
            ),
            'capped'  => false,
            'checked' => 0,
        );

        $roles = $this->totp_enforced_roles( $two_factor );
        if ( empty( $roles ) ) {
            return $result;
        }
        $excluded = isset( $two_factor['excluded_users'] ) ? array_filter( array_map( 'absint', (array) $two_factor['excluded_users'] ) ) : array();

        $args = array(
            'role__in'    => $roles,
            'number'      => self::TOTP_PENDING_SCAN,
            'orderby'     => 'login',
            'count_total' => true,
        );
        if ( ! empty( $excluded ) ) {
            // phpcs:ignore WordPressVIPMinimum.Performance.WPQueryParams.PostNotIn_exclude -- Small excluded users list from settings.
            $args['exclude'] = $excluded;
        }

        $query             = new WP_User_Query( $args );
        $users             = $query->get_results();
        $result['checked'] = count( $users );
        $result['capped']  = (int) $query->get_total() > count( $users );

        foreach ( $users as $user ) {
            $state = $this->totp_setup_state( $user );
            if ( null === $state ) {
                continue;
            }
            $result['counts'][ $state['state'] ]++;
            $result['rows'][] = array(
                'user'  => $user,
                'state' => $state['state'],
                'ends'  => $state['ends'],
            );
        }

        $order = array(
            'expired'     => 0,
            'grace'       => 1,
            'not_started' => 2,
        );
        usort(
            $result['rows'],
            static function ( $a, $b ) use ( $order ) {
                if ( $order[ $a['state'] ] !== $order[ $b['state'] ] ) {
                    return $order[ $a['state'] ] - $order[ $b['state'] ];
                }
                return $a['ends'] - $b['ends'];
            }
        );

        $result['more'] = max( 0, count( $result['rows'] ) - self::TOTP_PENDING_SHOWN );
        $result['rows'] = array_slice( $result['rows'], 0, self::TOTP_PENDING_SHOWN );

        return $result;
    }

    /**
     * Sentence added to a bulk change when some settings were left as they were
     *
     * Importing a file, applying a preset and restoring the defaults touch every
     * section at once, so the user is told that the shared file settings did
     * not move.
     *
     * @since 2.11.6
     *
     * @return string Empty when the user can change every setting.
     */
    private function locked_file_settings_message() {
        // On a migrated network the lists of locked settings decide nothing:
        // what the write left out is what store() refused (3.1.0).
        if ( Vigilante_Settings::network_config_active() ) {
            $report = Vigilante_Settings::last_store_report();
            return empty( $report['refused'] ) ? '' : ' ' . Vigilante_Settings::get_network_refused_notice();
        }

        if ( ! Vigilante_Settings::get_locked_file_settings() ) {
            return '';
        }

        return ' ' . __( 'The settings that end up in wp-config.php or .htaccess were left as they were.', 'vigilante' ) . ' ' . Vigilante_Settings::get_shared_files_notice();
    }

    /**
     * Why wp-config.php cannot be changed right now, if it cannot
     *
     * Only the two reasons that can be read without trying to write: the file
     * is not where Vigilant looks for it, or it is not writable. The others
     * (a block that lost a marker, a file that does not look whole) come out
     * of apply_security_constants() when somebody saves, and that answer is
     * what note_wpconfig_write() reports then.
     *
     * Asked with wp_is_writable() and not through the writer: its
     * is_wpconfig_writable() starts WP_Filesystem(), which creates and removes
     * a test file in wp-content on every call, and this runs on every view of
     * the Dashboard. It is also the truer answer where WordPress writes over
     * FTP, whose is_writable() says yes to everything.
     *
     * These readers live here and not in Vigilante_Wpconfig_Security on
     * purpose: they only read, and that file is left as it is.
     *
     * @since 3.0.6
     *
     * @return WP_Error|null Null when neither of the two stands in the way.
     */
    private function wpconfig_write_blocker() {
        // WordPress also loads a wp-config.php kept one folder above; the
        // writer only knows the one next to WordPress.
        if ( ! file_exists( ABSPATH . 'wp-config.php' ) ) {
            return new WP_Error( 'no_config', __( 'wp-config.php is not in the WordPress folder, which is where Vigilant looks for it', 'vigilante' ) );
        }

        if ( ! wp_is_writable( ABSPATH . 'wp-config.php' ) ) {
            return new WP_Error( 'not_writable', __( 'wp-config.php is not writable', 'vigilante' ) );
        }

        return null;
    }

    /**
     * What the settings ask for that wp-config.php does not say, and the other way round
     *
     * Read from the file and not from the settings: the constants that the
     * block in the file defines, against the ones generate_constants() would
     * write now. Comments, the date and the version of the block stay out of
     * the comparison, so a block written by an older version counts as up to
     * date for as long as it defines the same.
     *
     * @since 3.0.6
     *
     * @param Vigilante_Wpconfig_Security $wpconfig  The writer, built with the settings to compare with.
     * @param bool                        $module_on Whether WP Hardening is on, which is when the block belongs in the file.
     * @return array {
     *     @type string[] $missing Constants the settings ask for that the file does not define that way.
     *     @type string[] $stale   Constants the block still defines and the settings no longer ask for.
     * }
     */
    private function wpconfig_pending_constants( $wpconfig, $module_on ) {
        $wanted = $module_on ? $this->wpconfig_defines_in( $wpconfig->generate_constants() ) : array();
        $found  = $this->wpconfig_defines_in( $this->wpconfig_block_in_file() );

        $missing = array();
        foreach ( $wanted as $name => $value ) {
            if ( isset( $found[ $name ] ) && $found[ $name ] === $value ) {
                continue;
            }

            // In force anyway, whoever defines it. WordPress gives WP_DEBUG and
            // FORCE_SSL_ADMIN a value of its own and a site may define any of
            // these by hand, so on a file Vigilant never wrote, saying "not
            // applied" of them would be false.
            if ( defined( $name ) && ( 'true' === $value ) === (bool) constant( $name ) ) {
                continue;
            }

            $missing[] = $name;
        }

        return array(
            'missing' => $missing,
            'stale'   => array_values( array_diff( array_keys( $found ), array_keys( $wanted ) ) ),
        );
    }

    /**
     * The constants block of Vigilant as it stands in wp-config.php
     *
     * Only the block is kept: the rest of the file, with its secrets, is not
     * stored, shown or passed on.
     *
     * @since 3.0.6
     *
     * @return string Empty when there is no file, it cannot be read or it has no block.
     */
    private function wpconfig_block_in_file() {
        if ( ! is_readable( ABSPATH . 'wp-config.php' ) ) {
            return '';
        }

        $content = file_get_contents( ABSPATH . 'wp-config.php' );
        if ( ! is_string( $content ) ) {
            return '';
        }

        return $this->wpconfig_block_in( $content );
    }

    /**
     * The constants block of Vigilant inside a wp-config.php
     *
     * Under either of the two markers the block has had: a site that comes
     * from before the plugin changed its name, and whose file cannot be
     * written since, still carries the old one.
     *
     * @since 3.0.6
     *
     * @param string $content wp-config.php content.
     * @return string Empty when it has no block.
     */
    private function wpconfig_block_in( $content ) {
        $markers = array(
            Vigilante_Wpconfig_Security::MARKER_START     => Vigilante_Wpconfig_Security::MARKER_END,
            Vigilante_Wpconfig_Security::OLD_MARKER_START => Vigilante_Wpconfig_Security::OLD_MARKER_END,
        );

        foreach ( $markers as $marker_start => $marker_end ) {
            $start = strpos( $content, $marker_start );
            if ( false === $start ) {
                continue;
            }

            // A block that lost its END still defines what follows its BEGIN.
            $end = strpos( $content, $marker_end, $start );

            return false === $end ? substr( $content, $start ) : substr( $content, $start, $end - $start );
        }

        return '';
    }

    /**
     * The constants a piece of PHP defines as true or false, by name
     *
     * Takes both shapes the block has had: the bare define() and the one
     * wrapped in "if ( ! defined() )". A commented line does not count.
     *
     * @since 3.0.6
     *
     * @param string $php PHP source.
     * @return array Constant name => 'true' or 'false'.
     */
    private function wpconfig_defines_in( $php ) {
        $defines = array();
        $pattern = '/^[ \t]*(?:if\s*\(\s*!\s*defined\s*\(\s*[\'"][A-Z_]+[\'"]\s*\)\s*\)\s*\{?\s*)?define\s*\(\s*[\'"]([A-Z_]+)[\'"]\s*,\s*(true|false)\s*\)/mi';

        // The constants the block of Vigilant can carry, as listed in
        // Vigilante_Wpconfig_Security::$managed_constants. A block that lost
        // its END is read to the end of the file, and what the site defines
        // there is none of Vigilant's business.
        $managed = array( 'DISALLOW_FILE_EDIT', 'DISALLOW_FILE_MODS', 'FORCE_SSL_ADMIN', 'FORCE_SSL_LOGIN', 'WP_DEBUG', 'WP_DEBUG_LOG', 'WP_DEBUG_DISPLAY', 'SCRIPT_DEBUG', 'DISABLE_WP_CRON' );

        if ( preg_match_all( $pattern, (string) $php, $matches, PREG_SET_ORDER ) ) {
            foreach ( $matches as $match ) {
                $name = strtoupper( $match[1] );
                if ( in_array( $name, $managed, true ) ) {
                    $defines[ $name ] = strtolower( $match[2] );
                }
            }
        }

        return $defines;
    }

    /**
     * Note a write to wp-config.php that did not happen
     *
     * Until 3.0.5 the answer of apply_security_constants() and of
     * remove_constants() was thrown away here: with a wp-config.php that could
     * not be written the save said "Settings saved successfully" and the
     * constants never reached the file.
     *
     * A file that already says what the settings ask for is not reported.
     * Saving any section of the Dashboard switches goes through here, and
     * some sites keep wp-config.php read-only on purpose.
     *
     * @since 3.0.6
     *
     * @param Vigilante_Wpconfig_Security $wpconfig  The writer that was used.
     * @param mixed                       $result    What it returned.
     * @param bool                        $module_on Whether WP Hardening is on.
     */
    private function note_wpconfig_write( $wpconfig, $result, $module_on ) {
        if ( true === $result ) {
            return;
        }

        // A site of a network that does not own the shared files has its own notice.
        if ( is_wp_error( $result ) && 'network_not_owner' === $result->get_error_code() ) {
            return;
        }

        $pending = $this->wpconfig_pending_constants( $wpconfig, $module_on );
        if ( empty( $pending['missing'] ) && empty( $pending['stale'] ) ) {
            return;
        }

        // The reason comes from the same place the notice of the tab reads it.
        $blocker = $this->wpconfig_write_blocker();
        $error   = is_wp_error( $blocker ) ? $blocker : $result;

        $this->file_write_failures['wp-config.php'] = array(
            'names'  => array_merge( $pending['missing'], $pending['stale'] ),
            'code'   => is_wp_error( $error ) ? $error->get_error_code() : 'write_failed',
            'reason' => is_wp_error( $error ) ? $error->get_error_message() : __( 'Failed to write wp-config.php', 'vigilante' ),
        );
    }

    /**
     * What a save could not put into wp-config.php, said apart from what it did save
     *
     * It goes in a notice of its own, next to the usual "Settings saved
     * successfully" and not inside it. Two earlier wordings in one message
     * read wrong (Fernando, 13 Oct 2026): first as two answers contradicting
     * each other, then as if the whole tab had to go into that file. What is
     * saved and what was not applied are two things, and it names the second.
     *
     * @since 3.0.6
     *
     * @return string Empty when everything that had to be written was written. Escaped: the page prints it as HTML.
     */
    private function wpconfig_not_written_notice() {
        if ( empty( $this->file_write_failures['wp-config.php'] ) ) {
            return '';
        }

        $failure = $this->file_write_failures['wp-config.php'];
        $text    = $this->wpconfig_not_applied_sentence( $failure['code'], $failure['names'] );

        if ( 'not_writable' === $failure['code'] ) {
            $text .= ' ' . __( 'Make the file writable and save again.', 'vigilante' );
        } else {
            $text .= ' ' . rtrim( $failure['reason'], '.' ) . '.';
        }

        return esc_html( $text );
    }

    /**
     * The recommendation of the Dashboard for settings that wp-config.php did not take
     *
     * It has to be understood away from the tab: the sentence of the save,
     * "Not applied because wp-config.php is not writable: X", read there as
     * a riddle (Fernando, 13 Oct 2026). So it says which tab the settings are
     * in, with the name the tab has on screen and calling it a tab: in Spanish
     * that name is "WordPress", and "these WordPress settings" said nothing.
     *
     * @since 3.0.6
     *
     * @param array $problem What wpconfig_write_problem() returned, with something pending.
     * @return string Not escaped.
     */
    private function wpconfig_recommendation( $problem ) {
        $names = implode( ', ', array_merge( $problem['missing'], $problem['stale'] ) );

        if ( 'not_writable' === $problem['code'] ) {
            return sprintf(
                /* translators: 1: name of a settings tab, WP Hardening. 2: comma separated names of PHP constants, such as DISALLOW_FILE_EDIT */
                __( 'wp-config.php is not writable, so these settings of the %1$s tab are not applied: %2$s.', 'vigilante' ),
                __( 'WP Hardening', 'vigilante' ),
                $names
            );
        }

        return sprintf(
            /* translators: 1: name of a settings tab, WP Hardening. 2: comma separated names of PHP constants, such as DISALLOW_FILE_EDIT */
            __( 'Vigilant cannot change wp-config.php, so these settings of the %1$s tab are not applied: %2$s.', 'vigilante' ),
            __( 'WP Hardening', 'vigilante' ),
            $names
        );
    }

    /**
     * Note a write to .htaccess that did not happen
     *
     * Not for a server that does not read .htaccess, which has nothing to
     * write, nor for somebody who cannot change the file. The writers ask
     * whether the file is writable before they ask whose it is, so on a
     * network the administrator of a subsite got "not_writable" back and was
     * told to make writable a file that is not theirs to touch (the medium
     * finding of the cross review, 13 Oct 2026).
     *
     * @since 3.0.6
     *
     * @param mixed $result What apply_rules() or remove_rules() returned.
     */
    private function note_htaccess_write( $result ) {
        if ( ! is_wp_error( $result ) || $this->shared_files_locked() ) {
            return;
        }

        $code = $result->get_error_code();

        if ( in_array( $code, array( 'not_apache', 'network_not_owner' ), true ) ) {
            return;
        }

        $this->file_write_failures['.htaccess'] = array(
            'names'  => array(),
            'code'   => $code,
            'reason' => $result->get_error_message(),
        );
    }

    /**
     * Whether .htaccess is where Vigilant writes its rules on this server and cannot be written
     *
     * Asked with wp_is_writable(), like wp-config.php and for the same reason:
     * see wpconfig_write_blocker(). With no .htaccess yet, what counts is the
     * folder it would be created in.
     *
     * @since 3.0.6
     *
     * @return bool False on a server that does not read .htaccess, and to a user who cannot change the file.
     */
    private function htaccess_not_writable() {
        if ( $this->shared_files_locked() ) {
            return false;
        }

        require_once VIGILANTE_INCLUDES_DIR . 'class-htaccess-manager.php';

        if ( ! Vigilante_Htaccess_Manager::get_instance()->is_apache() ) {
            return false;
        }

        $htaccess = ABSPATH . '.htaccess';

        return ! wp_is_writable( file_exists( $htaccess ) ? $htaccess : ABSPATH );
    }

    /**
     * Print the notice of a .htaccess that cannot be written
     *
     * Always the same sentence for as long as it lasts, in the sections whose
     * settings end up in that file. Unlike the one of wp-config.php it does
     * not say what is pending: the two blocks are not compared with the file
     * here.
     *
     * @since 3.0.6
     */
    private function render_htaccess_write_notice() {
        if ( ! $this->htaccess_not_writable() ) {
            return;
        }
        ?>
        <div class="notice notice-warning inline vigilante-htaccess-not-written" style="margin:10px 0 16px;padding:8px 12px;">
            <p style="margin:0;"><strong><?php esc_html_e( '.htaccess is not writable, so changes to the settings below are not applied until it is.', 'vigilante' ); ?></strong></p>
        </div>
        <?php
    }

    /**
     * What the answer of a save carries about wp-config.php and .htaccess, besides its usual message
     *
     * Two things, and only when there is something to say:
     *
     * - 'not_written', the second notice. What could not be written to
     *   wp-config.php, after any save. After a save of WP Hardening with the
     *   file not writable and nothing left to write, that the file still
     *   cannot be written: without it, ticking a box gave the notice and
     *   unticking it gave only "Settings saved", as if the problem had gone
     *   (Fernando, 13 Oct 2026). And a .htaccess that was not written, for
     *   lack of permission or for any other reason its writer gives, after
     *   saving the Firewall or the Security Headers tab or moving the switch
     *   of one of those two modules: every module switch rewrites the blocks,
     *   and the one of the activity log has nothing to say about them.
     * - 'wpconfig_notice', the notice of the wp-config.php section as it stands
     *   after this save. The tab is not reloaded after saving, and the one it
     *   was painted with would go on naming what the previous save left behind.
     *
     * @since 3.0.6
     *
     * @param string   $section Section that was saved.
     * @param string[] $toggled Modules whose switch was moved, when the section is 'modules'.
     * @return array Empty when there is nothing to add. Its texts are escaped: the page prints them as HTML.
     */
    private function save_file_notices( $section, $toggled = array() ) {
        $extras = array();
        $second = array();

        $not_written = $this->wpconfig_not_written_notice();

        if ( 'wp_hardening' === $section ) {
            $this->wpconfig_problem = false;
            $problem                = $this->wpconfig_write_problem();

            ob_start();
            $this->render_wpconfig_write_notice();
            $extras['wpconfig_notice'] = (string) ob_get_clean();

            if ( '' === $not_written && null !== $problem && ! $problem['pending'] && 'not_writable' === $problem['code'] ) {
                $not_written = esc_html__( 'wp-config.php is not writable: nothing is pending now, but the next change to its settings will not be applied.', 'vigilante' );
            }
        }

        if ( '' !== $not_written ) {
            $second[] = $not_written;
        }

        $about_htaccess = in_array( $section, array( 'firewall', 'security_headers' ), true )
            || ( 'modules' === $section && array_intersect( array( 'firewall', 'security_headers' ), (array) $toggled ) );

        if ( $about_htaccess && ! empty( $this->file_write_failures['.htaccess'] ) ) {
            if ( 'not_writable' === $this->file_write_failures['.htaccess']['code'] ) {
                $second[] = esc_html__( '.htaccess is not writable, so the server rules were not updated. Make the file writable and save again.', 'vigilante' );
            } else {
                $second[] = esc_html(
                    sprintf(
                        /* translators: %s: the reason, one sentence, such as "A Vigilant block in .htaccess is missing one of its markers, so the file was left as it is." */
                        __( 'The server rules in .htaccess were not updated: %s', 'vigilante' ),
                        rtrim( $this->file_write_failures['.htaccess']['reason'], '.' ) . '.'
                    )
                );
            }
        }

        if ( ! empty( $second ) ) {
            $extras['not_written'] = implode( '<br>', $second );
        }

        return $extras;
    }

    /**
     * One sentence for what a save could not put into wp-config.php
     *
     * It names the constants: the checkboxes of the section carry them.
     *
     * @since 3.0.6
     *
     * @param string   $code  Why the file cannot be changed.
     * @param string[] $names The constants that were left as they were.
     * @return string Not escaped.
     */
    private function wpconfig_not_applied_sentence( $code, $names ) {
        if ( 'not_writable' === $code ) {
            return sprintf(
                /* translators: %s: comma separated names of PHP constants, such as DISALLOW_FILE_EDIT */
                __( 'Not applied because wp-config.php is not writable: %s.', 'vigilante' ),
                implode( ', ', (array) $names )
            );
        }

        return sprintf(
            /* translators: %s: comma separated names of PHP constants, such as DISALLOW_FILE_EDIT */
            __( 'Not applied because Vigilant cannot change wp-config.php: %s.', 'vigilante' ),
            implode( ', ', (array) $names )
        );
    }

    /**
     * Whether wp-config.php cannot be changed, and what it is missing because of it
     *
     * Worked out from the file on every page that shows it, with nothing
     * stored: it also covers the writes nobody was there to be told about
     * (activation and the migrations after an update), and it goes away by
     * itself once the file can be written.
     *
     * It is reported whether or not the file already says what the settings
     * ask for. The first version kept quiet while it did, and the notice came
     * and went as a checkbox was ticked and unticked: better to say it before
     * somebody saves for nothing (Fernando, 13 Oct 2026). 'pending' tells the
     * two apart, and only that one reaches the Dashboard.
     *
     * @since 3.0.6
     *
     * @return array|null Null when the file can be changed, to a user who
     *                    cannot change it, and with WP Hardening off and
     *                    nothing of it left in the file.
     */
    private function wpconfig_write_problem() {
        if ( false !== $this->wpconfig_problem ) {
            return $this->wpconfig_problem;
        }

        $this->wpconfig_problem = null;

        if ( $this->shared_files_locked() ) {
            return null;
        }

        // The Dashboard recommendations are also asked for by code that built
        // this object without its constructor and loaded only what it needed.
        if ( ! $this->settings instanceof Vigilante_Settings ) {
            return null;
        }

        require_once VIGILANTE_INCLUDES_DIR . 'class-wpconfig-security.php';

        $wpconfig = new Vigilante_Wpconfig_Security( $this->settings );
        $blocker  = $this->wpconfig_write_blocker();

        if ( ! is_wp_error( $blocker ) ) {
            return null;
        }

        $module_on = $this->settings->is_module_enabled( 'wp_hardening' );
        $pending   = $this->wpconfig_pending_constants( $wpconfig, $module_on );
        $is_behind = ! empty( $pending['missing'] ) || ! empty( $pending['stale'] );

        if ( ! $module_on && ! $is_behind ) {
            return null;
        }

        $this->wpconfig_problem = array(
            'code'    => $blocker->get_error_code(),
            'reason'  => $blocker->get_error_message(),
            'missing' => $pending['missing'],
            'stale'   => $pending['stale'],
            'pending' => $is_behind,
        );

        return $this->wpconfig_problem;
    }

    /**
     * Print the notice of a wp-config.php that cannot be changed
     *
     * One paragraph. In red while the file is behind the settings, with what
     * is missing; in amber while it only could not take a change.
     *
     * @since 3.0.6
     */
    private function render_wpconfig_write_notice() {
        $problem = $this->wpconfig_write_problem();
        if ( null === $problem ) {
            return;
        }

        if ( 'not_writable' === $problem['code'] ) {
            $headline = __( 'wp-config.php is not writable, so changes to the settings below are not applied until it is.', 'vigilante' );
        } else {
            $headline = sprintf(
                /* translators: %s: the reason, one sentence, such as "wp-config.php is not in the WordPress folder, which is where Vigilant looks for it." */
                __( 'Vigilant cannot change wp-config.php, so changes to the settings below are not applied: %s', 'vigilante' ),
                rtrim( $problem['reason'], '.' ) . '.'
            );
        }

        $details = array();

        if ( ! empty( $problem['missing'] ) ) {
            $details[] = sprintf(
                /* translators: %s: comma separated names of PHP constants, such as DISALLOW_FILE_EDIT */
                __( 'Not written yet: %s.', 'vigilante' ),
                implode( ', ', $problem['missing'] )
            );
        }

        if ( ! empty( $problem['stale'] ) ) {
            $details[] = sprintf(
                /* translators: %s: comma separated names of PHP constants, such as DISALLOW_FILE_EDIT */
                __( 'Still in the file although switched off here: %s.', 'vigilante' ),
                implode( ', ', $problem['stale'] )
            );
        }

        if ( $problem['pending'] && 'not_writable' === $problem['code'] ) {
            $details[] = __( 'Make the file writable and save again.', 'vigilante' );
        }
        ?>
        <div class="notice <?php echo $problem['pending'] ? 'notice-error' : 'notice-warning'; ?> inline vigilante-wpconfig-not-written" style="margin:10px 0 16px;padding:8px 12px;">
            <p style="margin:0;"><strong><?php echo esc_html( $headline ); ?></strong> <?php echo esc_html( implode( ' ', $details ) ); ?></p>
        </div>
        <?php
    }

    /**
     * Print the shared-files notice for a section that cannot be edited here
     *
     * @since 2.9.8
     */
    private function render_shared_files_notice() {
        if ( ! $this->legacy_shared_lock() ) {
            return;
        }
        ?>
        <div class="notice notice-info inline" style="margin:10px 0 16px;padding:8px 12px;">
            <p style="margin:0;"><?php echo esc_html( Vigilante_Settings::get_shared_files_notice() ); ?></p>
        </div>
        <?php
    }

    /**
     * Acting on another user's account needs permission over that user
     *
     * Since 2.10.3 the handlers behind these tools ask for edit_user over the
     * target, which is the rule WordPress itself applies. On a network the core
     * grants edit_user only to network administrators, so for anybody else these
     * controls do nothing. Better to say so than to paint a button that silently
     * skips every user.
     *
     * @since 2.10.4
     * @return bool
     */
    private function forwarded_chain_readings() {
        // Shown, not decided on: the firewall resolves the address elsewhere.
        $chain = Vigilante_IP_Utils::trusted_forwarded_for();

        if ( '' === $chain ) {
            return array();
        }

        // The same count decides whether the tab offers the administrator's
        // address for the whitelist (Vigilante_IP_Utils::whitelist_offer_blocker()).
        $public = Vigilante_IP_Utils::chain_public_entries( $chain );

        if ( count( $public ) < 2 ) {
            return array();
        }

        return array(
            'now'    => Vigilante_IP_Utils::client_from_chain( $chain ),
            'before' => $public[0],
        );
    }

    /**
     * Whether the user tools of this screen are out of reach for this user
     *
     * @return bool
     */
    private function user_actions_locked() {
        // On a single site edit_user maps to edit_users, which a custom role with
        // manage_options may lack: since 2.11.8 approving and rejecting a pending
        // registration ask for it, so the buttons have to say so there too.
        return is_multisite() ? ! current_user_can( 'manage_network_users' ) : ! current_user_can( 'edit_users' );
    }

    /**
     * Print the notice for user tools that cannot be used from this site
     *
     * @since 2.10.4
     */
    private function render_user_actions_notice() {
        if ( ! $this->user_actions_locked() ) {
            return;
        }
        ?>
        <div class="notice notice-info inline" style="margin:10px 0 16px;padding:8px 12px;">
            <?php if ( is_multisite() ) : ?>
            <p style="margin:0;"><?php esc_html_e( 'These tools act on user accounts, which on a network belong to the whole network rather than to one site. WordPress reserves that to network administrators, so they are managed from the network admin.', 'vigilante' ); ?></p>
            <?php else : ?>
            <p style="margin:0;"><?php esc_html_e( 'These tools act on other user accounts, and your role cannot edit users, so they are not available to you.', 'vigilante' ); ?></p>
            <?php endif; ?>
        </div>
        <?php
    }

    /**
     * Approving a change to the shared config files needs the network
     *
     * Since 2.11.3 the handler behind the Approve button asks for
     * manage_network_options, because the two files it approves, wp-config.php
     * and the root .htaccess, belong to the installation, and so does the
     * record of them. The button, though, went on being painted for everybody,
     * so the administrator of a subsite saw the warning, saw the button,
     * pressed it and got "Permission denied" with no explanation. That is
     * exactly what user_actions_locked() above exists to avoid, one release
     * later and one screen over. Flagged by @calzbert.
     *
     * @since 2.11.4
     * @return bool
     */
    private function critical_approval_locked() {
        return is_multisite() && ! current_user_can( 'manage_network_options' );
    }

    /**
     * What a site administrator is told about the blocks of a network
     *
     * Since 3.1.0 login lockouts and rate limit blocks cover every site of a
     * network (B146), and only a network administrator sees and lifts them.
     * Without this line the Login tab of a subsite said "No IPs are currently
     * blocked. All clear!" while addresses were blocked. Text approved by
     * Fernando on 19 Nov 2026 (F1 of the 3.1.0 mockups).
     *
     * The long form names the Network sites screen, which only exists while
     * Vigilant runs on the main site (network-wide or there): where it does
     * not, the tabs use the short form, which stays true, because a network
     * administrator lifts the blocks from the tab of any site.
     *
     * @since 3.1.0
     *
     * @param bool $short The shorter form: the answer to an unblock request,
     *                    and the line of a network without that screen.
     * @return string
     */
    public static function network_blocks_note( $short = false ) {
        if ( $short ) {
            return __( 'Blocked addresses apply to every site of the network: a network administrator unblocks them.', 'vigilante' );
        }

        return __( 'Blocked addresses apply to every site of the network. A network administrator sees and unblocks them in Network Admin › Vigilant › Network sites.', 'vigilante' );
    }

    /**
     * The weekly Security Check of a site of a network that has not run
     *
     * On a network each site keeps its own weekly check, because it probes the
     * site's own address (PLAN 4.3 of 3.1.0), and a site's scheduled tasks only
     * run when somebody visits it or its wp-cron.php is called: with a server
     * cron that only calls the main site, the check of the other sites never
     * runs. Overdue is both things at once, so that neither a site that got
     * Vigilant an hour ago nor one whose check was switched on again yesterday
     * is told it is late: the scheduled run is more than a day past due, and
     * the last scan of any kind, the button's included, is more than eight
     * days old or never happened. Text approved by Fernando on 19 Nov 2026
     * (F2 of the 3.1.0 mockups).
     *
     * @since 3.1.0
     *
     * @param array $last_scan      Result of Vigilante_Security_Analyzer::get_last_scan().
     * @param bool  $weekly_enabled Whether the weekly check is on.
     * @param int   $now            Current time, for the harness.
     * @return string The line to show, or '' when it is not late.
     */
    public static function analyzer_overdue_line( $last_scan, $weekly_enabled, $now = 0 ) {
        $now = $now ? (int) $now : time();

        if ( ! is_multisite() || ! $weekly_enabled ) {
            return '';
        }

        $next = wp_next_scheduled( 'vigilante_analyzer_weekly_scan' );

        if ( ! $next || (int) $next > $now - DAY_IN_SECONDS ) {
            return '';
        }

        $ran_at = ( is_array( $last_scan ) && ! empty( $last_scan['ran_at'] ) ) ? (int) $last_scan['ran_at'] : 0;

        if ( $ran_at > $now - 8 * DAY_IN_SECONDS ) {
            return '';
        }

        if ( ! $ran_at ) {
            return __( 'This site\'s weekly check has not run yet. On a network, a site\'s scheduled tasks only run when someone visits it or its wp-cron.php is called. Scan now runs it right away.', 'vigilante' );
        }

        return sprintf(
            /* translators: %s: relative time like "12 days" */
            __( 'Overdue: this site\'s weekly check last ran %s ago. On a network, a site\'s scheduled tasks only run when someone visits it or its wp-cron.php is called. Scan now runs it right away.', 'vigilante' ),
            human_time_diff( $ran_at, $now )
        );
    }

    /**
     * The line that replaces the Approve button where it cannot be used
     *
     * @since 2.11.4
     * @return string
     */
    private function critical_approval_notice() {
        return __( 'These files belong to the whole network rather than to this site, so a change to them is approved from the network admin.', 'vigilante' );
    }

    /**
     * Check if module is disabled and render warning
     *
     * @param string $module_key Module key.
     * @return bool True if disabled.
     */
    private function render_module_disabled_notice( $module_key ) {
        if ( $this->settings->is_module_enabled( $module_key ) ) {
            return false;
        }
        
        $module_labels = $this->settings->get_module_labels();
        $module_name = isset( $module_labels[ $module_key ] ) ? $module_labels[ $module_key ] : $module_key;
        ?>
        <?php
        // G17: on a migrated network the switch is in Network sites, and a
        // site shows it read-only.
        $context     = $this->screen_context();
        $network_url = network_admin_url( 'admin.php?page=vigilante&tab=network-sites#vigilante-section-network-modules' );
        ?>
        <div class="notice notice-warning vigilante-module-disabled-notice">
            <p>
                <strong><?php esc_html_e( 'Module Disabled', 'vigilante' ); ?></strong> - 
                <?php
                if ( 'network' === $context ) {
                    printf(
                        /* translators: %s: Module name */
                        esc_html__( 'The %s module is disabled for the whole network. Enable it in Network sites to use these settings.', 'vigilante' ),
                        esc_html( $module_name )
                    );
                } elseif ( 'site' === $context ) {
                    printf(
                        /* translators: %s: Module name */
                        esc_html__( 'The %s module is disabled for the whole network, and only a network administrator can enable it.', 'vigilante' ),
                        esc_html( $module_name )
                    );
                } else {
                    printf(
                        /* translators: %s: Module name */
                        esc_html__( 'The %s module is currently disabled. Enable it from the Dashboard to use these settings.', 'vigilante' ),
                        esc_html( $module_name )
                    );
                }
                ?>
            </p>
            <?php if ( 'normal' === $context ) : ?>
            <p>
                <a href="<?php echo esc_url( admin_url( 'admin.php?page=vigilante&tab=dashboard' ) ); ?>" class="button">
                    <?php esc_html_e( 'Go to Dashboard', 'vigilante' ); ?>
                </a>
            </p>
            <?php elseif ( 'network' === $context || current_user_can( 'manage_network_options' ) ) : ?>
            <p>
                <a href="<?php echo esc_url( $network_url ); ?>" class="button">
                    <?php esc_html_e( 'Go to Network sites', 'vigilante' ); ?>
                </a>
            </p>
            <?php endif; ?>
        </div>
        <?php
        return true;
    }

    /**
     * Render the Security Analyzer (Security Check) widget + expandable full report.
     *
     * Lives in the Dashboard tab above the configuration card and the modules
     * grid: it carries the only letter of the page. Uses the last persisted scan to hydrate server-side so the
     * first paint shows real data; "Scan now" runs the 2-phase AJAX to refresh.
     *
     * @param array $last_scan      Result of Vigilante_Security_Analyzer::get_last_scan().
     * @param array $history        Score history (oldest first).
     * @param array $categories_def Category metadata (slug => label/max).
     * @param array $analyzer_settings Settings subsection for weekly cron + email.
     */
    private function render_analyzer_widget( $last_scan, $history, $categories_def, $analyzer_settings ) {
        $has_data       = ! empty( $last_scan['ran_at'] );
        $score          = isset( $last_scan['score'] ) ? (int) $last_scan['score'] : 0;
        $grade          = isset( $last_scan['grade'] ) ? (string) $last_scan['grade'] : '';
        $counts         = isset( $last_scan['counts'] ) && is_array( $last_scan['counts'] ) ? $last_scan['counts'] : array();
        $ran_at_human   = $has_data
            ? sprintf(
                /* translators: %s: relative time like "2 hours" */
                __( 'Last scan %s ago', 'vigilante' ),
                human_time_diff( (int) $last_scan['ran_at'], time() )
            )
            : __( 'Never scanned', 'vigilante' );
        $categories     = isset( $last_scan['categories'] ) && is_array( $last_scan['categories'] ) ? $last_scan['categories'] : array();
        $weekly_enabled = ! isset( $analyzer_settings['weekly_scan_enabled'] ) || ! empty( $analyzer_settings['weekly_scan_enabled'] );
        $email_enabled  = ! empty( $analyzer_settings['email_on_regression'] );
        $overdue_line   = self::analyzer_overdue_line( $last_scan, $weekly_enabled );

        /*
         * Self-protection caps the score, and it does so here and not only in
         * the stored report: the report is reused until the next Security
         * Check, so tampering found after it ran would otherwise be shown next
         * to the score the site earned before it happened.
         */
        $self_summary = $this->self_integrity_summary();
        $self_capped  = in_array( $self_summary['tone'], array( 'critical', 'off' ), true )
            || ( 'self_integrity' === ( isset( $last_scan['capped_by'] ) ? $last_scan['capped_by'] : '' ) );
        // Why the note under the title says the score is capped: something
        // that is true now, about tasks or about files, or only what the
        // stored report found when it ran. In that last case the note does not
        // say that anything is wrong now: a report stored before the notice
        // about tasks closed, or before a repair, kept saying in the present
        // that the files had been changed until the next scan.
        $self_capped_now = in_array( $self_summary['tone'], array( 'critical', 'off' ), true );
        $self_capped_why = 'stored';
        if ( $self_capped_now ) {
            $self_capped_why = 'files';
            if ( 'tasks' === $self_summary['kind'] ) {
                $self_capped_why = 'tasks';
            } elseif ( in_array( $self_summary['kind'], array( 'off', 'hooks' ), true ) ) {
                // The check itself is switched off or unhooked: no file was found changed.
                $self_capped_why = 'check';
            }
        }
        if ( $self_capped && $has_data && $score > Vigilante_Security_Analyzer::SCORE_CAP_ON_TAMPER ) {
            $score = Vigilante_Security_Analyzer::SCORE_CAP_ON_TAMPER;
        }
        if ( $has_data && '' !== $grade ) {
            $grade = Vigilante_SA_Helpers::grade_for_score( $score );
        }

        $quality   = self::analyzer_quality_tag( $score );
        $not_measured = isset( $counts['skip'] ) ? (int) $counts['skip'] : 0;
        ?>
        <div class="vigilante-analyzer" id="vigilante-analyzer"
             data-has-data="<?php echo $has_data ? '1' : '0'; ?>">
            <div class="vigilante-analyzer-header">
                <div class="vigilante-analyzer-title">
                    <h2>
                        <span class="dashicons dashicons-shield-alt" aria-hidden="true"></span>
                        <?php esc_html_e( 'Security Check', 'vigilante' ); ?>
                    </h2>
                    <p class="description">
                        <?php esc_html_e( 'On-demand audit of what an attacker would see right now, plus internal checks impossible from the outside.', 'vigilante' ); ?>
                    </p>
                    <p class="vigilante-analyzer-last-scan" data-role="ran-at">
                        <span class="dashicons dashicons-clock" aria-hidden="true"></span>
                        <?php echo esc_html( $ran_at_human ); ?>
                    </p>
                    <?php if ( '' !== $overdue_line ) : ?>
                    <p class="vigilante-analyzer-overdue" data-role="overdue">
                        <span class="dashicons dashicons-warning" aria-hidden="true"></span>
                        <span><?php echo esc_html( $overdue_line ); ?></span>
                    </p>
                    <?php endif; ?>
                </div>
                <div class="vigilante-analyzer-actions">
                    <button type="button" class="button button-primary" id="vigilante-analyzer-scan">
                        <span class="dashicons dashicons-update" aria-hidden="true"></span>
                        <?php esc_html_e( 'Scan now', 'vigilante' ); ?>
                    </button>
                </div>
            </div>

            <?php if ( $self_capped ) : ?>
            <p class="vigilante-analyzer-capped" data-why="<?php echo esc_attr( $self_capped_why ); ?>">
                <span class="dashicons dashicons-shield" aria-hidden="true"></span>
                <strong><?php 'stored' === $self_capped_why ? esc_html_e( 'This score is from an earlier scan.', 'vigilante' ) : esc_html_e( 'This score is not reliable right now.', 'vigilante' ); ?></strong>
                <?php
                if ( 'stored' === $self_capped_why ) {
                    esc_html_e( 'When this scan ran, Vigilant self-protection was reporting a critical finding, so the score was held at the bottom of the scale. Run a new scan to bring it up to date.', 'vigilante' );
                } elseif ( 'tasks' === $self_capped_why ) {
                    esc_html_e( 'Something keeps removing Vigilant scheduled tasks, so its scans and its daily check do not run when they should. The score is held at the bottom of the scale while that goes on.', 'vigilante' );
                } elseif ( 'check' === $self_capped_why ) {
                    esc_html_e( 'Code on this site is keeping Vigilant self-protection from running as it should, so the code that produces every other result on this page is not being checked as it should. The score is held at the bottom of the scale while that goes on.', 'vigilante' );
                } else {
                    esc_html_e( 'Vigilant own files have been changed, and every other result on this page is produced by that same code. The score is held at the bottom of the scale until the files verify clean again.', 'vigilante' );
                }
                ?>
                <a href="<?php echo esc_url( admin_url( 'admin.php?page=vigilante&tab=file-integrity#vigilante-section-fi-self' ) ); ?>">
                    <?php esc_html_e( 'See what to do', 'vigilante' ); ?>
                </a>
            </p>
            <?php endif; ?>

            <div class="vigilante-analyzer-summary">
                <div class="vigilante-analyzer-score-card">
                    <?php if ( $has_data && $grade ) : ?>
                        <div class="vigilante-score-circle vigilante-grade-<?php echo esc_attr( strtolower( $grade ) ); ?>">
                            <span class="vigilante-grade"><?php echo esc_html( $grade ); ?></span>
                            <span class="vigilante-score-text"><?php echo esc_html( $score ); ?>%</span>
                        </div>
                    <?php else : ?>
                        <div class="vigilante-score-circle vigilante-grade-empty">
                            <span class="vigilante-grade">—</span>
                            <span class="vigilante-score-text"><?php esc_html_e( 'N/A', 'vigilante' ); ?></span>
                        </div>
                    <?php endif; ?>
                    <div class="vigilante-analyzer-score-meta">
                        <p class="vigilante-analyzer-score-label">
                            <?php esc_html_e( 'Security Score', 'vigilante' ); ?>
                        </p>
                        <span class="vigilante-analyzer-quality-tag vigilante-analyzer-quality-<?php echo esc_attr( $quality['slug'] ); ?>"
                              data-role="quality-tag">
                            <?php echo esc_html( $quality['label'] ); ?>
                        </span>
                    </div>
                </div>

                <div class="vigilante-analyzer-counts">
                    <span class="vigilante-analyzer-count vigilante-analyzer-count--pass">
                        <span class="dashicons dashicons-yes-alt" aria-hidden="true"></span>
                        <strong data-role="pass"><?php echo esc_html( isset( $counts['pass'] ) ? $counts['pass'] : 0 ); ?></strong>
                        <span class="vigilante-analyzer-count-label"><?php esc_html_e( 'Passed', 'vigilante' ); ?></span>
                    </span>
                    <span class="vigilante-analyzer-count vigilante-analyzer-count--warn">
                        <span class="dashicons dashicons-warning" aria-hidden="true"></span>
                        <strong data-role="warn"><?php echo esc_html( isset( $counts['warn'] ) ? $counts['warn'] : 0 ); ?></strong>
                        <span class="vigilante-analyzer-count-label"><?php esc_html_e( 'Warnings', 'vigilante' ); ?></span>
                    </span>
                    <span class="vigilante-analyzer-count vigilante-analyzer-count--fail">
                        <span class="dashicons dashicons-dismiss" aria-hidden="true"></span>
                        <strong data-role="fail"><?php echo esc_html( isset( $counts['fail'] ) ? $counts['fail'] : 0 ); ?></strong>
                        <span class="vigilante-analyzer-count-label"><?php esc_html_e( 'Failing', 'vigilante' ); ?></span>
                    </span>
                    <?php
                    // What could not be measured is left out of the score, so
                    // it is said here: a score over fewer checks is not the
                    // same score.
                    ?>
                    <span class="vigilante-analyzer-count vigilante-analyzer-count--skip" data-role="skip-wrap"
                          title="<?php esc_attr_e( 'Checks that could not be run this time. They are not part of the score.', 'vigilante' ); ?>"
                          <?php echo $not_measured > 0 ? '' : 'hidden'; ?>>
                        <span class="dashicons dashicons-minus" aria-hidden="true"></span>
                        <strong data-role="skip"><?php echo esc_html( $not_measured ); ?></strong>
                        <span class="vigilante-analyzer-count-label"><?php esc_html_e( 'Not measured', 'vigilante' ); ?></span>
                    </span>
                </div>

                <?php
                // Sparkline of recent scores. Require at least 3 data points so the trend
                // is meaningful (2 points is just a line between dots, no real trend).
                $hist_points = array();
                foreach ( $history as $h ) {
                    $hist_points[] = (int) $h['score'];
                }
                $hist_count = count( $hist_points );
                if ( $hist_count >= 3 ) :
                    $current_score  = (int) end( $hist_points );
                    $previous_score = (int) $hist_points[ $hist_count - 2 ];
                    $delta          = $current_score - $previous_score;
                    $delta_class    = $delta > 0 ? 'vigilante-analyzer-delta--up' : ( $delta < 0 ? 'vigilante-analyzer-delta--down' : 'vigilante-analyzer-delta--flat' );
                    $delta_icon     = $delta > 0 ? 'arrow-up-alt' : ( $delta < 0 ? 'arrow-down-alt' : 'minus' );
                    if ( 0 === $delta ) {
                        $delta_text = __( 'No change', 'vigilante' );
                    } else {
                        $delta_text = sprintf(
                            /* translators: %s: signed delta, e.g. "+3" or "-5" */
                            _n( '%s pt vs. previous scan', '%s pts vs. previous scan', abs( $delta ), 'vigilante' ),
                            ( $delta > 0 ? '+' : '' ) . (int) $delta
                        );
                    }
                    ?>
                    <div class="vigilante-analyzer-sparkline-wrap">
                        <div class="vigilante-analyzer-sparkline-head">
                            <span class="vigilante-analyzer-sparkline-label">
                                <?php
                                echo esc_html( sprintf(
                                    /* translators: %d: number of scans */
                                    _n( 'Score trend (last %d scan)', 'Score trend (last %d scans)', $hist_count, 'vigilante' ),
                                    $hist_count
                                ) );
                                ?>
                            </span>
                            <span class="vigilante-analyzer-delta <?php echo esc_attr( $delta_class ); ?>">
                                <span class="dashicons dashicons-<?php echo esc_attr( $delta_icon ); ?>" aria-hidden="true"></span>
                                <?php echo esc_html( $delta_text ); ?>
                            </span>
                        </div>
                        <div class="vigilante-analyzer-sparkline" data-role="sparkline"
                             data-points="<?php echo esc_attr( wp_json_encode( $hist_points ) ); ?>">
                            <?php echo self::sparkline_svg( $hist_points ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Safe SVG from helper ?>
                        </div>
                    </div>
                <?php elseif ( $has_data ) : ?>
                    <div class="vigilante-analyzer-sparkline-wrap vigilante-analyzer-sparkline-wrap--placeholder">
                        <span class="vigilante-analyzer-sparkline-label">
                            <?php esc_html_e( 'Score trend', 'vigilante' ); ?>
                        </span>
                        <p class="vigilante-analyzer-sparkline-hint">
                            <span class="dashicons dashicons-chart-line" aria-hidden="true"></span>
                            <?php
                            $needed = 3 - $hist_count;
                            echo esc_html( sprintf(
                                /* translators: %d: number of additional scans needed */
                                _n( '%d more scan needed to show a trend.', '%d more scans needed to show a trend.', $needed, 'vigilante' ),
                                $needed
                            ) );
                            ?>
                        </p>
                    </div>
                <?php endif; ?>
            </div>

            <div class="vigilante-analyzer-toggle-row">
                <button type="button" class="button-link vigilante-analyzer-toggle" aria-expanded="false">
                    <?php esc_html_e( 'Show detailed breakdown', 'vigilante' ); ?>
                    <span class="vigilante-analyzer-toggle-chevron" aria-hidden="true"></span>
                </button>
            </div>

            <div class="vigilante-analyzer-details" hidden>
                <div class="vigilante-analyzer-categories" data-role="categories">
                    <?php foreach ( $categories_def as $slug => $meta ) :
                        $cat         = isset( $categories[ $slug ] ) ? $categories[ $slug ] : array();
                        $earned      = isset( $cat['earned'] ) ? (int) $cat['earned'] : 0;
                        $checks      = isset( $cat['checks'] ) ? (array) $cat['checks'] : array();
                        $info_only   = ! empty( $meta['info_only'] ) || 0 === (int) $meta['max'];
                        // The maximum of a category is what its checks could
                        // score this time: one that could not be measured, or
                        // that is only informative, is not in it. The report
                        // adds it up from the checks themselves
                        // (Vigilante_Security_Analyzer::summarize_categories()),
                        // so it cannot drift from them. Before the first scan
                        // there are no checks and the declared figure is shown.
                        $cat_max     = ( ! empty( $checks ) && isset( $cat['max'] ) ) ? (int) $cat['max'] : (int) $meta['max'];
                        $cat_pct     = $cat_max > 0 ? (int) round( ( $earned / $cat_max ) * 100 ) : 0;
                        $cat_counts  = isset( $cat['counts'] ) && is_array( $cat['counts'] ) ? $cat['counts'] : array( 'pass' => 0, 'warn' => 0, 'fail' => 0, 'info' => 0 );
                        $cat_quality = self::analyzer_quality_tag( $cat_pct );
                        // Nothing in the category could be scored: that is not
                        // a zero, and it does not get the red label of one.
                        if ( ! $info_only && ! empty( $checks ) && 0 === $cat_max ) {
                            $cat_quality = array(
                                'label' => __( 'Not measured', 'vigilante' ),
                                'slug'  => 'info',
                            );
                        }
                        $info_count  = isset( $cat_counts['info'] ) ? (int) $cat_counts['info'] : 0;
                        ?>
                        <details class="vigilante-analyzer-category<?php echo $info_only ? ' vigilante-analyzer-category--info' : ''; ?>"
                                 data-category="<?php echo esc_attr( $slug ); ?>"
                                 data-info-only="<?php echo $info_only ? '1' : '0'; ?>">
                            <summary class="vigilante-analyzer-category-summary">
                                <span class="vigilante-analyzer-category-chevron" aria-hidden="true"></span>
                                <span class="vigilante-analyzer-category-label"><?php echo esc_html( $meta['label'] ); ?></span>
                                <?php if ( $info_only ) : ?>
                                    <span class="vigilante-analyzer-category-quality vigilante-analyzer-quality-info"
                                          data-role="category-quality"
                                          title="<?php esc_attr_e( 'Informational — does not affect the security score.', 'vigilante' ); ?>">
                                        <span class="dashicons dashicons-info-outline" aria-hidden="true"></span>
                                        <?php esc_html_e( 'Informational', 'vigilante' ); ?>
                                    </span>
                                <?php else :
                                    $passed_count = (int) ( $cat_counts['pass'] ?? 0 );
                                    $scored_total = $passed_count
                                        + (int) ( $cat_counts['warn'] ?? 0 )
                                        + (int) ( $cat_counts['fail'] ?? 0 );
                                    ?>
                                    <span class="vigilante-analyzer-category-quality vigilante-analyzer-quality-<?php echo esc_attr( $cat_quality['slug'] ); ?>"
                                          data-role="category-quality">
                                        <span data-role="category-quality-label"><?php echo esc_html( $cat_quality['label'] ); ?></span>
                                        <span class="vigilante-analyzer-category-quality-sep" aria-hidden="true">·</span>
                                        <span class="vigilante-analyzer-category-tests" data-role="category-tests"
                                              data-passed="<?php echo esc_attr( $passed_count ); ?>"
                                              data-total="<?php echo esc_attr( $scored_total ); ?>">
                                            <?php
                                            echo esc_html( sprintf(
                                                /* translators: 1: tests passed, 2: total tests in this category */
                                                __( '%1$d/%2$d tests', 'vigilante' ),
                                                $passed_count,
                                                $scored_total
                                            ) );
                                            ?>
                                        </span>
                                    </span>
                                <?php endif; ?>
                                <?php if ( $info_only ) : ?>
                                    <span class="vigilante-analyzer-category-states" data-role="category-states">
                                        <?php if ( $info_count > 0 ) : ?>
                                            <span class="vigilante-analyzer-category-state vigilante-analyzer-category-state--info" title="<?php esc_attr_e( 'Informational', 'vigilante' ); ?>">
                                                <span data-role="state-info"><?php echo esc_html( $info_count ); ?></span><span class="dashicons dashicons-info-outline" aria-hidden="true"></span>
                                            </span>
                                        <?php endif; ?>
                                    </span>
                                <?php endif; ?>
                                <?php if ( ! $info_only ) : ?>
                                    <span class="vigilante-analyzer-category-score">
                                        <span data-role="earned"><?php echo esc_html( $earned ); ?></span><span class="vigilante-analyzer-category-score-sep">/</span><span data-role="max"><?php echo esc_html( $cat_max ); ?></span>
                                        <span class="vigilante-analyzer-category-score-unit"><?php esc_html_e( 'pts', 'vigilante' ); ?></span>
                                    </span>
                                    <span class="vigilante-analyzer-category-bar" aria-hidden="true">
                                        <span class="vigilante-analyzer-category-bar-fill vigilante-analyzer-category-bar-fill--<?php echo esc_attr( $cat_quality['slug'] ); ?>"
                                              style="width: <?php echo esc_attr( $cat_pct ); ?>%"
                                              data-role="category-bar"></span>
                                    </span>
                                <?php else :
                                    $info_warn = isset( $cat_counts['warn'] ) ? (int) $cat_counts['warn'] : 0;
                                    $info_fail = isset( $cat_counts['fail'] ) ? (int) $cat_counts['fail'] : 0;
                                    $info_issues = $info_warn + $info_fail;
                                    if ( $info_issues > 0 ) : ?>
                                        <span class="vigilante-analyzer-category-status vigilante-analyzer-category-status--attention" data-role="info-status">
                                            <span class="dashicons dashicons-warning" aria-hidden="true"></span>
                                            <?php
                                            echo esc_html( sprintf(
                                                /* translators: %d: number of findings */
                                                _n( '%d finding', '%d findings', $info_issues, 'vigilante' ),
                                                $info_issues
                                            ) );
                                            ?>
                                        </span>
                                    <?php else : ?>
                                        <span class="vigilante-analyzer-category-status vigilante-analyzer-category-status--clear" data-role="info-status">
                                            <span class="dashicons dashicons-yes-alt" aria-hidden="true"></span>
                                            <?php esc_html_e( 'All clear', 'vigilante' ); ?>
                                        </span>
                                    <?php endif; ?>
                                <?php endif; ?>
                            </summary>
                            <ul class="vigilante-analyzer-check-list" data-role="check-list">
                                <?php if ( empty( $checks ) ) : ?>
                                    <li class="vigilante-analyzer-check-empty">
                                        <?php esc_html_e( 'No data yet — run a scan to populate this category.', 'vigilante' ); ?>
                                    </li>
                                <?php else : ?>
                                    <?php foreach ( $checks as $c ) : ?>
                                        <?php echo self::render_analyzer_check_row( $c ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped inside helper ?>
                                    <?php endforeach; ?>
                                <?php endif; ?>
                            </ul>
                        </details>
                    <?php endforeach; ?>
                </div>

                <div class="vigilante-analyzer-weekly">
                    <h3><?php esc_html_e( 'Automatic weekly scan', 'vigilante' ); ?></h3>
                    <p class="description">
                        <?php esc_html_e( 'Vigilante runs this check once a week in the background. Enable email alerts to be notified if the score drops by 10 points or more, or if a new critical check starts failing.', 'vigilante' ); ?>
                    </p>
                    <label class="vigilante-analyzer-toggle-option">
                        <input type="checkbox"
                               name="security_analyzer[weekly_scan_enabled]" <?php disabled( $this->network_field_locked( 'security_analyzer[weekly_scan_enabled]' ) ); ?>
                               value="1"
                               <?php checked( $weekly_enabled ); ?>>
                        <?php esc_html_e( 'Run a weekly automatic scan', 'vigilante' ); ?>
                    </label>
                    <label class="vigilante-analyzer-toggle-option">
                        <input type="checkbox"
                               name="security_analyzer[email_on_regression]" <?php disabled( $this->network_field_locked( 'security_analyzer[email_on_regression]' ) ); ?>
                               value="1"
                               <?php checked( $email_enabled ); ?>>
                        <?php esc_html_e( 'Email me when the score drops significantly', 'vigilante' ); ?>
                    </label>
                </div>
            </div>
        </div>
        <?php
    }

    /**
     * Map a 0-100 percentage to a quality tag { label, slug } aligned with the
     * Dashboard grade palette (a/b/c/d/e).
     *
     * @param int $pct 0..100.
     * @return array{label:string,slug:string}
     */
    public static function analyzer_quality_tag( $pct ) {
        if ( ! class_exists( 'Vigilante_SA_Helpers' ) ) {
            require_once VIGILANTE_INCLUDES_DIR . 'security-analyzer/class-sa-helpers.php';
        }

        // The word follows the letter, and the letter has one scale:
        // Vigilante_SA_Helpers::grade_for_score().
        $labels = array(
            'A' => __( 'Excellent', 'vigilante' ),
            'B' => __( 'Good', 'vigilante' ),
            'C' => __( 'Fair', 'vigilante' ),
            'D' => __( 'Poor', 'vigilante' ),
            'E' => __( 'Critical', 'vigilante' ),
        );
        $grade  = Vigilante_SA_Helpers::grade_for_score( $pct );

        return array(
            'label' => $labels[ $grade ],
            'slug'  => strtolower( $grade ),
        );
    }

    /**
     * Render a single analyzer check row (used both server-side and via JS template).
     *
     * @param array $check Check result array (from Vigilante_SA_Check_Result::to_array()).
     * @return string HTML (escaped).
     */
    private static function render_analyzer_check_row( $check ) {
        $id       = isset( $check['id'] ) ? $check['id'] : '';
        $state    = isset( $check['state'] ) ? $check['state'] : 'skip';
        $label    = isset( $check['label'] ) ? $check['label'] : '';
        $detail   = isset( $check['detail'] ) ? $check['detail'] : '';
        $score    = isset( $check['score'] ) ? (int) $check['score'] : 0;
        $max      = isset( $check['max'] ) ? (int) $check['max'] : 0;
        $fix_link = isset( $check['fix_link'] ) ? $check['fix_link'] : '';

        $icons = array(
            'pass' => 'yes-alt',
            'warn' => 'warning',
            'fail' => 'dismiss',
            'info' => 'info',
            'skip' => 'minus',
        );
        $icon = isset( $icons[ $state ] ) ? $icons[ $state ] : 'minus';

        $html  = '<li class="vigilante-analyzer-check vigilante-analyzer-check--' . esc_attr( $state ) . '"';
        $html .= ' data-check-id="' . esc_attr( $id ) . '">';
        $html .= '<span class="vigilante-analyzer-check-icon dashicons dashicons-' . esc_attr( $icon ) . '" aria-hidden="true"></span>';
        $html .= '<div class="vigilante-analyzer-check-body">';
        $html .= '<div class="vigilante-analyzer-check-label">';
        $html .= '<span>' . esc_html( $label ) . '</span>';
        if ( $max > 0 && 'info' !== $state && 'skip' !== $state ) {
            $html .= '<span class="vigilante-analyzer-check-score">'
                  . esc_html( $score . '/' . $max )
                  . ' <span class="vigilante-analyzer-check-score-unit">' . esc_html__( 'pts', 'vigilante' ) . '</span>'
                  . '</span>';
        }
        $html .= '</div>';
        if ( $detail ) {
            $html .= '<p class="vigilante-analyzer-check-detail">' . esc_html( $detail ) . '</p>';
        }
        if ( $fix_link && in_array( $state, array( 'fail', 'warn' ), true ) ) {
            $html .= '<a href="' . esc_url( $fix_link ) . '" class="vigilante-analyzer-fix-link">'
                  . esc_html__( 'Go to setting', 'vigilante' )
                  . '<span class="vigilante-analyzer-fix-arrow" aria-hidden="true">&rarr;</span></a>';
        } elseif ( $fix_link && 'info' === $state ) {
            // Info rows (e.g. DNSBL lookups) get an external "Learn more" link instead.
            $is_external = 0 === strpos( $fix_link, 'http' );
            $html .= '<a href="' . esc_url( $fix_link ) . '" class="vigilante-analyzer-fix-link"'
                  . ( $is_external ? ' target="_blank" rel="noopener noreferrer"' : '' ) . '>'
                  . esc_html__( 'Learn more', 'vigilante' )
                  . '<span class="vigilante-analyzer-fix-arrow" aria-hidden="true">&rarr;</span></a>';
        }
        $html .= '</div>';
        $html .= '</li>';
        return $html;
    }

    /**
     * Build a minimal SVG sparkline for the score history.
     *
     * @param int[] $points Score values (0..100), oldest to newest.
     * @return string SVG markup.
     */
    private static function sparkline_svg( $points ) {
        $points = array_map( 'intval', (array) $points );
        $count  = count( $points );
        if ( $count < 2 ) {
            return '';
        }
        $width   = 280;
        $height  = 60;
        $padding = 4;

        $usable_w = $width - ( $padding * 2 );
        $usable_h = $height - ( $padding * 2 );

        $step = $usable_w / max( 1, $count - 1 );
        $max  = 100; // Fixed scale — scores are 0..100.

        $coords = array();
        foreach ( $points as $i => $v ) {
            $x        = $padding + ( $i * $step );
            $y        = $padding + ( $usable_h - ( ( $v / $max ) * $usable_h ) );
            $coords[] = round( $x, 2 ) . ',' . round( $y, 2 );
        }
        $path     = 'M ' . implode( ' L ', $coords );
        $last     = end( $points );
        $last_x   = $padding + ( ( $count - 1 ) * $step );
        $last_y   = $padding + ( $usable_h - ( ( $last / $max ) * $usable_h ) );

        $svg  = '<svg viewBox="0 0 ' . $width . ' ' . $height . '" preserveAspectRatio="none" role="img" aria-label="' . esc_attr__( 'Security Score history', 'vigilante' ) . '" focusable="false">';
        $svg .= '<path d="' . esc_attr( $path ) . '" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>';
        $svg .= '<circle cx="' . esc_attr( round( $last_x, 2 ) ) . '" cy="' . esc_attr( round( $last_y, 2 ) ) . '" r="3" fill="currentColor"/>';
        $svg .= '</svg>';
        return $svg;
    }

    /**
     * Render dashboard tab
     */
    /**
     * The Vigilant configuration card of the Dashboard: how much is switched on
     *
     * A bar with a percentage and, on purpose, neither a circle nor a letter.
     * Until 3.0.4 this was the Configuration Score, drawn exactly like the
     * score of Security Check next to it, and two letters side by side read
     * as two grades of the same site that did not agree. The grade is the one
     * of Security Check, which measures the site; this only counts settings,
     * so it sits with the recommendations and the module switches it counts.
     * The figure is still the one of calculate_security_score().
     *
     * @since 3.0.5
     *
     * @param int         $security_score What calculate_security_score() gives, 0 to 100.
     * @param array       $options        The settings of the plugin.
     * @param string|bool $active_preset  Slug of the preset in force, if any.
     * @param array       $presets        The presets, by slug.
     */
    private function render_configuration_card( $security_score, $options, $active_preset, $presets ) {
        $modules    = ( isset( $options['modules'] ) && is_array( $options['modules'] ) ) ? $options['modules'] : array();
        $modules_on = count( array_filter( $modules ) );
        $level      = max( 0, min( 100, (int) $security_score ) );
        ?>
            <div class="vigilante-status-card vigilante-configuration-card">
                <h2><?php esc_html_e( 'Vigilant configuration', 'vigilante' ); ?></h2>
                <p class="vigilante-score-kind description">
                    <?php
                    // On a migrated network the bar measures this site: the
                    // network settings as they apply here plus its own (R5, S6).
                    if ( 'site' !== $this->screen_context() ) {
                        esc_html_e( 'How much of what Vigilant offers is switched on here.', 'vigilante' );
                    } elseif ( current_user_can( 'manage_network_options' ) ) {
                        esc_html_e( 'How much of what Vigilant offers is switched on for this site: the network settings as they apply here, plus this site\'s own.', 'vigilante' );
                    } else {
                        esc_html_e( 'How much of what Vigilant offers is switched on for this site: the network settings as they apply here, which a network administrator changes, plus this site\'s own.', 'vigilante' );
                    }
                    ?>
                </p>
                <div class="vigilante-configuration-level">
                    <div class="vigilante-configuration-bar" role="progressbar" aria-valuemin="0" aria-valuemax="100"
                         aria-valuenow="<?php echo esc_attr( $level ); ?>"
                         aria-label="<?php esc_attr_e( 'Vigilant configuration', 'vigilante' ); ?>">
                        <span class="vigilante-configuration-bar-fill" style="width: <?php echo esc_attr( $level ); ?>%;"></span>
                    </div>
                    <strong class="vigilante-configuration-percent"><?php echo esc_html( $level ); ?>%</strong>
                    <div class="vigilante-config-status">
                        <?php if ( $active_preset && isset( $presets[ $active_preset ] ) ) : ?>
                            <span class="vigilante-preset-badge vigilante-preset-<?php echo esc_attr( $active_preset ); ?>">
                                <?php echo esc_html( $presets[ $active_preset ]['name'] ); ?>
                            </span>
                        <?php else : ?>
                            <span class="vigilante-preset-badge vigilante-preset-custom">
                                <?php esc_html_e( 'Custom Configuration', 'vigilante' ); ?>
                            </span>
                        <?php endif; ?>
                    </div>
                </div>
                <p class="vigilante-configuration-modules description">
                    <?php
                    echo esc_html(
                        sprintf(
                            /* translators: 1: number of modules switched on, 2: number of modules */
                            __( '%1$d of %2$d modules switched on.', 'vigilante' ),
                            $modules_on,
                            count( $modules )
                        )
                    );
                    ?>
                </p>

                <?php 
                $recommendations = $this->get_security_recommendations( $options );
                $vg_on_site      = 'site' === $this->screen_context();
                $vg_net_admin    = current_user_can( 'manage_network_options' );

                // The network's HTTPS options do nothing on a site whose address
                // is still http:// (S6).
                if ( $vg_on_site && 0 !== strpos( (string) get_option( 'home' ), 'https://' ) ) {
                    $vg_headers = isset( $options['security_headers'] ) && is_array( $options['security_headers'] ) ? $options['security_headers'] : array();
                    if ( ! empty( $vg_headers['redirect_http_to_https'] ) || ! empty( $vg_headers['fix_mixed_content'] ) || ! empty( $vg_headers['upgrade_insecure_requests'] ) || ! empty( $vg_headers['force_https'] ) ) {
                        $recommendations[] = array(
                            'icon'     => 'info-outline',
                            'priority' => 'low',
                            'message'  => __( 'This site\'s address still starts with http://, so the network\'s HTTPS options do not apply to it. A network administrator changes it in Network Admin › Sites.', 'vigilante' ),
                            'network'  => false,
                        );
                    }
                }
                if ( ! empty( $recommendations ) ) : 
                ?>
                <div class="vigilante-recommendations">
                    <h4><?php esc_html_e( 'Recommendations', 'vigilante' ); ?></h4>
                    <ul class="vigilante-recommendations-grid">
                        <?php foreach ( $recommendations as $rec ) : ?>
                        <li>
                            <span class="dashicons dashicons-<?php echo esc_attr( $rec['icon'] ); ?> vigilante-priority-<?php echo esc_attr( $rec['priority'] ); ?>"></span>
                            <?php echo esc_html( $rec['message'] ); ?>
                            <?php if ( $vg_on_site && ! empty( $rec['tab'] ) ) : ?>
                                <?php
                                // A setting of the network: it is changed in the
                                // network admin, never from a read-only field here (R5, S6).
                                if ( $vg_net_admin ) {
                                    esc_html_e( 'This is a network setting.', 'vigilante' );
                                    $vg_net_tab = network_admin_url( 'admin.php?page=vigilante&tab=' . $rec['tab'] ) . ( ! empty( $rec['anchor'] ) ? '#' . sanitize_html_class( $rec['anchor'] ) : '' );
                                    ?>
                                    <a href="<?php echo esc_url( $vg_net_tab ); ?>">
                                        <?php
                                        printf(
                                            /* translators: %s: name of a tab of Vigilant, such as Firewall */
                                            esc_html__( 'Change it in Network Admin › Vigilant › %s', 'vigilante' ),
                                            esc_html( isset( $this->tabs[ $rec['tab'] ] ) ? $this->tabs[ $rec['tab'] ] : $rec['tab'] )
                                        );
                                        ?>
                                    </a>
                                    <?php
                                } else {
                                    esc_html_e( 'This is a network setting: a network administrator changes it.', 'vigilante' );
                                }
                                ?>
                            <?php elseif ( ! empty( $rec['tab'] ) ) : ?>
                                <?php
                                // The anchor takes the link to the setting itself, where the
                                // tab scrolls and flashes it (hashFocusFlash in admin.js).
                                $vg_rec_url = admin_url( 'admin.php?page=vigilante&tab=' . $rec['tab'] ) . ( ! empty( $rec['anchor'] ) ? '#' . sanitize_html_class( $rec['anchor'] ) : '' );
                                ?>
                                <a href="<?php echo esc_url( $vg_rec_url ); ?>" class="vigilante-rec-link" title="<?php esc_attr_e( 'Go to settings', 'vigilante' ); ?>"><span class="dashicons dashicons-arrow-right-alt2"></span></a>
                            <?php endif; ?>
                        </li>
                        <?php endforeach; ?>
                    </ul>
                </div>
                <?php endif; ?>
            </div>
        <?php
    }

    /**
     * One line strip at the top of the Dashboard tab: the state of Vigilant own
     * files, above the Security Check and the configuration card, because
     * nothing else on this screen means much while it is red.
     */
    private function render_self_protection_strip() {
        $summary = $this->self_integrity_summary();
        $tone    = $summary['tone'];
        $state   = $summary['state'];
        $count   = count( $summary['findings'] );
        $link    = $this->tab_url( 'file-integrity' ) . '#vigilante-section-fi-self';
        $context = $this->screen_context();
        // On the main site of a migrated network, a network administrator is
        // sent to the screen of the whole installation (R5).
        $to_network = 'site' === $context && Vigilante_Settings::owns_shared_files() && current_user_can( 'manage_network_options' );
        if ( $to_network ) {
            $link = network_admin_url( 'admin.php?page=vigilante' );
        }
        ?>
        <div class="vigilante-self-strip vigilante-self-strip--<?php echo esc_attr( $tone ); ?>">
            <span class="dashicons dashicons-shield" aria-hidden="true"></span>
            <strong><?php esc_html_e( 'Vigilant self-protection', 'vigilante' ); ?></strong>
            <span class="vigilante-self-strip-state"><?php echo esc_html( $this->self_integrity_headline( $tone, $state ) ); ?></span>
            <?php if ( $count > 0 ) : ?>
            <span class="vigilante-self-strip-count">
                <?php
                printf(
                    /* translators: %d: number of findings about Vigilant own files */
                    esc_html( _n( '%d finding', '%d findings', $count, 'vigilante' ) ),
                    (int) $count
                );
                ?>
            </span>
            <?php elseif ( ! empty( $state['last_check'] ) && 'off' !== $tone ) : ?>
            <span class="vigilante-self-strip-count">
                <?php
                if ( 'site' === $context && ! Vigilante_Settings::owns_shared_files() ) {
                    printf(
                        /* translators: %s: human time difference, like "2 hours" */
                        esc_html__( 'checked by the main site %s ago', 'vigilante' ),
                        esc_html( human_time_diff( (int) $state['last_check'], time() ) )
                    );
                } else {
                    printf(
                        /* translators: %s: human time difference, like "2 hours" */
                        esc_html__( 'checked %s ago', 'vigilante' ),
                        esc_html( human_time_diff( (int) $state['last_check'], time() ) )
                    );
                }
                ?>
            </span>
            <?php endif; ?>
            <a href="<?php echo esc_url( $link ); ?>">
                <?php
                if ( in_array( $tone, array( 'critical', 'off', 'warning' ), true ) ) {
                    esc_html_e( 'See what to do', 'vigilante' );
                } elseif ( $to_network ) {
                    esc_html_e( 'See in Network sites', 'vigilante' );
                } else {
                    esc_html_e( 'See details', 'vigilante' );
                }
                ?>
            </a>
        </div>
        <?php
    }

    /**
     * Sites shown per page in the tables of the network admin (R1 and R3)
     *
     * @since 3.1.0
     */
    const NETWORK_SITES_PER_PAGE = 10;

    /**
     * Whether Vigilant runs on a site of the network
     *
     * @since 3.1.0
     *
     * @param int $blog_id Site ID.
     * @return bool
     */
    private function vigilant_runs_on( $blog_id ) {
        $basename = defined( 'VIGILANTE_PLUGIN_BASENAME' ) ? VIGILANTE_PLUGIN_BASENAME : 'vigilante/vigilante.php';
        $sitewide = get_network_option( (int) get_main_network_id(), 'active_sitewide_plugins', array() );

        if ( is_array( $sitewide ) && isset( $sitewide[ $basename ] ) ) {
            return true;
        }

        return in_array( $basename, (array) get_blog_option( (int) $blog_id, 'active_plugins', array() ), true );
    }

    /**
     * One page of the sites of the network, with the search of R1
     *
     * @since 3.1.0
     *
     * @param int|null    $paged  Page to show; null reads it from the address.
     * @param string|null $search Search; null reads it from the address.
     * @return array { sites: WP_Site[], total: int, paged: int, pages: int, search: string }
     */
    private function network_sites_page( $paged = null, $search = null ) {
        // phpcs:disable WordPress.Security.NonceVerification.Recommended -- Paging and searching a list, nothing is changed.
        if ( null === $paged ) {
            $paged = isset( $_GET['vgp'] ) ? absint( $_GET['vgp'] ) : 1;
        }
        if ( null === $search ) {
            $search = isset( $_GET['vgs'] ) ? sanitize_text_field( wp_unslash( $_GET['vgs'] ) ) : '';
        }
        // phpcs:enable WordPress.Security.NonceVerification.Recommended
        $paged  = max( 1, (int) $paged );
        $search = (string) $search;

        $args = array(
            'network_id' => (int) get_main_network_id(),
            'deleted'    => 0,
            'orderby'    => 'id',
            'order'      => 'ASC',
        );

        if ( '' !== $search ) {
            $args = array_merge( $args, $this->sites_search_args( $search ) );
        }

        $total = (int) get_sites( array_merge( $args, array( 'count' => true ) ) );
        $pages = max( 1, (int) ceil( $total / self::NETWORK_SITES_PER_PAGE ) );
        $paged = min( $paged, $pages );
        $sites = get_sites(
            array_merge(
                $args,
                array(
                    'number' => self::NETWORK_SITES_PER_PAGE,
                    'offset' => ( $paged - 1 ) * self::NETWORK_SITES_PER_PAGE,
                )
            )
        );

        return array(
            'sites'  => $sites,
            'total'  => $total,
            'paged'  => $paged,
            'pages'  => $pages,
            'search' => $search,
        );
    }

    /**
     * The get_sites() arguments for what was typed in the search of the sites
     *
     * The table names each site as its address without the scheme
     * (multisitio.test/demo1), but get_sites() searches the domain and the path
     * one by one, so typing a name as the table shows it found nothing. An
     * address with a path is split: the domain has to be a site's domain, and
     * the path is searched as usual. Anything else, a scheme included, goes to
     * the usual search.
     *
     * @since 3.1.0
     *
     * @param string $search What was typed.
     * @return array
     */
    private function sites_search_args( $search ) {
        $term  = (string) preg_replace( '#^[a-z][a-z0-9+.-]*://#i', '', trim( (string) $search ) );
        $slash = strpos( $term, '/' );

        if ( false !== $slash && $slash > 0 ) {
            $domain = strtolower( substr( $term, 0, $slash ) );
            $path   = substr( $term, $slash );

            if ( get_sites( array( 'domain' => $domain, 'count' => true, 'network_id' => (int) get_main_network_id() ) ) ) {
                $args = array( 'domain' => $domain );
                if ( '/' !== $path ) {
                    $args['search']         = $path;
                    $args['search_columns'] = array( 'path' );
                }
                return $args;
            }
        }

        return array( 'search' => '' === $term ? $search : $term );
    }

    /**
     * The pager of the audit log
     *
     * Above the table always; below it only with more than one page, and
     * empty otherwise, so the script can fill it when the log grows (P1,
     * 3.2.1). The script repaints both (updateLogPagination()).
     *
     * @since 3.2.1
     *
     * @param int    $total_logs Entries in the log.
     * @param string $id         Id of the pager.
     */
    private function render_log_pager( $total_logs, $id ) {
        $is_top = 'vigilante-log-pagination' === $id;
        ?>
        <span class="vigilante-pagination" id="<?php echo esc_attr( $id ); ?>" data-total="<?php echo esc_attr( $total_logs ); ?>" data-per-page="20" data-page="1">
            <?php if ( $total_logs > 20 ) : ?>
            <button type="button" class="vigilante-page-first" title="<?php esc_attr_e( 'First page', 'vigilante' ); ?>" disabled>&laquo;</button>
            <button type="button" class="vigilante-page-prev" title="<?php esc_attr_e( 'Previous page', 'vigilante' ); ?>" disabled>&lsaquo;</button>
            <?php endif; ?>
            <?php if ( $is_top || $total_logs > 20 ) : ?>
            <span class="vigilante-page-info">
                <?php
                $showing = min( 20, $total_logs );
                printf(
                    /* translators: 1: first item, 2: last item, 3: total items */
                    esc_html__( '%1$d–%2$d of %3$d', 'vigilante' ),
                    $total_logs > 0 ? 1 : 0,
                    absint( $showing ),
                    absint( $total_logs )
                );
                ?>
            </span>
            <?php endif; ?>
            <?php if ( $total_logs > 20 ) : ?>
            <button type="button" class="vigilante-page-next" title="<?php esc_attr_e( 'Next page', 'vigilante' ); ?>">&rsaquo;</button>
            <button type="button" class="vigilante-page-last" title="<?php esc_attr_e( 'Last page', 'vigilante' ); ?>">&raquo;</button>
            <?php endif; ?>
        </span>
        <?php
    }

    /**
     * The count of sites and the pager of a table of sites (R1)
     *
     * Painted above the table and below it; the one below only shows with
     * more than one page (vigilante-sites-pager--pages, P1 in 3.2.1).
     *
     * @since 3.1.0
     *
     * @param array  $page Result of network_sites_page().
     * @param string $tab  Tab the links stay on.
     */
    private function render_sites_pager( $page, $tab ) {
        $base = array(
            'page' => 'vigilante',
            'tab'  => $tab,
        );
        if ( '' !== $page['search'] ) {
            // add_query_arg() does not encode the values it is given in an
            // array: a search with & or # would cut the link of the pager.
            $base['vgs'] = rawurlencode( $page['search'] );
        }
        ?>
        <span class="vigilante-sites-pager<?php echo $page['pages'] > 1 ? ' vigilante-sites-pager--pages' : ''; ?>">
            <span class="vigilante-sites-count">
                <?php
                printf(
                    /* translators: %s: number of sites */
                    esc_html( _n( '%s site', '%s sites', $page['total'], 'vigilante' ) ),
                    esc_html( number_format_i18n( $page['total'] ) )
                );
                ?>
            </span>
            <?php if ( $page['pages'] > 1 ) : ?>
                <?php if ( $page['paged'] > 1 ) : ?>
                    <a class="button button-small vigilante-sites-page-link" data-vgp="<?php echo esc_attr( $page['paged'] - 1 ); ?>" href="<?php echo esc_url( add_query_arg( array_merge( $base, array( 'vgp' => $page['paged'] - 1 ) ), network_admin_url( 'admin.php' ) ) ); ?>" aria-label="<?php esc_attr_e( 'Previous page', 'vigilante' ); ?>">&lsaquo;</a>
                <?php endif; ?>
                <span>
                    <?php
                    printf(
                        /* translators: 1: current page, 2: number of pages */
                        esc_html__( '%1$s of %2$s', 'vigilante' ),
                        esc_html( number_format_i18n( $page['paged'] ) ),
                        esc_html( number_format_i18n( $page['pages'] ) )
                    );
                    ?>
                </span>
                <?php if ( $page['paged'] < $page['pages'] ) : ?>
                    <a class="button button-small vigilante-sites-page-link" data-vgp="<?php echo esc_attr( $page['paged'] + 1 ); ?>" href="<?php echo esc_url( add_query_arg( array_merge( $base, array( 'vgp' => $page['paged'] + 1 ) ), network_admin_url( 'admin.php' ) ) ); ?>" aria-label="<?php esc_attr_e( 'Next page', 'vigilante' ); ?>">&rsaquo;</a>
                <?php endif; ?>
            <?php endif; ?>
        </span>
        <?php
    }

    /**
     * How a site is named in the tables of the network admin
     *
     * @since 3.1.0
     *
     * @param WP_Site $site Site.
     * @return string
     */
    private function network_site_name( $site ) {
        return untrailingslashit( $site->domain . $site->path );
    }

    /**
     * The IP lists of each site, counted, in the Firewall tab of the network admin (R3)
     *
     * Each site edits its own lists; here they are only counted, with a link
     * to the tab that edits them.
     *
     * @since 3.1.0
     */
    private function render_network_site_lists() {
        $this->render_sites_block( 'lists' );
    }

    /**
     * A table of sites of the network admin, with its search and its pager (R1 and R3)
     *
     * The search answers as the person types and the pager without reloading
     * the page (Fernando, 19 Nov 2026, on the first review in a browser), as
     * the search of the Security Audit does: ajax_network_sites_table() paints
     * the same table. Without JavaScript the search is a form and the pager
     * links, as before.
     *
     * The search is not a <form> here, because in the Firewall tab this table
     * sits inside the form of the settings, and a form cannot hold another:
     * the browser ends the outer one at the inner </form>, which left the
     * Server Protection fields and the save button of the network Firewall
     * outside any form, so saving did nothing (found on 20 Nov 2026). Its
     * fields name their own form with the form attribute, and that form is
     * printed empty after the content of the tab (render_admin_page()).
     *
     * @since 3.1.0
     *
     * @param string $which 'sites' (R1) or 'lists' (R3).
     */
    private function render_sites_block( $which ) {
        $page  = $this->network_sites_page();
        $tab   = 'lists' === $which ? 'firewall' : 'network-sites';
        $input = 'vigilante-sites-search-' . $which;
        $form  = $input . '-form';

        $this->search_forms[ $form ] = $tab;
        ?>
        <div class="vigilante-sites-block" data-table="<?php echo esc_attr( $which ); ?>">
            <div class="vigilante-sites-tablenav">
                <div class="vigilante-sites-search" role="search">
                    <input type="hidden" name="page" value="vigilante" form="<?php echo esc_attr( $form ); ?>">
                    <input type="hidden" name="tab" value="<?php echo esc_attr( $tab ); ?>" form="<?php echo esc_attr( $form ); ?>">
                    <label class="screen-reader-text" for="<?php echo esc_attr( $input ); ?>"><?php esc_html_e( 'Search sites', 'vigilante' ); ?></label>
                    <input type="search" id="<?php echo esc_attr( $input ); ?>" name="vgs" value="<?php echo esc_attr( $page['search'] ); ?>" placeholder="<?php esc_attr_e( 'Search sites', 'vigilante' ); ?>" autocomplete="off" form="<?php echo esc_attr( $form ); ?>">
                </div>
                <?php $this->render_sites_pager( $page, $tab ); ?>
            </div>
            <div class="vigilante-sites-results">
                <?php
                if ( 'lists' === $which ) {
                    $this->render_network_lists_table( $page );
                } else {
                    $this->render_network_sites_table( $page );
                }
                ?>
            </div>
            <?php // The same pager below the table, shown only with more than one page (P1, 3.2.1). ?>
            <div class="vigilante-sites-tablenav vigilante-sites-tablenav-bottom">
                <?php $this->render_sites_pager( $page, $tab ); ?>
            </div>
        </div>
        <?php
    }

    /**
     * AJAX: one page of a table of sites of the network admin, for the search as you type (R1 and R3)
     *
     * Paints what the screen paints, for the same person: a network
     * administrator, on the site that owns the network configuration.
     *
     * @since 3.1.0
     */
    public function ajax_network_sites_table() {
        check_ajax_referer( 'vigilante_admin_nonce', 'nonce' );

        if ( ! is_multisite() || ! Vigilante_Settings::network_config_active() || ! Vigilante_Settings::owns_shared_files() || ! current_user_can( 'manage_network_options' ) ) {
            wp_send_json_error( __( 'Permission denied.', 'vigilante' ) );
        }

        $which  = isset( $_POST['table'] ) && 'lists' === sanitize_key( wp_unslash( $_POST['table'] ) ) ? 'lists' : 'sites';
        $paged  = isset( $_POST['paged'] ) ? absint( $_POST['paged'] ) : 1;
        $search = isset( $_POST['s'] ) ? sanitize_text_field( wp_unslash( $_POST['s'] ) ) : '';
        $page   = $this->network_sites_page( $paged, $search );

        ob_start();
        $this->render_sites_pager( $page, 'lists' === $which ? 'firewall' : 'network-sites' );
        $pager = (string) ob_get_clean();

        ob_start();
        if ( 'lists' === $which ) {
            $this->render_network_lists_table( $page );
        } else {
            $this->render_network_sites_table( $page );
        }
        $table = (string) ob_get_clean();

        wp_send_json_success(
            array(
                'pager' => $pager,
                'table' => $table,
            )
        );
    }

    /**
     * The table of the IP and User-Agent lists of each site, counted (R3)
     *
     * @since 3.1.0
     *
     * @param array $page Result of network_sites_page().
     */
    private function render_network_lists_table( $page ) {
        $main = (int) get_main_site_id();
        ?>
        <table class="widefat striped vigilante-sites-table">
            <thead>
                <tr>
                    <th scope="col"><?php esc_html_e( 'Site', 'vigilante' ); ?></th>
                    <th scope="col"><?php esc_html_e( 'IP Whitelist', 'vigilante' ); ?></th>
                    <th scope="col"><?php esc_html_e( 'IP Blacklist', 'vigilante' ); ?></th>
                    <th scope="col"><?php esc_html_e( 'User-Agents not treated as bots', 'vigilante' ); ?></th>
                    <th scope="col"><?php esc_html_e( 'User-Agent Blacklist', 'vigilante' ); ?></th>
                    <th scope="col"><span class="screen-reader-text"><?php esc_html_e( 'Edit', 'vigilante' ); ?></span></th>
                </tr>
            </thead>
            <tbody>
                <?php
                foreach ( $page['sites'] as $site ) :
                    $id     = (int) $site->blog_id;
                    $raw    = Vigilante_Settings::get_blog_raw( $id, array() );
                    $fw     = ( is_array( $raw ) && isset( $raw['firewall'] ) && is_array( $raw['firewall'] ) ) ? $raw['firewall'] : array();
                    $runs   = $this->vigilant_runs_on( $id );
                    ?>
                <tr>
                    <td>
                        <?php echo esc_html( $this->network_site_name( $site ) ); ?>
                        <?php if ( $id === $main ) : ?>
                            <span class="description"><?php esc_html_e( '(main, used in .htaccess)', 'vigilante' ); ?></span>
                        <?php endif; ?>
                    </td>
                    <?php if ( $runs ) : ?>
                    <td><?php echo esc_html( number_format_i18n( count( (array) ( $fw['ip_whitelist'] ?? array() ) ) ) ); ?></td>
                    <td><?php echo esc_html( number_format_i18n( count( (array) ( $fw['ip_blacklist'] ?? array() ) ) ) ); ?></td>
                    <td><?php echo esc_html( number_format_i18n( count( (array) ( $fw['ua_whitelist'] ?? array() ) ) ) ); ?></td>
                    <td><?php echo esc_html( number_format_i18n( count( (array) ( $fw['ua_blacklist'] ?? array() ) ) ) ); ?></td>
                    <td><a href="<?php echo esc_url( get_admin_url( $id, 'admin.php?page=vigilante&tab=firewall' ) ); ?>"><?php esc_html_e( 'Edit', 'vigilante' ); ?></a></td>
                    <?php else : ?>
                    <td colspan="5"><span class="vigilante-pill vigilante-pill--off"><?php esc_html_e( 'Not active', 'vigilante' ); ?></span></td>
                    <?php endif; ?>
                </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
        <?php
    }

    /**
     * What a site keeps for itself, in a few words, for the table of R1
     *
     * @since 3.1.0
     *
     * @param array $raw The site's vigilante_options.
     * @return string
     */
    private function own_settings_summary( $raw ) {
        $raw   = is_array( $raw ) ? $raw : array();
        $fw    = ( isset( $raw['firewall'] ) && is_array( $raw['firewall'] ) ) ? $raw['firewall'] : array();
        $parts = array();

        $white = count( (array) ( $fw['ip_whitelist'] ?? array() ) );
        if ( $white > 0 ) {
            /* translators: %s: number of IP addresses or ranges */
            $parts[] = sprintf( _n( '%s whitelisted IP', '%s whitelisted IPs', $white, 'vigilante' ), number_format_i18n( $white ) );
        }

        $black = count( (array) ( $fw['ip_blacklist'] ?? array() ) );
        if ( $black > 0 ) {
            /* translators: %s: number of IP addresses or ranges */
            $parts[] = sprintf( _n( '%s entry in the IP blacklist', '%s entries in the IP blacklist', $black, 'vigilante' ), number_format_i18n( $black ) );
        }

        $ua = count( (array) ( $fw['ua_whitelist'] ?? array() ) ) + count( (array) ( $fw['ua_blacklist'] ?? array() ) );
        if ( $ua > 0 ) {
            /* translators: %s: number of User-Agent entries */
            $parts[] = sprintf( _n( '%s User-Agent entry', '%s User-Agent entries', $ua, 'vigilante' ), number_format_i18n( $ua ) );
        }

        if ( ! empty( $raw['login_security']['custom_login_url'] ) ) {
            $parts[] = __( 'own login URL', 'vigilante' );
        }

        if ( ! empty( $raw['email']['additional_recipients'] ) ) {
            $parts[] = __( 'own alert recipients', 'vigilante' );
        }

        if ( ! $parts ) {
            return __( 'None', 'vigilante' );
        }

        /* translators: separator between the items of a list */
        return implode( _x( ', ', 'list separator', 'vigilante' ), $parts );
    }

    /**
     * Network sites: the first screen of the network admin (R1 of the 3.1.0 sketches)
     *
     * What belongs to the whole installation: self-protection, the sites with
     * their Security Check and their own settings, the blocks of the network,
     * the one File Integrity scan, the scheduled tasks and how much of Vigilant
     * the network settings switch on. There is no network dashboard: each site
     * has its own, the main site included.
     *
     * @since 3.1.0
     */
    private function render_tab_network_sites() {
        // The report and the self-protection strip, with the padding and the
        // rule of a section: loose in the white box of the tab they touched
        // its sides (Fernando, 19 Nov 2026, on the first review in a browser).
        ?>
        <div class="vigilante-network-sites-head">
            <?php
            $this->render_migration_report();
            $this->render_self_protection_strip();
            ?>
        </div>
        <?php

        $options = $this->settings->get_all_options();

        // The network configuration first, then the sites (Fernando, 19 Nov
        // 2026): the bar and right below it the switches it counts, as on each
        // site's Dashboard (G15), and the weekly Security Check of every site.
        $this->render_network_configuration_card( $this->calculate_security_score( $options ) );
        $this->render_modules_grid( $options, 'vigilante-section-network-modules' );

        // The presets and Under Attack act on the network settings, so in a
        // migrated network they are here, right below the module switches, as
        // on each site's Dashboard (Fernando, 19 Nov 2026: until then they were
        // in Settings & Tools, apart from the modules, after R4 and G9).
        $this->render_presets_card( $this->settings->get_presets(), get_option( 'vigilante_active_preset', '' ) );
        $this->render_network_weekly_check( isset( $options['security_analyzer'] ) ? (array) $options['security_analyzer'] : array() );
        ?>
        <div id="vigilante-section-network-sites" class="vigilante-settings-section">
            <h2><?php esc_html_e( 'Sites of the network', 'vigilante' ); ?></h2>
            <p class="description"><?php esc_html_e( 'Security Check runs on each site, because it checks that site\'s own address.', 'vigilante' ); ?></p>
            <?php $this->render_sites_block( 'sites' ); ?>
        </div>

        <?php
        $this->render_network_blocks();
        $this->render_network_integrity_summary();
        $this->render_network_tasks_summary();
    }

    /**
     * The table of the sites of the network, with their Security Check and their own settings (R1)
     *
     * @since 3.1.0
     *
     * @param array $page Result of network_sites_page().
     */
    private function render_network_sites_table( $page ) {
        $main = (int) get_main_site_id();
        ?>
            <table class="widefat striped vigilante-sites-table">
                <thead>
                    <tr>
                        <th scope="col"><?php esc_html_e( 'Site', 'vigilante' ); ?></th>
                        <th scope="col"><?php esc_html_e( 'Vigilant', 'vigilante' ); ?></th>
                        <th scope="col"><?php esc_html_e( 'Security Check', 'vigilante' ); ?></th>
                        <th scope="col"><?php esc_html_e( 'Own settings', 'vigilante' ); ?></th>
                        <th scope="col"><span class="screen-reader-text"><?php esc_html_e( 'Open', 'vigilante' ); ?></span></th>
                    </tr>
                </thead>
                <tbody>
                    <?php
                    foreach ( $page['sites'] as $site ) :
                        $id   = (int) $site->blog_id;
                        $runs = $this->vigilant_runs_on( $id );
                        $scan = $runs ? get_blog_option( $id, 'vigilante_analyzer_last_scan', null ) : null;
                        ?>
                    <tr>
                        <td>
                            <?php echo esc_html( $this->network_site_name( $site ) ); ?>
                            <?php if ( $id === $main ) : ?>
                                <span class="description"><?php esc_html_e( '(main)', 'vigilante' ); ?></span>
                            <?php endif; ?>
                        </td>
                        <td>
                            <?php if ( $runs ) : ?>
                                <span class="vigilante-pill vigilante-pill--ok"><?php esc_html_e( 'Active', 'vigilante' ); ?></span>
                            <?php else : ?>
                                <span class="vigilante-pill vigilante-pill--off"><?php esc_html_e( 'Not active', 'vigilante' ); ?></span>
                            <?php endif; ?>
                        </td>
                        <td>
                            <?php
                            if ( ! $runs ) {
                                echo '&mdash;';
                            } elseif ( is_array( $scan ) && ! empty( $scan['ran_at'] ) && isset( $scan['score'] ) ) {
                                $vg_score = (int) $scan['score'];
                                $vg_grade = class_exists( 'Vigilante_SA_Helpers' ) ? Vigilante_SA_Helpers::grade_for_score( $vg_score ) : '';
                                printf(
                                    '<span class="vigilante-site-grade vigilante-site-grade--%1$s">%2$s</span> %3$s',
                                    esc_attr( strtolower( $vg_grade ) ),
                                    esc_html( $vg_grade ),
                                    esc_html( number_format_i18n( $vg_score ) )
                                );
                            } else {
                                esc_html_e( 'Not run yet', 'vigilante' );
                            }
                            ?>
                        </td>
                        <td><?php echo $runs ? esc_html( $this->own_settings_summary( Vigilante_Settings::get_blog_raw( $id, array() ) ) ) : '&mdash;'; ?></td>
                        <td>
                            <?php if ( $runs ) : ?>
                                <a href="<?php echo esc_url( get_admin_url( $id, 'admin.php?page=vigilante' ) ); ?>"><?php esc_html_e( 'Open', 'vigilante' ); ?></a>
                            <?php endif; ?>
                        </td>
                    </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        <?php
    }

    /**
     * The weekly Security Check of every site, in the network admin (G15)
     *
     * Each site still runs its own, because it probes that site's address;
     * the main site's daily pass schedules or drops it on each site to match
     * this setting (Vigilante_Network_Tasks::align_weekly_check()).
     *
     * @since 3.1.0
     *
     * @param array $analyzer The security_analyzer section.
     */
    private function render_network_weekly_check( $analyzer ) {
        $weekly_enabled = ! isset( $analyzer['weekly_scan_enabled'] ) || ! empty( $analyzer['weekly_scan_enabled'] );
        $email_enabled  = ! empty( $analyzer['email_on_regression'] );
        ?>
        <div id="vigilante-section-network-weekly" class="vigilante-settings-section">
            <div class="vigilante-analyzer-weekly">
                <h2><?php esc_html_e( 'Automatic weekly scan', 'vigilante' ); ?><?php $this->render_scope_badge( 'network' ); ?></h2>
                <p class="description">
                    <?php esc_html_e( 'Each site runs this check once a week in the background, when its scheduled tasks run. With email alerts on, a site whose score drops by 10 points or more, or where a new critical check starts failing, tells its alert recipients.', 'vigilante' ); ?>
                </p>
                <label class="vigilante-analyzer-toggle-option">
                    <input type="checkbox" name="security_analyzer[weekly_scan_enabled]" value="1" <?php checked( $weekly_enabled ); ?>>
                    <?php esc_html_e( 'Run a weekly automatic scan on every site', 'vigilante' ); ?>
                </label>
                <label class="vigilante-analyzer-toggle-option">
                    <input type="checkbox" name="security_analyzer[email_on_regression]" value="1" <?php checked( $email_enabled ); ?>>
                    <?php esc_html_e( 'Email a site\'s alert recipients when its score drops significantly', 'vigilante' ); ?>
                </label>
            </div>
        </div>
        <?php
    }

    /**
     * The blocks of the network, with the way to lift them (R1, B146)
     *
     * Since 3.1.0 a login lockout and a rate limit block cover every site of a
     * network, and only a network administrator sees and lifts them; the tab
     * of a site sends here (network_blocks_note()). The tables are the ones
     * the Login Security and Firewall tabs had, with the same buttons.
     *
     * @since 3.1.0
     */
    private function render_network_blocks() {
        // login_counter_is_shared(): on the main site too, whose table is the
        // network's (third blind round of 3.1.0; until then this list was
        // empty while a login lockout was running).
        $lockouts = $this->database->login_counter_is_shared() ? $this->database->get_active_lockouts() : array();
        $blocks   = Vigilante_Firewall::get_active_blocks();
        ?>
        <div id="vigilante-section-network-blocks" class="vigilante-settings-section vigilante-lockout-section">
            <h2><?php esc_html_e( 'Blocked IPs', 'vigilante' ); ?></h2>
            <?php if ( ! $lockouts && ! $blocks ) : ?>
                <p>
                    <span class="dashicons dashicons-yes-alt" style="color: #00a32a;" aria-hidden="true"></span>
                    <?php esc_html_e( 'No IPs are currently blocked. All clear!', 'vigilante' ); ?>
                </p>
            <?php endif; ?>
            <?php if ( $lockouts ) : ?>
                <table class="wp-list-table widefat fixed striped">
                    <thead>
                        <tr>
                            <th><?php esc_html_e( 'IP Address', 'vigilante' ); ?></th>
                            <th><?php esc_html_e( 'Attempts', 'vigilante' ); ?></th>
                            <th><?php esc_html_e( 'Blocked Until', 'vigilante' ); ?></th>
                            <th><?php esc_html_e( 'Actions', 'vigilante' ); ?></th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ( $lockouts as $lockout ) : ?>
                        <tr>
                            <td><code><?php echo esc_html( $lockout->ip_address ); ?></code></td>
                            <td><?php echo esc_html( $lockout->attempts ); ?></td>
                            <td><?php echo esc_html( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), strtotime( $lockout->locked_until . ' UTC' ) ) ); ?></td>
                            <td>
                                <button type="button" class="button button-small vigilante-clear-lockout" data-ip="<?php echo esc_attr( $lockout->ip_address ); ?>">
                                    <?php esc_html_e( 'Unblock', 'vigilante' ); ?>
                                </button>
                            </td>
                        </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
                <p>
                    <button type="button" class="button vigilante-clear-all-lockouts"><?php esc_html_e( 'Unblock All IPs', 'vigilante' ); ?></button>
                </p>
            <?php endif; ?>
            <?php if ( $blocks ) : ?>
                <h3><?php esc_html_e( 'Currently Blocked IPs', 'vigilante' ); ?></h3>
                <table class="wp-list-table widefat fixed striped">
                    <thead>
                        <tr>
                            <th><?php esc_html_e( 'IP Address', 'vigilante' ); ?></th>
                            <th><?php esc_html_e( 'Blocked', 'vigilante' ); ?></th>
                            <th><?php esc_html_e( 'Expires in', 'vigilante' ); ?></th>
                            <th><?php esc_html_e( 'Strikes', 'vigilante' ); ?></th>
                            <th><?php esc_html_e( 'Action', 'vigilante' ); ?></th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ( $blocks as $blocked_ip => $block_data ) : ?>
                        <tr>
                            <td><code><?php echo esc_html( $blocked_ip ); ?></code></td>
                            <td><?php echo esc_html( human_time_diff( $block_data['blocked_at'] ) . ' ' . __( 'ago', 'vigilante' ) ); ?></td>
                            <td><?php echo esc_html( human_time_diff( time(), $block_data['expires'] ) ); ?></td>
                            <td><?php echo esc_html( $block_data['strikes'] ?? 1 ); ?></td>
                            <td>
                                <button type="button" class="button button-small vigilante-unblock-firewall-ip" data-ip="<?php echo esc_attr( $blocked_ip ); ?>">
                                    <?php esc_html_e( 'Unblock', 'vigilante' ); ?>
                                </button>
                            </td>
                        </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            <?php endif; ?>
        </div>
        <?php
    }

    /**
     * The one File Integrity scan of the installation, in short (R1)
     *
     * @since 3.1.0
     */
    private function render_network_integrity_summary() {
        $last    = (int) Vigilante_File_Integrity::stored_get( 'vigilante_last_integrity_scan', 0 );
        $results = Vigilante_File_Integrity::stored_get( 'vigilante_last_integrity_results', array() );
        $found   = 0;

        foreach ( array( 'modified', 'missing', 'suspicious', 'extra', 'new' ) as $bucket ) {
            if ( is_array( $results ) && ! empty( $results[ $bucket ] ) && is_array( $results[ $bucket ] ) ) {
                $found += count( $results[ $bucket ] );
            }
        }
        ?>
        <div id="vigilante-section-network-integrity" class="vigilante-settings-section">
            <h2><?php esc_html_e( 'File Integrity', 'vigilante' ); ?></h2>
            <p>
                <?php
                if ( $last > 0 ) {
                    printf(
                        /* translators: %s: date and time of the last scan */
                        esc_html__( 'One scan for the whole installation, from the main site. Last one: %s.', 'vigilante' ),
                        esc_html( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $last ) )
                    );
                } else {
                    esc_html_e( 'One scan for the whole installation, from the main site.', 'vigilante' );
                    echo ' ';
                    esc_html_e( 'Not run yet', 'vigilante' );
                }
                ?>
            </p>
            <?php if ( $found > 0 ) : ?>
            <p>
                <strong>
                    <?php
                    printf(
                        /* translators: %s: number of findings */
                        esc_html( _n( '%s finding to review', '%s findings to review', $found, 'vigilante' ) ),
                        esc_html( number_format_i18n( $found ) )
                    );
                    ?>
                </strong>
                <a class="button button-small" href="<?php echo esc_url( $this->tab_url( 'file-integrity' ) ); ?>"><?php esc_html_e( 'Review', 'vigilante' ); ?></a>
            </p>
            <?php endif; ?>
        </div>
        <?php
    }

    /**
     * The scheduled tasks of the network, in short (R1)
     *
     * @since 3.1.0
     */
    private function render_network_tasks_summary() {
        $state    = class_exists( 'Vigilante_Network_Tasks' ) ? Vigilante_Network_Tasks::get_state() : array();
        $finished = isset( $state['finished'] ) ? (int) $state['finished'] : 0;
        ?>
        <div id="vigilante-section-network-tasks" class="vigilante-settings-section">
            <h2><?php esc_html_e( 'Scheduled tasks', 'vigilante' ); ?></h2>
            <p><?php esc_html_e( 'The main site runs them for the whole network, so a server cron that calls its wp-cron.php is enough.', 'vigilante' ); ?></p>
            <p>
                <?php
                if ( $finished > 0 ) {
                    printf(
                        /* translators: %s: date and time */
                        esc_html__( 'Last daily maintenance: %s.', 'vigilante' ),
                        esc_html( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $finished ) )
                    );
                } else {
                    esc_html_e( 'Last daily maintenance:', 'vigilante' );
                    echo ' ';
                    esc_html_e( 'Not run yet', 'vigilante' );
                }
                ?>
            </p>
        </div>
        <?php
    }

    /**
     * The configuration bar of the network settings (R1)
     *
     * The same bar as each site's Dashboard, measured on the network settings.
     *
     * @since 3.1.0
     *
     * @param int $security_score Result of calculate_security_score().
     */
    private function render_network_configuration_card( $security_score ) {
        $level = max( 0, min( 100, (int) $security_score ) );
        ?>
        <div id="vigilante-section-network-configuration" class="vigilante-status-card vigilante-configuration-card">
            <h2><?php esc_html_e( 'Vigilant configuration', 'vigilante' ); ?><?php $this->render_scope_badge( 'network' ); ?></h2>
            <p class="vigilante-score-kind description">
                <?php esc_html_e( 'How much of what Vigilant offers is switched on in the network settings. Each site\'s Dashboard shows its own, with that site\'s settings added.', 'vigilante' ); ?>
            </p>
            <div class="vigilante-configuration-level">
                <div class="vigilante-configuration-bar" role="progressbar" aria-valuemin="0" aria-valuemax="100"
                     aria-valuenow="<?php echo esc_attr( $level ); ?>"
                     aria-label="<?php esc_attr_e( 'Vigilant configuration', 'vigilante' ); ?>">
                    <span class="vigilante-configuration-bar-fill" style="width: <?php echo esc_attr( $level ); ?>%;"></span>
                </div>
                <strong class="vigilante-configuration-percent"><?php echo esc_html( $level ); ?>%</strong>
            </div>
        </div>
        <?php
    }

    /**
     * The presets and the Under Attack card
     *
     * On the Dashboard of a single site or of a network not migrated yet, and
     * in Network sites of the network admin of a migrated network (R4, moved there on 19 Nov 2026).
     *
     * @since 3.1.0 (moved out of render_tab_dashboard())
     *
     * @param array  $presets       Presets.
     * @param string $active_preset Active preset id.
     */
    private function render_presets_card( $presets, $active_preset ) {
        ?>
            <div id="vigilante-section-presets" class="vigilante-presets-card">
                <h2><?php esc_html_e( 'Quick Configuration Presets', 'vigilante' ); ?></h2>
                <p><?php esc_html_e( 'Apply a preset to quickly set up recommended settings for standard or maximum security level.', 'vigilante' ); ?></p>
                <div class="vigilante-presets-grid">
                    <?php foreach ( $presets as $preset_id => $preset ) : 
                        $is_active = ( $active_preset === $preset_id );
                    ?>
                    <div class="vigilante-preset-card <?php echo $is_active ? 'vigilante-preset-active' : ''; ?>">
                        <?php if ( $is_active ) : ?>
                        <span class="vigilante-active-indicator"><?php esc_html_e( 'Active', 'vigilante' ); ?></span>
                        <?php endif; ?>
                        <h3><?php echo esc_html( $preset['name'] ); ?></h3>
                        <p><?php echo esc_html( $preset['description'] ); ?></p>
                        <button type="button" class="button vigilante-preset-btn <?php echo $is_active ? 'button-primary' : ''; ?>" data-preset="<?php echo esc_attr( $preset_id ); ?>">
                            <?php esc_html_e( 'Apply Preset', 'vigilante' ); ?>
                        </button>
                    </div>
                    <?php endforeach; ?>

                    <?php
                    // Under Attack mode card
                    $under_attack        = new Vigilante_Under_Attack( $this->settings, $this->activity_log );
                    $ua_active           = $under_attack->is_active();
                    $ua_remaining        = $under_attack->get_remaining_time();
                    $ua_remaining_hours  = floor( $ua_remaining / 3600 );
                    $ua_remaining_mins   = floor( ( $ua_remaining % 3600 ) / 60 );
                    ?>
                    <div class="vigilante-preset-card vigilante-under-attack-card <?php echo $ua_active ? 'vigilante-under-attack-active' : ''; ?>">
                        <h3 id="vigilante-section-dashboard-under-attack">
                            <span class="dashicons dashicons-shield"></span>
                            <?php esc_html_e( 'Under Attack', 'vigilante' ); ?>
                        </h3>
                        <p><?php esc_html_e( 'Emergency mode. JavaScript challenge for all visitors, aggressive rate limiting, and restricted access. Auto-deactivates after 4 hours.', 'vigilante' ); ?></p>
                        <?php if ( $ua_active ) : ?>
                        <div class="vigilante-ua-countdown" data-expires="<?php echo esc_attr( $under_attack->get_status()['activated_at'] + $under_attack->get_status()['duration'] ); ?>">
                            <span class="dashicons dashicons-clock"></span>
                            <span class="vigilante-ua-time">
                                <?php
                                printf(
                                    /* translators: 1: Hours, 2: Minutes */
                                    esc_html__( '%1$dh %2$dm remaining', 'vigilante' ),
                                    absint( $ua_remaining_hours ),
                                    absint( $ua_remaining_mins )
                                );
                                ?>
                            </span>
                        </div>
                        <button type="button" class="button vigilante-ua-btn vigilante-ua-deactivate">
                            <?php esc_html_e( 'Deactivate', 'vigilante' ); ?>
                        </button>
                        <?php else : ?>
                        <button type="button" class="button vigilante-ua-btn vigilante-ua-activate">
                            <?php esc_html_e( 'Activate for 4 hours', 'vigilante' ); ?>
                        </button>
                        <?php endif; ?>
                    </div>
                </div>
            </div>
        <?php
    }

    /**
     * The name of a setting as its tab shows it, for the report of the migration (R2)
     *
     * The labels are those of the row of each field, so they come translated.
     * A path deeper than any listed takes the label of the nearest one above
     * it; a path that is not listed is shown as it is.
     *
     * @since 3.1.0
     *
     * @param string $path Dotted path, as Vigilante_Settings::changed_paths() gives it.
     * @return string
     */
    private function setting_label( $path ) {
        $labels = array(
            'activity_log.excluded_ips' => __( 'Exclusions', 'vigilante' ),
            'activity_log.excluded_users' => __( 'Exclusions', 'vigilante' ),
            'activity_log.log_comments' => __( 'Events to Log', 'vigilante' ),
            'activity_log.log_failed_logins' => __( 'Events to Log', 'vigilante' ),
            'activity_log.log_file_changes' => __( 'Events to Log', 'vigilante' ),
            'activity_log.log_logins' => __( 'Events to Log', 'vigilante' ),
            'activity_log.log_media' => __( 'Events to Log', 'vigilante' ),
            'activity_log.log_option_changes' => __( 'Events to Log', 'vigilante' ),
            'activity_log.log_plugin_changes' => __( 'Events to Log', 'vigilante' ),
            'activity_log.log_post_changes' => __( 'Events to Log', 'vigilante' ),
            'activity_log.log_theme_changes' => __( 'Events to Log', 'vigilante' ),
            'activity_log.log_user_changes' => __( 'Events to Log', 'vigilante' ),
            'activity_log.max_entries' => __( 'Retention', 'vigilante' ),
            'activity_log.retention_days' => __( 'Retention', 'vigilante' ),
            'activity_log.tracked_options' => __( 'Option Tracking', 'vigilante' ),
            'audit_alerts.cooldown_minutes' => __( 'Thresholds per category', 'vigilante' ),
            'audit_alerts.immediate.enabled' => __( 'Immediate alerts', 'vigilante' ),
            'audit_alerts.immediate.min_severity' => __( 'Alert on severity', 'vigilante' ),
            'audit_alerts.threshold.enabled' => __( 'Threshold alerts', 'vigilante' ),
            'audit_alerts.threshold.window' => __( 'Time window', 'vigilante' ),
            'email.additional_recipients' => __( 'Additional Recipients', 'vigilante' ),
            'email.send_deactivation_email' => __( 'Plugin Deactivation', 'vigilante' ),
            'email.send_to_admin_email' => __( 'WordPress Admin Email', 'vigilante' ),
            'file_integrity.auto_scan' => __( 'Automatic Scans', 'vigilante' ),
            'file_integrity.check_closed_plugins' => __( 'Scan Scope', 'vigilante' ),
            'file_integrity.excluded_extensions' => __( 'Excluded Extensions', 'vigilante' ),
            'file_integrity.excluded_paths' => __( 'Excluded Paths', 'vigilante' ),
            'file_integrity.instant_alert' => __( 'Instant Alert', 'vigilante' ),
            'file_integrity.notify_level' => __( 'Email Notifications', 'vigilante' ),
            'file_integrity.scan_core' => __( 'Scan Scope', 'vigilante' ),
            'file_integrity.scan_critical_config' => __( 'Scan Scope', 'vigilante' ),
            'file_integrity.scan_frequency' => __( 'Scan Frequency', 'vigilante' ),
            'file_integrity.scan_plugins' => __( 'Scan Scope', 'vigilante' ),
            'file_integrity.scan_themes' => __( 'Scan Scope', 'vigilante' ),
            'file_integrity.scan_uploads' => __( 'Scan Scope', 'vigilante' ),
            'firewall.block_bad_bots' => __( 'Block Bad Bots', 'vigilante' ),
            'firewall.block_bad_query_strings' => __( 'Block Bad Query Strings', 'vigilante' ),
            'firewall.block_directory_traversal' => __( 'Directory Traversal Protection', 'vigilante' ),
            'firewall.block_file_inclusion' => __( 'File Inclusion Protection', 'vigilante' ),
            'firewall.block_sql_injection' => __( 'SQL Injection Protection', 'vigilante' ),
            'firewall.block_xss_attacks' => __( 'XSS Protection', 'vigilante' ),
            'firewall.disable_directory_browsing' => __( 'Directory Browsing', 'vigilante' ),
            'firewall.ip_blacklist' => __( 'IP Blacklist', 'vigilante' ),
            'firewall.ip_whitelist' => __( 'IP Whitelist', 'vigilante' ),
            'firewall.limit_http_methods' => __( 'Limit HTTP Methods', 'vigilante' ),
            'firewall.protect_sensitive_files' => __( 'Sensitive Files', 'vigilante' ),
            'firewall.protect_upgrade_folders' => __( 'Update Folders', 'vigilante' ),
            'firewall.protect_uploads_php' => __( 'PHP in Uploads', 'vigilante' ),
            'firewall.protect_wp_config' => __( 'Protect wp-config.php', 'vigilante' ),
            'firewall.protect_wp_includes' => __( 'Protect wp-includes', 'vigilante' ),
            'firewall.rate_limiting.block_duration' => __( 'Block Duration (seconds)', 'vigilante' ),
            'firewall.rate_limiting.enabled' => __( 'Enable Rate Limiting', 'vigilante' ),
            'firewall.rate_limiting.max_block_duration' => __( 'Maximum Block Duration', 'vigilante' ),
            'firewall.rate_limiting.progressive' => __( 'Progressive Blocking', 'vigilante' ),
            'firewall.rate_limiting.requests_per_minute' => __( 'Requests per Minute', 'vigilante' ),
            'firewall.trusted_proxies' => __( 'Trusted proxy IPs', 'vigilante' ),
            'firewall.trusted_proxy_header' => __( 'Visitor IP detection', 'vigilante' ),
            'firewall.ua_blacklist' => __( 'User-Agent Blacklist', 'vigilante' ),
            'firewall.ua_whitelist' => __( 'User-Agents not treated as bots', 'vigilante' ),
            'login_security.custom_login_url' => __( 'Login URL Slug', 'vigilante' ),
            // Per-site keys with no field on any screen, named for the import
            // answer (G7) instead of by their path.
            'login_security.ip_whitelist' => __( 'Login IP Whitelist', 'vigilante' ),
            'login_security.disable_application_passwords' => __( 'Disable Application Passwords', 'vigilante' ),
            'login_security.hide_login_errors' => __( 'Hide Login Errors', 'vigilante' ),
            'login_security.lockout_duration' => __( 'Lockout Duration', 'vigilante' ),
            'login_security.lockout_increment' => __( 'Progressive Lockout', 'vigilante' ),
            'login_security.max_attempts' => __( 'Max Login Attempts', 'vigilante' ),
            'login_security.notify_on_admin_login' => __( 'Notify on Admin Login', 'vigilante' ),
            'login_security.notify_on_lockout' => __( 'Notify on Lockout', 'vigilante' ),
            'login_security.notify_on_login_url_change' => __( 'Notify users', 'vigilante' ),
            'login_security.two_factor.allow_remember_device' => __( 'Remember device', 'vigilante' ),
            'login_security.two_factor.email_from_name' => __( 'Email sender name', 'vigilante' ),
            'login_security.two_factor.enabled' => __( 'Enable 2FA', 'vigilante' ),
            'login_security.two_factor.enforced_roles' => __( 'Enforce for roles', 'vigilante' ),
            'login_security.two_factor.excluded_users' => __( 'Exclude specific users', 'vigilante' ),
            'login_security.two_factor.grace_period_days' => __( 'Grace period', 'vigilante' ),
            'login_security.two_factor.method' => __( 'Verification method', 'vigilante' ),
            'login_security.two_factor.notify_on_enable' => __( 'Notify on enable', 'vigilante' ),
            'rest_api_security.block_user_enumeration' => __( 'Block User Enumeration', 'vigilante' ),
            'rest_api_security.disable_jsonp' => __( 'Disable JSONP', 'vigilante' ),
            'rest_api_security.mode' => __( 'Access Mode', 'vigilante' ),
            'rest_api_security.plugin_compatibility' => __( 'Plugin Compatibility', 'vigilante' ),
            'security_headers.cross_origin_policies.embedder_policy' => __( 'Cross-Origin-Embedder-Policy (COEP)', 'vigilante' ),
            'security_headers.cross_origin_policies.opener_policy' => __( 'Cross-Origin-Opener-Policy (COOP)', 'vigilante' ),
            'security_headers.cross_origin_policies.resource_policy' => __( 'Cross-Origin-Resource-Policy (CORP)', 'vigilante' ),
            'security_headers.csp.enabled' => __( 'Enable CSP', 'vigilante' ),
            'security_headers.csp.report_uri' => __( 'CSP Report URI', 'vigilante' ),
            'security_headers.csp.report_only' => __( 'Report Only Mode', 'vigilante' ),
            'security_headers.fix_mixed_content' => __( 'Fix Mixed Content', 'vigilante' ),
            'security_headers.force_https' => __( 'Rewrite Site Address on Activation', 'vigilante' ),
            'security_headers.hide_server_signature' => __( 'Server Signature', 'vigilante' ),
            'security_headers.hsts.enabled' => __( 'Enable HSTS', 'vigilante' ),
            'security_headers.hsts.include_subdomains' => __( 'Include Subdomains', 'vigilante' ),
            'security_headers.hsts.max_age' => __( 'Max Age', 'vigilante' ),
            'security_headers.redirect_http_to_https' => __( 'Redirect HTTP to HTTPS', 'vigilante' ),
            'security_headers.referrer_policy' => __( 'Referrer-Policy', 'vigilante' ),
            'security_headers.remove_fingerprinting_headers' => __( 'Remove Fingerprinting Headers', 'vigilante' ),
            'security_headers.upgrade_insecure_requests' => __( 'Upgrade Insecure Requests', 'vigilante' ),
            'security_headers.x_content_type_options' => __( 'X-Content-Type-Options', 'vigilante' ),
            'security_headers.x_frame_options' => __( 'X-Frame-Options', 'vigilante' ),
            'user_security.admin_monitoring.alert_admin_email_change' => __( 'Admin Email Change Alert', 'vigilante' ),
            'user_security.admin_monitoring.alert_admin_password_change' => __( 'Admin Password Change Alert', 'vigilante' ),
            'user_security.admin_monitoring.alert_new_admin' => __( 'New Administrator Alert', 'vigilante' ),
            'user_security.admin_monitoring.alert_permission_elevation' => __( 'Permission Elevation Alert', 'vigilante' ),
            'user_security.block_author_scanning' => __( 'Block Author Scanning', 'vigilante' ),
            'user_security.block_insecure_usernames' => __( 'Block Insecure Usernames', 'vigilante' ),
            'user_security.email_verification.allow_resend' => __( 'Allow Resend', 'vigilante' ),
            'user_security.email_verification.auto_delete_days' => __( 'Auto-delete Unverified', 'vigilante' ),
            'user_security.email_verification.enabled' => __( 'Enable Email Verification', 'vigilante' ),
            'user_security.email_verification.token_expiry_hours' => __( 'Link Expiration', 'vigilante' ),
            'user_security.force_strong_passwords' => __( 'Enforce Strong Passwords', 'vigilante' ),
            'user_security.min_password_length' => __( 'Minimum Password Length', 'vigilante' ),
            'user_security.password_expiration.affected_roles' => __( 'Affected Roles', 'vigilante' ),
            'user_security.password_expiration.enabled' => __( 'Enable Password Expiration', 'vigilante' ),
            'user_security.password_expiration.excluded_users' => __( 'Exclude specific users', 'vigilante' ),
            'user_security.password_expiration.expire_days' => __( 'Expire After', 'vigilante' ),
            'user_security.password_expiration.password_history' => __( 'Password History', 'vigilante' ),
            'user_security.password_expiration.send_reminder' => __( 'Email Reminder', 'vigilante' ),
            'user_security.password_expiration.warning_days' => __( 'Warning Period', 'vigilante' ),
            'user_security.password_policy.affected_roles' => __( 'Apply Password Rules To', 'vigilante' ),
            'user_security.password_policy.block_common' => __( 'Password Requirements', 'vigilante' ),
            'user_security.password_policy.block_username' => __( 'Password Requirements', 'vigilante' ),
            'user_security.password_policy.require_lowercase' => __( 'Password Requirements', 'vigilante' ),
            'user_security.password_policy.require_number' => __( 'Password Requirements', 'vigilante' ),
            'user_security.password_policy.require_special' => __( 'Password Requirements', 'vigilante' ),
            'user_security.password_policy.require_uppercase' => __( 'Password Requirements', 'vigilante' ),
            'user_security.prevent_display_name_login_match' => __( 'Display Name Protection', 'vigilante' ),
            'user_security.registration_approval.auto_reject_days' => __( 'Auto-reject After', 'vigilante' ),
            'user_security.registration_approval.enabled' => __( 'Enable Registration Approval', 'vigilante' ),
            'user_security.registration_approval.notify_admin' => __( 'Notify Admin', 'vigilante' ),
            'user_security.session_limits.behavior' => __( 'When Limit Exceeded', 'vigilante' ),
            'user_security.session_limits.enabled' => __( 'Enable Session Limits', 'vigilante' ),
            'user_security.session_limits.exclude_admins' => __( 'Exclude Administrators', 'vigilante' ),
            'user_security.session_limits.max_sessions' => __( 'Maximum Sessions', 'vigilante' ),
            'wp_hardening.close_comments_after_days' => __( 'Close Old Comments', 'vigilante' ),
            'wp_hardening.close_old_comments' => __( 'Close Old Comments', 'vigilante' ),
            'wp_hardening.disable_feeds' => __( 'Disable Feeds', 'vigilante' ),
            'wp_hardening.disable_if_no_content' => __( 'Disable If No Content', 'vigilante' ),
            'wp_hardening.disable_pingbacks' => __( 'Disable Pingbacks', 'vigilante' ),
            'wp_hardening.disable_trackbacks' => __( 'Disable Trackbacks', 'vigilante' ),
            'wp_hardening.disable_wp_cron' => __( 'Disable WP Cron', 'vigilante' ),
            'wp_hardening.disallow_file_edit' => __( 'Disable File Editor', 'vigilante' ),
            'wp_hardening.disallow_file_mods' => __( 'Disable File Modifications', 'vigilante' ),
            'wp_hardening.force_ssl_admin' => __( 'Force SSL Admin', 'vigilante' ),
            'wp_hardening.honeypot_comments' => __( 'Honeypot Protection', 'vigilante' ),
            'wp_hardening.remove_feed_version' => __( 'Remove Feed Version', 'vigilante' ),
            'wp_hardening.remove_rest_api_link' => __( 'Remove REST API Link', 'vigilante' ),
            'wp_hardening.remove_rsd_link' => __( 'Remove RSD Link', 'vigilante' ),
            'wp_hardening.remove_shortlink' => __( 'Remove Shortlink', 'vigilante' ),
            'wp_hardening.remove_wlw_manifest' => __( 'Remove WLW Manifest', 'vigilante' ),
            'wp_hardening.remove_wp_generator' => __( 'Remove Generator', 'vigilante' ),
            'wp_hardening.remove_wp_version_assets' => __( 'Remove version from assets', 'vigilante' ),
            'wp_hardening.require_comment_moderation' => __( 'Require Moderation', 'vigilante' ),
            'wp_hardening.wp_debug' => __( 'Hide PHP errors from visitors', 'vigilante' ),
            'wp_hardening.xmlrpc_mode' => __( 'XML-RPC access', 'vigilante' ),
        );

        $labels['audit_alerts.threshold.categories'] = __( 'Thresholds per category', 'vigilante' );
        $labels['security_analyzer']                 = __( 'Automatic weekly scan', 'vigilante' );

        $parts = explode( '.', (string) $path );

        // A module switch, named as its switch is (G12).
        $modules = $this->settings ? $this->settings->get_module_labels() : array();
        if ( 'modules' === $parts[0] && isset( $parts[1], $modules[ $parts[1] ] ) ) {
            /* translators: %s: Security module name, for example Firewall. */
            return sprintf( __( 'Enable %s', 'vigilante' ), $modules[ $parts[1] ] );
        }

        $section = $parts[0];
        while ( $parts ) {
            $key = implode( '.', $parts );
            if ( isset( $labels[ $key ] ) ) {
                return $labels[ $key ];
            }
            array_pop( $parts );
        }

        // A setting with no field of its own on any screen: the name of its
        // module or section, which the link of the report opens.
        $sections = array(
            'audit_alerts' => __( 'Audit Alerts', 'vigilante' ),
            'advanced'     => __( 'Settings & Tools', 'vigilante' ),
            'backup'       => __( 'Settings & Tools', 'vigilante' ),
            'email'        => __( 'Settings & Tools', 'vigilante' ),
        );
        if ( isset( $modules[ $section ] ) ) {
            return $modules[ $section ];
        }
        if ( isset( $sections[ $section ] ) ) {
            return $sections[ $section ];
        }

        return (string) $path;
    }

    /**
     * User meta with the date of the migration whose report this user dismissed
     *
     * @since 3.1.0
     */
    const REPORT_DISMISSED_META = 'vigilante_migration_report_dismissed';

    /**
     * What the report of the migration has to say, or null when it is not shown
     *
     * Only to network administrators, after a migration that finished, until
     * each of them dismisses it (R2 of the 3.1.0 sketches, 5.4 of the plan).
     *
     * @since 3.1.0
     *
     * @return array|null
     */
    private function migration_report_data( $even_dismissed = false ) {
        if ( ! is_multisite() || ! Vigilante_Settings::network_config_active() || ! Vigilante_Settings::owns_shared_files() || ! current_user_can( 'manage_network_options' ) ) {
            return null;
        }

        $state = Vigilante_Network_Config::get_state();

        if ( 'done' !== ( $state['status'] ?? '' ) || empty( $state['finished'] ) ) {
            return null;
        }

        if ( ! $even_dismissed && (int) get_user_meta( get_current_user_id(), self::REPORT_DISMISSED_META, true ) >= (int) $state['finished'] ) {
            return null;
        }

        $report   = ( isset( $state['report'] ) && is_array( $state['report'] ) ) ? $state['report'] : array();
        $sites    = ( isset( $report['sites'] ) && is_array( $report['sites'] ) ) ? $report['sites'] : array();
        $stricter = array();
        $differs  = array();
        $unsaved  = 0;

        foreach ( $sites as $blog_id => $entry ) {
            $entry_stricter = isset( $entry['stricter'] ) ? (array) $entry['stricter'] : array();

            // G2: XML-RPC blocked whole only because the site never saved its
            // settings goes in one line with its count, not in the list.
            if ( ! empty( $entry['xmlrpc_unsaved'] ) ) {
                ++$unsaved;
                $entry_stricter = array_values( array_diff( $entry_stricter, array( 'wp_hardening.xmlrpc_mode' ) ) );
            }

            if ( $entry_stricter ) {
                $stricter[ (int) $blog_id ] = $entry_stricter;
            }
            if ( ! empty( $entry['differs'] ) ) {
                $differs[ (int) $blog_id ] = (array) $entry['differs'];
            }
        }

        $two_factor_sites = ( isset( $report['two_factor'] ) && is_array( $report['two_factor'] ) ) ? array_map( 'intval', array_keys( $report['two_factor'] ) ) : array();

        $https = ( isset( $state['https'] ) && is_array( $state['https'] ) ) ? array_sum( array_map( 'intval', $state['https'] ) ) : 0;

        return array(
            'state'       => $state,
            'stricter'    => $stricter,
            'differs'     => $differs,
            'https'       => $https > 0,
            'two_factor'  => ! Vigilante_Settings::network_two_factor_confirmed() && empty( $state['two_factor_all_equal'] ),
            'two_factor_sites' => $two_factor_sites,
            'xmlrpc_unsaved'   => $unsaved,
            // Past REPORT_SITES_MAX the sites are counted and not listed (the
            // first blind round of phase 5: nothing said so).
            'more_sites'       => (int) ( $report['more_sites'] ?? 0 ),
            'with_diffs'       => (int) ( $state['with_diffs'] ?? 0 ),
            'stricter_sites'   => (int) ( $state['stricter_sites'] ?? 0 ),
            // Closed when the migration ended and still closed (phase 4), with
            // the address as it is now.
            'login_address'    => ( ! empty( $state['login_closed'] ) && '' === Vigilante_Login_Security::network_login_open_reason() ) ? Vigilante_Login_Security::main_login_address() : '',
        );
    }

    /**
     * Site names and setting labels of one entry of the report
     *
     * @since 3.1.0
     *
     * @param int      $blog_id Site ID.
     * @param string[] $paths   Dotted paths.
     * @return string
     */
    private function migration_report_line( $blog_id, $paths ) {
        $site  = get_site( $blog_id );
        $name  = $site ? $this->network_site_name( $site ) : '#' . (int) $blog_id;
        $links = array();

        // G12: each setting links to the network tab where it is changed.
        foreach ( (array) $paths as $path ) {
            $label = $this->setting_label( $path );
            if ( isset( $links[ $label ] ) ) {
                continue;
            }
            $links[ $label ] = '<a href="' . esc_url( $this->network_setting_url( $path ) ) . '">' . esc_html( $label ) . '</a>';
        }

        // Apart, so the translators comment below does not reach the separator.
        $list = implode( esc_html_x( ', ', 'list separator', 'vigilante' ), $links );

        /* translators: 1: site address, 2: list of settings */
        return sprintf( esc_html__( '%1$s: %2$s', 'vigilante' ), esc_html( $name ), $list );
    }

    /**
     * Where the network admin changes a setting of the report (G12)
     *
     * @since 3.1.0
     *
     * @param string $path Dotted path.
     * @return string
     */
    private function network_setting_url( $path ) {
        $section = strtok( (string) $path, '.' );
        $tabs    = array(
            'firewall'          => 'firewall',
            'security_headers'  => 'headers',
            'login_security'    => 'login',
            'rest_api_security' => 'rest-api',
            'user_security'     => 'users',
            'wp_hardening'      => 'wp-hardening',
            'file_integrity'    => 'file-integrity',
            'activity_log'      => 'activity-log',
            'audit_alerts'      => 'activity-log',
            'email'             => 'tools',
            'advanced'          => 'tools',
            'backup'            => 'tools',
        );

        if ( 'modules' === $section ) {
            return network_admin_url( 'admin.php?page=vigilante&tab=network-sites#vigilante-section-network-modules' );
        }

        if ( 'security_analyzer' === $section ) {
            return network_admin_url( 'admin.php?page=vigilante&tab=network-sites#vigilante-section-network-weekly' );
        }

        return network_admin_url( 'admin.php?page=vigilante&tab=' . ( $tabs[ $section ] ?? 'network-sites' ) );
    }

    /**
     * The report of the migration, above Network sites (R2)
     *
     * @since 3.1.0
     */
    private function render_migration_report() {
        // G11: Settings & Tools links here to show it again after it was
        // dismissed. Only what is shown changes; nothing is stored.
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display flag only.
        $data = $this->migration_report_data( isset( $_GET['vigilante_report'] ) );

        if ( null === $data ) {
            return;
        }

        $differ_settings = 0;
        foreach ( $data['differs'] as $paths ) {
            $differ_settings += count( array_unique( array_map( array( $this, 'setting_label' ), $paths ) ) );
        }
        $ignored = Vigilante_Network_Config::dropped_ignores_line( $data['state'] );
        ?>
        <div class="notice notice-warning inline vigilante-migration-report">
            <p class="vigilante-migration-report-title"><strong><?php esc_html_e( 'Vigilant now uses one configuration for the whole network', 'vigilante' ); ?></strong></p>
            <p>
                <?php esc_html_e( 'It was taken from the main site. Each site keeps its own IP and User-Agent lists, who receives its alerts and its login URL.', 'vigilante' ); ?>
                <?php if ( $data['https'] ) : ?>
                    <?php esc_html_e( 'Redirect HTTP to HTTPS and Fix Mixed Content are on for the network because some site had them on: they only act on sites already served over HTTPS.', 'vigilante' ); ?>
                <?php endif; ?>
            </p>
            <?php if ( $data['stricter'] ) : ?>
                <?php
                // Folded, with the count as what there is to review: on a large
                // network the list of sites filled the screen (Fernando, 19 Nov
                // 2026, on the first review in a browser). Only the list folds.
                ?>
                <details class="vigilante-migration-report-fold">
                    <summary>
                        <?php
                        printf(
                            /* translators: %s: number of sites */
                            esc_html( _n( 'On %s site these settings were stricter than on the main site and no longer apply:', 'On %s sites these settings were stricter than on the main site and no longer apply:', count( $data['stricter'] ), 'vigilante' ) ),
                            esc_html( number_format_i18n( count( $data['stricter'] ) ) )
                        );
                        ?>
                    </summary>
                    <ul class="vigilante-migration-report-list">
                        <?php foreach ( $data['stricter'] as $blog_id => $paths ) : ?>
                            <li><?php echo wp_kses( $this->migration_report_line( $blog_id, $paths ), array( 'a' => array( 'href' => array() ) ) ); ?></li>
                        <?php endforeach; ?>
                    </ul>
                </details>
            <?php endif; ?>
            <?php if ( $data['differs'] ) : ?>
                <details class="vigilante-migration-report-fold">
                    <summary>
                        <?php
                        printf(
                            /* translators: 1: number of settings, 2: number of sites */
                            esc_html__( 'Another %1$s settings on %2$s sites were different without being stricter', 'vigilante' ),
                            esc_html( number_format_i18n( $differ_settings ) ),
                            esc_html( number_format_i18n( count( $data['differs'] ) ) )
                        );
                        ?>
                    </summary>
                    <ul class="vigilante-migration-report-list">
                        <?php foreach ( $data['differs'] as $blog_id => $paths ) : ?>
                            <li><?php echo wp_kses( $this->migration_report_line( $blog_id, $paths ), array( 'a' => array( 'href' => array() ) ) ); ?></li>
                        <?php endforeach; ?>
                    </ul>
                </details>
            <?php endif; ?>
            <?php if ( $data['more_sites'] > 0 ) : ?>
                <p>
                    <?php
                    printf(
                        /* translators: 1: number of sites listed, 2: number of sites with different settings, 3: how many of them were stricter */
                        esc_html__( 'The lists show the first %1$s sites. In all, %2$s sites had settings different from the main site, %3$s of them stricter.', 'vigilante' ),
                        esc_html( number_format_i18n( Vigilante_Network_Config::REPORT_SITES_MAX ) ),
                        esc_html( number_format_i18n( max( $data['with_diffs'], Vigilante_Network_Config::REPORT_SITES_MAX + $data['more_sites'] ) ) ),
                        esc_html( number_format_i18n( $data['stricter_sites'] ) )
                    );
                    ?>
                </p>
            <?php endif; ?>
            <?php if ( $data['xmlrpc_unsaved'] ) : ?>
                <p>
                    <?php
                    printf(
                        /* translators: %s: number of sites */
                        esc_html( _n( 'On %s site that never saved its settings, XML-RPC was blocked entirely only because of that, not because anyone chose it. The network now takes the main site\'s choice.', 'On %s sites that never saved their settings, XML-RPC was blocked entirely only because of that, not because anyone chose it. The network now takes the main site\'s choice.', $data['xmlrpc_unsaved'], 'vigilante' ) ),
                        esc_html( number_format_i18n( $data['xmlrpc_unsaved'] ) )
                    );
                    ?>
                </p>
            <?php endif; ?>
            <?php if ( $data['two_factor'] ) : ?>
                <p><?php esc_html_e( 'Two-factor authentication: until you confirm the network policy, what each site asked for keeps applying, as until now.', 'vigilante' ); ?></p>
                <?php if ( $data['two_factor_sites'] ) : ?>
                <p>
                    <?php
                    $vg_tf_names = array();
                    foreach ( $data['two_factor_sites'] as $vg_tf_id ) {
                        $vg_tf_site    = get_site( $vg_tf_id );
                        $vg_tf_names[] = $vg_tf_site ? $this->network_site_name( $vg_tf_site ) : '#' . $vg_tf_id;
                    }
                    printf(
                        /* translators: %s: list of site addresses */
                        esc_html__( 'Sites that asked for more than the main site: %s.', 'vigilante' ),
                        esc_html( implode( _x( ', ', 'list separator', 'vigilante' ), $vg_tf_names ) )
                    );
                    if ( count( $data['two_factor_sites'] ) >= Vigilante_Network_Config::REPORT_SITES_MAX ) {
                        echo ' ';
                        printf(
                            /* translators: %s: number of sites listed */
                            esc_html__( 'Only the first %s are listed.', 'vigilante' ),
                            esc_html( number_format_i18n( Vigilante_Network_Config::REPORT_SITES_MAX ) )
                        );
                    }
                    ?>
                </p>
                <?php endif; ?>
            <?php endif; ?>
            <?php if ( '' !== $ignored ) : ?>
                <p><?php echo esc_html( $ignored ); ?></p>
            <?php endif; ?>
            <?php if ( '' !== $data['login_address'] ) : ?>
                <p class="vigilante-migration-report-login">
                    <?php
                    printf(
                        /* translators: %s: the custom login URL of the main site */
                        esc_html__( 'The login screen of the subsites that share the main site\'s domain is closed: visitors who are not signed in get a 404 page there, and everyone signs in on the main site, at %s. If anyone signed in on a subsite\'s own login screen, let them know.', 'vigilante' ),
                        '<code>' . esc_html( $data['login_address'] ) . '</code>'
                    );
                    ?>
                </p>
            <?php endif; ?>
            <p class="vigilante-migration-report-actions">
                <a class="button" href="<?php echo esc_url( network_admin_url( 'admin.php?page=vigilante&tab=firewall' ) ); ?>"><?php esc_html_e( 'Review network settings', 'vigilante' ); ?></a>
                <?php if ( $data['two_factor'] ) : ?>
                    <button type="button" class="button button-primary vigilante-confirm-network-2fa"><?php esc_html_e( 'Confirm network two-factor policy', 'vigilante' ); ?></button>
                <?php endif; ?>
                <button type="button" class="button-link vigilante-dismiss-migration-report"><?php esc_html_e( 'Dismiss this report', 'vigilante' ); ?></button>
            </p>
        </div>
        <?php
    }

    /**
     * The report of the migration, in short, on the dashboard of the network admin (R2)
     *
     * @since 3.1.0
     */
    public function show_network_dashboard_report() {
        $screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;

        if ( ! $screen || 'dashboard-network' !== $screen->id ) {
            return;
        }

        $data = $this->migration_report_data();

        if ( null === $data ) {
            return;
        }

        if ( ! wp_script_is( 'jquery', 'enqueued' ) ) {
            wp_enqueue_script( 'jquery' );
        }
        ?>
        <div class="notice notice-warning vigilante-migration-report vigilante-migration-report--short">
            <p><strong><?php esc_html_e( 'Vigilant now uses one configuration for the whole network', 'vigilante' ); ?></strong></p>
            <?php if ( $data['stricter'] && $data['two_factor'] ) : ?>
            <p>
                <?php
                printf(
                    /* translators: %s: number of sites */
                    esc_html( _n( 'On %s site some stricter settings no longer apply, and two-factor authentication is waiting for you to confirm the network policy.', 'On %s sites some stricter settings no longer apply, and two-factor authentication is waiting for you to confirm the network policy.', count( $data['stricter'] ), 'vigilante' ) ),
                    esc_html( number_format_i18n( count( $data['stricter'] ) ) )
                );
                ?>
            </p>
            <?php elseif ( $data['stricter'] ) : // G4: only one of the two. ?>
            <p>
                <?php
                printf(
                    /* translators: %s: number of sites */
                    esc_html( _n( 'On %s site some stricter settings no longer apply.', 'On %s sites some stricter settings no longer apply.', count( $data['stricter'] ), 'vigilante' ) ),
                    esc_html( number_format_i18n( count( $data['stricter'] ) ) )
                );
                ?>
            </p>
            <?php elseif ( $data['two_factor'] ) : ?>
            <p><?php esc_html_e( 'Two-factor authentication is waiting for you to confirm the network policy.', 'vigilante' ); ?></p>
            <?php endif; ?>
            <p>
                <a href="<?php echo esc_url( network_admin_url( 'admin.php?page=vigilante' ) ); ?>"><?php esc_html_e( 'See the report', 'vigilante' ); ?></a>
                &nbsp;&middot;&nbsp;
                <a href="<?php echo esc_url( wp_nonce_url( network_admin_url( 'admin-post.php?action=vigilante_dismiss_migration_report' ), 'vigilante_dismiss_migration_report' ) ); ?>"><?php esc_html_e( 'Dismiss this notice.', 'vigilante' ); ?></a>
            </p>
        </div>
        <?php
    }

    /**
     * Dismiss the report of the migration for the current user (R2)
     *
     * From the report itself (AJAX, with the admin nonce) and from the short
     * notice of the network dashboard (admin-post, with its own nonce).
     * Dismissing does not confirm the two-factor policy.
     *
     * @since 3.1.0
     */
    public function dismiss_migration_report() {
        $ajax = wp_doing_ajax();

        if ( $ajax ) {
            check_ajax_referer( 'vigilante_admin_nonce', 'nonce' );
        } else {
            check_admin_referer( 'vigilante_dismiss_migration_report' );
        }

        if ( ! is_multisite() || ! current_user_can( 'manage_network_options' ) ) {
            if ( $ajax ) {
                wp_send_json_error( __( 'Permission denied.', 'vigilante' ) );
            }
            wp_die( esc_html__( 'Sorry, you are not allowed to access this page.', 'vigilante' ), '', array( 'response' => 403 ) );
        }

        $state = Vigilante_Network_Config::get_state();
        update_user_meta( get_current_user_id(), self::REPORT_DISMISSED_META, isset( $state['finished'] ) ? (int) $state['finished'] : time() );

        if ( $ajax ) {
            wp_send_json_success();
        }

        wp_safe_redirect( network_admin_url() );
        exit;
    }

    /**
     * AJAX: confirm the network two-factor policy from the report (R2)
     *
     * Vigilante_Network_Config::confirm_two_factor() checks the rights to
     * write the network settings itself. Both calls are written out here too,
     * for the surface inventory.
     *
     * @since 3.1.0
     */
    public function ajax_confirm_network_two_factor() {
        check_ajax_referer( 'vigilante_admin_nonce', 'nonce' );

        if ( ! is_multisite() || ! current_user_can( 'manage_network_options' ) || ! Vigilante_Settings::owns_shared_files() ) {
            wp_send_json_error( __( 'Permission denied.', 'vigilante' ) );
        }

        if ( ! Vigilante_Network_Config::confirm_two_factor() ) {
            wp_send_json_error( __( 'Permission denied.', 'vigilante' ) );
        }

        wp_send_json_success();
    }

    private function render_tab_dashboard() {
        $options = $this->settings->get_all_options();
        $presets = $this->settings->get_presets();
        $active_preset = get_option( 'vigilante_active_preset', '' );

        // Calculate security score with more factors
        $security_score = $this->calculate_security_score( $options );

        // Security Analyzer (v2.1.0) — hydrate widget with the last persisted scan, if any.
        if ( ! class_exists( 'Vigilante_Security_Analyzer' ) ) {
            require_once VIGILANTE_INCLUDES_DIR . 'class-security-analyzer.php';
        }
        $analyzer_instance       = new Vigilante_Security_Analyzer( $this->settings, $this->activity_log );
        $analyzer_last_scan      = $analyzer_instance->get_last_scan();
        $analyzer_history        = $analyzer_instance->get_score_history();
        $analyzer_categories_def = Vigilante_Security_Analyzer::get_categories();
        $analyzer_settings       = isset( $options['security_analyzer'] ) ? $options['security_analyzer'] : array();
        ?>
        <div class="vigilante-dashboard">
            <?php $this->render_self_protection_strip(); ?>
            <?php $this->render_analyzer_widget( $analyzer_last_scan, $analyzer_history, $analyzer_categories_def, $analyzer_settings ); ?>

            <?php $this->render_configuration_card( $security_score, $options, $active_preset, $presets ); ?>

            <?php $this->render_modules_grid( $options, 'vigilante-section-dashboard-modules' ); ?>

            <?php
            // Presets and Under Attack change network settings, so on a
            // migrated network they are in the network admin, on Network
            // sites below the module switches (3.4 of the 3.1.0 plan), not on
            // a site.
            if ( 'site' !== $this->screen_context() ) {
                $this->render_presets_card( $presets, $active_preset );
            }
            ?>
        </div>
        <?php
    }


    /**
     * The grid of module switches
     *
     * The Dashboard of each site, and Network sites in the network admin of a
     * migrated network (G15 of the 3.1.0 sketches), where they are changed
     * once the sites show them read-only.
     *
     * @since 3.1.0
     *
     * @param array  $options Whole configuration, as get_all_options() returns it.
     * @param string $anchor  ID of the heading.
     */
    private function render_modules_grid( $options, $anchor ) {
        $module_labels       = $this->settings->get_module_labels();
        $module_descriptions = $this->settings->get_module_descriptions();
        ?>
        <div class="vigilante-modules-grid">
                <h2 id="<?php echo esc_attr( $anchor ); ?>"><?php esc_html_e( 'Security Modules', 'vigilante' ); ?><?php $this->render_scope_badge( 'network' ); ?></h2>
                <p class="description"><?php esc_html_e( 'Enable or disable security modules. Each module controls a tab with detailed settings.', 'vigilante' ); ?></p>
                <div class="vigilante-modules-list">
                    <?php foreach ( $options['modules'] as $module => $enabled ) :
                        $label = isset( $module_labels[ $module ] ) ? $module_labels[ $module ] : ucwords( str_replace( '_', ' ', $module ) );
                        $description = isset( $module_descriptions[ $module ] ) ? $module_descriptions[ $module ] : '';
                        $vg_module_legacy = $this->legacy_shared_lock() && Vigilante_Settings::owns_shared_files() && in_array( $module, Vigilante_Settings::get_main_site_file_settings()['modules'], true );
                        $vg_module_locked = $vg_module_legacy || $this->network_field_locked( 'modules' );
                        ?>
                        <div class="vigilante-module-item <?php echo $enabled ? 'enabled' : 'disabled'; ?>">
                            <div class="vigilante-module-header">
                                <span class="vigilante-module-status"></span>
                                <span class="vigilante-module-name"><?php echo esc_html( $label ); ?></span>
                                <label class="vigilante-toggle">
                                    <?php
                                    /* translators: %s: Security module name, for example Firewall. */
                                    $toggle_label = sprintf( __( 'Enable %s', 'vigilante' ), $label );
                                    ?>
                                    <input type="checkbox"
                                           name="modules[<?php echo esc_attr( $module ); ?>]"
                                           value="1"
                                           <?php checked( $enabled ); ?>
                                           <?php disabled( $vg_module_locked ); ?>
                                           aria-label="<?php echo esc_attr( $toggle_label ); ?>"
                                           data-module="<?php echo esc_attr( $module ); ?>">
                                    <span class="vigilante-toggle-slider"></span>
                                </label>
                            </div>
                            <?php if ( $description ) : ?>
                            <p class="vigilante-module-desc"><?php echo esc_html( $description ); ?></p>
                            <?php endif; ?>
                            <?php if ( $vg_module_legacy && 'login_security' === $module ) : ?>
                            <p class="vigilante-module-desc"><?php echo esc_html( self::login_module_lock_note() ); ?></p>
                            <?php elseif ( $vg_module_legacy ) : ?>
                            <p class="vigilante-module-desc"><?php esc_html_e( 'On the main site of a network this module also writes files every site shares, so only a network administrator can switch it.', 'vigilante' ); ?></p>
                            <?php endif; ?>
                        </div>
                    <?php endforeach; ?>
                </div>
            </div>
        <?php
    }

    /**
     * Render tools tab
     */
    private function render_tab_tools() {
        // Get current settings for notification summary
        $email_options     = $this->settings->get_section( 'email' );
        $login_options     = $this->settings->get_section( 'login_security' );
        $user_options      = $this->settings->get_section( 'user_security' );
        $fi_options        = $this->settings->get_section( 'file_integrity' );
        $alerts_options    = $this->settings->get_section( 'audit_alerts' );
        $monitoring        = $user_options['admin_monitoring'] ?? array();
        $registration      = $user_options['registration_approval'] ?? array();
        $current_admin     = get_option( 'admin_email' );
        $send_to_admin     = ! isset( $email_options['send_to_admin_email'] ) || ! empty( $email_options['send_to_admin_email'] );
        $additional_raw    = $email_options['additional_recipients'] ?? array();
        $additional        = is_array( $additional_raw ) ? implode( "\n", $additional_raw ) : trim( $additional_raw );

        // Built here and not inside the table, so the heading can say how many
        // are active (the folded summary of 3.0.12, #87).
        $notifications = array(
            array(
                'label'  => __( 'Login lockout', 'vigilante' ),
                'active' => ! empty( $login_options['notify_on_lockout'] ),
                'tab'    => 'login',
            ),
            array(
                'label'  => __( 'Administrator login', 'vigilante' ),
                'active' => ! empty( $login_options['notify_on_admin_login'] ),
                'tab'    => 'login',
            ),
            array(
                'label'  => __( 'New administrator created', 'vigilante' ),
                'active' => ! empty( $monitoring['alert_new_admin'] ),
                'tab'    => 'users',
            ),
            array(
                'label'  => __( 'Administrator email changed', 'vigilante' ),
                'active' => ! empty( $monitoring['alert_admin_email_change'] ),
                'tab'    => 'users',
            ),
            array(
                'label'  => __( 'Permission elevation', 'vigilante' ),
                'active' => ! empty( $monitoring['alert_permission_elevation'] ),
                'tab'    => 'users',
            ),
            array(
                'label'  => __( 'Admin password changed', 'vigilante' ),
                'active' => ! empty( $monitoring['alert_admin_password_change'] ),
                'tab'    => 'users',
            ),
            array(
                'label'  => __( 'Registration pending approval', 'vigilante' ),
                'active' => ! empty( $registration['enabled'] ) && ! empty( $registration['notify_admin'] ),
                'tab'    => 'users',
            ),
            array(
                'label'  => __( 'File integrity scan report', 'vigilante' ),
                'active' => ( $fi_options['notify_level'] ?? 'disabled' ) !== 'disabled',
                'tab'    => 'file-integrity',
            ),
            array(
                'label'  => __( 'File integrity instant alert', 'vigilante' ),
                'active' => ! empty( $fi_options['instant_alert'] ),
                'tab'    => 'file-integrity',
            ),
            array(
                'label'  => __( 'Audit alert: immediate', 'vigilante' ),
                'active' => Vigilante_Audit_Alerts::immediate_is_active( $alerts_options ),
                'tab'    => 'activity-log',
                'anchor' => 'vigilante-section-audit-alerts',
            ),
            array(
                'label'  => __( 'Audit alert: threshold', 'vigilante' ),
                'active' => Vigilante_Audit_Alerts::threshold_is_active( $alerts_options ),
                'tab'    => 'activity-log',
                'anchor' => 'vigilante-section-audit-alerts',
            ),
            array(
                'label'  => __( 'Under Attack mode', 'vigilante' ),
                'active' => true,
                'tab'    => '',
                'note'   => __( 'Always active', 'vigilante' ),
            ),
            array(
                'label'  => __( 'Plugin deactivation', 'vigilante' ),
                'active' => ! empty( $email_options['send_deactivation_email'] ),
                'tab'    => 'tools',
            ),
        );
        // Only those that can be switched off: Under Attack mode always sends
        // its email, so counting it made the heading say more than the table.
        $vg_notices_set = array_filter(
            $notifications,
            function ( $notif ) {
                return ! empty( $notif['tab'] );
            }
        );
        $vg_notices_on = count( array_filter( wp_list_pluck( $vg_notices_set, 'active' ) ) );
        $vg_notices_summary = sprintf(
            /* translators: 1: notifications that are active, 2: notifications that can be switched on or off. */
            __( '%1$d of %2$d notifications active', 'vigilante' ),
            $vg_notices_on,
            count( $vg_notices_set )
        );
        ?>

        <!-- Notification Settings -->
        <?php if ( 'network' === $this->screen_context() && defined( 'VIGSYNC_VERSION' ) ) : // Vigilante Network Sync, 3.6 of the 3.1.0 plan. ?>
        <div class="notice notice-info inline vigilante-network-sync-notice">
            <p><?php esc_html_e( 'Vigilante Network Sync is active. Vigilant now keeps one configuration for the whole network, so Network Sync no longer changes it. It can still copy the main site\'s IP and User-Agent lists to the other sites; if you do not use that, you can deactivate it.', 'vigilante' ); ?></p>
        </div>
        <?php endif; ?>
        <div id="vigilante-section-tools-notifications" class="vigilante-settings-section vigilante-notification-section" data-vigilante-summary="<?php echo esc_attr( $vg_notices_summary ); ?>">
            <h2><?php esc_html_e( 'Notification settings', 'vigilante' ); ?><?php $this->render_scope_badge( 'network' ); ?></h2>
            <p><?php esc_html_e( 'Configure who receives all administrative email notifications from Vigilant. Individual notifications are enabled in their respective tabs.', 'vigilante' ); ?></p>

            <div class="vigilante-notification-layout">

                <!-- Left column: Recipients settings -->
                <div class="vigilante-notification-settings">
                    <form class="vigilante-settings-form" data-section="email">

                        <table class="form-table vigilante-compact-form">
                            <tr>
                                <th scope="row"><?php esc_html_e( 'WordPress Admin Email', 'vigilante' ); ?></th>
                                <td>
                                    <label>
                                        <input type="checkbox" name="email[send_to_admin_email]" <?php disabled( $this->network_field_locked( 'email[send_to_admin_email]' ) ); ?> value="1" <?php checked( $send_to_admin ); ?>>
                                        <?php
                                        printf(
                                            /* translators: %s: Admin email address */
                                            esc_html__( 'Send to admin email (%s)', 'vigilante' ),
                                            '<code>' . esc_html( $current_admin ) . '</code>'
                                        );
                                        ?>
                                    </label>
                                </td>
                            </tr>
                            <?php if ( 'network' !== $this->screen_context() ) : ?>
                            <tr>
                                <th scope="row"><label for="vigilante-f-email-additional-recipients"><?php esc_html_e( 'Additional Recipients', 'vigilante' ); ?></label><?php $this->render_scope_badge( 'site' ); ?></th>
                                <td>
                                    <textarea id="vigilante-f-email-additional-recipients" name="email[additional_recipients]" <?php disabled( $this->network_field_locked( 'email[additional_recipients]' ) ); ?> rows="3" class="large-text code" placeholder="maintenance@example.com&#10;security@example.com"><?php echo esc_textarea( $additional ); ?></textarea>
                                    <p class="description"><?php esc_html_e( 'One email per line.', 'vigilante' ); ?></p>
                                </td>
                            </tr>
                            <?php endif; ?>
                            <tr>
                                <th scope="row"><?php esc_html_e( 'Plugin Deactivation', 'vigilante' ); ?></th>
                                <td>
                                    <label>
                                        <input type="checkbox" name="email[send_deactivation_email]" <?php disabled( $this->network_field_locked( 'email[send_deactivation_email]' ) ); ?> value="1" <?php checked( ! empty( $email_options['send_deactivation_email'] ) ); ?>>
                                        <?php esc_html_e( 'Send email when Vigilant is deactivated', 'vigilante' ); ?>
                                    </label>
                                </td>
                            </tr>
                        </table>

                        <p class="submit vigilante-notification-submit">
                            <button type="submit" class="button button-primary vigilante-save-btn" data-original-text="<?php echo esc_attr( $this->save_button_label() ); ?>">
                                <?php echo esc_html( $this->save_button_label() ); ?>
                            </button>
                            <button type="button" class="button vigilante-test-email-btn" data-original-text="<?php esc_attr_e( 'Send test email', 'vigilante' ); ?>">
                                <?php esc_html_e( 'Send test email', 'vigilante' ); ?>
                            </button>
                            <span class="vigilante-test-email-result" style="margin-left:8px;vertical-align:middle;"></span>
                        </p>
                        <p class="description"><?php esc_html_e( 'The test goes to the recipients above and confirms that email delivery works for every Vigilant notification.', 'vigilante' ); ?></p>

                    </form>
                </div>

                <!-- Right column: Active notifications summary -->
                <div class="vigilante-notification-summary">
                    <h4><?php esc_html_e( 'Active notifications', 'vigilante' ); ?></h4>

                    <table class="widefat striped">
                        <thead>
                            <tr>
                                <th><?php esc_html_e( 'Notification', 'vigilante' ); ?></th>
                                <th style="width: 1%; white-space: nowrap; text-align: center;"><?php esc_html_e( 'Status', 'vigilante' ); ?></th>
                                <th style="width: 50px; text-align: center;"></th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php
                            foreach ( $notifications as $notif ) :
                                $status_class = $notif['active'] ? 'vigilante-status-active' : 'vigilante-status-inactive';
                                $status_label = $notif['active'] ? __( 'Active', 'vigilante' ) : __( 'Inactive', 'vigilante' );
                                if ( ! empty( $notif['note'] ) ) {
                                    $status_label = $notif['note'];
                                }
                            ?>
                            <tr>
                                <td><?php echo esc_html( $notif['label'] ); ?></td>
                                <td style="text-align: center; white-space: nowrap;">
                                    <span class="<?php echo esc_attr( $status_class ); ?>"><?php echo esc_html( $status_label ); ?></span>
                                </td>
                                <td style="text-align: center;">
                                    <?php if ( ! empty( $notif['tab'] ) ) : ?>
                                        <a href="<?php echo esc_url( admin_url( 'admin.php?page=vigilante&tab=' . $notif['tab'] ) . ( ! empty( $notif['anchor'] ) ? '#' . $notif['anchor'] : '' ) ); ?>" class="button button-small">
                                            <span class="dashicons dashicons-admin-generic" style="font-size: 14px; line-height: 1.8;"></span>
                                        </a>
                                    <?php else : ?>
                                        &mdash;
                                    <?php endif; ?>
                                </td>
                            </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>

            </div>
        </div>

        <?php if ( 'network' === $this->screen_context() ) : ?>
        <div id="vigilante-section-tools-network" class="vigilante-settings-section">
            <h2><?php esc_html_e( 'Site administrators', 'vigilante' ); ?><?php $this->render_scope_badge( 'network' ); ?></h2>
            <form class="vigilante-settings-form" data-section="network_admin">
                <table class="form-table">
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Hide Vigilant', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="network_admin[hide_from_site_admins]" value="1" <?php checked( ! empty( $this->settings->get_section( 'network_admin' )['hide_from_site_admins'] ) ); ?>>
                                <?php esc_html_e( 'Hide Vigilant from site administrators', 'vigilante' ); ?>
                            </label>
                            <p class="description"><?php esc_html_e( 'They will not see the Vigilant menu or be able to open its pages. Network administrators still see it on every site and manage that site\'s own settings there.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                </table>
                <?php $this->render_form_buttons( 'network_admin' ); ?>
            </form>
        </div>
        <?php endif; ?>

        <div class="vigilante-settings-section vigilante-tools-block">
        <h2 id="vigilante-section-tools-main"><?php esc_html_e( 'Tools', 'vigilante' ); ?></h2>

        <?php
        // Warn that during Under Attack mode the export/import operate against
        // the temporary hardened config and any imported changes will be
        // reverted when the mode ends.
        $ua_status = Vigilante_Settings::task_option_get( Vigilante_Under_Attack::OPTION_NAME, array() );
        if ( ! empty( $ua_status['active'] ) ) :
            ?>
            <div class="vigilante-ua-tools-notice-wrap">
                <div class="notice notice-warning inline vigilante-ua-tools-notice">
                    <p>
                        <strong><?php esc_html_e( 'Under Attack mode is active.', 'vigilante' ); ?></strong>
                        <?php esc_html_e( 'Exports will reflect the temporary hardened configuration, not your saved one. Imports will apply on top of the hardened config and will be reverted when the mode ends. Consider waiting until you deactivate Under Attack before exporting or importing settings.', 'vigilante' ); ?>
                    </p>
                </div>
            </div>
            <?php
        endif;
        ?>

        <?php
        $vg_migration     = 'network' === $this->screen_context() ? Vigilante_Network_Config::get_state() : array();
        $vg_migration_row = 'done' === ( $vg_migration['status'] ?? '' ) && ! empty( $vg_migration['finished'] );
        ?>
        <div class="vigilante-tools-grid">
            <div class="vigilante-tool-card">
                <h3><?php esc_html_e( 'Export Settings', 'vigilante' ); ?></h3>
                <p><?php esc_html_e( 'Download your current security settings as a JSON file.', 'vigilante' ); ?></p>
                <button type="button" class="button vigilante-export-settings">
                    <?php 'network' === $this->screen_context() ? esc_html_e( 'Export network settings', 'vigilante' ) : esc_html_e( 'Export Settings', 'vigilante' ); ?>
                </button>
            </div>

            <div class="vigilante-tool-card">
                <h3><?php esc_html_e( 'Import Settings', 'vigilante' ); ?></h3>
                <p><?php esc_html_e( 'Import settings from a previously exported JSON file.', 'vigilante' ); ?></p>
                <?php if ( 'network' === $this->screen_context() ) : ?>
                <p class="description"><?php esc_html_e( 'Importing changes only the network settings. Any per-site settings in the file are ignored and listed when it finishes.', 'vigilante' ); ?></p>
                <?php endif; ?>
                <input type="file" id="vigilante-import-file" aria-label="<?php esc_attr_e( 'Configuration file to import', 'vigilante' ); ?>" accept=".json" style="display: none;">
                <button type="button" class="button vigilante-import-settings">
                    <?php 'network' === $this->screen_context() ? esc_html_e( 'Import network settings', 'vigilante' ) : esc_html_e( 'Import Settings', 'vigilante' ); ?>
                </button>
            </div>

            <div class="vigilante-tool-card">
                <h3><?php esc_html_e( 'Reset to Defaults', 'vigilante' ); ?></h3>
                <p><?php esc_html_e( 'Reset all the Vigilant security settings to default values. Your IP lists, custom login address, two-factor setup, scan exclusions and extra alert recipients are kept.', 'vigilante' ); ?></p>
                <button type="button" class="button vigilante-reset-settings" style="color: #a00;">
                    <?php esc_html_e( 'Reset All Settings', 'vigilante' ); ?>
                </button>
            </div>

            <div class="vigilante-tool-card vigilante-tool-card-lower">
                <h3><?php esc_html_e( 'Download Config Backup', 'vigilante' ); ?></h3>
                <p><?php esc_html_e( 'Download a ZIP backup of your wp-config.php and .htaccess (plus robots.txt if present) before making security changes. The archive is built on the fly and sent to your browser, so nothing is left on the server.', 'vigilante' ); ?></p>
                <?php if ( $this->shared_files_locked() ) : ?>
                    <p class="description"><?php esc_html_e( 'Both files belong to the whole network, and wp-config.php carries the database credentials and the authentication salts of every site. The copy is taken from the main site.', 'vigilante' ); ?></p>
                <?php else : ?>
                <button type="button" class="button vigilante-create-backup">
                    <?php esc_html_e( 'Download Backup', 'vigilante' ); ?>
                </button>
                <?php endif; ?>
            </div>

            <?php if ( ! $this->shared_files_locked() ) : ?>

            <div class="vigilante-tool-card vigilante-tool-card-lower">
                <h3><?php esc_html_e( 'Database Backup', 'vigilante' ); ?></h3>
                <p><?php esc_html_e( 'Download a backup of your database as a ZIP file. Select which tables to include.', 'vigilante' ); ?></p>
                <button type="button" class="button vigilante-db-backup-toggle">
                    <?php esc_html_e( 'Download Database Backup', 'vigilante' ); ?>
                </button>
            </div>
            <?php else : ?>
            <div class="vigilante-tool-card vigilante-tool-card-lower">
                <h3><?php esc_html_e( 'Database Backup', 'vigilante' ); ?></h3>
                <p><?php esc_html_e( 'Download a backup of your database as a ZIP file. Select which tables to include.', 'vigilante' ); ?></p>
                <p class="description"><?php esc_html_e( 'The database is shared by the whole network, so a backup taken here would carry every other site and all of the network users. The copy is taken from the main site.', 'vigilante' ); ?></p>
            </div>
            <?php endif; ?>

        </div>
        <?php
        // G11: a line under the cards, not a card. As a card of its own it was a
        // box with one line stretched to the height of the backups, empty, and
        // the cards stay three and two everywhere (Fernando, 19 Nov 2026).
        if ( $vg_migration_row ) :
            ?>
        <p class="vigilante-tools-migration-line">
            <strong><?php esc_html_e( 'Migration report', 'vigilante' ); ?></strong>
            <?php
            printf(
                /* translators: %s: date of the migration */
                esc_html__( 'What changed when the network moved to one configuration, on %s.', 'vigilante' ),
                esc_html( wp_date( get_option( 'date_format' ), (int) $vg_migration['finished'] ) )
            );
            ?>
            <a class="button button-small" href="<?php echo esc_url( network_admin_url( 'admin.php?page=vigilante&tab=network-sites&vigilante_report=1' ) ); ?>"><?php esc_html_e( 'Show the report', 'vigilante' ); ?></a>
        </p>
        <?php endif; ?>
        <?php if ( ! $this->shared_files_locked() ) : ?>
                <div class="vigilante-db-backup-panel" style="display: none;">
                    <div class="vigilante-db-tables-loading">
                        <span class="spinner is-active"></span>
                        <?php esc_html_e( 'Loading tables...', 'vigilante' ); ?>
                    </div>

                    <div class="vigilante-db-tables-content" style="display: none;">
                        <div class="vigilante-db-tables-controls">
                            <label>
                                <input type="checkbox" id="vigilante-db-select-all" checked>
                                <strong><?php esc_html_e( 'Select / deselect all', 'vigilante' ); ?></strong>
                            </label>
                            <span class="vigilante-db-tables-info"></span>
                        </div>

                        <div class="vigilante-db-tables-group">
                            <h4><?php esc_html_e( 'WordPress core tables', 'vigilante' ); ?></h4>
                            <div class="vigilante-db-tables-list" id="vigilante-db-core-tables"></div>
                        </div>

                        <div class="vigilante-db-tables-group" id="vigilante-db-other-group" style="display: none;">
                            <h4><?php esc_html_e( 'Plugin and custom tables', 'vigilante' ); ?></h4>
                            <div class="vigilante-db-tables-list" id="vigilante-db-other-tables"></div>
                        </div>

                        <div class="vigilante-db-backup-actions">
                            <button type="button" class="button button-primary vigilante-db-backup-download">
                                <?php esc_html_e( 'Download Backup (.zip)', 'vigilante' ); ?>
                            </button>
                        </div>
                    </div>
                </div>
        <?php endif; ?>
        </div>
        <?php
    }

    /**
     * Render firewall tab
     */
    private function render_tab_firewall() {
        $is_disabled = $this->render_module_disabled_notice( 'firewall' );
        $options = $this->settings->get_section( 'firewall' );
        ?>
        <form class="vigilante-settings-form <?php echo $is_disabled ? 'vigilante-form-disabled' : ''; ?>" data-section="firewall" <?php echo $is_disabled ? 'inert' : ''; ?>>
            <div id="vigilante-section-firewall-main" class="vigilante-settings-section">
                <h2>
                    <?php esc_html_e( 'Firewall Protection', 'vigilante' ); ?>
                    <span class="vigilante-method-badge php"><?php esc_html_e( 'PHP', 'vigilante' ); ?></span>
                <?php $this->render_scope_badge( 'network' ); ?></h2>
                <p><?php esc_html_e( 'PHP-based request filtering. Analyzes each request before WordPress loads.', 'vigilante' ); ?></p>
                <div class="notice notice-info inline" style="margin:10px 0 16px;padding:8px 12px;">
                    <p style="margin:0;">
                        <?php esc_html_e( 'Full page caching systems that serve cached pages before PHP executes (Varnish, LiteSpeed Cache, NGINX FastCGI Cache, Cloudflare APO) may bypass PHP-level firewall rules for cached requests. The .htaccess rules will still apply on Apache/LiteSpeed servers.', 'vigilante' ); ?>
                    </p>
                </div>

                <?php $vg_main_locked = $this->legacy_shared_lock() && Vigilante_Settings::owns_shared_files(); ?>
                <?php if ( $vg_main_locked ) : ?>
                <div class="notice notice-info inline" style="margin:10px 0 16px;padding:8px 12px;">
                    <p style="margin:0;"><?php esc_html_e( 'On the main site of a network, blocking bad bots and bad query strings, the visitor IP detection and the two whitelists also build the .htaccess rules every site shares, so only a network administrator can change them.', 'vigilante' ); ?></p>
                </div>
                <?php endif; ?>

                <table class="form-table">
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Block Bad Query Strings', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="firewall[block_bad_query_strings]" <?php disabled( $this->network_field_locked( 'firewall[block_bad_query_strings]' ) ); ?> value="1" <?php disabled( $vg_main_locked ); ?> <?php checked( ! empty( $options['block_bad_query_strings'] ) ); ?>>
                                <?php esc_html_e( 'Block malicious query string patterns', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'SQL Injection Protection', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="firewall[block_sql_injection]" <?php disabled( $this->network_field_locked( 'firewall[block_sql_injection]' ) ); ?> value="1" <?php checked( ! empty( $options['block_sql_injection'] ) ); ?>>
                                <?php esc_html_e( 'Block SQL injection attempts', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'XSS Protection', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="firewall[block_xss_attacks]" <?php disabled( $this->network_field_locked( 'firewall[block_xss_attacks]' ) ); ?> value="1" <?php checked( ! empty( $options['block_xss_attacks'] ) ); ?>>
                                <?php esc_html_e( 'Block cross-site scripting attacks', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'File Inclusion Protection', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="firewall[block_file_inclusion]" <?php disabled( $this->network_field_locked( 'firewall[block_file_inclusion]' ) ); ?> value="1" <?php checked( ! empty( $options['block_file_inclusion'] ) ); ?>>
                                <?php esc_html_e( 'Block local/remote file inclusion attempts', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Directory Traversal Protection', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="firewall[block_directory_traversal]" <?php disabled( $this->network_field_locked( 'firewall[block_directory_traversal]' ) ); ?> value="1" <?php checked( ! empty( $options['block_directory_traversal'] ) ); ?>>
                                <?php esc_html_e( 'Block path traversal attempts', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Block Bad Bots', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="firewall[block_bad_bots]" <?php disabled( $this->network_field_locked( 'firewall[block_bad_bots]' ) ); ?> value="1" <?php disabled( $vg_main_locked ); ?> <?php checked( ! empty( $options['block_bad_bots'] ) ); ?>>
                                <?php esc_html_e( 'Block known malicious bots and scanners', 'vigilante' ); ?>
                            </label>
                            <p class="description"><?php esc_html_e( 'The list also stops SEO crawlers such as Ahrefs, Semrush, Majestic and Screaming Frog, and command line clients such as curl, wget and python-requests. To let one of them through, add its name to User-Agents not treated as bots, below. On Apache part of the list is applied in .htaccess, before WordPress loads, so those requests get a 403 and do not appear in the Security Audit.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                </table>

                <h3><?php esc_html_e( 'Rate Limiting', 'vigilante' ); ?></h3>
                <table class="form-table">
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Enable Rate Limiting', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="firewall[rate_limiting][enabled]" <?php disabled( $this->network_field_locked( 'firewall[rate_limiting][enabled]' ) ); ?> value="1" <?php checked( ! empty( $options['rate_limiting']['enabled'] ) ); ?>>
                                <?php esc_html_e( 'Limit requests per IP address', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="vigilante-f-firewall-rate-limiting-requests-per-minute"><?php esc_html_e( 'Requests per Minute', 'vigilante' ); ?></label></th>
                        <td>
                            <input id="vigilante-f-firewall-rate-limiting-requests-per-minute" type="number" name="firewall[rate_limiting][requests_per_minute]" <?php disabled( $this->network_field_locked( 'firewall[rate_limiting][requests_per_minute]' ) ); ?> value="<?php echo esc_attr( $options['rate_limiting']['requests_per_minute'] ?? 120 ); ?>" min="10" max="500" class="small-text">
                            <p class="description">
                                <?php esc_html_e( 'Counts only PHP requests to WordPress (pages, admin-ajax, REST, login) from a single IP, not static assets like images, CSS or JS. 120/min suits most sites; sustained traffic above that from one IP is usually a bot. To allow a legitimate service, whitelist its IP instead of raising the limit.', 'vigilante' ); ?>
                            </p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="vigilante-f-firewall-rate-limiting-block-duration"><?php esc_html_e( 'Block Duration (seconds)', 'vigilante' ); ?></label></th>
                        <td>
                            <input id="vigilante-f-firewall-rate-limiting-block-duration" type="number" name="firewall[rate_limiting][block_duration]" <?php disabled( $this->network_field_locked( 'firewall[rate_limiting][block_duration]' ) ); ?> value="<?php echo esc_attr( $options['rate_limiting']['block_duration'] ?? 300 ); ?>" min="60" max="3600" class="small-text">
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Progressive Blocking', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="firewall[rate_limiting][progressive]" <?php disabled( $this->network_field_locked( 'firewall[rate_limiting][progressive]' ) ); ?> value="1" <?php checked( ! empty( $options['rate_limiting']['progressive'] ) ); ?>>
                                <?php esc_html_e( 'Double block duration on each repeat offense', 'vigilante' ); ?>
                            </label>
                            <p class="description">
                                <?php
                                $base = absint( $options['rate_limiting']['block_duration'] ?? 300 );
                                printf(
                                    /* translators: 1: First block duration, 2: Second, 3: Third */
                                    esc_html__( 'Example: %1$s → %2$s → %3$s and so on, up to the maximum.', 'vigilante' ),
                                    esc_html( human_time_diff( 0, $base ) ),
                                    esc_html( human_time_diff( 0, $base * 2 ) ),
                                    esc_html( human_time_diff( 0, $base * 4 ) )
                                );
                                ?>
                            </p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="vigilante-f-firewall-rate-limiting-max-block-duration"><?php esc_html_e( 'Maximum Block Duration', 'vigilante' ); ?></label></th>
                        <td>
                            <select id="vigilante-f-firewall-rate-limiting-max-block-duration" name="firewall[rate_limiting][max_block_duration]" <?php disabled( $this->network_field_locked( 'firewall[rate_limiting][max_block_duration]' ) ); ?>>
                                <?php
                                $max_options = array(
                                    3600   => __( '1 hour', 'vigilante' ),
                                    21600  => __( '6 hours', 'vigilante' ),
                                    43200  => __( '12 hours', 'vigilante' ),
                                    86400  => __( '24 hours', 'vigilante' ),
                                    604800 => __( '7 days', 'vigilante' ),
                                );
                                $current_max = absint( $options['rate_limiting']['max_block_duration'] ?? 86400 );
                                foreach ( $max_options as $val => $label ) :
                                    ?>
                                    <option value="<?php echo esc_attr( $val ); ?>" <?php selected( $current_max, $val ); ?>>
                                        <?php echo esc_html( $label ); ?>
                                    </option>
                                <?php endforeach; ?>
                            </select>
                            <p class="description"><?php esc_html_e( 'Upper limit for progressive blocking.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                </table>

                <?php
                // Currently blocked IPs from rate limiting
                // On a network the blocks are shared by every site (B146), and the
                // addresses another site blocked are not this site's to see or lift.
                $blocks_hidden = is_multisite() && ! current_user_can( 'manage_network_options' );
                $active_blocks = $blocks_hidden ? array() : Vigilante_Firewall::get_active_blocks();
                if ( $blocks_hidden ) :
                ?>
                <div class="vigilante-settings-section vigilante-lockout-section vigilante-network-blocks" style="margin-top:20px;">
                    <h3><?php esc_html_e( 'Currently Blocked IPs', 'vigilante' ); ?></h3>
                    <p class="vigilante-network-blocks-note">
                        <span class="dashicons dashicons-info-outline" aria-hidden="true"></span>
                        <?php echo esc_html( self::network_blocks_note( ! Vigilante_Network_Config::active_on_main_site() ) ); ?>
                    </p>
                </div>
                <?php
                elseif ( ! empty( $active_blocks ) ) :
                ?>
                <div class="vigilante-settings-section vigilante-lockout-section" style="margin-top:20px;">
                    <h3><?php esc_html_e( 'Currently Blocked IPs', 'vigilante' ); ?></h3>
                    <table class="wp-list-table widefat fixed striped" style="max-width:800px;">
                        <thead>
                            <tr>
                                <th><?php esc_html_e( 'IP Address', 'vigilante' ); ?></th>
                                <th><?php esc_html_e( 'Blocked', 'vigilante' ); ?></th>
                                <th><?php esc_html_e( 'Expires in', 'vigilante' ); ?></th>
                                <th><?php esc_html_e( 'Strikes', 'vigilante' ); ?></th>
                                <th><?php esc_html_e( 'Action', 'vigilante' ); ?></th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ( $active_blocks as $blocked_ip => $block_data ) : ?>
                                <tr>
                                    <td><code><?php echo esc_html( $blocked_ip ); ?></code></td>
                                    <td><?php echo esc_html( human_time_diff( $block_data['blocked_at'] ) . ' ' . __( 'ago', 'vigilante' ) ); ?></td>
                                    <td><?php echo esc_html( human_time_diff( time(), $block_data['expires'] ) ); ?></td>
                                    <td><?php echo esc_html( $block_data['strikes'] ?? 1 ); ?></td>
                                    <td>
                                        <button type="button" class="button button-small vigilante-unblock-firewall-ip"
                                            data-ip="<?php echo esc_attr( $blocked_ip ); ?>">
                                            <?php esc_html_e( 'Unblock', 'vigilante' ); ?>
                                        </button>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
                <?php endif; ?>

                <?php
                // Since 2.11.8 X-Forwarded-For is read from its end, where the proxy
                // writes. The administrator's own request shows whether that end is
                // a CDN or a balancer for everybody here. Cross review of 2.11.8.
                $xff_readings = $this->forwarded_chain_readings();
                if ( $xff_readings ) :
                    ?>
                <div id="vigilante-xff-chain-notice" class="notice notice-warning inline" style="margin:10px 0 16px;padding:8px 12px;">
                    <p style="margin:0;">
                        <?php
                        printf(
                            /* translators: 1: last address in the header, the one Vigilant reads, 2: first address in the header, which a visitor can write */
                            esc_html__( 'Your own request reaches the site with more than one public address in X-Forwarded-For. Vigilant reads the last one, %1$s, which is the one your proxy added, and not the first one, %2$s, which a visitor can write. If %1$s belongs to a CDN or a load balancer rather than to you, every visitor shares it for rate limiting, login lockouts and the IP lists: choose the header of that CDN in Visitor IP detection, such as CF-Connecting-IP for Cloudflare.', 'vigilante' ),
                            esc_html( $xff_readings['now'] ),
                            esc_html( $xff_readings['before'] )
                        );
                        ?>
                    </p>
                </div>
                <?php endif; ?>

                <h3><?php esc_html_e( 'IP Lists', 'vigilante' ); ?><?php $this->render_scope_badge( 'site' ); ?></h3>
                <?php
                // Copy the address, and write it into the whitelist field without
                // saving, only where it can be the administrator's own: the save
                // of the tab still decides what is stored (3.0.14).
                $vg_wl_locked   = $vg_main_locked || $this->network_field_locked( 'firewall[ip_whitelist]' );
                $vg_in_network  = 'network' === $this->screen_context();
                $vg_own_ip      = $this->database->get_client_ip();
                $vg_own_ip_veto = Vigilante_IP_Utils::whitelist_offer_blocker_for_request();
                $vg_own_ip_in   = '' === $vg_own_ip_veto && Vigilante_IP_Utils::in_list( $vg_own_ip, $options['ip_whitelist'] ?? array() );
                ?>
                <?php if ( $vg_in_network ) : ?>
                <p><?php esc_html_e( 'Each site keeps its own IP and User-Agent lists, and they are edited on that site\'s Firewall tab. The server rules in .htaccess are shared by the whole network and use the main site\'s whitelists.', 'vigilante' ); ?></p>
                <?php else : ?>
                <p class="description vigilante-own-ip">
                    <?php
                    printf(
                        /* translators: %s: Current visitor IP address */
                        esc_html__( 'Your current IP address: %s', 'vigilante' ),
                        '<code>' . esc_html( $vg_own_ip ) . '</code>'
                    );
                    ?>
                    <?php if ( 'invalid' !== $vg_own_ip_veto ) : ?>
                        <button type="button" class="vigilante-icon-button vigilante-copy-own-ip" data-ip="<?php echo esc_attr( $vg_own_ip ); ?>" title="<?php esc_attr_e( 'Copy your IP address', 'vigilante' ); ?>">
                            <span class="dashicons dashicons-admin-page" aria-hidden="true"></span>
                            <span class="screen-reader-text"><?php esc_html_e( 'Copy your IP address', 'vigilante' ); ?></span>
                        </button>
                    <?php endif; ?>
                    <?php if ( '' === $vg_own_ip_veto && ! $vg_own_ip_in && ! $vg_wl_locked ) : ?>
                        <button type="button" class="vigilante-icon-button vigilante-add-own-ip" data-ip="<?php echo esc_attr( $vg_own_ip ); ?>" title="<?php esc_attr_e( 'Add your IP address to the IP Whitelist', 'vigilante' ); ?>">
                            <span class="dashicons dashicons-plus-alt2" aria-hidden="true"></span>
                            <span class="screen-reader-text"><?php esc_html_e( 'Add your IP address to the IP Whitelist', 'vigilante' ); ?></span>
                        </button>
                    <?php endif; ?>
                    <span class="vigilante-own-ip-feedback" role="status" aria-live="polite"></span>
                </p>
                <?php if ( ! $vg_wl_locked ) : ?>
                    <?php if ( $vg_own_ip_in ) : ?>
                        <p class="description"><?php esc_html_e( 'Your IP address is already covered by the IP Whitelist.', 'vigilante' ); ?></p>
                    <?php elseif ( in_array( $vg_own_ip_veto, array( 'private', 'own_site' ), true ) ) : ?>
                        <p class="description"><?php esc_html_e( 'This is a local, private or server address, not the one you have on the internet, so it is not offered for the IP Whitelist.', 'vigilante' ); ?></p>
                    <?php elseif ( in_array( $vg_own_ip_veto, array( 'proxy', 'forwarded' ), true ) ) : ?>
                        <p class="description"><?php esc_html_e( 'This address may belong to a proxy, a CDN or a load balancer in front of the site rather than to you, so it is not offered for the IP Whitelist: listed, it would let everybody who comes through it skip the firewall.', 'vigilante' ); ?></p>
                    <?php endif; ?>
                <?php endif; ?>
                <?php endif; ?>
                <table class="form-table">
                    <tr>
                        <th scope="row"><label for="vigilante-f-firewall-trusted-proxy-header"><?php esc_html_e( 'Visitor IP detection', 'vigilante' ); ?></label><?php $this->render_scope_badge( 'network' ); ?></th>
                        <td>
                            <?php $proxy_header = $options['trusted_proxy_header'] ?? ''; ?>
                            <select id="vigilante-f-firewall-trusted-proxy-header" name="firewall[trusted_proxy_header]" <?php disabled( $this->network_field_locked( 'firewall[trusted_proxy_header]' ) ); ?> <?php disabled( $vg_main_locked ); ?>>
                                <option value="" <?php selected( $proxy_header, '' ); ?>><?php esc_html_e( 'Direct connection, only REMOTE_ADDR (recommended)', 'vigilante' ); ?></option>
                                <option value="cf-connecting-ip" <?php selected( $proxy_header, 'cf-connecting-ip' ); ?>><?php esc_html_e( 'Behind Cloudflare (CF-Connecting-IP)', 'vigilante' ); ?></option>
                                <option value="x-forwarded-for" <?php selected( $proxy_header, 'x-forwarded-for' ); ?>><?php esc_html_e( 'Behind a reverse proxy or load balancer (X-Forwarded-For)', 'vigilante' ); ?></option>
                                <option value="x-real-ip" <?php selected( $proxy_header, 'x-real-ip' ); ?>><?php esc_html_e( 'Behind an nginx proxy (X-Real-IP)', 'vigilante' ); ?></option>
                            </select>
                            <p class="description">
                                <?php esc_html_e( 'Where to read the visitor IP from. Leave on "Direct connection" unless your site really sits behind that proxy or CDN. Trusting a forwarded header on a site that is not behind it lets visitors spoof their IP and bypass the IP lists and rate limiting.', 'vigilante' ); ?>
                            </p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="vigilante-f-firewall-trusted-proxies"><?php esc_html_e( 'Trusted proxy IPs', 'vigilante' ); ?></label><?php $this->render_scope_badge( 'network' ); ?></th>
                        <td>
                            <textarea id="vigilante-f-firewall-trusted-proxies" name="firewall[trusted_proxies]" <?php disabled( $this->network_field_locked( 'firewall[trusted_proxies]' ) ); ?> rows="3" class="large-text code" placeholder="10.0.0.0/8&#10;192.168.1.1" <?php disabled( $vg_main_locked ); ?>><?php echo esc_textarea( implode( "\n", $options['trusted_proxies'] ?? array() ) ); ?></textarea>
                            <p class="description">
                                <?php esc_html_e( 'Only used with a forwarded header selected above. One IP or CIDR range per line: the addresses your proxy or load balancer connects from. The forwarded header is accepted only from these. Left empty, Vigilant accepts it from your own private network, and for Cloudflare from Cloudflare\'s own ranges automatically.', 'vigilante' ); ?>
                                <?php if ( in_array( $proxy_header, array( 'x-forwarded-for', 'x-real-ip' ), true ) && empty( $options['trusted_proxies'] ) ) : ?>
                                    <br><strong><?php esc_html_e( 'The header above is trusted but no proxy IPs are set. If your proxy or load balancer connects from a public address, add it here, or the header is ignored for safety and every visitor is seen as that proxy.', 'vigilante' ); ?></strong>
                                <?php endif; ?>
                            </p>
                        </td>
                    </tr>
                    <?php if ( ! $vg_in_network ) : ?>
                    <tr>
                        <th scope="row"><label for="vigilante-f-firewall-ip-whitelist"><?php esc_html_e( 'IP Whitelist', 'vigilante' ); ?></label></th>
                        <td>
                            <textarea id="vigilante-f-firewall-ip-whitelist" name="firewall[ip_whitelist]" <?php disabled( $this->network_field_locked( 'firewall[ip_whitelist]' ) ); ?> <?php disabled( $vg_main_locked ); ?> rows="4" class="large-text code" placeholder="192.168.1.50&#10;192.168.1.0/24&#10;192.168.1.*"><?php echo esc_textarea( implode( "\n", $options['ip_whitelist'] ?? array() ) ); ?></textarea>
                            <p class="description">
                                <?php
                                if ( is_multisite() && ! Vigilante_Settings::owns_shared_files() ) {
                                    // On a subsite the server rules are the network's (S1, B145).
                                    esc_html_e( 'One IP per line. On this site they skip the firewall checks that run in PHP, rate limiting included. The server rules in .htaccess, shared by the network, use the main site\'s list.', 'vigilante' );
                                } else {
                                    esc_html_e( 'One IP per line. These IPs bypass the firewall checks, and they also reach wp-admin when the login URL is hidden, so remote managers such as MainWP or ManageWP are not turned away with a 404. The hidden login form itself stays hidden for every IP, this one included.', 'vigilante' );
                                }
                                ?>
                                <br>
                                <?php
                                printf(
                                    /* translators: 1: opening <code>, 2: closing </code>. Placeholders wrap the IP, CIDR and wildcard examples. */
                                    esc_html__( 'Accepts exact IPs (%1$s192.168.1.50%2$s), CIDR ranges (%1$s192.168.1.0/24%2$s, IPv4 and IPv6), and wildcards with %1$s*%2$s (e.g. %1$s192.168.1.*%2$s).', 'vigilante' ),
                                    '<code>',
                                    '</code>'
                                ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- HTML tags are hardcoded.
                                ?>
                            </p>
                        </td>
                    </tr>
                    <tr id="field-ip-blacklist">
                        <th scope="row"><label for="vigilante-f-firewall-ip-blacklist"><?php esc_html_e( 'IP Blacklist', 'vigilante' ); ?></label></th>
                        <td>
                            <textarea id="vigilante-f-firewall-ip-blacklist" name="firewall[ip_blacklist]" <?php disabled( $this->network_field_locked( 'firewall[ip_blacklist]' ) ); ?> rows="4" class="large-text code" placeholder="203.0.113.42&#10;203.0.113.0/24&#10;203.0.113.*"><?php echo esc_textarea( implode( "\n", $options['ip_blacklist'] ?? array() ) ); ?></textarea>
                            <p class="description">
                                <?php esc_html_e( 'One IP per line. These IPs will be blocked immediately.', 'vigilante' ); ?>
                                <br>
                                <?php
                                printf(
                                    /* translators: 1: opening <code>, 2: closing </code>. Placeholders wrap the IP, CIDR and wildcard examples. */
                                    esc_html__( 'Accepts exact IPs (%1$s203.0.113.42%2$s), CIDR ranges (%1$s203.0.113.0/24%2$s, IPv4 and IPv6), and wildcards with %1$s*%2$s (e.g. %1$s203.0.113.*%2$s).', 'vigilante' ),
                                    '<code>',
                                    '</code>'
                                ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- HTML tags are hardcoded.
                                ?>
                            </p>
                        </td>
                    </tr>
                    <?php endif; ?>
                </table>

                <?php
                if ( $vg_in_network ) :
                    // The lists of each site, counted, with the way to edit them (R3).
                    $this->render_network_site_lists();
                else :
                    ?>

                <h3><?php esc_html_e( 'User-Agent Lists', 'vigilante' ); ?><?php $this->render_scope_badge( 'site' ); ?></h3>
                <p><?php esc_html_e( 'Partial matching: enter a keyword and any User-Agent containing it will be matched.', 'vigilante' ); ?></p>
                <table class="form-table">
                    <tr>
                        <th scope="row"><label for="vigilante-f-firewall-ua-whitelist"><?php esc_html_e( 'User-Agents not treated as bots', 'vigilante' ); ?></label></th>
                        <td>
                            <textarea id="vigilante-f-firewall-ua-whitelist" name="firewall[ua_whitelist]" <?php disabled( $this->network_field_locked( 'firewall[ua_whitelist]' ) ); ?> <?php disabled( $vg_main_locked ); ?> rows="4" class="large-text code"><?php echo esc_textarea( implode( "\n", $options['ua_whitelist'] ?? array() ) ); ?></textarea>
                            <?php
                            // Until 3.0.11 this said the entries bypassed every
                            // firewall check, which stopped being true in PHP in
                            // 2.11.2 and in .htaccess in 3.0.11 (B109, point 2).
                            ?>
                            <?php if ( is_multisite() && ! Vigilante_Settings::owns_shared_files() ) : ?>
                            <p class="description"><?php esc_html_e( 'One per line. On this site, these User-Agents are exempt from the User-Agent rules applied in PHP. The server rules use the main site\'s list.', 'vigilante' ); ?></p>
                            <?php else : ?>
                            <p class="description"><?php esc_html_e( 'One User-Agent, or part of one, per line. It only exempts them from Block Bad Bots and from the rule against an empty User-Agent: every other firewall rule still applies to them. Example: ManageWP, MainWP, UptimeRobot.', 'vigilante' ); ?></p>
                            <?php endif; ?>
                        </td>
                    </tr>
                    <tr id="field-ua-blacklist">
                        <th scope="row"><label for="vigilante-f-firewall-ua-blacklist"><?php esc_html_e( 'User-Agent Blacklist', 'vigilante' ); ?></label></th>
                        <td>
                            <textarea id="vigilante-f-firewall-ua-blacklist" name="firewall[ua_blacklist]" <?php disabled( $this->network_field_locked( 'firewall[ua_blacklist]' ) ); ?> rows="4" class="large-text code"><?php echo esc_textarea( implode( "\n", $options['ua_blacklist'] ?? array() ) ); ?></textarea>
                            <p class="description"><?php esc_html_e( 'One User-Agent, or part of one, per line. Any visit whose User-Agent contains it is blocked. Lines that normal browsers or WordPress itself also send are not saved, because they would block people: to stop a bot that pretends to be a browser, block its IP.', 'vigilante' ); ?></p>
                            <div class="vigilante-ua-blacklist-status"><?php echo wp_kses_post( $this->ua_blacklist_status_html( $options['ua_blacklist'] ?? array() ) ); ?></div>
                        </td>
                    </tr>
                </table>
                <?php endif; ?>
            </div>

            <?php
            $vg_shared_locked = $this->legacy_shared_lock();
            // Paint what is actually in force, not this site's unused copy.
            $vg_local_options = $options;
            $options = $this->get_section_for_display( 'firewall' );
            ?>
            <?php $this->render_shared_files_notice(); ?>
            <div id="vigilante-section-firewall-server" class="vigilante-settings-section <?php echo $vg_shared_locked ? 'vigilante-form-disabled' : ''; ?>" <?php echo $vg_shared_locked ? 'inert' : ''; ?>>
                <h2>
                    <?php esc_html_e( 'Server Protection', 'vigilante' ); ?>
                    <span class="vigilante-method-badge htaccess"><?php esc_html_e( 'HTACCESS', 'vigilante' ); ?></span>
                <?php $this->render_scope_badge( 'network' ); ?></h2>
                <p><?php esc_html_e( 'Server-level rules for Apache/LiteSpeed. These rules are processed before PHP.', 'vigilante' ); ?></p>
                <?php $this->render_htaccess_write_notice(); ?>

                <table class="form-table">
                    <tr id="field-disable-directory-browsing">
                        <th scope="row"><?php esc_html_e( 'Directory Browsing', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="firewall[disable_directory_browsing]" <?php disabled( $this->network_field_locked( 'firewall[disable_directory_browsing]' ) ); ?> value="1" <?php checked( ! empty( $options['disable_directory_browsing'] ) ); ?>>
                                <?php esc_html_e( 'Disable directory listing (Options -Indexes)', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Protect wp-config.php', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="firewall[protect_wp_config]" <?php disabled( $this->network_field_locked( 'firewall[protect_wp_config]' ) ); ?> value="1" <?php checked( ! empty( $options['protect_wp_config'] ) ); ?>>
                                <?php esc_html_e( 'Block direct HTTP access to wp-config.php', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Protect wp-includes', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="firewall[protect_wp_includes]" <?php disabled( $this->network_field_locked( 'firewall[protect_wp_includes]' ) ); ?> value="1" <?php checked( ! empty( $options['protect_wp_includes'] ) ); ?>>
                                <?php esc_html_e( 'Block direct access to PHP files in wp-includes', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'PHP in Uploads', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="firewall[protect_uploads_php]" <?php disabled( $this->network_field_locked( 'firewall[protect_uploads_php]' ) ); ?> value="1" <?php checked( ! empty( $options['protect_uploads_php'] ) ); ?>>
                                <?php esc_html_e( 'Block PHP execution in wp-content/uploads', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr id="field-protect-upgrade-folders">
                        <th scope="row"><?php esc_html_e( 'Update Folders', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="firewall[protect_upgrade_folders]" <?php disabled( $this->network_field_locked( 'firewall[protect_upgrade_folders]' ) ); ?> value="1" <?php checked( ! empty( $options['protect_upgrade_folders'] ) ); ?>>
                                <?php esc_html_e( 'Block web access to wp-content/upgrade and wp-content/upgrade-temp-backup', 'vigilante' ); ?>
                            </label>
                            <p class="description"><?php esc_html_e( 'WordPress unpacks every update in these folders before moving it into place. Nobody needs to open them from a browser, and closing them stops attacks that call a file of an update while it is being installed.', 'vigilante' ); ?></p>
                            <?php
                            require_once VIGILANTE_INCLUDES_DIR . 'class-htaccess-protection.php';
                            if ( null === Vigilante_Htaccess_Protection::upgrade_folders_location() ) :
                                ?>
                                <p class="description"><?php esc_html_e( 'On this site the content folder is outside the WordPress folder, or its address has characters this rule cannot use, so Vigilant does not write it. Block those folders in the server configuration instead.', 'vigilante' ); ?></p>
                            <?php endif; ?>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Sensitive Files', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="firewall[protect_sensitive_files]" <?php disabled( $this->network_field_locked( 'firewall[protect_sensitive_files]' ) ); ?> value="1" <?php checked( ! empty( $options['protect_sensitive_files'] ) ); ?>>
                                <?php esc_html_e( 'Block access to .sql, .bak, .log, .ini, readme.html, license.txt, licencia.txt', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Limit HTTP Methods', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="firewall[limit_http_methods]" <?php disabled( $this->network_field_locked( 'firewall[limit_http_methods]' ) ); ?> value="1" <?php checked( ! empty( $options['limit_http_methods'] ) ); ?>>
                                <?php
                                // Until 3.0.8 TRACE was in the list. Apache answers it
                                // before reading .htaccess (measured with the Apache of
                                // Local, 14 Oct 2026), so the rule cannot block it there;
                                // it stays in the rule for a server that does pass it on.
                                esc_html_e( 'Block the HTTP methods WordPress does not use (TRACK, CONNECT and any unknown one). GET, POST, HEAD, OPTIONS, PUT, PATCH and DELETE keep working. On Apache, TRACE is answered by the server before it reads .htaccess, so only your hosting can switch it off (TraceEnable off).', 'vigilante' );
                                ?>
                            </label>
                        </td>
                    </tr>
                </table>
            </div>
            <?php $options = $vg_local_options; ?>

            <?php $this->render_form_buttons( 'firewall' ); ?>
        </form>
        <?php
    }

    /**
     * Render login security tab
     */
    private function render_tab_login() {
        $is_disabled = $this->render_module_disabled_notice( 'login_security' );
        $options = $this->settings->get_section( 'login_security' );
        // On a network the lockouts are counted for every site at once (B146),
        // with the addresses and user names tried on the other sites: only a
        // network administrator sees and lifts them.
        // login_counter_is_shared() and not login_counter_is_network(), which is
        // false on the main site: its administrator without network rights saw
        // and lifted the lockouts of the whole network (third blind round).
        $lockouts_hidden = $this->database->login_counter_is_shared() && ! current_user_can( 'manage_network_options' );
        $lockouts        = $lockouts_hidden ? array() : $this->database->get_active_lockouts();
        ?>
        <form class="vigilante-settings-form <?php echo $is_disabled ? 'vigilante-form-disabled' : ''; ?>" data-section="login_security" <?php echo $is_disabled ? 'inert' : ''; ?>>
            <div id="vigilante-section-login-main" class="vigilante-settings-section">
                <h2>
                    <?php esc_html_e( 'Login Protection', 'vigilante' ); ?>
                    <span class="vigilante-method-badge php"><?php esc_html_e( 'PHP', 'vigilante' ); ?></span>
                    <span class="vigilante-method-badge database"><?php esc_html_e( 'Database', 'vigilante' ); ?></span>
                <?php $this->render_scope_badge( 'network' ); ?></h2>
                <p><?php esc_html_e( 'Brute force protection and WordPress login hardening.', 'vigilante' ); ?></p>

                <table class="form-table">
                    <tr id="field-max-attempts">
                        <th scope="row"><label for="vigilante-f-login-security-max-attempts"><?php esc_html_e( 'Max Login Attempts', 'vigilante' ); ?></label></th>
                        <td>
                            <input id="vigilante-f-login-security-max-attempts" type="number" name="login_security[max_attempts]" <?php disabled( $this->network_field_locked( 'login_security[max_attempts]' ) ); ?> value="<?php echo esc_attr( $options['max_attempts'] ?? 5 ); ?>" min="1" max="20" class="small-text">
                            <p class="description"><?php esc_html_e( 'Number of failed attempts before lockout.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="vigilante-f-login-security-lockout-duration"><?php esc_html_e( 'Lockout Duration', 'vigilante' ); ?></label></th>
                        <td>
                            <input id="vigilante-f-login-security-lockout-duration" type="number" name="login_security[lockout_duration]" <?php disabled( $this->network_field_locked( 'login_security[lockout_duration]' ) ); ?> value="<?php echo esc_attr( ( $options['lockout_duration'] ?? 1800 ) / 60 ); ?>" min="1" max="1440" class="small-text">
                            <?php esc_html_e( 'minutes', 'vigilante' ); ?>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Progressive Lockout', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="login_security[lockout_increment]" <?php disabled( $this->network_field_locked( 'login_security[lockout_increment]' ) ); ?> value="1" <?php checked( ! empty( $options['lockout_increment'] ) ); ?>>
                                <?php esc_html_e( 'Double lockout duration for repeat offenders', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Hide Login Errors', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="login_security[hide_login_errors]" <?php disabled( $this->network_field_locked( 'login_security[hide_login_errors]' ) ); ?> value="1" <?php checked( ! empty( $options['hide_login_errors'] ) ); ?>>
                                <?php esc_html_e( 'Show generic error message instead of specific errors', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Disable Application Passwords', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="login_security[disable_application_passwords]" <?php disabled( $this->network_field_locked( 'login_security[disable_application_passwords]' ) ); ?> value="1" <?php checked( ! empty( $options['disable_application_passwords'] ) ); ?>>
                                <?php esc_html_e( 'Disable WordPress application passwords feature', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                </table>

                <?php
                // Each site keeps its own login address (3.2 of the 3.1.0
                // plan): it is edited on the site, not in the network admin,
                // which says instead whether the login screen of the subsites
                // is closed (L1, phase 4). On a closed subsite the field gives
                // way to the address of the main site (L2).
                $vg_login_closed = 'network' !== $this->screen_context() && is_multisite() && Vigilante_Login_Security::subsite_login_closed();
                if ( 'network' === $this->screen_context() ) {
                    $this->render_subsite_login_status();
                } elseif ( $vg_login_closed ) {
                    $this->render_closed_login_url();
                    // The address and its "Notify users" box give way to the
                    // sentence of L2, but on a network not migrated yet the tab
                    // still saves the rest, and a box that does not travel is
                    // saved as unticked: it goes as it is stored (3.1.0, phase 5).
                    if ( ! $this->network_field_locked( 'login_security[notify_on_login_url_change]' ) ) {
                        printf( '<input type="hidden" name="login_security[notify_on_login_url_change]" value="%s">', ( $options['notify_on_login_url_change'] ?? true ) ? '1' : '0' );
                    }
                }
                if ( 'network' !== $this->screen_context() && ! $vg_login_closed ) :
                    // L4 (phase 5): before the migration too, the login address
                    // of the main site is the network's business.
                    $vg_login_url_legacy = $this->main_login_url_locked();
                    ?>
                <h3><?php esc_html_e( 'Custom Login URL', 'vigilante' ); ?><?php $this->render_scope_badge( 'site' ); ?></h3>
                <table class="form-table">
                    <tr id="field-custom-login-url">
                        <th scope="row"><?php esc_html_e( 'Login URL Slug', 'vigilante' ); ?></th>
                        <td>
                            <code><?php echo esc_url( home_url( '/' ) ); ?></code>
                            <input type="text" name="login_security[custom_login_url]" <?php disabled( $vg_login_url_legacy || $this->network_field_locked( 'login_security[custom_login_url]' ) ); ?> id="vigilante_custom_login_url" value="<?php echo esc_attr( $options['custom_login_url'] ?? '' ); ?>" class="regular-text" placeholder="<?php esc_attr_e( 'my-secret-login', 'vigilante' ); ?>">
                            <p class="description">
                                <?php esc_html_e( '&#9432; Leave empty to use default wp-login.php. Use only lowercase letters, numbers and hyphens.', 'vigilante' ); ?>
                            </p>
                            <?php
                            // L3 (phase 4): on the main site of a network of
                            // subdirectories, emptying this field opens the
                            // login screen of every subsite, and changing it
                            // changes where the whole network signs in.
                            if ( is_multisite() && is_main_site() && '' === Vigilante_Login_Security::network_login_open_reason() ) :
                                ?>
                            <p class="description vigilante-login-url-network">
                                <?php esc_html_e( 'On this network, the subsites that share this domain sign in here too: while this field has a value, their own login screen gives a 404 page.', 'vigilante' ); ?>
                            </p>
                            <?php endif; ?>
                            <?php if ( $vg_login_url_legacy ) : ?>
                            <p class="description vigilante-login-url-locked"><?php esc_html_e( 'Only a network administrator can change it.', 'vigilante' ); ?></p>
                            <?php endif; ?>
                            <div class="vigilante-login-url-preview" <?php echo empty( $options['custom_login_url'] ) ? 'style="display:none;"' : ''; ?>>
                                <p class="description">
                                    <strong><?php esc_html_e( 'Your login URL:', 'vigilante' ); ?></strong> 
                                    <code class="vigilante-login-url-display"><?php echo esc_url( home_url( sanitize_title( $options['custom_login_url'] ?? '' ) . '/' ) ); ?></code>
                                </p>
                                <p class="description">
                                    <?php esc_html_e( 'Direct access to wp-login.php and wp-admin will return a 404 error for non-logged users.', 'vigilante' ); ?>
                                </p>
                                <p class="description">
                                    <?php esc_html_e( 'An IP in the firewall whitelist is still allowed into wp-admin, so remote managers keep working, but it does not get the login form: the hidden URL is the only way in for everyone.', 'vigilante' ); ?>
                                </p>
                            </div>
                        </td>
                    </tr>
                </table>

                <div class="vigilante-login-url-notify-wrapper <?php echo empty( $options['custom_login_url'] ) ? 'vigilante-login-url-notify-disabled' : ''; ?>">
                    <table class="form-table">
                        <tr>
                            <th scope="row"><?php esc_html_e( 'Notify users', 'vigilante' ); ?></th>
                            <td>
                                <label>
                                    <input type="checkbox" name="login_security[notify_on_login_url_change]" <?php disabled( $this->network_field_locked( 'login_security[notify_on_login_url_change]' ) ); ?> id="vigilante_notify_login_url_change" value="1" <?php checked( $options['notify_on_login_url_change'] ?? true ); ?>>
                                    <?php esc_html_e( 'Notify affected users when the login URL changes', 'vigilante' ); ?>
                                </label>
                                <div class="vigilante-login-url-send-notification" style="margin-top:12px;">
                                    <button type="button" id="vigilante_notify_login_url" class="button">
                                        <?php esc_html_e( 'Send notification now', 'vigilante' ); ?>
                                    </button>
                                    <span class="vigilante-login-url-notify-status"></span>
                                    <p class="description"><?php esc_html_e( 'Sends the new URL to administrators, editors, authors, and contributors.', 'vigilante' ); ?></p>
                                </div>
                            </td>
                        </tr>
                    </table>
                </div>
                <?php endif; ?>

                <?php $this->render_2fa_settings( $options ); ?>

                <h3><?php esc_html_e( 'Notifications', 'vigilante' ); ?></h3>
                <table class="form-table">
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Notify on Lockout', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="login_security[notify_on_lockout]" <?php disabled( $this->network_field_locked( 'login_security[notify_on_lockout]' ) ); ?> value="1" <?php checked( ! empty( $options['notify_on_lockout'] ) ); ?>>
                                <?php esc_html_e( 'Send email when an IP is locked out', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Notify on Admin Login', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="login_security[notify_on_admin_login]" <?php disabled( $this->network_field_locked( 'login_security[notify_on_admin_login]' ) ); ?> value="1" <?php checked( ! empty( $options['notify_on_admin_login'] ) ); ?>>
                                <?php esc_html_e( 'Send email when an administrator logs in', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                </table>

                <p class="description">
                    <?php
                    printf(
                        /* translators: %s: Link to notification settings */
                        esc_html__( '&#9432; Notifications are sent to the recipients configured in %s.', 'vigilante' ),
                        '<a href="' . esc_url( admin_url( 'admin.php?page=vigilante&tab=tools' ) ) . '">' . esc_html__( 'Settings & Tools', 'vigilante' ) . '</a>'
                    );
                    ?>
                </p>
            </div>

            <?php $this->render_form_buttons( 'login_security' ); ?>
        </form>

        <?php $this->render_lockout_info_section( $options, $lockouts, $lockouts_hidden ); ?>
        <?php
    }

    /**
     * Whether the login screen of the subsites is closed, and why not when it is not (L1)
     *
     * In the Login Security tab of the network admin, where whoever cannot
     * sign in on a subsite looks first. It is not a setting: the closing
     * depends on the network being one of subdirectories, on the main site
     * hiding its login screen and on the switch in wp-config.php
     * (Vigilante_Login_Security::subsite_login_closed()).
     *
     * @since 3.1.0
     */
    private function render_subsite_login_status() {
        $reason  = Vigilante_Login_Security::network_login_open_reason();
        $address = '' === $reason ? Vigilante_Login_Security::main_login_address() : '';
        $main_id = (int) get_main_site_id();
        ?>
        <h3 id="vigilante-subsite-login"><?php esc_html_e( 'Subsite login', 'vigilante' ); ?></h3>
        <table class="form-table">
            <tr>
                <th scope="row"><?php esc_html_e( 'Status', 'vigilante' ); ?></th>
                <td class="vigilante-subsite-login-status">
                    <?php if ( '' !== $address ) : ?>
                        <p><span class="vigilante-pill vigilante-pill--ok"><?php esc_html_e( 'Closed', 'vigilante' ); ?></span></p>
                        <p>
                            <?php
                            printf(
                                /* translators: %s: the custom login URL of the main site */
                                esc_html__( 'On every subsite that shares the main site\'s domain, the login screen gives the site\'s 404 page to visitors who are not signed in. Everyone signs in on the main site, at %s, and that session is valid on those subsites too.', 'vigilante' ),
                                '<code>' . esc_html( $address ) . '</code>'
                            );
                            ?>
                        </p>
                        <?php $this->render_own_domain_sites( $main_id ); ?>
                        <?php if ( ! $this->vigilant_network_active() ) : ?>
                            <p class="description"><?php esc_html_e( 'Sites where Vigilant is not active keep their own login screen.', 'vigilante' ); ?></p>
                        <?php endif; ?>
                        <p class="description">
                            <?php
                            printf(
                                /* translators: %s: a line of PHP to add to wp-config.php */
                                esc_html__( 'To open the login of the subsites without signing in, add this line to wp-config.php: %s', 'vigilante' ),
                                '<code>' . esc_html( "define( '" . Vigilante_Login_Security::SUBSITE_LOGIN_SWITCH . "', true );" ) . '</code>'
                            );
                            ?>
                        </p>
                    <?php else : ?>
                        <p><span class="vigilante-pill vigilante-pill--off"><?php esc_html_e( 'Open', 'vigilante' ); ?></span></p>
                        <p>
                            <?php
                            if ( 'switch' === $reason ) {
                                printf(
                                    /* translators: %s: name of a PHP constant */
                                    esc_html__( 'The %s constant in wp-config.php keeps it open. Remove that line to close it again.', 'vigilante' ),
                                    '<code>' . esc_html( Vigilante_Login_Security::SUBSITE_LOGIN_SWITCH ) . '</code>'
                                );
                            } elseif ( 'subdomain' === $reason ) {
                                esc_html_e( 'This network uses subdomains, so every subsite has its own domain and keeps its own login screen.', 'vigilante' );
                            } else {
                                printf(
                                    /* translators: %s: link to the Login Security tab of the main site */
                                    esc_html__( 'The main site has no custom login URL, so there is no single address to sign in at. Set one on the %s and the login of the subsites that share its domain closes.', 'vigilante' ),
                                    '<a href="' . esc_url( get_admin_url( $main_id, 'admin.php?page=vigilante&tab=login#field-custom-login-url' ) ) . '">' . esc_html__( 'main site\'s Login Security tab', 'vigilante' ) . '</a>'
                                );
                            }
                            ?>
                        </p>
                    <?php endif; ?>
                </td>
            </tr>
        </table>
        <?php
    }

    /**
     * The sites of this network with a domain of their own, which keep their login screen (L1)
     *
     * Up to five names and the count of the rest, from one query for the
     * count and one for the names.
     *
     * @since 3.1.0
     *
     * @param int $main_id Main site ID.
     */
    private function render_own_domain_sites( $main_id ) {
        $main = get_site( $main_id );

        if ( ! $main instanceof WP_Site ) {
            return;
        }

        $args  = array(
            'network_id'     => (int) $main->network_id,
            'domain__not_in' => array( $main->domain ),
            'archived'       => 0,
            'deleted'        => 0,
            'spam'           => 0,
        );
        $total = (int) get_sites( array_merge( $args, array( 'count' => true ) ) );

        if ( $total < 1 ) {
            return;
        }

        $names = array();
        foreach ( get_sites( array_merge( $args, array( 'number' => 5, 'orderby' => 'id' ) ) ) as $site ) {
            $names[] = $this->network_site_name( $site );
        }

        $list = implode( _x( ', ', 'list separator', 'vigilante' ), $names );
        if ( $total > count( $names ) ) {
            $rest  = $total - count( $names );
            $list .= ' ' . sprintf(
                /* translators: %s: number of sites not named */
                _n( 'and %s more', 'and %s more', $rest, 'vigilante' ),
                number_format_i18n( $rest )
            );
        }
        ?>
        <p class="description">
            <?php
            printf(
                /* translators: 1: number of sites, 2: list of site addresses */
                esc_html( _n( '%1$s site with its own domain keeps its own login screen, because the session of the main site does not reach it: %2$s.', '%1$s sites with their own domain keep their own login screen, because the session of the main site does not reach them: %2$s.', $total, 'vigilante' ) ),
                esc_html( number_format_i18n( $total ) ),
                esc_html( $list )
            );
            ?>
        </p>
        <?php
    }

    /**
     * Whether Vigilant is active for the whole network
     *
     * @since 3.1.0
     *
     * @return bool
     */
    private function vigilant_network_active() {
        $basename = defined( 'VIGILANTE_PLUGIN_BASENAME' ) ? VIGILANTE_PLUGIN_BASENAME : 'vigilante/vigilante.php';
        $sitewide = get_network_option( (int) get_current_network_id(), 'active_sitewide_plugins', array() );

        return is_array( $sitewide ) && isset( $sitewide[ $basename ] );
    }

    /**
     * The address of the main site, in place of the login URL field of a closed subsite (L2)
     *
     * @since 3.1.0
     */
    private function render_closed_login_url() {
        $address = Vigilante_Login_Security::main_login_address();
        ?>
        <h3><?php esc_html_e( 'Custom Login URL', 'vigilante' ); ?><?php $this->render_scope_badge( 'network' ); ?></h3>
        <table class="form-table">
            <tr id="field-custom-login-url">
                <th scope="row"><?php esc_html_e( 'Login URL Slug', 'vigilante' ); ?></th>
                <td>
                    <p class="vigilante-closed-login">
                        <?php
                        printf(
                            /* translators: %s: the custom login URL of the main site */
                            esc_html__( 'This site\'s login screen is closed, as on every site that shares the main site\'s domain: visitors who are not signed in get a 404 page here. Sign in on the main site, at %s, and your session is valid on this site too.', 'vigilante' ),
                            '<code>' . esc_html( $address ) . '</code>'
                        );
                        ?>
                    </p>
                </td>
            </tr>
        </table>
        <?php
    }

    /**
     * Render lockout information and blocked IPs section
     *
     * @param array $options         Login security options.
     * @param array $lockouts        Currently locked out IPs.
     * @param bool  $lockouts_hidden The lockouts are the network's and this
     *                               administrator cannot see them (3.1.0, B146).
     */
    private function render_lockout_info_section( $options, $lockouts, $lockouts_hidden = false ) {
        $max_attempts      = absint( $options['max_attempts'] ?? 5 );
        $lockout_duration  = absint( $options['lockout_duration'] ?? 1800 );
        $lockout_increment = ! empty( $options['lockout_increment'] );
        $max_lockout       = absint( $options['max_lockout_duration'] ?? 86400 );
        $two_factor        = $options['two_factor'] ?? array();
        $two_factor_enabled = ! empty( $two_factor['enabled'] );
        ?>
        <?php
        $vg_blocked = is_array( $lockouts ) ? count( $lockouts ) : 0;
        $vg_blocked_summary = $vg_blocked > 0
            /* translators: %s: number of IP addresses blocked right now. */
            ? sprintf( _n( '%s IP blocked', '%s IPs blocked', $vg_blocked, 'vigilante' ), number_format_i18n( $vg_blocked ) )
            : __( 'No IPs blocked', 'vigilante' );
        // The count is not this site's to give: an empty summary paints nothing
        // on the folded heading, where "No IPs blocked" would be false.
        if ( $lockouts_hidden ) {
            $vg_blocked_summary = '';
        }
        ?>
        <div class="vigilante-settings-section vigilante-lockout-section" data-vigilante-summary="<?php echo esc_attr( $vg_blocked_summary ); ?>">
            <h2 id="vigilante-section-login-status"><?php esc_html_e( 'Login Protection Status', 'vigilante' ); ?></h2>
            
            <table class="form-table">
                <tr>
                    <th scope="row"><?php esc_html_e( 'Current settings', 'vigilante' ); ?></th>
                    <td>
                        <?php 
                        printf(
                            /* translators: 1: Maximum login attempts, 2: Lockout duration in minutes */
                            esc_html__( 'After %1$d failed login attempts, the IP address is blocked for %2$d minutes.', 'vigilante' ),
                            absint( $max_attempts ),
                            absint( ceil( $lockout_duration / 60 ) )
                        );
                        
                        if ( $lockout_increment ) {
                            echo '<br>';
                            printf(
                                /* translators: %d: Maximum lockout duration in hours */
                                esc_html__( 'Progressive lockout enabled (max: %d hours).', 'vigilante' ),
                                absint( ceil( $max_lockout / 3600 ) )
                            );
                        }
                        
                        if ( $two_factor_enabled ) {
                            echo '<br>';
                            esc_html_e( 'Failed 2FA codes also count toward the lockout limit.', 'vigilante' );
                        }
                        ?>
                    </td>
                </tr>
                <tr>
                    <th scope="row"><?php esc_html_e( 'Blocked IPs', 'vigilante' ); ?></th>
                    <td>
                        <?php if ( ! empty( $lockouts ) ) : ?>
                        <div class="vigilante-paginated-section">
                        <div class="vigilante-fi-pagination-wrap"></div>
                        <table class="wp-list-table widefat fixed striped vigilante-fi-paginated">
                            <thead>
                                <tr>
                                    <th><?php esc_html_e( 'IP Address', 'vigilante' ); ?></th>
                                    <th><?php esc_html_e( 'Attempts', 'vigilante' ); ?></th>
                                    <th><?php esc_html_e( 'Blocked Until', 'vigilante' ); ?></th>
                                    <th><?php esc_html_e( 'Actions', 'vigilante' ); ?></th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ( $lockouts as $lockout ) : 
                                    $lockout_time = strtotime( $lockout->locked_until );
                                    $remaining_seconds = $lockout_time - time();
                                    $remaining_text = $this->format_remaining_time( $remaining_seconds );
                                ?>
                                <tr>
                                    <td><code><?php echo esc_html( $lockout->ip_address ); ?></code></td>
                                    <td><?php echo esc_html( $lockout->attempts ); ?></td>
                                    <td>
                                        <?php echo esc_html( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $lockout_time ) ); ?>
                                        <br>
                                        <small class="description">
                                            <?php 
                                            printf(
                                                /* translators: %s: Remaining time */
                                                esc_html__( '%s remaining', 'vigilante' ),
                                                esc_html( $remaining_text )
                                            ); 
                                            ?>
                                        </small>
                                    </td>
                                    <td>
                                        <button type="button" class="button button-small vigilante-clear-lockout" data-ip="<?php echo esc_attr( $lockout->ip_address ); ?>">
                                            <?php esc_html_e( 'Unblock', 'vigilante' ); ?>
                                        </button>
                                    </td>
                                </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                        </div>
                        <p class="description" style="margin-top: 10px;">
                            <button type="button" class="button vigilante-clear-all-lockouts">
                                <?php esc_html_e( 'Unblock All IPs', 'vigilante' ); ?>
                            </button>
                            <span style="margin-left: 10px;">
                                <?php 
                                printf(
                                    /* translators: %d: Number of blocked IPs */
                                    esc_html( _n( '%d IP currently blocked', '%d IPs currently blocked', count( $lockouts ), 'vigilante' ) ),
                                    count( $lockouts )
                                ); 
                                ?>
                            </span>
                        </p>
                        <?php elseif ( $lockouts_hidden ) : ?>
                        <p class="vigilante-network-blocks-note">
                            <span class="dashicons dashicons-info-outline" aria-hidden="true"></span>
                            <?php echo esc_html( self::network_blocks_note( ! Vigilante_Network_Config::active_on_main_site() ) ); ?>
                        </p>
                        <?php else : ?>
                        <span class="dashicons dashicons-yes-alt" style="color: #00a32a; font-size: 20px; width: 20px; height: 20px; vertical-align: middle;"></span>
                        <span style="vertical-align: middle; margin-left: 5px;"><?php esc_html_e( 'No IPs are currently blocked. All clear!', 'vigilante' ); ?></span>
                        <?php endif; ?>
                    </td>
                </tr>
            </table>
        </div>
        <?php
    }

    /**
     * Format remaining lockout time in human readable format
     *
     * @param int $seconds Remaining seconds.
     * @return string Formatted time string.
     */
    private function format_remaining_time( $seconds ) {
        if ( $seconds <= 0 ) {
            return __( 'expired', 'vigilante' );
        }

        if ( $seconds < 60 ) {
            return sprintf(
                /* translators: %d: Number of seconds */
                _n( '%d second', '%d seconds', $seconds, 'vigilante' ),
                $seconds
            );
        }

        if ( $seconds < 3600 ) {
            $minutes = ceil( $seconds / 60 );
            return sprintf(
                /* translators: %d: Number of minutes */
                _n( '%d minute', '%d minutes', $minutes, 'vigilante' ),
                $minutes
            );
        }

        $hours = floor( $seconds / 3600 );
        $remaining_minutes = ceil( ( $seconds % 3600 ) / 60 );
        
        if ( $remaining_minutes > 0 ) {
            return sprintf(
                /* translators: 1: Number of hours, 2: Number of minutes */
                __( '%1$d hours %2$d minutes', 'vigilante' ),
                $hours,
                $remaining_minutes
            );
        }

        return sprintf(
            /* translators: %d: Number of hours */
            _n( '%d hour', '%d hours', $hours, 'vigilante' ),
            $hours
        );
    }

    /**
     * Render 2FA settings section
     *
     * @param array $options Login security options.
     */
    private function render_2fa_settings( $options ) {
        $two_factor = $options['two_factor'] ?? array();
        $all_roles  = wp_roles()->roles;
        $enforced   = $two_factor['enforced_roles'] ?? array( 'administrator', 'editor' );
        $excluded   = $two_factor['excluded_users'] ?? array();
        $method     = $two_factor['method'] ?? 'email';
        $grace_days = $two_factor['grace_period_days'] ?? 3;
        ?>
        <h3 id="vigilante-section-login-2fa">
            <?php esc_html_e( 'Two-Factor Authentication (2FA)', 'vigilante' ); ?>
            <span class="vigilante-method-badge php"><?php esc_html_e( 'PHP', 'vigilante' ); ?></span>
            <span class="vigilante-method-badge database"><?php esc_html_e( 'Database', 'vigilante' ); ?></span>
            <?php $this->render_scope_badge( 'network' ); ?>
        </h3>
        <?php if ( 'site' === $this->screen_context() ) : ?>
        <p class="description"><?php esc_html_e( 'Two-factor authentication is set by the network administrator for every site. Each person sets up their app from their profile, as before.', 'vigilante' ); ?></p>
        <?php else : ?>
        <p class="description"><?php esc_html_e( 'Require a second verification step after password. Choose between email codes or an authenticator app (TOTP).', 'vigilante' ); ?></p>
        <?php endif; ?>
        
        <table class="form-table">
            <tr>
                <th scope="row"><?php esc_html_e( 'Enable 2FA', 'vigilante' ); ?></th>
                <td>
                    <label>
                        <input type="checkbox" name="login_security[two_factor][enabled]" <?php disabled( $this->network_field_locked( 'login_security[two_factor][enabled]' ) ); ?> id="vigilante_2fa_enabled" value="1" <?php checked( ! empty( $two_factor['enabled'] ) ); ?>>
                        <?php esc_html_e( 'Enable two-factor authentication', 'vigilante' ); ?>
                    </label>
                </td>
            </tr>
        </table>

        <div class="vigilante-2fa-settings-wrapper <?php echo empty( $two_factor['enabled'] ) ? 'vigilante-2fa-settings-disabled' : ''; ?>">
            <table class="form-table">
                <tr>
                    <th scope="row"><?php esc_html_e( 'Verification method', 'vigilante' ); ?></th>
                    <td>
                        <fieldset class="vigilante-2fa-method-selector">
                            <label class="vigilante-2fa-method-option <?php echo 'email' === $method ? 'selected' : ''; ?>">
                                <input type="radio" name="login_security[two_factor][method]" <?php disabled( $this->network_field_locked( 'login_security[two_factor][method]' ) ); ?> value="email" <?php checked( $method, 'email' ); ?>>
                                <span class="dashicons dashicons-email"></span>
                                <span class="method-info">
                                    <strong><?php esc_html_e( 'Email code', 'vigilante' ); ?></strong>
                                    <span><?php esc_html_e( 'Users receive a 6-digit code via email after entering their password.', 'vigilante' ); ?></span>
                                </span>
                            </label>
                            <label class="vigilante-2fa-method-option <?php echo 'totp' === $method ? 'selected' : ''; ?>">
                                <input type="radio" name="login_security[two_factor][method]" <?php disabled( $this->network_field_locked( 'login_security[two_factor][method]' ) ); ?> value="totp" <?php checked( $method, 'totp' ); ?>>
                                <span class="dashicons dashicons-smartphone"></span>
                                <span class="method-info">
                                    <strong><?php esc_html_e( 'Authenticator app (TOTP)', 'vigilante' ); ?></strong>
                                    <span><?php esc_html_e( 'Users verify with a time-based code from Google Authenticator, Authy, etc.', 'vigilante' ); ?></span>
                                </span>
                            </label>
                        </fieldset>
                    </td>
                </tr>
                <tr>
                    <th scope="row"><?php esc_html_e( 'Enforce for roles', 'vigilante' ); ?></th>
                    <td>
                        <div class="vigilante-2fa-roles">
                            <?php $this->list_sentinel( 'login_security[two_factor][enforced_roles]' ); ?>
                            <?php foreach ( $all_roles as $role_slug => $role_data ) : 
                                $user_count = count( get_users( array( 'role' => $role_slug, 'fields' => 'ID' ) ) );
                            ?>
                            <label>
                                <input type="checkbox" 
                                       name="login_security[two_factor][enforced_roles][]" <?php disabled( $this->network_field_locked( 'login_security[two_factor][enforced_roles][]' ) ); ?> 
                                       value="<?php echo esc_attr( $role_slug ); ?>"
                                       <?php checked( in_array( $role_slug, $enforced, true ) ); ?>>
                                <span class="role-name"><?php echo esc_html( translate_user_role( $role_data['name'] ) ); ?></span>
                                <span class="role-count">(<?php echo esc_html( $user_count ); ?>)</span>
                            </label>
                            <?php endforeach; ?>
                        </div>
                        <p class="description"><?php esc_html_e( 'Users with these roles will be required to verify with the selected method.', 'vigilante' ); ?></p>
                        <?php if ( 'normal' !== $this->screen_context() ) : ?>
                        <p class="description"><?php esc_html_e( '(on any site of the network)', 'vigilante' ); ?></p>
                        <?php endif; ?>
                    </td>
                </tr>
                <tr>
                    <th scope="row"><?php esc_html_e( 'Exclude specific users', 'vigilante' ); ?></th>
                    <td>
                        <div class="vigilante-2fa-user-search-container">
                            <div class="vigilante-2fa-user-search">
                                <span class="search-icon"></span>
                                <input type="text" 
                                       id="vigilante_2fa_user_search" 
                                       placeholder="<?php esc_attr_e( 'Search users by name or email...', 'vigilante' ); ?>"
                                       autocomplete="off">
                                <div class="vigilante-2fa-search-results"></div>
                            </div>
                            <div class="vigilante-2fa-excluded-users">
                                <?php $this->list_sentinel( 'login_security[two_factor][excluded_users]' ); ?>
                                <?php 
                                foreach ( $excluded as $user_id ) :
                                    $user = get_user_by( 'ID', $user_id );
                                    if ( ! $user ) continue;
                                ?>
                                <div class="vigilante-2fa-excluded-user" data-user-id="<?php echo esc_attr( $user_id ); ?>">
                                    <span class="user-display"><?php echo esc_html( $user->display_name . ' (' . $user->user_email . ')' ); ?></span>
                                    <button type="button" class="remove-user" aria-label="<?php esc_attr_e( 'Remove', 'vigilante' ); ?>">&times;</button>
                                    <input type="hidden" name="login_security[two_factor][excluded_users][]" <?php disabled( $this->network_field_locked( 'login_security[two_factor][excluded_users][]' ) ); ?> value="<?php echo esc_attr( $user_id ); ?>">
                                </div>
                                <?php endforeach; ?>
                            </div>
                        </div>
                        <p class="description"><?php esc_html_e( 'These users will not be required to use 2FA regardless of their role.', 'vigilante' ); ?></p>
                    </td>
                </tr>

                <!-- Remember device option -->
                <tr>
                    <th scope="row"><?php esc_html_e( 'Remember device', 'vigilante' ); ?></th>
                    <td>
                        <label>
                            <input type="checkbox" name="login_security[two_factor][allow_remember_device]" <?php disabled( $this->network_field_locked( 'login_security[two_factor][allow_remember_device]' ) ); ?> value="1" <?php checked( ! empty( $two_factor['allow_remember_device'] ) ); ?>>
                            <?php esc_html_e( 'Allow users to skip 2FA verification on trusted devices', 'vigilante' ); ?>
                        </label>
                        <p class="description">
                            <?php
                            printf(
                                /* translators: %d: Number of days */
                                esc_html__( 'When enabled, users can check "Remember this device" on the verification screen to skip 2FA for %d days.', 'vigilante' ),
                                absint( $two_factor['remember_device_days'] ?? 30 )
                            );
                            ?>
                        </p>
                    </td>
                </tr>

                <!-- TOTP-specific: Grace period -->
                <tr class="vigilante-2fa-totp-only" <?php echo 'totp' !== $method ? 'style="display:none;"' : ''; ?>>
                    <th scope="row"><label for="vigilante-f-login-security-two-factor-grace-period-days"><?php esc_html_e( 'Grace period', 'vigilante' ); ?></label></th>
                    <td>
                        <input id="vigilante-f-login-security-two-factor-grace-period-days" type="number" 
                               name="login_security[two_factor][grace_period_days]" <?php disabled( $this->network_field_locked( 'login_security[two_factor][grace_period_days]' ) ); ?> 
                               value="<?php echo esc_attr( $grace_days ); ?>" 
                               min="0" max="30" class="small-text">
                        <?php esc_html_e( 'days', 'vigilante' ); ?>
                        <p class="description"><?php esc_html_e( 'Days users have to set up their authenticator app. Until they do, they log in with a code sent by email, and once this period ends the dashboard sends them to their profile to set the app up. Set to 0 to require it from the first login.', 'vigilante' ); ?></p>
                    </td>
                </tr>

                <!-- Email-specific: Sender name -->
                <tr class="vigilante-2fa-email-only" <?php echo 'email' !== $method ? 'style="display:none;"' : ''; ?>>
                    <th scope="row"><label for="vigilante-f-login-security-two-factor-email-from-name"><?php esc_html_e( 'Email sender name', 'vigilante' ); ?></label></th>
                    <td>
                        <input id="vigilante-f-login-security-two-factor-email-from-name" type="text" 
                               name="login_security[two_factor][email_from_name]" <?php disabled( $this->network_field_locked( 'login_security[two_factor][email_from_name]' ) ); ?> 
                               value="<?php echo esc_attr( $two_factor['email_from_name'] ?? '' ); ?>" 
                               class="regular-text vigilante-2fa-email-from"
                               placeholder="<?php echo esc_attr( get_bloginfo( 'name' ) ); ?>">
                        <p class="description"><?php esc_html_e( 'Name shown in verification emails. Leave empty to use site name.', 'vigilante' ); ?></p>
                    </td>
                </tr>

                <?php
                // These two act on accounts of the whole network, so on a
                // migrated network they live in the network admin (S3).
                if ( 'site' !== $this->screen_context() ) :
                    ?>
                <!-- TOTP-specific: Reset users -->
                <tr class="vigilante-2fa-totp-only" <?php echo 'totp' !== $method ? 'style="display:none;"' : ''; ?>>
                    <th scope="row"><?php esc_html_e( 'Reset user TOTP', 'vigilante' ); ?></th>
                    <td>
                        <div class="vigilante-totp-reset-container">
                            <div class="vigilante-2fa-user-search">
                                <span class="search-icon"></span>
                                <input type="text" 
                                       id="vigilante_totp_reset_search"
                                       placeholder="<?php esc_attr_e( 'Search users with TOTP configured...', 'vigilante' ); ?>"
                                       autocomplete="off">
                                <div class="vigilante-totp-reset-results"></div>
                            </div>
                            <div class="vigilante-totp-reset-selected"></div>
                            <button type="button" id="vigilante_totp_reset_btn" class="button" style="display:none;">
                                <?php esc_html_e( 'Reset selected', 'vigilante' ); ?>
                            </button>
                            <span class="vigilante-totp-reset-status"></span>
                        </div>
                        <p class="description"><?php esc_html_e( 'Reset TOTP for users who lost access to their authenticator app. They will need to set up again.', 'vigilante' ); ?></p>
                    </td>
                </tr>

                <?php
                // Accounts that have to use the app and have not set it up (#89, 3.0.14).
                $vg_pending = ( ! empty( $two_factor['enabled'] ) && 'totp' === $method ) ? $this->totp_accounts_without_app( $two_factor ) : null;
                $vg_date    = get_option( 'date_format' );
                ?>
                <tr class="vigilante-2fa-totp-only" id="vigilante-2fa-without-app" <?php echo 'totp' !== $method ? 'style="display:none;"' : ''; ?>>
                    <th scope="row"><?php esc_html_e( 'Accounts without the app', 'vigilante' ); ?></th>
                    <td>
                        <?php
                        // The administrator looking at this screen may be one of them, and on a
                        // site that cannot send email that locks them out (first blind review of B134).
                        if ( null !== $vg_pending && null !== $this->totp_setup_state( wp_get_current_user() ) ) :
                            ?>
                            <div class="notice notice-warning inline">
                                <p>
                                    <?php esc_html_e( 'Your own account has to use the app and has not set it up: until you do, you log in with a code sent by email, so make sure this site sends email.', 'vigilante' ); ?>
                                    <a href="<?php echo esc_url( admin_url( 'profile.php#vigilante-totp-setup' ) ); ?>"><?php esc_html_e( 'Set it up now', 'vigilante' ); ?></a>
                                </p>
                            </div>
                        <?php endif; ?>
                        <?php if ( null === $vg_pending ) : ?>
                            <p class="description"><?php esc_html_e( 'Save the settings with two-factor authentication on and the authenticator app as the method to see which accounts have not set it up.', 'vigilante' ); ?></p>
                        <?php elseif ( empty( $vg_pending['rows'] ) ) : ?>
                            <p><?php esc_html_e( 'Every account that has to use the app has set it up.', 'vigilante' ); ?></p>
                        <?php else : ?>
                            <?php
                            // One line always in sight, the list folded below it: on a large
                            // site it can be fifty rows (Fernando, 18 Nov 2026).
                            $vg_total = array_sum( $vg_pending['counts'] );
                            $vg_parts = array();
                            if ( $vg_pending['counts']['expired'] ) {
                                /* translators: %d: number of accounts */
                                $vg_parts[] = sprintf( _n( '%d with the grace period over', '%d with the grace period over', $vg_pending['counts']['expired'], 'vigilante' ), $vg_pending['counts']['expired'] );
                            }
                            if ( $vg_pending['counts']['grace'] ) {
                                /* translators: %d: number of accounts */
                                $vg_parts[] = sprintf( _n( '%d in the grace period', '%d in the grace period', $vg_pending['counts']['grace'], 'vigilante' ), $vg_pending['counts']['grace'] );
                            }
                            if ( $vg_pending['counts']['not_started'] ) {
                                /* translators: %d: number of accounts */
                                $vg_parts[] = sprintf( _n( '%d that has not logged in yet', '%d that have not logged in yet', $vg_pending['counts']['not_started'], 'vigilante' ), $vg_pending['counts']['not_started'] );
                            }
                            ?>
                            <p class="vigilante-totp-pending-summary">
                                <strong>
                                    <?php
                                    printf(
                                        /* translators: %d: number of accounts */
                                        esc_html( _n( '%d account has not set up the app', '%d accounts have not set up the app', $vg_total, 'vigilante' ) ),
                                        absint( $vg_total )
                                    );
                                    ?>
                                </strong>
                                <?php echo esc_html( ': ' . implode( ', ', $vg_parts ) . '.' ); ?>
                            </p>
                            <details class="vigilante-totp-pending-details">
                                <summary><?php esc_html_e( 'Show the accounts', 'vigilante' ); ?></summary>
                            <table class="widefat striped vigilante-totp-pending">
                                <thead>
                                    <tr>
                                        <th scope="col"><?php esc_html_e( 'User', 'vigilante' ); ?></th>
                                        <th scope="col"><?php esc_html_e( 'Role', 'vigilante' ); ?></th>
                                        <th scope="col"><?php esc_html_e( 'Grace period', 'vigilante' ); ?></th>
                                        <th scope="col"><span class="screen-reader-text"><?php esc_html_e( 'Actions', 'vigilante' ); ?></span></th>
                                    </tr>
                                </thead>
                                <tbody>
                                    <?php foreach ( $vg_pending['rows'] as $vg_index => $vg_row ) : ?>
                                        <?php
                                        $vg_user  = $vg_row['user'];
                                        $vg_roles = array();
                                        foreach ( (array) $vg_user->roles as $vg_role ) {
                                            $vg_names   = wp_roles()->get_names();
                                            $vg_roles[] = isset( $vg_names[ $vg_role ] ) ? translate_user_role( $vg_names[ $vg_role ] ) : $vg_role;
                                        }
                                        $vg_link = get_edit_user_link( $vg_user->ID );
                                        ?>
                                        <tr<?php echo $vg_index >= 10 ? ' class="vigilante-totp-pending-extra" hidden' : ''; ?>>
                                            <td>
                                                <?php if ( $vg_link ) : ?>
                                                    <a href="<?php echo esc_url( $vg_link ); ?>"><?php echo esc_html( $vg_user->user_login ); ?></a>
                                                <?php else : ?>
                                                    <?php echo esc_html( $vg_user->user_login ); ?>
                                                <?php endif; ?>
                                            </td>
                                            <td><?php echo esc_html( implode( ', ', $vg_roles ) ); ?></td>
                                            <td>
                                                <?php if ( 'expired' === $vg_row['state'] ) : ?>
                                                    <span class="vigilante-totp-state vigilante-totp-state-expired">
                                                        <?php
                                                        /* translators: %s: date the grace period ended */
                                                        printf( esc_html__( 'Expired on %s', 'vigilante' ), esc_html( wp_date( $vg_date, $vg_row['ends'] ) ) );
                                                        ?>
                                                    </span>
                                                <?php elseif ( 'grace' === $vg_row['state'] ) : ?>
                                                    <span class="vigilante-totp-state vigilante-totp-state-grace">
                                                        <?php
                                                        /* translators: %s: date the grace period ends */
                                                        printf( esc_html__( 'Until %s', 'vigilante' ), esc_html( wp_date( $vg_date, $vg_row['ends'] ) ) );
                                                        ?>
                                                    </span>
                                                <?php else : ?>
                                                    <span class="vigilante-totp-state vigilante-totp-state-not-started"><?php esc_html_e( 'Has not logged in yet: it starts at the first login', 'vigilante' ); ?></span>
                                                <?php endif; ?>
                                            </td>
                                            <td>
                                                <?php
                                                // Only where it can work: on a network an administrator of a
                                                // subsite cannot edit other accounts (cross review of 3.0.14).
                                                if ( current_user_can( 'edit_user', $vg_user->ID ) ) :
                                                    ?>
                                                    <button type="button" class="button button-small vigilante-totp-remind" data-user="<?php echo esc_attr( (string) $vg_user->ID ); ?>"><?php esc_html_e( 'Send reminder', 'vigilante' ); ?></button>
                                                    <span class="vigilante-totp-remind-status" role="status" aria-live="polite"></span>
                                                <?php endif; ?>
                                            </td>
                                        </tr>
                                    <?php endforeach; ?>
                                </tbody>
                            </table>
                            <?php if ( count( $vg_pending['rows'] ) > 10 ) : ?>
                                <p>
                                    <button type="button" class="button-link vigilante-totp-pending-all">
                                        <?php
                                        printf(
                                            /* translators: %d: number of accounts listed */
                                            esc_html( _n( 'Show all %d', 'Show all %d', count( $vg_pending['rows'] ), 'vigilante' ) ),
                                            absint( count( $vg_pending['rows'] ) )
                                        );
                                        ?>
                                    </button>
                                </p>
                            <?php endif; ?>
                            <?php if ( $vg_pending['more'] > 0 ) : ?>
                                <p class="description">
                                    <?php
                                    printf(
                                        /* translators: %d: number of accounts not listed */
                                        esc_html( _n( '%d more account is not listed.', '%d more accounts are not listed.', $vg_pending['more'], 'vigilante' ) ),
                                        absint( $vg_pending['more'] )
                                    );
                                    ?>
                                </p>
                            <?php endif; ?>
                            </details>
                        <?php endif; ?>
                        <?php if ( null !== $vg_pending && $vg_pending['capped'] ) : ?>
                            <p class="description">
                                <?php
                                printf(
                                    /* translators: %d: number of accounts looked at */
                                    esc_html( _n( 'Only the first %d account of the enforced roles was looked at.', 'Only the first %d accounts of the enforced roles were looked at.', $vg_pending['checked'], 'vigilante' ) ),
                                    absint( $vg_pending['checked'] )
                                );
                                ?>
                            </p>
                        <?php endif; ?>
                        <p class="description"><?php esc_html_e( 'Until they set up the app, these accounts log in with a code sent by email. Once their grace period ends, the dashboard only lets them into their profile to set it up. Send reminder emails them the setup instructions again.', 'vigilante' ); ?></p>
                    </td>
                </tr>
                <?php endif; ?>
            </table>

            <h3><?php esc_html_e( 'User notification', 'vigilante' ); ?></h3>
            <table class="form-table">
                <tr>
                    <th scope="row"><?php esc_html_e( 'Notify on enable', 'vigilante' ); ?></th>
                    <td>
                        <label>
                            <input type="checkbox" name="login_security[two_factor][notify_on_enable]" <?php disabled( $this->network_field_locked( 'login_security[two_factor][notify_on_enable]' ) ); ?> value="1" <?php checked( $two_factor['notify_on_enable'] ?? true ); ?>>
                            <?php esc_html_e( 'Send notification email to affected users when 2FA is enabled', 'vigilante' ); ?>
                        </label>
                        
                        <div class="vigilante-2fa-notification-options">
                            <label>
                                <input type="radio" name="vigilante_2fa_notify_mode" value="all" checked>
                                <?php esc_html_e( 'Send to all affected users', 'vigilante' ); ?>
                            </label>
                            <label>
                                <input type="radio" name="vigilante_2fa_notify_mode" value="new">
                                <?php esc_html_e( 'Send only to users not previously notified', 'vigilante' ); ?>
                            </label>
                        </div>

                        <div class="vigilante-2fa-send-notification">
                            <button type="button" id="vigilante_2fa_send_notification" class="button">
                                <?php esc_html_e( 'Send notification now', 'vigilante' ); ?>
                            </button>
                            <span class="vigilante-2fa-notification-status"></span>
                        </div>
                    </td>
                </tr>
            </table>
        </div>
        <?php
    }

    /**
     * Render security headers tab
     */
    /**
     * Offer back the header settings the 2.9.8 migration wiped.
     *
     * Rendered outside the settings form on purpose, so its buttons can never
     * submit it, and only when there is something to actually change. Shows the
     * difference before anything is written: nothing is applied that the owner
     * has not seen first.
     *
     * @since 2.10.0
     */
    private function render_headers_recovery_offer() {
        /*
         * On a network the .htaccess belongs to every site and only the main one
         * writes it, so this is not a decision a subsite gets to make. Its own
         * security_headers options are inert anyway: what the network serves
         * comes from the file the main site owns. Without this gate a subsite
         * administrator was shown a Restore button that could only ever answer
         * with a permission error, which is worse than showing nothing.
         */
        if ( ! Vigilante_Settings::can_write_shared_files() ) {
            return;
        }

        // A screen of a site of a migrated network changes no network setting
        // (decision 4 of the 3.1.0 plan): the offer is in the network admin.
        if ( 'site' === $this->screen_context() ) {
            return;
        }

        if ( ! Vigilante_Htaccess_Recovery::is_available() ) {
            /*
             * Already restored. Offer to take it back for as long as the previous
             * section is still stored: a restore that cannot be undone is a second
             * irreversible change on top of the one being repaired.
             */
            if ( Vigilante_Htaccess_Recovery::has_undo() ) {
                ?>
                <div class="notice notice-info inline" id="vigilante-headers-recovery-undo">
                    <p>
                        <?php esc_html_e( 'The Security Headers settings were restored from the copy Vigilant had kept of your .htaccess.', 'vigilante' ); ?>
                        <button type="button" class="button button-small" id="vigilante-recovery-undo">
                            <?php esc_html_e( 'Undo the restore', 'vigilante' ); ?>
                        </button>
                    </p>
                </div>
                <?php
            }

            return;
        }

        $rows = Vigilante_Htaccess_Recovery::get_diff( $this->settings );

        if ( empty( $rows ) ) {
            return;
        }

        $snapshot = Vigilante_Htaccess_Recovery::get_snapshot();
        $taken    = isset( $snapshot['time'] ) ? (int) $snapshot['time'] : 0;
        $block    = Vigilante_Htaccess_Recovery::get_raw_block();
        ?>
        <div class="vigilante-settings-section" id="vigilante-headers-recovery">
            <h2><?php esc_html_e( 'Recover your previous header settings', 'vigilante' ); ?></h2>
            <p>
                <?php esc_html_e( 'An earlier update reset this tab to factory values: the migration replaced the whole section instead of merging into it. Your server kept sending the right headers, because the .htaccess had not been rewritten yet, so Vigilant saved a copy of that file before touching it. These are the settings it found in that copy.', 'vigilante' ); ?>
            </p>
            <?php if ( $taken ) : ?>
                <p class="description">
                    <?php
                    printf(
                        /* translators: %s: date and time the .htaccess copy was taken. */
                        esc_html__( 'Copy taken on %s.', 'vigilante' ),
                        esc_html( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $taken ) )
                    );
                    ?>
                </p>
            <?php endif; ?>

            <table class="widefat striped">
                <thead>
                    <tr>
                        <th scope="col"><?php esc_html_e( 'Setting', 'vigilante' ); ?></th>
                        <th scope="col"><?php esc_html_e( 'Now', 'vigilante' ); ?></th>
                        <th scope="col"><?php esc_html_e( 'Would be restored to', 'vigilante' ); ?></th>
                    </tr>
                </thead>
                <tbody>
                <?php foreach ( $rows as $row ) : ?>
                    <tr>
                        <th scope="row"><?php echo esc_html( $row['label'] ); ?></th>
                        <td><?php echo esc_html( $row['current'] ); ?></td>
                        <td>
                            <?php echo esc_html( $row['recovered'] ); ?>
                            <?php if ( ! empty( $row['detail'] ) ) : ?>
                                <br><span class="description"><?php echo esc_html( $row['detail'] ); ?></span>
                            <?php endif; ?>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>

            <p class="description">
                <?php esc_html_e( 'Only these settings are written. The .htaccess is then rebuilt from them, the same way saving this tab rebuilds it. The stored copy of the file is never written back, so nothing your host, your cache plugin or your CDN added to it is touched.', 'vigilante' ); ?>
            </p>

            <?php if ( '' !== $block ) : ?>
                <details>
                    <summary><?php esc_html_e( 'Show the saved .htaccess block', 'vigilante' ); ?></summary>
                    <textarea readonly rows="12" class="large-text code" onclick="this.select();"><?php echo esc_textarea( $block ); ?></textarea>
                </details>
            <?php endif; ?>

            <p class="submit vigilante-submit-buttons">
                <button type="button" class="button button-primary" id="vigilante-recovery-restore">
                    <?php esc_html_e( 'Restore these settings', 'vigilante' ); ?>
                </button>
                <button type="button" class="button" id="vigilante-recovery-dismiss">
                    <?php esc_html_e( 'No thanks, keep what I have', 'vigilante' ); ?>
                </button>
            </p>
            <div id="vigilante-recovery-result"></div>
        </div>
        <?php
    }

    /**
     * The steps to move a site to HTTPS, each with its state
     *
     * Read from what the screen already knows, with no request to anywhere: the
     * certificate works if this page came over HTTPS (also through a trusted
     * proxy, Vigilante_IP_Utils::request_is_https()); the address is done when
     * both addresses start with https://; the redirect and HSTS read their
     * settings. Those two wait while the home address is http://, because
     * until then they do nothing (redirect_to_https() and the HSTS field read
     * that same address). Vigilant guides and never changes the address
     * itself. Mockup approved by Fernando on 3 Dec 2026
     * (recursos/3.2.0/bocetos/https-hsts.html).
     *
     * @since 3.2.0
     *
     * @param array $options The security_headers section.
     */
    private function render_https_steps( $options ) {
        $home_https = 0 === strpos( (string) get_option( 'home' ), 'https://' );
        $both_https = $home_https && 0 === strpos( (string) get_option( 'siteurl' ), 'https://' );
        $cert_ok    = Vigilante_IP_Utils::request_is_https();
        $redirect   = ! empty( $options['redirect_http_to_https'] );
        $hsts       = ! empty( $options['hsts']['enabled'] );
        $max_age    = isset( $options['hsts']['max_age'] ) ? absint( $options['hsts']['max_age'] ) : 31536000;
        $link       = static function ( $url, $text ) {
            return '<a href="' . esc_url( $url ) . '">' . esc_html( $text ) . '</a>';
        };
        $steps      = array();

        if ( $cert_ok ) {
            $steps[] = array( 'ok', esc_html__( 'Certificate: works. You are viewing this page over HTTPS.', 'vigilante' ) );
        } else {
            $steps[] = array(
                'todo',
                sprintf(
                    /* translators: %s: link that opens this same page over HTTPS. */
                    esc_html__( 'Certificate: not checked. This page was loaded over http://. %s. If the browser warns about the certificate, stop here: your hosting provider has to install one.', 'vigilante' ),
                    $link( set_url_scheme( $this->tab_url( 'headers' ), 'https' ), __( 'Open it over HTTPS', 'vigilante' ) )
                ),
            );
        }

        if ( $both_https ) {
            $steps[] = array( 'ok', esc_html__( 'Site address: starts with https://.', 'vigilante' ) );
        } elseif ( is_multisite() ) {
            // Settings › General has no address fields on a network.
            $steps[] = array( 'todo', esc_html__( 'Site address: still starts with http://. A network administrator changes it in Network Admin › Sites.', 'vigilante' ) );
        } elseif ( defined( 'WP_HOME' ) || defined( 'WP_SITEURL' ) ) {
            // With the constants, the fields of Settings › General are locked.
            $steps[] = array( 'todo', esc_html__( 'Site address: still starts with http://. It is set in wp-config.php (WP_HOME and WP_SITEURL): change it there.', 'vigilante' ) );
        } else {
            $steps[] = array(
                'todo',
                sprintf(
                    /* translators: %s: link to Settings › General. */
                    esc_html__( 'Site address: still starts with http://. Change both addresses in %s. After saving, WordPress may ask you to log in again.', 'vigilante' ),
                    $link( admin_url( 'options-general.php' ), __( 'Settings › General', 'vigilante' ) )
                ),
            );
        }

        $locked = $this->network_field_locked( 'security_headers[redirect_http_to_https]' );
        if ( ! $home_https ) {
            $steps[] = array( 'wait', esc_html__( 'Redirection: waits for step 2.', 'vigilante' ) );
        } elseif ( $redirect ) {
            $steps[] = array( 'ok', esc_html__( 'Redirection: on.', 'vigilante' ) );
        } elseif ( $locked ) {
            $steps[] = array( 'todo', esc_html__( 'Redirection: off.', 'vigilante' ), true );
        } else {
            $steps[] = array(
                'todo',
                sprintf(
                    /* translators: %s: link to the "Redirect HTTP to HTTPS" setting, below on the same tab. */
                    esc_html__( 'Redirection: off. Turn on %s, below, unless your server or CDN already does it.', 'vigilante' ),
                    $link( '#field-redirect-http-to-https', __( 'Redirect HTTP to HTTPS', 'vigilante' ) )
                ),
            );
        }

        $locked = $this->network_field_locked( 'security_headers[hsts][enabled]' );
        if ( ! $home_https ) {
            $steps[] = array( 'wait', esc_html__( 'HSTS: waits for step 2.', 'vigilante' ) );
        } elseif ( $hsts ) {
            $steps[] = array(
                'ok',
                /* translators: %s: how long browsers remember it, such as "1 year". */
                sprintf( esc_html__( 'HSTS: on, %s.', 'vigilante' ), esc_html( human_time_diff( 0, $max_age ) ) ),
            );
        } elseif ( $locked ) {
            $steps[] = array( 'todo', esc_html__( 'HSTS: off.', 'vigilante' ), true );
        } else {
            $steps[] = array(
                'todo',
                sprintf(
                    /* translators: %s: link to the HSTS section, below on the same tab. */
                    esc_html__( 'HSTS: off. Once the steps above have been working for a while, turn it on in %s, below, starting with a short max age.', 'vigilante' ),
                    $link( '#vigilante-section-headers-hsts', __( 'HSTS', 'vigilante' ) )
                ),
            );
        }
        ?>
        <div id="vigilante-https-steps" class="vigilante-https-steps">
            <p class="vigilante-https-steps-title"><strong><?php esc_html_e( 'Moving the site to HTTPS', 'vigilante' ); ?></strong></p>
            <p class="description"><?php esc_html_e( 'Four steps, in this order. Each one says whether it is done.', 'vigilante' ); ?></p>
            <ol>
                <?php foreach ( $steps as $vg_i => $vg_step ) : ?>
                    <li class="vigilante-https-step-<?php echo esc_attr( $vg_step[0] ); ?>">
                        <span class="vigilante-https-step-mark" aria-hidden="true"><?php echo 'ok' === $vg_step[0] ? '&#10003;' : esc_html( (string) ( $vg_i + 1 ) ); ?></span>
                        <span><?php echo wp_kses( $vg_step[1], array( 'a' => array( 'href' => array() ) ) ); ?><?php if ( ! empty( $vg_step[2] ) ) { $this->render_scope_badge( 'network' ); } ?></span>
                    </li>
                <?php endforeach; ?>
            </ol>
        </div>
        <?php
    }

    private function render_tab_headers() {
        $is_disabled = $this->render_module_disabled_notice( 'security_headers' );
        // Every setting on this tab ends up in .htaccess, so on a subsite the
        // whole tab is somebody else's, values included.
        $vg_shared_locked = $this->legacy_shared_lock();
        $options = $this->get_section_for_display( 'security_headers' );
        ?>
        <?php $this->render_headers_recovery_offer(); ?>

        <form class="vigilante-settings-form <?php echo $is_disabled ? 'vigilante-form-disabled' : ''; ?>" data-section="security_headers" <?php echo $is_disabled ? 'inert' : ''; ?>>
            <?php $this->render_shared_files_notice(); ?>
            <div id="vigilante-section-headers-main" class="vigilante-settings-section <?php echo $vg_shared_locked ? 'vigilante-form-disabled' : ''; ?>" <?php echo $vg_shared_locked ? 'inert' : ''; ?>>
                <h2>
                    <?php esc_html_e( 'Security Headers', 'vigilante' ); ?>
                    <span class="vigilante-method-badge htaccess"><?php esc_html_e( 'HTACCESS', 'vigilante' ); ?></span>
                <?php $this->render_scope_badge( 'network' ); ?></h2>
                <p><?php esc_html_e( 'HTTP headers sent with every response via .htaccess (mod_headers).', 'vigilante' ); ?></p>
                <?php $this->render_htaccess_write_notice(); ?>

                <table class="form-table">
                    <tr>
                        <th scope="row"><label for="vigilante-f-security-headers-x-frame-options"><?php esc_html_e( 'X-Frame-Options', 'vigilante' ); ?></label></th>
                        <td>
                            <select id="vigilante-f-security-headers-x-frame-options" name="security_headers[x_frame_options]" <?php disabled( $this->network_field_locked( 'security_headers[x_frame_options]' ) ); ?>>
                                <option value="" <?php selected( empty( $options['x_frame_options'] ) ); ?>><?php esc_html_e( 'Disabled', 'vigilante' ); ?></option>
                                <option value="SAMEORIGIN" <?php selected( $options['x_frame_options'] ?? '', 'SAMEORIGIN' ); ?>>SAMEORIGIN</option>
                                <option value="DENY" <?php selected( $options['x_frame_options'] ?? '', 'DENY' ); ?>>DENY</option>
                            </select>
                            <p class="description"><?php esc_html_e( '&#9432; Prevents clickjacking attacks. Also sets CSP frame-ancestors automatically. SAMEORIGIN is enough: the attack frames your site from another one. DENY also blocks the frames of your own dashboard, such as plugin details, update progress and the Customizer preview.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'X-Content-Type-Options', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="security_headers[x_content_type_options]" <?php disabled( $this->network_field_locked( 'security_headers[x_content_type_options]' ) ); ?> value="1" <?php checked( ! empty( $options['x_content_type_options'] ) ); ?>>
                                <?php esc_html_e( 'Add nosniff header to prevent MIME type sniffing', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="vigilante-f-security-headers-referrer-policy"><?php esc_html_e( 'Referrer-Policy', 'vigilante' ); ?></label></th>
                        <td>
                            <select id="vigilante-f-security-headers-referrer-policy" name="security_headers[referrer_policy]" <?php disabled( $this->network_field_locked( 'security_headers[referrer_policy]' ) ); ?>>
                                <option value="" <?php selected( empty( $options['referrer_policy'] ) ); ?>><?php esc_html_e( 'Disabled', 'vigilante' ); ?></option>
                                <option value="no-referrer" <?php selected( $options['referrer_policy'] ?? '', 'no-referrer' ); ?>>no-referrer</option>
                                <option value="strict-origin-when-cross-origin" <?php selected( $options['referrer_policy'] ?? '', 'strict-origin-when-cross-origin' ); ?>>strict-origin-when-cross-origin</option>
                                <option value="same-origin" <?php selected( $options['referrer_policy'] ?? '', 'same-origin' ); ?>>same-origin</option>
                            </select>
                        </td>
                    </tr>
                </table>

                <h3 id="vigilante-section-headers-csp"><?php esc_html_e( 'Content Security Policy', 'vigilante' ); ?></h3>
                <table class="form-table">
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Enable CSP', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="security_headers[csp][enabled]" <?php disabled( $this->network_field_locked( 'security_headers[csp][enabled]' ) ); ?> value="1" <?php checked( ! empty( $options['csp']['enabled'] ) ); ?>>
                                <?php esc_html_e( 'Enable Content Security Policy', 'vigilante' ); ?>
                            </label>
                            <p class="description"><?php esc_html_e( 'Adds upgrade-insecure-requests only once the site address starts with https://, so a site still on http:// keeps loading.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Report Only Mode', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="security_headers[csp][report_only]" <?php disabled( $this->network_field_locked( 'security_headers[csp][report_only]' ) ); ?> value="1" <?php checked( ! empty( $options['csp']['report_only'] ) ); ?>>
                                <?php esc_html_e( 'Report violations without blocking (for testing)', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                </table>

                <h3 id="vigilante-section-headers-force-https"><?php esc_html_e( 'HTTPS', 'vigilante' ); ?><?php $this->render_scope_badge( 'network' ); ?></h3>
                <?php $this->render_https_steps( $options ); ?>
                <table class="form-table">
                    <tr id="field-redirect-http-to-https">
                        <th scope="row"><?php esc_html_e( 'Redirect HTTP to HTTPS', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="security_headers[redirect_http_to_https]" <?php disabled( $this->network_field_locked( 'security_headers[redirect_http_to_https]' ) ); ?> value="1" <?php checked( ! empty( $options['redirect_http_to_https'] ) ); ?>>
                                <?php esc_html_e( 'Send visitors arriving over HTTP to the HTTPS address', 'vigilante' ); ?>
                            </label>
                            <p class="description"><?php esc_html_e( 'Redirects from WordPress; if your server or CDN already forces HTTPS, this stays as a backup.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Fix Mixed Content', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="security_headers[fix_mixed_content]" <?php disabled( $this->network_field_locked( 'security_headers[fix_mixed_content]' ) ); ?> value="1" <?php checked( ! empty( $options['fix_mixed_content'] ) ); ?>>
                                <?php esc_html_e( 'Rewrite this site http:// resources to https://', 'vigilante' ); ?>
                            </label>
                            <p class="description"><?php esc_html_e( 'Off by default. Only touches addresses of this same site, and only when the site is already served over HTTPS, so it cannot break an external resource. Useful right after moving a site to HTTPS, when old content still points at http:// addresses.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr id="field-upgrade-insecure-requests">
                        <th scope="row"><?php esc_html_e( 'Upgrade Insecure Requests', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="security_headers[upgrade_insecure_requests]" <?php disabled( $this->network_field_locked( 'security_headers[upgrade_insecure_requests]' ) ); ?> value="1" <?php checked( ! empty( $options['upgrade_insecure_requests'] ) ); ?>>
                                <?php esc_html_e( 'Ask browsers to upgrade every http:// request to https://', 'vigilante' ); ?>
                            </label>
                            <p class="description"><?php esc_html_e( '&#9888; Off by default. This one also covers resources hosted elsewhere: anything served from a domain with no HTTPS stops loading instead of loading insecurely. Turn it on once you know every external resource the site uses is available over HTTPS.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Rewrite Site Address on Activation', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="security_headers[force_https]" <?php disabled( $this->network_field_locked( 'security_headers[force_https]' ) ); ?> value="1" <?php checked( ! empty( $options['force_https'] ) ); ?>>
                                <?php esc_html_e( 'Change the WordPress and site addresses to https:// when the plugin is activated', 'vigilante' ); ?>
                            </label>
                            <p class="description"><?php esc_html_e( '&#9888; Off by default. This writes to the WordPress Address and Site Address settings, and turning the plugin off later does not undo it. It only runs on activation, and only when the site answers over HTTPS.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                </table>

                <h3 id="vigilante-section-headers-hsts"><?php esc_html_e( 'HSTS (HTTP Strict Transport Security)', 'vigilante' ); ?></h3>
                <?php $vig_home_https = ( 0 === strpos( (string) get_option( 'home' ), 'https://' ) ); ?>
                <p class="description"><?php esc_html_e( 'Tells browsers to reach this site over HTTPS and never over HTTP, for as long as the max age below.', 'vigilante' ); ?></p>
                <?php if ( ! $vig_home_https ) : ?>
                    <p class="description vigilante-inline-warning" style="color:#b32d2e"><strong>
                        <?php
                        printf(
                            /* translators: %s: link to the "Moving the site to HTTPS" box, higher up on the same tab. */
                            esc_html__( 'Unavailable until the site address starts with https:// (step 2 of %s, above). Enabling HSTS on a site not published over HTTPS would make it unreachable in any browser that honours it.', 'vigilante' ),
                            '<a href="#vigilante-https-steps">' . esc_html__( 'Moving the site to HTTPS', 'vigilante' ) . '</a>'
                        );
                        ?>
                    </strong></p>
                <?php endif; ?>
                <table class="form-table">
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Enable HSTS', 'vigilante' ); ?></th>
                        <td>
                            <?php if ( ! $vig_home_https ) : ?>
                                <?php /* A disabled checkbox is not submitted, and a boolean missing from the post is treated as unticked, so saving the tab would silently switch HSTS off. Carry the stored value instead. */ ?>
                                <input type="hidden" name="security_headers[hsts][enabled]" <?php disabled( $this->network_field_locked( 'security_headers[hsts][enabled]' ) ); ?> value="<?php echo ! empty( $options['hsts']['enabled'] ) ? '1' : '0'; ?>">
                            <?php endif; ?>
                            <label>
                                <input type="checkbox" name="security_headers[hsts][enabled]" <?php disabled( $this->network_field_locked( 'security_headers[hsts][enabled]' ) ); ?> value="1" <?php checked( ! empty( $options['hsts']['enabled'] ) ); ?> <?php disabled( ! $vig_home_https ); ?>>
                                <?php esc_html_e( 'Send the Strict-Transport-Security header', 'vigilante' ); ?>
                            </label>
                            <p class="description"><?php esc_html_e( '&#9888; Hard to undo: browsers remember it for the whole max age even if you turn it off later, so a site that loses its certificate stays unreachable until it expires. Start with a short max age.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="vigilante-f-security-headers-hsts-max-age"><?php esc_html_e( 'Max Age', 'vigilante' ); ?></label></th>
                        <td>
                            <select id="vigilante-f-security-headers-hsts-max-age" name="security_headers[hsts][max_age]" <?php disabled( $this->network_field_locked( 'security_headers[hsts][max_age]' ) ); ?>>
                                <option value="86400" <?php selected( $options['hsts']['max_age'] ?? 31536000, 86400 ); ?>><?php esc_html_e( '1 day (testing)', 'vigilante' ); ?></option>
                                <option value="2592000" <?php selected( $options['hsts']['max_age'] ?? 31536000, 2592000 ); ?>><?php esc_html_e( '30 days', 'vigilante' ); ?></option>
                                <option value="31536000" <?php selected( $options['hsts']['max_age'] ?? 31536000, 31536000 ); ?>><?php esc_html_e( '1 year (recommended)', 'vigilante' ); ?></option>
                                <option value="63072000" <?php selected( $options['hsts']['max_age'] ?? 31536000, 63072000 ); ?>><?php esc_html_e( '2 years', 'vigilante' ); ?></option>
                            </select>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Include Subdomains', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="security_headers[hsts][include_subdomains]" <?php disabled( $this->network_field_locked( 'security_headers[hsts][include_subdomains]' ) ); ?> value="1" <?php checked( ! empty( $options['hsts']['include_subdomains'] ) ); ?>>
                                <?php esc_html_e( 'Apply HSTS to all subdomains', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                </table>

                <h3 id="vigilante-section-headers-fingerprint"><?php esc_html_e( 'Server Identity', 'vigilante' ); ?></h3>
                <p class="description"><?php esc_html_e( 'Hide identifying information that servers expose in responses.', 'vigilante' ); ?></p>
                <table class="form-table">
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Server Signature', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="security_headers[hide_server_signature]" <?php disabled( $this->network_field_locked( 'security_headers[hide_server_signature]' ) ); ?> value="1" <?php checked( ! empty( $options['hide_server_signature'] ) ); ?>>
                                <?php esc_html_e( 'Hide server signature (ServerSignature Off)', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Remove Fingerprinting Headers', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="security_headers[remove_fingerprinting_headers]" <?php disabled( $this->network_field_locked( 'security_headers[remove_fingerprinting_headers]' ) ); ?> value="1" <?php checked( ! empty( $options['remove_fingerprinting_headers'] ) ); ?>>
                                <?php esc_html_e( 'Remove X-Powered-By and Server headers', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                </table>
            </div>

            <?php $vg_cop = ( isset( $options['cross_origin_policies'] ) && is_array( $options['cross_origin_policies'] ) ) ? $options['cross_origin_policies'] : array(); ?>
            <div id="vigilante-section-headers-cross-origin" class="vigilante-settings-section <?php echo $vg_shared_locked ? 'vigilante-form-disabled' : ''; ?>" <?php echo $vg_shared_locked ? 'inert' : ''; ?>>
                <h2>
                    <?php esc_html_e( 'Cross-Origin Policies', 'vigilante' ); ?>
                    <span class="vigilante-method-badge htaccess"><?php esc_html_e( 'HTACCESS', 'vigilante' ); ?></span>
                <?php $this->render_scope_badge( 'network' ); ?></h2>
                <p><?php esc_html_e( 'Control how other origins may open, embed or fetch your site. Vigilant already sends these headers with the values below.', 'vigilante' ); ?></p>

                <table class="form-table">
                    <tr>
                        <th scope="row"><label for="vigilante-f-security-headers-coop"><?php esc_html_e( 'Cross-Origin-Opener-Policy (COOP)', 'vigilante' ); ?></label></th>
                        <td>
                            <select id="vigilante-f-security-headers-coop" name="security_headers[cross_origin_policies][opener_policy]" <?php disabled( $this->network_field_locked( 'security_headers[cross_origin_policies][opener_policy]' ) ); ?>>
                                <option value="" <?php selected( empty( $vg_cop['opener_policy'] ) ); ?>><?php esc_html_e( 'Disabled (header not sent)', 'vigilante' ); ?></option>
                                <option value="unsafe-none" <?php selected( $vg_cop['opener_policy'] ?? '', 'unsafe-none' ); ?>>unsafe-none</option>
                                <option value="same-origin-allow-popups" <?php selected( $vg_cop['opener_policy'] ?? '', 'same-origin-allow-popups' ); ?>><?php esc_html_e( 'same-origin-allow-popups (recommended)', 'vigilante' ); ?></option>
                                <option value="same-origin" <?php selected( $vg_cop['opener_policy'] ?? '', 'same-origin' ); ?>>same-origin</option>
                            </select>
                            <p class="description"><?php esc_html_e( '&#9432; Cuts the link between your site and a window from another origin that opened it. Side effect: external tools that open your site in a new tab and talk to it through window.opener, such as Google Tag Assistant, will report that they cannot connect. Pick unsafe-none or Disabled if you need those tools.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="vigilante-f-security-headers-coep"><?php esc_html_e( 'Cross-Origin-Embedder-Policy (COEP)', 'vigilante' ); ?></label></th>
                        <td>
                            <select id="vigilante-f-security-headers-coep" name="security_headers[cross_origin_policies][embedder_policy]" <?php disabled( $this->network_field_locked( 'security_headers[cross_origin_policies][embedder_policy]' ) ); ?>>
                                <option value="unsafe-none" <?php selected( ( $vg_cop['embedder_policy'] ?? 'unsafe-none' ), 'unsafe-none' ); ?>><?php esc_html_e( 'unsafe-none (header not sent)', 'vigilante' ); ?></option>
                                <option value="credentialless" <?php selected( $vg_cop['embedder_policy'] ?? '', 'credentialless' ); ?>>credentialless</option>
                                <option value="require-corp" <?php selected( $vg_cop['embedder_policy'] ?? '', 'require-corp' ); ?>>require-corp</option>
                            </select>
                            <p class="description"><?php esc_html_e( '&#9432; Requires every cross-origin resource to opt in. require-corp can block third-party images, fonts, videos and embeds that do not send their own CORP or CORS headers.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="vigilante-f-security-headers-corp"><?php esc_html_e( 'Cross-Origin-Resource-Policy (CORP)', 'vigilante' ); ?></label></th>
                        <td>
                            <select id="vigilante-f-security-headers-corp" name="security_headers[cross_origin_policies][resource_policy]" <?php disabled( $this->network_field_locked( 'security_headers[cross_origin_policies][resource_policy]' ) ); ?>>
                                <option value="" <?php selected( empty( $vg_cop['resource_policy'] ) ); ?>><?php esc_html_e( 'Disabled (header not sent)', 'vigilante' ); ?></option>
                                <option value="same-site" <?php selected( $vg_cop['resource_policy'] ?? '', 'same-site' ); ?>>same-site</option>
                                <option value="same-origin" <?php selected( $vg_cop['resource_policy'] ?? '', 'same-origin' ); ?>>same-origin</option>
                                <option value="cross-origin" <?php selected( $vg_cop['resource_policy'] ?? '', 'cross-origin' ); ?>><?php esc_html_e( 'cross-origin (recommended)', 'vigilante' ); ?></option>
                            </select>
                            <p class="description"><?php esc_html_e( '&#9432; Declares who may load resources from this site. same-origin stops hotlinking, but it also breaks CDNs, feed readers and any external service that fetches your images or files.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                </table>
            </div>

            <p class="submit vigilante-submit-buttons">
                <?php
                // On a site of a migrated network the whole tab is the
                // network's: no button to save or reset (S4 of the 3.1.0 sketches).
                if ( ! $vg_shared_locked && 'site' !== $this->screen_context() ) :
                    $vg_label = $this->save_button_label();
                    ?>
                <button type="submit" class="button button-primary vigilante-save-btn" data-original-text="<?php echo esc_attr( $vg_label ); ?>">
                    <?php echo esc_html( $vg_label ); ?>
                </button>
                <button type="button" class="button vigilante-reset-section-btn" data-original-text="<?php esc_attr_e( 'Reset to Defaults', 'vigilante' ); ?>">
                    <?php esc_html_e( 'Reset to Defaults', 'vigilante' ); ?>
                </button>
                <?php endif; ?>
                <?php /* Testing what the server actually sends is read-only and useful from any site of a network. */ ?>
                <button type="button" class="button vigilante-test-headers">
                    <?php esc_html_e( 'Test Headers', 'vigilante' ); ?>
                </button>
            </p>
        </form>

        <div id="vigilante-headers-result"></div>
        <?php
    }

    /**
     * Render REST API tab
     */
    private function render_tab_rest_api() {
        $is_disabled = $this->render_module_disabled_notice( 'rest_api_security' );
        $options = $this->settings->get_section( 'rest_api_security' );
        ?>
        <form class="vigilante-settings-form <?php echo $is_disabled ? 'vigilante-form-disabled' : ''; ?>" data-section="rest_api_security" <?php echo $is_disabled ? 'inert' : ''; ?>>
            <div id="vigilante-section-rest-api-main" class="vigilante-settings-section">
                <h2>
                    <?php esc_html_e( 'REST API Security', 'vigilante' ); ?>
                    <span class="vigilante-method-badge php"><?php esc_html_e( 'PHP', 'vigilante' ); ?></span>
                <?php $this->render_scope_badge( 'network' ); ?></h2>
                <p><?php esc_html_e( 'Control access to WordPress REST API endpoints.', 'vigilante' ); ?></p>

                <table class="form-table">
                    <tr>
                        <th scope="row"><label for="vigilante-f-rest-api-security-mode"><?php esc_html_e( 'Access Mode', 'vigilante' ); ?></label></th>
                        <td>
                            <select id="vigilante-f-rest-api-security-mode" name="rest_api_security[mode]" <?php disabled( $this->network_field_locked( 'rest_api_security[mode]' ) ); ?>>
                                <option value="open" <?php selected( $options['mode'] ?? 'selective', 'open' ); ?>><?php esc_html_e( 'Open - Allow all requests', 'vigilante' ); ?></option>
                                <option value="selective" <?php selected( $options['mode'] ?? 'selective', 'selective' ); ?>><?php esc_html_e( 'Selective - Protect sensitive endpoints', 'vigilante' ); ?></option>
                                <option value="authenticated_only" <?php selected( $options['mode'] ?? 'selective', 'authenticated_only' ); ?>><?php esc_html_e( 'Authenticated - Require login for all', 'vigilante' ); ?></option>
                            </select>
                            <p class="description"><?php esc_html_e( 'Selective mode is recommended.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr id="field-block-user-enumeration">
                        <th scope="row"><?php esc_html_e( 'Block User Enumeration', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="rest_api_security[block_user_enumeration]" <?php disabled( $this->network_field_locked( 'rest_api_security[block_user_enumeration]' ) ); ?> value="1" <?php checked( ! empty( $options['block_user_enumeration'] ) ); ?>>
                                <?php esc_html_e( 'Protect /wp/v2/users endpoint for unauthenticated users', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Disable JSONP', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="rest_api_security[disable_jsonp]" <?php disabled( $this->network_field_locked( 'rest_api_security[disable_jsonp]' ) ); ?> value="1" <?php checked( ! empty( $options['disable_jsonp'] ) ); ?>>
                                <?php esc_html_e( 'Disable JSONP support in REST API', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr id="field-rest-plugin-compatibility">
                        <th scope="row"><?php esc_html_e( 'Plugin Compatibility', 'vigilante' ); ?></th>
                        <td>
                            <?php
                            // One box per key of plugin_compatibility, on or off: the
                            // save reads a key the form does not carry as unticked, so
                            // a key left out of this list would be switched off by every
                            // save of the tab (3.2.0, cell F of poc/rest-compatibilidad.sh).
                            $vg_compat         = $options['plugin_compatibility'] ?? array();
                            $vg_compat_choices = array(
                                'woocommerce'    => array( 'WooCommerce', '/wc/, /wc-blocks/, /wc-auth/' ),
                                'contact_form_7' => array( 'Contact Form 7', '/contact-form-7/' ),
                                'gravity_forms'  => array( 'Gravity Forms', '/gf/, /gravityforms/' ),
                                'wpforms'        => array( 'WPForms', '/wpforms/' ),
                                'elementor'      => array( 'Elementor', '/elementor/' ),
                                'jetpack'        => array( 'Jetpack', '/jetpack/' ),
                                'ayudawp'        => array( __( 'AyudaWP plugins', 'vigilante' ), implode( ', ', Vigilante_Rest_Api_Security::AYUDAWP_PUBLIC_ROUTES ) ),
                                // Off by default (3.2.0): the note says why.
                                'aawp'           => array( 'AAWP', implode( ', ', Vigilante_Rest_Api_Security::AAWP_PUBLIC_ROUTES ), __( 'Anyone can call this route, and each call can make requests from your server to geolocation services.', 'vigilante' ) ),
                            );
                            ?>
                            <fieldset>
                                <legend class="screen-reader-text"><?php esc_html_e( 'Plugin Compatibility', 'vigilante' ); ?></legend>
                                <?php foreach ( $vg_compat_choices as $vg_key => $vg_choice ) : ?>
                                    <label style="display:block;margin-bottom:4px;">
                                        <input type="checkbox" name="rest_api_security[plugin_compatibility][<?php echo esc_attr( $vg_key ); ?>]" <?php disabled( $this->network_field_locked( 'rest_api_security[plugin_compatibility][' . $vg_key . ']' ) ); ?> value="1" <?php checked( ! empty( $vg_compat[ $vg_key ] ) ); ?>>
                                        <?php echo esc_html( $vg_choice[0] ); ?>
                                        <code><?php echo esc_html( $vg_choice[1] ); ?></code>
                                        <?php if ( ! empty( $vg_choice[2] ) ) : ?>
                                            <span class="description" style="display:block;margin-left:24px;"><?php echo esc_html( $vg_choice[2] ); ?></span>
                                        <?php endif; ?>
                                    </label>
                                <?php endforeach; ?>
                            </fieldset>
                            <p class="description"><?php esc_html_e( 'Visitors can use these routes in every mode, because these plugins call them from the site.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                </table>
            </div>

            <?php $this->render_form_buttons( 'rest_api_security' ); ?>
        </form>
        <?php
    }

    /**
     * Render User Security tab
     */
    private function render_tab_users() {
        $is_disabled = $this->render_module_disabled_notice( 'user_security' );
        $options = $this->settings->get_section( 'user_security' );
        $monitoring = $options['admin_monitoring'] ?? array();
        $registration = $options['registration_approval'] ?? array();
        $session_limits = $options['session_limits'] ?? array();
        $password_exp = $options['password_expiration'] ?? array();
        $email_verify = $options['email_verification'] ?? array();
        ?>

        <!-- ============================================================
             SETTINGS SECTION - Single form for all configuration
             ============================================================ -->
        <form class="vigilante-settings-form <?php echo $is_disabled ? 'vigilante-form-disabled' : ''; ?>" data-section="user_security" <?php echo $is_disabled ? 'inert' : ''; ?>>
            
            <!-- Username & Password Protection -->
            <div id="vigilante-section-users-password" class="vigilante-settings-section">
                <h2>
                    <?php esc_html_e( 'Username & password protection', 'vigilante' ); ?>
                    <span class="vigilante-method-badge php"><?php esc_html_e( 'PHP', 'vigilante' ); ?></span>
                <?php $this->render_scope_badge( 'network' ); ?></h2>
                <p><?php esc_html_e( 'Enforce secure username and password policies.', 'vigilante' ); ?></p>

                <table class="form-table">
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Block Insecure Usernames', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="user_security[block_insecure_usernames]" <?php disabled( $this->network_field_locked( 'user_security[block_insecure_usernames]' ) ); ?> value="1" <?php checked( ! empty( $options['block_insecure_usernames'] ) ); ?>>
                                <?php esc_html_e( 'Prevent creation of users with common usernames (admin, administrator, etc.)', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <?php
                    $pw_policy = wp_parse_args(
                        ( isset( $options['password_policy'] ) && is_array( $options['password_policy'] ) ) ? $options['password_policy'] : array(),
                        array(
                            'require_uppercase' => false,
                            'require_lowercase' => false,
                            'require_number'    => false,
                            'require_special'   => false,
                            'block_common'      => true,
                            'block_username'    => true,
                            'affected_roles'    => array(),
                        )
                    );
                    $pw_policy_roles = (array) $pw_policy['affected_roles'];
                    ?>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Enforce Strong Passwords', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="user_security[force_strong_passwords]" <?php disabled( $this->network_field_locked( 'user_security[force_strong_passwords]' ) ); ?> value="1" <?php checked( ! empty( $options['force_strong_passwords'] ) ); ?>>
                                <?php esc_html_e( 'Check passwords against the requirements below when a user sets or changes one', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="vigilante-f-user-security-min-password-length"><?php esc_html_e( 'Minimum Password Length', 'vigilante' ); ?></label></th>
                        <td>
                            <input id="vigilante-f-user-security-min-password-length" type="number" name="user_security[min_password_length]" <?php disabled( $this->network_field_locked( 'user_security[min_password_length]' ) ); ?> value="<?php echo esc_attr( $options['min_password_length'] ?? 12 ); ?>" min="6" max="32" class="small-text">
                            <?php esc_html_e( 'characters', 'vigilante' ); ?>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Password Requirements', 'vigilante' ); ?></th>
                        <td>
                            <label style="display:block;margin-bottom:5px;">
                                <input type="checkbox" name="user_security[password_policy][require_uppercase]" <?php disabled( $this->network_field_locked( 'user_security[password_policy][require_uppercase]' ) ); ?> value="1" <?php checked( ! empty( $pw_policy['require_uppercase'] ) ); ?>>
                                <?php esc_html_e( 'Require an uppercase letter (A-Z)', 'vigilante' ); ?>
                            </label>
                            <label style="display:block;margin-bottom:5px;">
                                <input type="checkbox" name="user_security[password_policy][require_lowercase]" <?php disabled( $this->network_field_locked( 'user_security[password_policy][require_lowercase]' ) ); ?> value="1" <?php checked( ! empty( $pw_policy['require_lowercase'] ) ); ?>>
                                <?php esc_html_e( 'Require a lowercase letter (a-z)', 'vigilante' ); ?>
                            </label>
                            <label style="display:block;margin-bottom:5px;">
                                <input type="checkbox" name="user_security[password_policy][require_number]" <?php disabled( $this->network_field_locked( 'user_security[password_policy][require_number]' ) ); ?> value="1" <?php checked( ! empty( $pw_policy['require_number'] ) ); ?>>
                                <?php esc_html_e( 'Require a number (0-9)', 'vigilante' ); ?>
                            </label>
                            <label style="display:block;margin-bottom:5px;">
                                <input type="checkbox" name="user_security[password_policy][require_special]" <?php disabled( $this->network_field_locked( 'user_security[password_policy][require_special]' ) ); ?> value="1" <?php checked( ! empty( $pw_policy['require_special'] ) ); ?>>
                                <?php esc_html_e( 'Require a special character (!, @, #, ...)', 'vigilante' ); ?>
                            </label>
                            <label style="display:block;margin-bottom:5px;">
                                <input type="checkbox" name="user_security[password_policy][block_common]" <?php disabled( $this->network_field_locked( 'user_security[password_policy][block_common]' ) ); ?> value="1" <?php checked( ! empty( $pw_policy['block_common'] ) ); ?>>
                                <?php esc_html_e( 'Reject well-known common passwords', 'vigilante' ); ?>
                            </label>
                            <label style="display:block;margin-bottom:5px;">
                                <input type="checkbox" name="user_security[password_policy][block_username]" <?php disabled( $this->network_field_locked( 'user_security[password_policy][block_username]' ) ); ?> value="1" <?php checked( ! empty( $pw_policy['block_username'] ) ); ?>>
                                <?php esc_html_e( 'Do not allow the username inside the password', 'vigilante' ); ?>
                            </label>
                            <p class="description"><?php esc_html_e( 'These rules apply only while "Enforce Strong Passwords" is on. Turn off individual rules to allow, for example, long passphrases without numbers or symbols.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Apply Password Rules To', 'vigilante' ); ?></th>
                        <td>
                            <?php $this->list_sentinel( 'user_security[password_policy][affected_roles]' ); ?>
                            <?php foreach ( wp_roles()->get_names() as $role_slug => $role_name ) : ?>
                            <label style="display:block;margin-bottom:5px;">
                                <input type="checkbox" name="user_security[password_policy][affected_roles][]" <?php disabled( $this->network_field_locked( 'user_security[password_policy][affected_roles][]' ) ); ?> value="<?php echo esc_attr( $role_slug ); ?>" <?php checked( empty( $pw_policy_roles ) || in_array( $role_slug, $pw_policy_roles, true ) ); ?>>
                                <?php echo esc_html( translate_user_role( $role_name ) ); ?>
                            </label>
                            <?php endforeach; ?>
                            <p class="description"><?php esc_html_e( 'All roles are covered by default. Uncheck a role to exclude it from the password policy.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr id="field-block-author-scanning">
                        <th scope="row"><?php esc_html_e( 'Block Author Scanning', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="user_security[block_author_scanning]" <?php disabled( $this->network_field_locked( 'user_security[block_author_scanning]' ) ); ?> value="1" <?php checked( ! empty( $options['block_author_scanning'] ) ); ?>>
                                <?php esc_html_e( 'Prevent username discovery via ?author=N URLs', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Display Name Protection', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="user_security[prevent_display_name_login_match]" <?php disabled( $this->network_field_locked( 'user_security[prevent_display_name_login_match]' ) ); ?> value="1" <?php checked( ! empty( $options['prevent_display_name_login_match'] ) ); ?>>
                                <?php esc_html_e( 'Prevent users from saving a display name that matches their login username', 'vigilante' ); ?>
                            </label>
                            <p class="description"><?php esc_html_e( 'The display name is publicly visible and should not reveal the login username.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                </table>
            </div>

            <!-- Admin Monitoring -->
            <div id="vigilante-section-users-admin-monitoring" class="vigilante-settings-section">
                <h2>
                    <?php esc_html_e( 'Admin monitoring', 'vigilante' ); ?>
                    <span class="vigilante-method-badge php"><?php esc_html_e( 'PHP', 'vigilante' ); ?></span>
                <?php $this->render_scope_badge( 'network' ); ?></h2>
                <p><?php esc_html_e( 'Receive email alerts when administrator accounts are modified. All events are always logged to the Security Audit.', 'vigilante' ); ?></p>

                <table class="form-table">
                    <tr>
                        <th scope="row"><?php esc_html_e( 'New Administrator Alert', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="user_security[admin_monitoring][alert_new_admin]" <?php disabled( $this->network_field_locked( 'user_security[admin_monitoring][alert_new_admin]' ) ); ?> value="1" <?php checked( ! empty( $monitoring['alert_new_admin'] ) ); ?>>
                                <?php esc_html_e( 'Send email alert when a new administrator account is created', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Admin Email Change Alert', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="user_security[admin_monitoring][alert_admin_email_change]" <?php disabled( $this->network_field_locked( 'user_security[admin_monitoring][alert_admin_email_change]' ) ); ?> value="1" <?php checked( ! empty( $monitoring['alert_admin_email_change'] ) ); ?>>
                                <?php esc_html_e( 'Send email alert when an administrator email address is changed', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Permission Elevation Alert', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="user_security[admin_monitoring][alert_permission_elevation]" <?php disabled( $this->network_field_locked( 'user_security[admin_monitoring][alert_permission_elevation]' ) ); ?> value="1" <?php checked( ! empty( $monitoring['alert_permission_elevation'] ) ); ?>>
                                <?php esc_html_e( 'Send email alert when a user is elevated to administrator role', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Admin Password Change Alert', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="user_security[admin_monitoring][alert_admin_password_change]" <?php disabled( $this->network_field_locked( 'user_security[admin_monitoring][alert_admin_password_change]' ) ); ?> value="1" <?php checked( ! empty( $monitoring['alert_admin_password_change'] ) ); ?>>
                                <?php esc_html_e( 'Send email alert when an administrator password is changed', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                </table>

                <p class="description">
                    <?php
                    printf(
                        /* translators: %s: Link to notification settings */
                        esc_html__( '&#9432; Notifications are sent to the recipients configured in %s.', 'vigilante' ),
                        '<a href="' . esc_url( admin_url( 'admin.php?page=vigilante&tab=tools' ) ) . '">' . esc_html__( 'Settings & Tools', 'vigilante' ) . '</a>'
                    );
                    ?>
                </p>
            </div>

            <!-- Registration Approval -->
            <div id="vigilante-section-users-registration" class="vigilante-settings-section">
                <h2>
                    <?php esc_html_e( 'Registration approval', 'vigilante' ); ?>
                    <span class="vigilante-method-badge php"><?php esc_html_e( 'PHP', 'vigilante' ); ?></span>
                <?php $this->render_scope_badge( 'network' ); ?></h2>
                <p><?php esc_html_e( 'Require manual approval for new user registrations.', 'vigilante' ); ?></p>

                <table class="form-table">
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Enable Registration Approval', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="user_security[registration_approval][enabled]" <?php disabled( $this->network_field_locked( 'user_security[registration_approval][enabled]' ) ); ?> value="1" <?php checked( ! empty( $registration['enabled'] ) ); ?>>
                                <?php esc_html_e( 'New users must be approved by an administrator before they can log in', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Notify Admin', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="user_security[registration_approval][notify_admin]" <?php disabled( $this->network_field_locked( 'user_security[registration_approval][notify_admin]' ) ); ?> value="1" <?php checked( ! empty( $registration['notify_admin'] ) ); ?>>
                                <?php esc_html_e( 'Send email notification when a new user registers', 'vigilante' ); ?>
                            </label>
                            <p class="description"><?php esc_html_e( 'Disable on high-traffic sites to avoid email overload.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="vigilante-f-user-security-registration-approval-auto-reject-days"><?php esc_html_e( 'Auto-reject After', 'vigilante' ); ?></label></th>
                        <td>
                            <input id="vigilante-f-user-security-registration-approval-auto-reject-days" type="number" name="user_security[registration_approval][auto_reject_days]" <?php disabled( $this->network_field_locked( 'user_security[registration_approval][auto_reject_days]' ) ); ?> value="<?php echo esc_attr( $registration['auto_reject_days'] ?? 0 ); ?>" min="0" max="365" class="small-text">
                            <?php esc_html_e( 'days (0 = never)', 'vigilante' ); ?>
                            <p class="description"><?php esc_html_e( 'Automatically reject pending registrations after this many days.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                </table>
            </div>

            <!-- Session Limits -->
            <div id="vigilante-section-users-sessions" class="vigilante-settings-section">
                <h2>
                    <?php esc_html_e( 'Session limits', 'vigilante' ); ?>
                    <span class="vigilante-method-badge php"><?php esc_html_e( 'PHP', 'vigilante' ); ?></span>
                <?php $this->render_scope_badge( 'network' ); ?></h2>
                <p><?php esc_html_e( 'Limit the number of simultaneous sessions per user.', 'vigilante' ); ?></p>

                <?php if ( Vigilante_User_Security::session_limit_is_network_wide() ) : ?>
                    <div class="notice notice-warning inline">
                        <p>
                            <?php esc_html_e( 'This limit does not apply on a network. WordPress keeps the sessions of an account for the whole network, not per site, so a limit set here would count and close the sessions that person opened on other sites, including an administrator session elsewhere. A network-wide session policy is planned; until then these settings are saved but not enforced.', 'vigilante' ); ?>
                        </p>
                    </div>
                <?php endif; ?>

                <table class="form-table">
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Enable Session Limits', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="user_security[session_limits][enabled]" <?php disabled( $this->network_field_locked( 'user_security[session_limits][enabled]' ) ); ?> value="1" <?php checked( ! empty( $session_limits['enabled'] ) ); ?>>
                                <?php esc_html_e( 'Limit the number of active sessions per user', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="vigilante-f-user-security-session-limits-max-sessions"><?php esc_html_e( 'Maximum Sessions', 'vigilante' ); ?></label></th>
                        <td>
                            <input id="vigilante-f-user-security-session-limits-max-sessions" type="number" name="user_security[session_limits][max_sessions]" <?php disabled( $this->network_field_locked( 'user_security[session_limits][max_sessions]' ) ); ?> value="<?php echo esc_attr( $session_limits['max_sessions'] ?? 3 ); ?>" min="1" max="10" class="small-text">
                            <?php esc_html_e( 'sessions per user', 'vigilante' ); ?>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="vigilante-f-user-security-session-limits-behavior"><?php esc_html_e( 'When Limit Exceeded', 'vigilante' ); ?></label></th>
                        <td>
                            <select id="vigilante-f-user-security-session-limits-behavior" name="user_security[session_limits][behavior]" <?php disabled( $this->network_field_locked( 'user_security[session_limits][behavior]' ) ); ?>>
                                <option value="block_new" <?php selected( ( $session_limits['behavior'] ?? 'close_oldest' ), 'block_new' ); ?>><?php esc_html_e( 'Block new login', 'vigilante' ); ?></option>
                                <option value="close_oldest" <?php selected( ( $session_limits['behavior'] ?? 'close_oldest' ), 'close_oldest' ); ?>><?php esc_html_e( 'Close oldest session', 'vigilante' ); ?></option>
                            </select>
                            <p class="description"><?php esc_html_e( '"Close oldest" is recommended for security - ensures attackers cannot lock out legitimate users.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Exclude Administrators', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="user_security[session_limits][exclude_admins]" <?php disabled( $this->network_field_locked( 'user_security[session_limits][exclude_admins]' ) ); ?> value="1" <?php checked( ! empty( $session_limits['exclude_admins'] ) ); ?>>
                                <?php esc_html_e( 'Do not apply session limits to administrators', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                </table>
            </div>

            <!-- Password Expiration -->
            <div id="vigilante-section-users-password-exp" class="vigilante-settings-section">
                <h2>
                    <?php esc_html_e( 'Password expiration', 'vigilante' ); ?>
                    <span class="vigilante-method-badge php"><?php esc_html_e( 'PHP', 'vigilante' ); ?></span>
                <?php $this->render_scope_badge( 'network' ); ?></h2>
                <p><?php esc_html_e( 'Force users to change their password periodically.', 'vigilante' ); ?></p>

                <table class="form-table">
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Enable Password Expiration', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="user_security[password_expiration][enabled]" <?php disabled( $this->network_field_locked( 'user_security[password_expiration][enabled]' ) ); ?> value="1" <?php checked( ! empty( $password_exp['enabled'] ) ); ?>>
                                <?php esc_html_e( 'Force password change after a set number of days', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="vigilante-f-user-security-password-expiration-expire-days"><?php esc_html_e( 'Expire After', 'vigilante' ); ?></label></th>
                        <td>
                            <input id="vigilante-f-user-security-password-expiration-expire-days" type="number" name="user_security[password_expiration][expire_days]" <?php disabled( $this->network_field_locked( 'user_security[password_expiration][expire_days]' ) ); ?> value="<?php echo esc_attr( $password_exp['expire_days'] ?? 90 ); ?>" min="7" max="365" class="small-text">
                            <?php esc_html_e( 'days', 'vigilante' ); ?>
                            <p class="description"><?php esc_html_e( 'PCI-DSS recommends 90 days.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="vigilante-f-user-security-password-expiration-warning-days"><?php esc_html_e( 'Warning Period', 'vigilante' ); ?></label></th>
                        <td>
                            <input id="vigilante-f-user-security-password-expiration-warning-days" type="number" name="user_security[password_expiration][warning_days]" <?php disabled( $this->network_field_locked( 'user_security[password_expiration][warning_days]' ) ); ?> value="<?php echo esc_attr( $password_exp['warning_days'] ?? 14 ); ?>" min="1" max="30" class="small-text">
                            <?php esc_html_e( 'days before expiration', 'vigilante' ); ?>
                            <p class="description"><?php esc_html_e( 'Show warning notice this many days before password expires.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="vigilante-f-user-security-password-expiration-password-history"><?php esc_html_e( 'Password History', 'vigilante' ); ?></label></th>
                        <td>
                            <input id="vigilante-f-user-security-password-expiration-password-history" type="number" name="user_security[password_expiration][password_history]" <?php disabled( $this->network_field_locked( 'user_security[password_expiration][password_history]' ) ); ?> value="<?php echo esc_attr( $password_exp['password_history'] ?? 3 ); ?>" min="0" max="24" class="small-text">
                            <?php esc_html_e( 'passwords to remember', 'vigilante' ); ?>
                            <p class="description"><?php esc_html_e( 'Prevent reusing recent passwords. Set to 0 to disable.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Email Reminder', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="user_security[password_expiration][send_reminder]" <?php disabled( $this->network_field_locked( 'user_security[password_expiration][send_reminder]' ) ); ?> value="1" <?php checked( ! empty( $password_exp['send_reminder'] ) ); ?>>
                                <?php esc_html_e( 'Send email reminder when password is about to expire', 'vigilante' ); ?>
                            </label>
                            <p class="description"><?php esc_html_e( 'The reminder is sent once when the warning period starts, using the same number of days configured above.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Affected Roles', 'vigilante' ); ?></th>
                        <td>
                            <?php
                            $affected_roles = $password_exp['affected_roles'] ?? array( 'administrator', 'editor' );
                            $all_roles = wp_roles()->get_names();
                            $this->list_sentinel( 'user_security[password_expiration][affected_roles]' );
                            foreach ( $all_roles as $role_slug => $role_name ) :
                            ?>
                            <label style="display: block; margin-bottom: 5px;">
                                <input type="checkbox" name="user_security[password_expiration][affected_roles][]" <?php disabled( $this->network_field_locked( 'user_security[password_expiration][affected_roles][]' ) ); ?> value="<?php echo esc_attr( $role_slug ); ?>" <?php checked( in_array( $role_slug, $affected_roles, true ) ); ?>>
                                <?php echo esc_html( translate_user_role( $role_name ) ); ?>
                            </label>
                            <?php endforeach; ?>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Exclude specific users', 'vigilante' ); ?></th>
                        <td>
                            <?php $pwexp_excluded = $password_exp['excluded_users'] ?? array(); ?>
                            <div class="vigilante-2fa-user-search-container">
                                <div class="vigilante-2fa-user-search">
                                    <span class="search-icon"></span>
                                    <input type="text"
                                           id="vigilante_pwexp_user_search"
                                           placeholder="<?php esc_attr_e( 'Search users by name or email...', 'vigilante' ); ?>"
                                           autocomplete="off">
                                    <div class="vigilante-pwexp-search-results"></div>
                                </div>
                                <div class="vigilante-pwexp-excluded-users">
                                    <?php $this->list_sentinel( 'user_security[password_expiration][excluded_users]' ); ?>
                                    <?php
                                    foreach ( $pwexp_excluded as $pwexp_excluded_id ) :
                                        $excluded_user = get_user_by( 'ID', $pwexp_excluded_id );
                                        if ( ! $excluded_user ) {
                                            continue;
                                        }
                                    ?>
                                    <div class="vigilante-pwexp-excluded-user" data-user-id="<?php echo esc_attr( $pwexp_excluded_id ); ?>">
                                        <span class="user-display"><?php echo esc_html( $excluded_user->display_name . ' (' . $excluded_user->user_email . ')' ); ?></span>
                                        <button type="button" class="remove-user" aria-label="<?php esc_attr_e( 'Remove', 'vigilante' ); ?>">&times;</button>
                                        <input type="hidden" name="user_security[password_expiration][excluded_users][]" <?php disabled( $this->network_field_locked( 'user_security[password_expiration][excluded_users][]' ) ); ?> value="<?php echo esc_attr( $pwexp_excluded_id ); ?>">
                                    </div>
                                    <?php endforeach; ?>
                                </div>
                            </div>
                            <p class="description"><?php esc_html_e( 'Listed users will be excluded from password expiration regardless of their role.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                </table>
            </div>

            <!-- Email Verification -->
            <div id="vigilante-section-users-email-verify" class="vigilante-settings-section">
                <h2>
                    <?php esc_html_e( 'Email verification', 'vigilante' ); ?>
                    <span class="vigilante-method-badge php"><?php esc_html_e( 'PHP', 'vigilante' ); ?></span>
                <?php $this->render_scope_badge( 'network' ); ?></h2>
                <p><?php esc_html_e( 'Require new users to verify their email address before logging in.', 'vigilante' ); ?></p>

                <table class="form-table">
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Enable Email Verification', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="user_security[email_verification][enabled]" <?php disabled( $this->network_field_locked( 'user_security[email_verification][enabled]' ) ); ?> value="1" <?php checked( ! empty( $email_verify['enabled'] ) ); ?>>
                                <?php esc_html_e( 'New users must verify their email before logging in', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="vigilante-f-user-security-email-verification-token-expiry-hours"><?php esc_html_e( 'Link Expiration', 'vigilante' ); ?></label></th>
                        <td>
                            <input id="vigilante-f-user-security-email-verification-token-expiry-hours" type="number" name="user_security[email_verification][token_expiry_hours]" <?php disabled( $this->network_field_locked( 'user_security[email_verification][token_expiry_hours]' ) ); ?> value="<?php echo esc_attr( $email_verify['token_expiry_hours'] ?? 24 ); ?>" min="1" max="168" class="small-text">
                            <?php esc_html_e( 'hours', 'vigilante' ); ?>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Allow Resend', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="user_security[email_verification][allow_resend]" <?php disabled( $this->network_field_locked( 'user_security[email_verification][allow_resend]' ) ); ?> value="1" <?php checked( ! empty( $email_verify['allow_resend'] ) ); ?>>
                                <?php esc_html_e( 'Allow users to request a new verification email', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="vigilante-f-user-security-email-verification-auto-delete-days"><?php esc_html_e( 'Auto-delete Unverified', 'vigilante' ); ?></label></th>
                        <td>
                            <input id="vigilante-f-user-security-email-verification-auto-delete-days" type="number" name="user_security[email_verification][auto_delete_days]" <?php disabled( $this->network_field_locked( 'user_security[email_verification][auto_delete_days]' ) ); ?> value="<?php echo esc_attr( $email_verify['auto_delete_days'] ?? 7 ); ?>" min="0" max="365" class="small-text">
                            <?php esc_html_e( 'days (0 = never)', 'vigilante' ); ?>
                            <p class="description"><?php esc_html_e( 'Automatically delete users who never verify their email.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                </table>
            </div>

            <?php $this->render_form_buttons( 'user_security' ); ?>
        </form>

        <!-- ============================================================
             TOOLS SECTION - Actions and utilities (no save button)
             ============================================================ -->
        <div class="vigilante-tools-section">
            <h2 class="vigilante-tools-header">
                <?php esc_html_e( 'User security tools', 'vigilante' ); ?>
            </h2>

            <?php $this->render_user_actions_notice(); ?>
            <?php if ( ! $this->user_actions_locked() ) : ?>

            <!-- Force Password Reset -->
            <div class="vigilante-tool-box">
                <h3><?php esc_html_e( 'Force password reset', 'vigilante' ); ?></h3>
                <p class="description"><?php esc_html_e( 'Force users to reset their password. Useful after a security incident. Users will receive an email with a reset link.', 'vigilante' ); ?></p>

                <!-- Reset Specific Users -->
                <div class="vigilante-password-reset-box">
                    <h4><?php esc_html_e( 'Reset specific users', 'vigilante' ); ?></h4>
                    
                    <div class="vigilante-user-search-wrapper">
                        <input type="text" id="vigilante-password-reset-search" class="regular-text" placeholder="<?php esc_attr_e( 'Search by username, email, or display name...', 'vigilante' ); ?>">
                        <div id="vigilante-password-reset-results" class="vigilante-user-search-results" style="display: none;"></div>
                    </div>

                    <div id="vigilante-password-reset-selected" class="vigilante-selected-users" style="display: none;">
                        <strong><?php esc_html_e( 'Selected Users:', 'vigilante' ); ?></strong>
                        <ul class="vigilante-selected-users-list"></ul>
                    </div>

                    <p class="description" style="margin-top: 15px;">
                        <span class="dashicons dashicons-email-alt" style="color: #2271b1;"></span>
                        <?php esc_html_e( 'Selected users will receive an email with a password reset link.', 'vigilante' ); ?>
                    </p>

                    <p class="submit">
                        <button type="button" id="vigilante-reset-selected-users" class="button button-primary" disabled>
                            <?php esc_html_e( 'Force Reset for Selected Users', 'vigilante' ); ?>
                        </button>
                    </p>
                </div>

                <!-- Reset by Role -->
                <div class="vigilante-password-reset-box" style="margin-top: 20px; padding-top: 20px; border-top: 1px solid #ddd;">
                    <h4><?php esc_html_e( 'Reset by role', 'vigilante' ); ?></h4>
                    <p class="description"><?php esc_html_e( 'Select one or more roles to force a password reset for all users with those roles. Ideal for security incidents where you need to reset access quickly.', 'vigilante' ); ?></p>

                    <?php
                    $wp_roles      = wp_roles();
                    $user_counts   = count_users();
                    $avail_roles   = $user_counts['avail_roles'] ?? array();
                    $current_user  = wp_get_current_user();
                    $current_roles = $current_user->roles;
                    ?>

                    <fieldset class="vigilante-role-checkboxes" style="margin-top: 10px;">
                        <?php foreach ( $wp_roles->roles as $role_slug => $role_data ) :
                            $count = $avail_roles[ $role_slug ] ?? 0;
                            if ( 0 === $count ) {
                                continue;
                            }
                            $role_name = translate_user_role( $role_data['name'] );
                        ?>
                            <label style="display: block; margin-bottom: 6px;">
                                <input type="checkbox"
                                    class="vigilante-reset-role-checkbox"
                                    value="<?php echo esc_attr( $role_slug ); ?>"
                                    data-count="<?php echo absint( $count ); ?>">
                                <?php
                                printf(
                                    /* translators: 1: Role name, 2: Number of users */
                                    '%1$s <span class="description">(%2$d)</span>',
                                    esc_html( $role_name ),
                                    absint( $count )
                                );
                                ?>
                                <?php if ( in_array( $role_slug, $current_roles, true ) ) : ?>
                                    <em class="description"><?php esc_html_e( '(includes you)', 'vigilante' ); ?></em>
                                <?php endif; ?>
                            </label>
                        <?php endforeach; ?>
                    </fieldset>

                    <div id="vigilante-reset-role-summary" style="display: none; margin-top: 10px;">
                        <p>
                            <span class="dashicons dashicons-groups" style="color: #2271b1;"></span>
                            <strong id="vigilante-reset-role-count">0</strong>
                            <?php esc_html_e( 'user(s) will be affected.', 'vigilante' ); ?>
                        </p>
                    </div>

                    <div class="vigilante-password-reset-options" id="vigilante-reset-role-self-option" style="display: none; margin-top: 10px;">
                        <label>
                            <input type="checkbox" id="vigilante-reset-role-include-self" value="1">
                            <?php esc_html_e( 'Include myself (your current session will end)', 'vigilante' ); ?>
                        </label>
                    </div>

                    <p class="submit">
                        <button type="button" id="vigilante-reset-by-role" class="button button-primary" disabled>
                            <?php esc_html_e( 'Force Reset for Selected Roles', 'vigilante' ); ?>
                        </button>
                    </p>
                </div>

                <!-- Reset All Users -->
                <div class="vigilante-password-reset-box" style="margin-top: 20px; padding-top: 20px; border-top: 1px solid #ddd;">
                    <h4><?php esc_html_e( 'Reset all users', 'vigilante' ); ?></h4>

                    <?php
                    $total_users = count_users();
                    $total_count = $total_users['total_users'];
                    ?>
                    <p>
                        <?php
                        printf(
                            /* translators: %d: Number of users */
                            esc_html__( 'This will affect %d user(s).', 'vigilante' ),
                            absint( $total_count )
                        );
                        ?>
                    </p>

                    <p class="description" style="color: #d63638;">
                        <span class="dashicons dashicons-warning"></span>
                        <?php esc_html_e( 'Warning: All users will receive a password reset email. On sites with many users, this could overwhelm your mail server.', 'vigilante' ); ?>
                    </p>

                    <div class="vigilante-password-reset-options" style="margin-top: 10px;">
                        <label>
                            <input type="checkbox" id="vigilante-reset-all-include-self" value="1">
                            <?php esc_html_e( 'Include myself (your current session will end)', 'vigilante' ); ?>
                        </label>
                    </div>

                    <p class="submit">
                        <button type="button" id="vigilante-reset-all-users" class="button" style="color: #d63638; border-color: #d63638;">
                            <?php esc_html_e( 'Force Reset for ALL Users', 'vigilante' ); ?>
                        </button>
                    </p>
                </div>
            </div>

            <!-- Pending Registrations -->
            <?php
            // Enforcement-only: this instance exists to read the queue, and the
            // flag keeps it from registering the module's own hooks a second
            // time. It is not inert, and saying it was would be a false comment:
            // init_enforcement_hooks() does add its three filters again, on top
            // of the ones already registered. They are idempotent (the same
            // methods of an equivalent instance, deciding on the same user meta),
            // so running them twice in an admin request changes nothing, which is
            // why this is accepted rather than worked around.
            $user_security = new Vigilante_User_Security( $this->settings, $this->activity_log, true );
            $pending_users = $user_security->get_pending_users();
            ?>
            <?php
            $vg_pending = count( $pending_users );
            $vg_pending_summary = $vg_pending > 0
                /* translators: %s: number of registrations waiting for approval. */
                ? sprintf( _n( '%s pending', '%s pending', $vg_pending, 'vigilante' ), number_format_i18n( $vg_pending ) )
                : __( 'None pending', 'vigilante' );
            ?>
            <div id="vigilante-section-users-pending" class="vigilante-tool-box vigilante-pending-users-section" data-vigilante-summary="<?php echo esc_attr( $vg_pending_summary ); ?>">
                <h3><?php esc_html_e( 'Pending registrations', 'vigilante' ); ?></h3>

                <?php
                /*
                 * The queue is shown whenever there is somebody in it, even with
                 * the feature off. Since 2.11.10 an account already waiting stays
                 * blocked when the feature is switched off, which is the point:
                 * turning a setting off must not quietly let in people an
                 * administrator decided not to approve. But hiding the table then
                 * left them locked out with no button anywhere to approve or
                 * reject them. Found by the cross review of 2.11.10.
                 */
                ?>
                <?php if ( empty( $registration['enabled'] ) && empty( $pending_users ) ) : ?>
                    <p class="description">
                        <span class="dashicons dashicons-info" style="color: #72aee6;"></span>
                        <?php esc_html_e( 'Registration approval is disabled. Enable it in the settings above to require manual approval for new users.', 'vigilante' ); ?>
                    </p>
                <?php elseif ( empty( $pending_users ) ) : ?>
                    <div class="vigilante-no-lockouts">
                        <span class="dashicons dashicons-yes-alt"></span>
                        <p><?php esc_html_e( 'No pending registrations.', 'vigilante' ); ?></p>
                    </div>
                <?php else : ?>
                    <?php $this->render_user_actions_notice(); ?>
                    <table class="wp-list-table widefat fixed striped vigilante-pending-users-table">
                        <thead>
                            <tr>
                                <th><?php esc_html_e( 'User', 'vigilante' ); ?></th>
                                <th><?php esc_html_e( 'Email', 'vigilante' ); ?></th>
                                <th><?php esc_html_e( 'Registered', 'vigilante' ); ?></th>
                                <th><?php esc_html_e( 'Actions', 'vigilante' ); ?></th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ( $pending_users as $pending_user ) : 
                                $pending_since = get_user_meta( $pending_user->ID, Vigilante_User_Security::site_user_meta_key( 'vigilante_pending_since' ), true );
                            ?>
                            <tr data-user-id="<?php echo esc_attr( $pending_user->ID ); ?>">
                                <td>
                                    <?php echo get_avatar( $pending_user->ID, 32 ); ?>
                                    <strong><?php echo esc_html( $pending_user->user_login ); ?></strong>
                                </td>
                                <td><?php echo esc_html( $pending_user->user_email ); ?></td>
                                <td>
                                    <?php 
                                    if ( $pending_since ) {
                                        /* translators: %s: Time ago */
                                        printf( esc_html__( '%s ago', 'vigilante' ), esc_html( human_time_diff( $pending_since ) ) );
                                    } else {
                                        echo esc_html( $pending_user->user_registered );
                                    }
                                    ?>
                                </td>
                                <td>
                                    <button type="button" class="button button-small vigilante-approve-user" data-user-id="<?php echo esc_attr( $pending_user->ID ); ?>" <?php disabled( $this->user_actions_locked() ); ?>>
                                        <?php esc_html_e( 'Approve', 'vigilante' ); ?>
                                    </button>
                                    <button type="button" class="button button-small vigilante-reject-user" data-user-id="<?php echo esc_attr( $pending_user->ID ); ?>" style="color: #d63638;" <?php disabled( $this->user_actions_locked() ); ?>>
                                        <?php esc_html_e( 'Reject', 'vigilante' ); ?>
                                    </button>
                                </td>
                            </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                <?php endif; ?>
            </div>

            <!-- Active Sessions Management -->
            <?php
            $current_user_id = get_current_user_id();
            $my_sessions = $user_security->get_user_sessions( $current_user_id );
            $has_corrupted = $user_security->has_corrupted_sessions( $current_user_id );
            $raw_count = $user_security->get_raw_session_count( $current_user_id );
            $vg_my_sessions = count( $my_sessions );
            /* translators: %s: number of sessions open with the account of whoever is looking. */
            $vg_sessions_summary = sprintf( _n( 'Yours: %s open session', 'Yours: %s open sessions', $vg_my_sessions, 'vigilante' ), number_format_i18n( $vg_my_sessions ) );
            ?>
            <div class="vigilante-tool-box vigilante-session-management-section" data-vigilante-summary="<?php echo esc_attr( $vg_sessions_summary ); ?>">
                <h3><?php esc_html_e( 'Active sessions', 'vigilante' ); ?></h3>
                <p class="description"><?php esc_html_e( 'View and manage active login sessions. You can revoke sessions to force users to log in again.', 'vigilante' ); ?></p>

                <!-- Current user sessions -->
                <h4><?php esc_html_e( 'Your sessions', 'vigilante' ); ?></h4>
                
                <?php if ( $has_corrupted && $raw_count > 0 ) : ?>
                    <div class="notice notice-warning inline" style="margin: 10px 0;">
                        <p>
                            <span class="dashicons dashicons-warning" style="color: #dba617;"></span>
                            <?php esc_html_e( 'Some session data is corrupted and cannot be displayed. Use "Revoke All Other Sessions" to clean up, then log out and log in again to fix this.', 'vigilante' ); ?>
                        </p>
                    </div>
                <?php endif; ?>
                
                <?php if ( empty( $my_sessions ) ) : ?>
                    <p class="description"><?php esc_html_e( 'No active sessions found.', 'vigilante' ); ?></p>
                    <?php if ( $has_corrupted ) : ?>
                    <p style="margin-top: 10px;">
                        <button type="button" class="button vigilante-revoke-other-sessions" data-user-id="<?php echo esc_attr( $current_user_id ); ?>">
                            <?php esc_html_e( 'Clean Up Corrupted Sessions', 'vigilante' ); ?>
                        </button>
                    </p>
                    <?php endif; ?>
                <?php else : ?>
                    <div class="vigilante-paginated-section">
                    <div class="vigilante-fi-pagination-wrap"></div>
                    <table class="wp-list-table widefat fixed striped vigilante-sessions-table vigilante-fi-paginated">
                        <thead>
                            <tr>
                                <th><?php esc_html_e( 'Browser', 'vigilante' ); ?></th>
                                <th><?php esc_html_e( 'IP Address', 'vigilante' ); ?></th>
                                <th><?php esc_html_e( 'Login Time', 'vigilante' ); ?></th>
                                <th><?php esc_html_e( 'Actions', 'vigilante' ); ?></th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ( $my_sessions as $session ) : ?>
                            <tr data-token="<?php echo esc_attr( $session['token_hash'] ); ?>">
                                <td><?php echo esc_html( $session['browser'] ); ?></td>
                                <td><code><?php echo esc_html( $session['ip'] ); ?></code></td>
                                <td>
                                    <?php 
                                    if ( $session['login'] ) {
                                        /* translators: %s: Time ago */
                                        printf( esc_html__( '%s ago', 'vigilante' ), esc_html( human_time_diff( $session['login'] ) ) );
                                    } else {
                                        esc_html_e( 'Unknown', 'vigilante' );
                                    }
                                    ?>
                                </td>
                                <td>
                                    <?php if ( ! $session['is_current'] ) : ?>
                                        <button type="button" class="button button-small vigilante-revoke-session" data-user-id="<?php echo esc_attr( $current_user_id ); ?>" data-token="<?php echo esc_attr( $session['token_hash'] ); ?>">
                                            <?php esc_html_e( 'Revoke', 'vigilante' ); ?>
                                        </button>
                                    <?php else : ?>
                                        <span class="description"><?php esc_html_e( 'Current session', 'vigilante' ); ?></span>
                                    <?php endif; ?>
                                </td>
                            </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                    </div>
                    
                    <?php if ( count( $my_sessions ) > 1 || $has_corrupted ) : ?>
                    <p style="margin-top: 10px;">
                        <button type="button" class="button vigilante-revoke-other-sessions" data-user-id="<?php echo esc_attr( $current_user_id ); ?>">
                            <?php esc_html_e( 'Revoke All Other Sessions', 'vigilante' ); ?>
                        </button>
                    </p>
                    <?php endif; ?>
                <?php endif; ?>

                <!-- Search user sessions (admin only) -->
                <h4 style="margin-top: 30px;"><?php esc_html_e( 'Manage user sessions', 'vigilante' ); ?></h4>
                <p class="description"><?php esc_html_e( 'Search for a user to view and manage their sessions.', 'vigilante' ); ?></p>
                
                <div class="vigilante-user-search-wrapper" style="margin-top: 10px;">
                    <input type="text" id="vigilante-session-user-search" class="regular-text" placeholder="<?php esc_attr_e( 'Search by username or email...', 'vigilante' ); ?>">
                    <div id="vigilante-session-search-results" class="vigilante-user-search-results" style="display: none;"></div>
                </div>
                
                <div id="vigilante-user-sessions-container" style="display: none; margin-top: 20px;">
                    <h4 id="vigilante-sessions-user-name"></h4>
                    <table class="wp-list-table widefat fixed striped vigilante-sessions-table">
                        <thead>
                            <tr>
                                <th><?php esc_html_e( 'Browser', 'vigilante' ); ?></th>
                                <th><?php esc_html_e( 'IP Address', 'vigilante' ); ?></th>
                                <th><?php esc_html_e( 'Login Time', 'vigilante' ); ?></th>
                                <th><?php esc_html_e( 'Actions', 'vigilante' ); ?></th>
                            </tr>
                        </thead>
                        <tbody id="vigilante-user-sessions-list">
                        </tbody>
                    </table>
                    <p style="margin-top: 10px;">
                        <button type="button" class="button vigilante-revoke-all-user-sessions" style="color: #d63638;">
                            <?php esc_html_e( 'Revoke All Sessions', 'vigilante' ); ?>
                        </button>
                    </p>
                </div>
            </div>

            <?php endif; ?>
        </div>
        <?php
    }

    /**
     * Render WordPress Hardening tab
     */
    private function render_tab_wp_hardening() {
        $is_disabled = $this->render_module_disabled_notice( 'wp_hardening' );
        $options = $this->settings->get_section( 'wp_hardening' );
        ?>
        <form class="vigilante-settings-form <?php echo $is_disabled ? 'vigilante-form-disabled' : ''; ?>" data-section="wp_hardening" <?php echo $is_disabled ? 'inert' : ''; ?>>
            <!-- Database Hardening (outside form save flow - uses its own AJAX action) -->
            <?php $vg_shared_locked = $this->legacy_shared_lock(); ?>
            <?php $this->render_shared_files_notice(); ?>
            <?php
            $db_prefix = new Vigilante_Database_Prefix();
            $current_prefix = $db_prefix->get_current_prefix();
            $is_default = $db_prefix->is_default_prefix();
            /* translators: %s: the database table prefix in use, such as wp_. */
            $vg_prefix_summary = sprintf( __( 'Prefix: %s', 'vigilante' ), $current_prefix );
            ?>
            <div id="vigilante-section-hardening-database" class="vigilante-settings-section <?php echo $vg_shared_locked ? 'vigilante-form-disabled' : ''; ?>" <?php echo $vg_shared_locked ? 'inert' : ''; ?> data-vigilante-summary="<?php echo esc_attr( $vg_prefix_summary ); ?>">
                <h2>
                    <?php esc_html_e( 'Database Hardening', 'vigilante' ); ?>
                    <span class="vigilante-method-badge database"><?php esc_html_e( 'Database', 'vigilante' ); ?></span>
                    <span class="vigilante-method-badge config"><?php esc_html_e( 'WP-CONFIG', 'vigilante' ); ?></span>
                <?php $this->render_scope_badge( 'network' ); ?></h2>
                <p><?php esc_html_e( 'Change the database table prefix to prevent SQL injection attacks that target default WordPress tables.', 'vigilante' ); ?></p>


                <?php if ( is_multisite() && ! $vg_shared_locked ) : ?>
                    <div class="notice notice-warning inline" style="margin:10px 0 16px;padding:8px 12px;">
                        <p style="margin:0;"><?php esc_html_e( 'Network-wide operation: it renames the tables of every site in the network and rewrites the wp-config.php they all share. Back up the whole database first, not just the main site.', 'vigilante' ); ?></p>
                    </div>
                <?php endif; ?>

                <table class="form-table">
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Current prefix', 'vigilante' ); ?></th>
                        <td>
                            <code class="vigilante-db-current-prefix"><?php echo esc_html( $current_prefix ); ?></code>
                            <?php if ( $is_default ) : ?>
                                <span class="vigilante-inline-warning">
                                    <span class="dashicons dashicons-warning"></span>
                                    <?php esc_html_e( 'Default prefix detected. Changing it adds a layer of protection against automated SQL injection attacks.', 'vigilante' ); ?>
                                </span>
                            <?php else : ?>
                                <span class="vigilante-inline-ok">
                                    <span class="dashicons dashicons-yes-alt"></span>
                                    <?php esc_html_e( 'Custom prefix in use.', 'vigilante' ); ?>
                                </span>
                            <?php endif; ?>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'New prefix', 'vigilante' ); ?></th>
                        <td>
                            <div class="vigilante-db-prefix-row">
                                <code class="vigilante-db-new-prefix" id="vigilante-new-prefix"><?php echo esc_html( $db_prefix->generate_prefix() ); ?></code>
                                <button type="button" class="button button-small vigilante-db-regenerate-prefix" title="<?php esc_attr_e( 'Generate new prefix', 'vigilante' ); ?>">
                                    <span class="dashicons dashicons-update"></span>
                                </button>
                            </div>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"></th>
                        <td>
                            <div class="vigilante-db-prefix-confirm">
                                <label>
                                    <input type="checkbox" id="vigilante-prefix-backup-confirm">
                                    <?php esc_html_e( 'I understand this operation is irreversible and I have a current database backup', 'vigilante' ); ?>
                                </label>
                                <p class="description">
                                    <?php
                                    printf(
                                        /* translators: %s: Link to tools tab */
                                        esc_html__( 'Need a backup? %s first.', 'vigilante' ),
                                        '<a href="' . esc_url( admin_url( 'admin.php?page=vigilante&tab=tools' ) ) . '">' . esc_html__( 'Download a database backup', 'vigilante' ) . '</a>'
                                    );
                                    ?>
                                </p>
                            </div>
                            <button type="button" class="button button-primary vigilante-db-change-prefix" disabled data-original-text="<?php esc_attr_e( 'Change Database Prefix', 'vigilante' ); ?>">
                                <?php esc_html_e( 'Change Database Prefix', 'vigilante' ); ?>
                            </button>
                        </td>
                    </tr>
                </table>
            </div>

            <!-- wp-config Security -->
            <?php
            $vg_shared_locked = $this->legacy_shared_lock();
            // Paint what is actually in force, not this site's unused copy.
            $vg_local_options = $options;
            $options = $this->get_section_for_display( 'wp_hardening' );
            ?>
            <?php $this->render_shared_files_notice(); ?>
            <div id="vigilante-section-hardening-wpconfig" class="vigilante-settings-section <?php echo $vg_shared_locked ? 'vigilante-form-disabled' : ''; ?>" <?php echo $vg_shared_locked ? 'inert' : ''; ?>>
                <h2>
                    <?php esc_html_e( 'wp-config.php Security', 'vigilante' ); ?>
                    <span class="vigilante-method-badge config"><?php esc_html_e( 'WP-CONFIG', 'vigilante' ); ?></span>
                <?php $this->render_scope_badge( 'network' ); ?></h2>
                <p><?php esc_html_e( 'Security constants added directly to wp-config.php file.', 'vigilante' ); ?></p>
                <div class="vigilante-wpconfig-notice-slot"><?php $this->render_wpconfig_write_notice(); ?></div>

                <table class="form-table">
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Disable File Editor', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="wp_hardening[disallow_file_edit]" <?php disabled( $this->network_field_locked( 'wp_hardening[disallow_file_edit]' ) ); ?> value="1" <?php checked( ! empty( $options['disallow_file_edit'] ) ); ?>>
                                <?php esc_html_e( 'Disable plugin and theme editor in admin (DISALLOW_FILE_EDIT)', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Disable File Modifications', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="wp_hardening[disallow_file_mods]" <?php disabled( $this->network_field_locked( 'wp_hardening[disallow_file_mods]' ) ); ?> value="1" <?php checked( ! empty( $options['disallow_file_mods'] ) ); ?>>
                                <?php esc_html_e( 'Block installing, updating and deleting plugins, themes, translations and WordPress itself from the dashboard, and the file editors (DISALLOW_FILE_MODS)', 'vigilante' ); ?>
                            </label>
                            <p class="description"><?php esc_html_e( '&#9888; Warning: This also stops automatic updates. Neither of these two options stops a plugin from writing files, which depends on the file permissions of your server.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr id="field-force-ssl-admin">
                        <th scope="row"><?php esc_html_e( 'Force SSL Admin', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="wp_hardening[force_ssl_admin]" <?php disabled( $this->network_field_locked( 'wp_hardening[force_ssl_admin]' ) ); ?> value="1" <?php checked( ! empty( $options['force_ssl_admin'] ) ); ?>>
                                <?php esc_html_e( 'Force HTTPS for admin area (FORCE_SSL_ADMIN)', 'vigilante' ); ?>
                            </label>
                            <p class="description"><?php esc_html_e( '&#9888; Warning: Only enable if your site fully supports HTTPS.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr id="field-wp-debug">
                        <th scope="row"><?php esc_html_e( 'Hide PHP errors from visitors', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="wp_hardening[wp_debug]" <?php disabled( $this->network_field_locked( 'wp_hardening[wp_debug]' ) ); ?> value="1" <?php checked( ! empty( $options['wp_debug'] ) ); ?>>
                                <?php esc_html_e( 'Prevents PHP errors and warnings from being displayed publicly. Also avoids exposing a debug.log file in wp-content/ that could leak paths and code. Uncheck only on development or staging sites.', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr id="field-disable-wp-cron">
                        <th scope="row"><?php esc_html_e( 'Disable WP Cron', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="wp_hardening[disable_wp_cron]" <?php disabled( $this->network_field_locked( 'wp_hardening[disable_wp_cron]' ) ); ?> value="1" <?php checked( ! empty( $options['disable_wp_cron'] ) ); ?>>
                                <?php esc_html_e( 'Disable WordPress\'s page-view cron trigger (DISABLE_WP_CRON)', 'vigilante' ); ?>
                            </label>
                            <p class="description"><?php
                                printf(
                                    /* translators: 1: opening <strong>, 2: closing </strong> */
                                    esc_html__( '%1$sWarning:%2$s Only enable if your server runs a real cron job for wp-cron.php, calling its address (wget, curl or the cron of your hosting panel) or running it with PHP. Otherwise scheduled tasks stop running.', 'vigilante' ),
                                    '<strong>',
                                    '</strong>'
                                ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- HTML tags are hardcoded.
                            ?></p>
                        </td>
                    </tr>
                </table>
            </div>
            <?php $options = $vg_local_options; ?>

            <!-- Comment Security -->
            <div id="vigilante-section-hardening-xmlrpc" class="vigilante-settings-section">
                <h2>
                    <?php esc_html_e( 'XML-RPC', 'vigilante' ); ?>
                    <span class="vigilante-method-badge php"><?php esc_html_e( 'PHP', 'vigilante' ); ?></span>
                <?php $this->render_scope_badge( 'network' ); ?></h2>
                <p><?php esc_html_e( 'The legacy remote interface. It is what the WordPress mobile app, Jetpack and remote managers talk to, and also the way pingback amplification and password guessing reach a site.', 'vigilante' ); ?></p>

                <table class="form-table">
                    <tr id="field-disable-xmlrpc">
                        <th scope="row"><label for="vigilante-f-wp-hardening-xmlrpc-mode"><?php esc_html_e( 'XML-RPC access', 'vigilante' ); ?></label></th>
                        <td>
                            <?php $vig_xmlrpc_mode = Vigilante_Comment_Security::resolve_xmlrpc_mode( $this->settings ); ?>
                            <select id="vigilante-f-wp-hardening-xmlrpc-mode" name="wp_hardening[xmlrpc_mode]" <?php disabled( $this->network_field_locked( 'wp_hardening[xmlrpc_mode]' ) ); ?>>
                                <option value="none" <?php selected( $vig_xmlrpc_mode, 'none' ); ?>>
                                    <?php esc_html_e( 'Leave XML-RPC enabled', 'vigilante' ); ?>
                                </option>
                                <option value="pingback" <?php selected( $vig_xmlrpc_mode, 'pingback' ); ?>>
                                    <?php esc_html_e( 'Block the pingback methods only', 'vigilante' ); ?>
                                </option>
                                <option value="full" <?php selected( $vig_xmlrpc_mode, 'full' ); ?>>
                                    <?php esc_html_e( 'Disable XML-RPC completely (recommended)', 'vigilante' ); ?>
                                </option>
                            </select>
                            <p class="description"><?php esc_html_e( 'Disable it completely unless something still needs it, such as the WordPress mobile app, Jetpack or a remote manager; in that case block only the pingback methods, which closes the amplification vector and leaves the rest working. Pingbacks are also covered by the Comment Security setting just below, which additionally closes them for comments.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                </table>
            </div>

            <div id="vigilante-section-hardening-comments" class="vigilante-settings-section">
                <h2>
                    <?php esc_html_e( 'Comment Security', 'vigilante' ); ?>
                    <span class="vigilante-method-badge php"><?php esc_html_e( 'PHP', 'vigilante' ); ?></span>
                    <span class="vigilante-method-badge settings"><?php esc_html_e( 'Settings', 'vigilante' ); ?></span>
                <?php $this->render_scope_badge( 'network' ); ?></h2>
                <p><?php esc_html_e( 'Comment protection using WordPress settings and PHP hooks.', 'vigilante' ); ?></p>

                <table class="form-table">
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Disable Pingbacks', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="wp_hardening[disable_pingbacks]" <?php disabled( $this->network_field_locked( 'wp_hardening[disable_pingbacks]' ) ); ?> value="1" <?php checked( ! empty( $options['disable_pingbacks'] ) ); ?>>
                                <?php esc_html_e( 'Disable pingbacks (commonly exploited for DDoS)', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Disable Trackbacks', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="wp_hardening[disable_trackbacks]" <?php disabled( $this->network_field_locked( 'wp_hardening[disable_trackbacks]' ) ); ?> value="1" <?php checked( ! empty( $options['disable_trackbacks'] ) ); ?>>
                                <?php esc_html_e( 'Disable trackbacks (rarely used legitimately)', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Require Moderation', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="wp_hardening[require_comment_moderation]" <?php disabled( $this->network_field_locked( 'wp_hardening[require_comment_moderation]' ) ); ?> value="1" <?php checked( ! empty( $options['require_comment_moderation'] ) ); ?>>
                                <?php esc_html_e( 'All comments must be manually approved', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Close Old Comments', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="wp_hardening[close_old_comments]" <?php disabled( $this->network_field_locked( 'wp_hardening[close_old_comments]' ) ); ?> value="1" <?php checked( ! empty( $options['close_old_comments'] ) ); ?>>
                                <?php esc_html_e( 'Automatically close comments on old posts after', 'vigilante' ); ?>
                            </label>
                            <input type="number" id="vigilante-f-wp-hardening-close-comments-after-days" name="wp_hardening[close_comments_after_days]" <?php disabled( $this->network_field_locked( 'wp_hardening[close_comments_after_days]' ) ); ?> value="<?php echo esc_attr( $options['close_comments_after_days'] ?? 30 ); ?>" min="1" max="365" class="small-text">
                            <label for="vigilante-f-wp-hardening-close-comments-after-days"><?php esc_html_e( 'days', 'vigilante' ); ?></label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Honeypot Protection', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="wp_hardening[honeypot_comments]" <?php disabled( $this->network_field_locked( 'wp_hardening[honeypot_comments]' ) ); ?> value="1" <?php checked( ! empty( $options['honeypot_comments'] ) ); ?>>
                                <?php esc_html_e( 'Add hidden honeypot field to catch bots', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                </table>
            </div>

            <!-- Head Cleaner -->
            <div id="vigilante-section-hardening-headers" class="vigilante-settings-section">
                <h2>
                    <?php esc_html_e( 'Header Cleanup', 'vigilante' ); ?>
                    <span class="vigilante-method-badge php"><?php esc_html_e( 'PHP', 'vigilante' ); ?></span>
                <?php $this->render_scope_badge( 'network' ); ?></h2>
                <p><?php esc_html_e( 'Remove meta tags from HTML head.', 'vigilante' ); ?></p>

                <table class="form-table">
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Remove Generator', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="wp_hardening[remove_wp_generator]" <?php disabled( $this->network_field_locked( 'wp_hardening[remove_wp_generator]' ) ); ?> value="1" <?php checked( ! empty( $options['remove_wp_generator'] ) ); ?>>
                                <?php esc_html_e( 'Remove WordPress version from HTML head', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr id="field-remove-wp-version-assets">
                        <th scope="row"><?php esc_html_e( 'Remove version from assets', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="wp_hardening[remove_wp_version_assets]" <?php disabled( $this->network_field_locked( 'wp_hardening[remove_wp_version_assets]' ) ); ?> value="1" <?php checked( ! empty( $options['remove_wp_version_assets'] ) ); ?>>
                                <?php esc_html_e( 'Remove WordPress version from script/style URLs (?ver=)', 'vigilante' ); ?>
                            </label>
                            <p class="description"><?php esc_html_e( 'Hides the exact WordPress version that would otherwise leak in every enqueued asset URL. Versions added by plugins or themes are kept untouched.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Remove RSD Link', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="wp_hardening[remove_rsd_link]" <?php disabled( $this->network_field_locked( 'wp_hardening[remove_rsd_link]' ) ); ?> value="1" <?php checked( ! empty( $options['remove_rsd_link'] ) ); ?>>
                                <?php esc_html_e( 'Remove Really Simple Discovery link', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Remove WLW Manifest', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="wp_hardening[remove_wlw_manifest]" <?php disabled( $this->network_field_locked( 'wp_hardening[remove_wlw_manifest]' ) ); ?> value="1" <?php checked( ! empty( $options['remove_wlw_manifest'] ) ); ?>>
                                <?php esc_html_e( 'Remove Windows Live Writer manifest link', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Remove Shortlink', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="wp_hardening[remove_shortlink]" <?php disabled( $this->network_field_locked( 'wp_hardening[remove_shortlink]' ) ); ?> value="1" <?php checked( ! empty( $options['remove_shortlink'] ) ); ?>>
                                <?php esc_html_e( 'Remove shortlink tag from header', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Remove REST API Link', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="wp_hardening[remove_rest_api_link]" <?php disabled( $this->network_field_locked( 'wp_hardening[remove_rest_api_link]' ) ); ?> value="1" <?php checked( ! empty( $options['remove_rest_api_link'] ) ); ?>>
                                <?php esc_html_e( 'Remove REST API discovery link from header', 'vigilante' ); ?>
                            </label>
                            <p class="description"><?php esc_html_e( '&#9888; Notice: Some plugins may need this link.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                </table>
            </div>

            <!-- Feed Manager -->
            <div id="vigilante-section-hardening-rss" class="vigilante-settings-section">
                <h2>
                    <?php esc_html_e( 'RSS Feed Settings', 'vigilante' ); ?>
                    <span class="vigilante-method-badge php"><?php esc_html_e( 'PHP', 'vigilante' ); ?></span>
                <?php $this->render_scope_badge( 'network' ); ?></h2>
                <p><?php esc_html_e( 'Control RSS/Atom feeds.', 'vigilante' ); ?></p>

                <table class="form-table">
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Disable Feeds', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="wp_hardening[disable_feeds]" <?php disabled( $this->network_field_locked( 'wp_hardening[disable_feeds]' ) ); ?> value="1" <?php checked( ! empty( $options['disable_feeds'] ) ); ?>>
                                <?php esc_html_e( 'Completely disable RSS/Atom feeds', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Disable If No Content', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="wp_hardening[disable_if_no_content]" <?php disabled( $this->network_field_locked( 'wp_hardening[disable_if_no_content]' ) ); ?> value="1" <?php checked( ! empty( $options['disable_if_no_content'] ) ); ?>>
                                <?php esc_html_e( 'Only disable feeds if site has no published posts', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Remove Feed Version', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="wp_hardening[remove_feed_version]" <?php disabled( $this->network_field_locked( 'wp_hardening[remove_feed_version]' ) ); ?> value="1" <?php checked( ! empty( $options['remove_feed_version'] ) ); ?>>
                                <?php esc_html_e( 'Remove WordPress version from feed generator tag', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                </table>
            </div>

            <?php $this->render_form_buttons( 'wp_hardening' ); ?>
        </form>
        <?php
    }

    /**
     * Render activity log tab
     */
    private function render_tab_activity_log() {
        $is_disabled = $this->render_module_disabled_notice( 'activity_log' );
        $options = $this->settings->get_section( 'activity_log' );
        ?>
        <form class="vigilante-settings-form <?php echo $is_disabled ? 'vigilante-form-disabled' : ''; ?>" data-section="activity_log" <?php echo $is_disabled ? 'inert' : ''; ?>>
            <div id="vigilante-section-audit-settings" class="vigilante-settings-section">
                <h2>
                    <?php esc_html_e( 'Security Audit Settings', 'vigilante' ); ?>
                    <span class="vigilante-method-badge php"><?php esc_html_e( 'PHP', 'vigilante' ); ?></span>
                    <span class="vigilante-method-badge database"><?php esc_html_e( 'Database', 'vigilante' ); ?></span>
                <?php $this->render_scope_badge( 'network' ); ?></h2>
                <p><?php esc_html_e( 'Security event logging and auditing.', 'vigilante' ); ?></p>

                <table class="form-table">
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Retention', 'vigilante' ); ?></th>
                        <td>
                            <input type="number" id="vigilante-f-activity-log-retention-days" name="activity_log[retention_days]" <?php disabled( $this->network_field_locked( 'activity_log[retention_days]' ) ); ?> value="<?php echo esc_attr( $options['retention_days'] ?? 30 ); ?>" min="7" max="365" class="small-text">
                            <label for="vigilante-f-activity-log-retention-days"><?php esc_html_e( 'days', 'vigilante' ); ?></label>
                            &nbsp;&nbsp;
                            <input type="number" id="vigilante-f-activity-log-max-entries" name="activity_log[max_entries]" <?php disabled( $this->network_field_locked( 'activity_log[max_entries]' ) ); ?> value="<?php echo esc_attr( $options['max_entries'] ?? 10000 ); ?>" min="100" max="100000" step="100" class="small-text">
                            <label for="vigilante-f-activity-log-max-entries"><?php esc_html_e( 'max entries', 'vigilante' ); ?></label>
                            <p class="description"><?php esc_html_e( 'Whichever limit is reached first takes effect. Changes apply immediately on save; daily maintenance also enforces these limits automatically.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Events to Log', 'vigilante' ); ?></th>
                        <td>
                            <fieldset style="display:grid; grid-template-columns:repeat(auto-fit, minmax(240px, 1fr)); gap:6px 24px; max-width:600px;">
                                <label><input type="checkbox" name="activity_log[log_logins]" <?php disabled( $this->network_field_locked( 'activity_log[log_logins]' ) ); ?> value="1" <?php checked( ! empty( $options['log_logins'] ) ); ?>> <?php esc_html_e( 'Successful logins', 'vigilante' ); ?></label>
                                <label><input type="checkbox" name="activity_log[log_failed_logins]" <?php disabled( $this->network_field_locked( 'activity_log[log_failed_logins]' ) ); ?> value="1" <?php checked( ! empty( $options['log_failed_logins'] ) ); ?>> <?php esc_html_e( 'Failed login attempts', 'vigilante' ); ?></label>
                                <label><input type="checkbox" name="activity_log[log_user_changes]" <?php disabled( $this->network_field_locked( 'activity_log[log_user_changes]' ) ); ?> value="1" <?php checked( ! empty( $options['log_user_changes'] ) ); ?>> <?php esc_html_e( 'User changes', 'vigilante' ); ?></label>
                                <label><input type="checkbox" name="activity_log[log_post_changes]" <?php disabled( $this->network_field_locked( 'activity_log[log_post_changes]' ) ); ?> value="1" <?php checked( ! empty( $options['log_post_changes'] ) ); ?>> <?php esc_html_e( 'Content changes', 'vigilante' ); ?></label>
                                <label><input type="checkbox" name="activity_log[log_plugin_changes]" <?php disabled( $this->network_field_locked( 'activity_log[log_plugin_changes]' ) ); ?> value="1" <?php checked( ! empty( $options['log_plugin_changes'] ) ); ?>> <?php esc_html_e( 'Plugin changes', 'vigilante' ); ?></label>
                                <label><input type="checkbox" name="activity_log[log_theme_changes]" <?php disabled( $this->network_field_locked( 'activity_log[log_theme_changes]' ) ); ?> value="1" <?php checked( ! empty( $options['log_theme_changes'] ) ); ?>> <?php esc_html_e( 'Theme changes', 'vigilante' ); ?></label>
                                <label><input type="checkbox" name="activity_log[log_comments]" <?php disabled( $this->network_field_locked( 'activity_log[log_comments]' ) ); ?> value="1" <?php checked( ! empty( $options['log_comments'] ) ); ?>> <?php esc_html_e( 'Comment changes', 'vigilante' ); ?></label>
                                <label><input type="checkbox" name="activity_log[log_media]" <?php disabled( $this->network_field_locked( 'activity_log[log_media]' ) ); ?> value="1" <?php checked( ! empty( $options['log_media'] ) ); ?>> <?php esc_html_e( 'Media uploads/deletions', 'vigilante' ); ?></label>
                                <label><input type="checkbox" name="activity_log[log_file_changes]" <?php disabled( $this->network_field_locked( 'activity_log[log_file_changes]' ) ); ?> value="1" <?php checked( ! empty( $options['log_file_changes'] ) ); ?>> <?php esc_html_e( 'File integrity events', 'vigilante' ); ?></label>
                                <label><input type="checkbox" name="activity_log[log_option_changes]" <?php disabled( $this->network_field_locked( 'activity_log[log_option_changes]' ) ); ?> value="1" <?php checked( ! empty( $options['log_option_changes'] ) ); ?>> <?php esc_html_e( 'WordPress option changes', 'vigilante' ); ?></label>
                            </fieldset>
                            <div class="notice notice-info inline" style="margin:10px 0 0;padding:8px 12px;">
                                <p style="margin:0;">
                                    <?php esc_html_e( 'Firewall blocks, security events, and Vigilant settings changes are always logged regardless of the above selections.', 'vigilante' ); ?>
                                </p>
                            </div>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="vigilante-f-activity-log-tracked-options"><?php esc_html_e( 'Option Tracking', 'vigilante' ); ?></label></th>
                        <td>
                            <p class="description" style="margin-top:0;"><?php esc_html_e( 'When "WordPress option changes" is enabled, Vigilant tracks ~30 core WordPress settings (site URL, admin email, registration, active plugins, theme, comments, privacy, etc.). Use the field below to track additional options from other plugins.', 'vigilante' ); ?></p>
                            <br>
                            <label><?php esc_html_e( 'Additional options to track:', 'vigilante' ); ?></label><br>
                            <textarea id="vigilante-f-activity-log-tracked-options" name="activity_log[tracked_options]" <?php disabled( $this->network_field_locked( 'activity_log[tracked_options]' ) ); ?> rows="3" cols="50" class="regular-text code" placeholder="woocommerce_&#10;seopress_&#10;wpforms_"><?php echo esc_textarea( implode( "\n", $options['tracked_options'] ?? array() ) ); ?></textarea>
                            <p class="description"><?php esc_html_e( 'One option name per line. Use a trailing underscore to match all options with that prefix (e.g. "woocommerce_" tracks all WooCommerce settings).', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Exclusions', 'vigilante' ); ?></th>
                        <td>
                            <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(220px, 1fr)); gap:16px; max-width:600px;">
                                <div>
                                    <label for="vigilante-f-activity-log-excluded-users"><?php esc_html_e( 'Excluded user IDs:', 'vigilante' ); ?></label><br>
                                    <textarea id="vigilante-f-activity-log-excluded-users" name="activity_log[excluded_users]" <?php disabled( $this->network_field_locked( 'activity_log[excluded_users]' ) ); ?> rows="3" cols="25"><?php echo esc_textarea( implode( "\n", $options['excluded_users'] ?? array() ) ); ?></textarea>
                                    <p class="description"><?php esc_html_e( 'One user ID per line. Actions by these users will not be logged.', 'vigilante' ); ?></p>
                                </div>
                                <div>
                                    <?php if ( 'network' === $this->screen_context() ) : // G16: each site's own list. ?>
                                    <?php esc_html_e( 'Excluded IPs:', 'vigilante' ); ?><?php $this->render_scope_badge( 'site' ); ?>
                                    <p class="description"><?php esc_html_e( 'Each site keeps its own excluded IP addresses, on its Security Audit tab.', 'vigilante' ); ?></p>
                                    <?php else : ?>
                                    <label for="vigilante-f-activity-log-excluded-ips"><?php esc_html_e( 'Excluded IPs:', 'vigilante' ); ?></label><?php $this->render_scope_badge( 'site' ); ?><br>
                                    <textarea id="vigilante-f-activity-log-excluded-ips" name="activity_log[excluded_ips]" <?php disabled( $this->network_field_locked( 'activity_log[excluded_ips]' ) ); ?> rows="3" cols="25"><?php echo esc_textarea( implode( "\n", $options['excluded_ips'] ?? array() ) ); ?></textarea>
                                    <p class="description"><?php esc_html_e( 'One IP per line. Requests from these IPs will not be logged.', 'vigilante' ); ?></p>
                                    <?php endif; ?>
                                </div>
                            </div>
                        </td>
                    </tr>
                </table>
            </div>

            <?php $this->render_form_buttons( 'activity_log' ); ?>
        </form>

        <?php
        // Audit Alerts — alerting layer on top of Security Audit. Its own
        // settings section and form, rendered right after the logging settings
        // so the tab reads as "log this, exclude that, and alert me about this".
        $alerts         = $this->settings->get_section( 'audit_alerts' );
        $immediate      = isset( $alerts['immediate'] ) ? $alerts['immediate'] : array();
        $threshold      = isset( $alerts['threshold'] ) ? $alerts['threshold'] : array();
        $alert_severity = isset( $immediate['min_severity'] ) ? $immediate['min_severity'] : 'critical';
        $alert_window   = isset( $threshold['window'] ) ? $threshold['window'] : '1h';
        $threshold_cats = isset( $threshold['categories'] ) ? (array) $threshold['categories'] : array();
        $cat_labels     = Vigilante_Audit_Alerts::category_labels();
        ?>
        <form class="vigilante-settings-form <?php echo $is_disabled ? 'vigilante-form-disabled' : ''; ?>" data-section="audit_alerts" <?php echo $is_disabled ? 'inert' : ''; ?>>
            <div id="vigilante-section-audit-alerts" class="vigilante-settings-section">
                <h2>
                    <?php esc_html_e( 'Audit Alerts', 'vigilante' ); ?>
                    <span class="vigilante-method-badge php"><?php esc_html_e( 'PHP', 'vigilante' ); ?></span>
                <?php $this->render_scope_badge( 'network' ); ?></h2>
                <p><?php esc_html_e( 'Get an email when the events above point to something worth your attention. Both alert types are off by default.', 'vigilante' ); ?></p>

                <table class="form-table">
                    <tr id="field-audit-alerts-immediate">
                        <th scope="row"><?php esc_html_e( 'Immediate alerts', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="audit_alerts[immediate][enabled]" <?php disabled( $this->network_field_locked( 'audit_alerts[immediate][enabled]' ) ); ?> value="1" <?php checked( ! empty( $immediate['enabled'] ) ); ?>>
                                <?php esc_html_e( 'Email me as soon as a serious event is logged', 'vigilante' ); ?>
                            </label>
                            <p class="description"><?php esc_html_e( 'Sends one email per event type, then waits for the cooldown below before repeating, so a burst of the same event is a single notice.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="vigilante-f-audit-alerts-immediate-min-severity"><?php esc_html_e( 'Alert on severity', 'vigilante' ); ?></label></th>
                        <td>
                            <select id="vigilante-f-audit-alerts-immediate-min-severity" name="audit_alerts[immediate][min_severity]" <?php disabled( $this->network_field_locked( 'audit_alerts[immediate][min_severity]' ) ); ?>>
                                <option value="critical" <?php selected( $alert_severity, 'critical' ); ?>><?php esc_html_e( 'Critical only (recommended)', 'vigilante' ); ?></option>
                                <option value="warning" <?php selected( $alert_severity, 'warning' ); ?>><?php esc_html_e( 'Warning and Critical', 'vigilante' ); ?></option>
                            </select>
                            <p class="description"><?php esc_html_e( 'A closed plugin is logged as Critical, so "Critical only" covers it. A new administrator and a change of role are logged as Warning: they have their own emails, in Users > Admin monitoring, and reach this alert only with "Warning and Critical".', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr id="field-audit-alerts-threshold">
                        <th scope="row"><?php esc_html_e( 'Threshold alerts', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="audit_alerts[threshold][enabled]" <?php disabled( $this->network_field_locked( 'audit_alerts[threshold][enabled]' ) ); ?> value="1" <?php checked( ! empty( $threshold['enabled'] ) ); ?>>
                                <?php esc_html_e( 'Email me when a category spikes within a time window', 'vigilante' ); ?>
                            </label>
                            <p class="description"><?php esc_html_e( 'Catches an attack in progress, e.g. hundreds of firewall blocks or login failures in an hour.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="vigilante-f-audit-alerts-threshold-window"><?php esc_html_e( 'Time window', 'vigilante' ); ?></label></th>
                        <td>
                            <select id="vigilante-f-audit-alerts-threshold-window" name="audit_alerts[threshold][window]" <?php disabled( $this->network_field_locked( 'audit_alerts[threshold][window]' ) ); ?>>
                                <option value="30m" <?php selected( $alert_window, '30m' ); ?>><?php esc_html_e( '30 minutes', 'vigilante' ); ?></option>
                                <option value="1h" <?php selected( $alert_window, '1h' ); ?>><?php esc_html_e( '1 hour', 'vigilante' ); ?></option>
                                <option value="6h" <?php selected( $alert_window, '6h' ); ?>><?php esc_html_e( '6 hours', 'vigilante' ); ?></option>
                                <option value="24h" <?php selected( $alert_window, '24h' ); ?>><?php esc_html_e( '24 hours', 'vigilante' ); ?></option>
                            </select>
                            <p class="description"><?php esc_html_e( 'How far back Vigilant looks when counting events. For example, "1 hour" means "more than the number below within the last hour".', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Thresholds per category', 'vigilante' ); ?></th>
                        <td>
                            <fieldset style="display:grid; grid-template-columns:repeat(auto-fit, minmax(200px, 1fr)); gap:8px 24px; max-width:760px;">
                                <?php
                                foreach ( $cat_labels as $cat_slug => $cat_label ) :
                                    $cat_value = isset( $threshold_cats[ $cat_slug ] ) ? (int) $threshold_cats[ $cat_slug ] : 0;
                                    ?>
                                    <label style="display:flex;align-items:center;gap:8px;justify-content:space-between;">
                                        <span><?php echo esc_html( $cat_label ); ?></span>
                                        <input type="number" name="audit_alerts[threshold][categories][<?php echo esc_attr( $cat_slug ); ?>]" <?php disabled( $this->network_field_locked( 'audit_alerts' ) ); ?> value="<?php echo esc_attr( $cat_value ); ?>" min="0" max="100000" step="1" class="small-text">
                                    </label>
                                <?php endforeach; ?>
                            </fieldset>
                            <p class="description"><?php esc_html_e( 'Number of warning/critical events in the window that triggers an alert. 0 disables that category. Routine info-level activity (normal logins, edits) is not counted.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( "Don't repeat alerts", 'vigilante' ); ?></th>
                        <td>
                            <input type="number" id="vigilante-f-audit-alerts-cooldown-minutes" name="audit_alerts[cooldown_minutes]" <?php disabled( $this->network_field_locked( 'audit_alerts[cooldown_minutes]' ) ); ?> value="<?php echo esc_attr( isset( $alerts['cooldown_minutes'] ) ? (int) $alerts['cooldown_minutes'] : 60 ); ?>" min="0" max="1440" class="small-text">
                            <label for="vigilante-f-audit-alerts-cooldown-minutes"><?php esc_html_e( 'minutes', 'vigilante' ); ?></label>
                            <p class="description"><?php esc_html_e( 'After an alert, Vigilant waits this long before sending another about the same thing: the same event type for immediate alerts, or the same category for threshold alerts. This prevents a flood during a sustained attack. Applies to both alert types above.', 'vigilante' ); ?></p>
                        </td>
                    </tr>

                    <tr>
                        <th scope="row"><?php esc_html_e( 'Recipients', 'vigilante' ); ?></th>
                        <td>
                            <p class="description" style="margin-top:0;">
                                <?php
                                printf(
                                    /* translators: %s: Link to notification settings */
                                    esc_html__( 'Alerts go to the recipients configured in %s.', 'vigilante' ),
                                    '<a href="' . esc_url( admin_url( 'admin.php?page=vigilante&tab=tools' ) ) . '">' . esc_html__( 'Settings & Tools', 'vigilante' ) . '</a>'
                                );
                                ?>
                            </p>
                            <p style="margin:8px 0 0;">
                                <button type="button" class="button vigilante-test-email-btn" data-original-text="<?php esc_attr_e( 'Send test email', 'vigilante' ); ?>">
                                    <?php esc_html_e( 'Send test email', 'vigilante' ); ?>
                                </button>
                                <span class="vigilante-test-email-result" style="margin-left:8px;"></span>
                            </p>
                            <p class="description"><?php esc_html_e( 'Heads up: some events (a new admin, a closed plugin) already send their own email from other modules. Enabling alerts for them here too may produce two notices until notifications are unified.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                </table>
            </div>

            <?php $this->render_form_buttons( 'audit_alerts' ); ?>
        </form>

        <?php
        // G16: in the network admin only the settings; each site has its log.
        if ( 'network' === $this->screen_context() ) {
            ?>
            <div id="vigilante-section-audit-recent" class="vigilante-settings-section">
                <h2><?php esc_html_e( 'Recent Activity', 'vigilante' ); ?></h2>
                <p class="description"><?php esc_html_e( 'Each site keeps its own log, on its Security Audit tab.', 'vigilante' ); ?></p>
            </div>
            <?php
            return;
        }

        $logs = $this->activity_log->get_logs( array( 'per_page' => 20 ) );
        $total_logs = $this->activity_log->get_logs_count();
        /* translators: %s: number of entries in the activity log. */
        $vg_log_summary = sprintf( _n( '%s entry', '%s entries', (int) $total_logs, 'vigilante' ), number_format_i18n( (int) $total_logs ) );
        ?>
        <div id="vigilante-section-audit-recent" class="vigilante-settings-section" data-vigilante-summary="<?php echo esc_attr( $vg_log_summary ); ?>">
            <h2><?php esc_html_e( 'Recent Activity', 'vigilante' ); ?></h2>

            <?php

            // Label maps for translated display
            $type_labels = array(
                'login'    => __( 'Login', 'vigilante' ),
                '2fa'      => __( 'Two-factor', 'vigilante' ),
                'user'     => __( 'User', 'vigilante' ),
                'content'  => __( 'Content', 'vigilante' ),
                'plugin'   => __( 'Plugin', 'vigilante' ),
                'theme'    => __( 'Theme', 'vigilante' ),
                'settings' => __( 'Settings', 'vigilante' ),
                'comment'  => __( 'Comment', 'vigilante' ),
                'media'    => __( 'Media', 'vigilante' ),
                'firewall' => __( 'Firewall', 'vigilante' ),
                'file'     => __( 'File', 'vigilante' ),
                'security' => __( 'Security', 'vigilante' ),
                'system'   => __( 'System', 'vigilante' ),
            );
            $severity_labels = array(
                'info'     => __( 'Info', 'vigilante' ),
                'warning'  => __( 'Warning', 'vigilante' ),
                'critical' => __( 'Critical', 'vigilante' ),
            );

            $firewall_options = $this->settings->get_section( 'firewall' );
            ?>

            <div class="vigilante-log-filters">
                <input type="text" id="vigilante-log-search" aria-label="<?php esc_attr_e( 'Search the activity log', 'vigilante' ); ?>" size="1" placeholder="<?php esc_attr_e( 'Search logs (min. 3 characters)...', 'vigilante' ); ?>" class="vigilante-log-search-input">
                <select id="vigilante-log-type-filter" aria-label="<?php esc_attr_e( 'Filter the log by event type', 'vigilante' ); ?>">
                    <option value=""><?php esc_html_e( 'All Types', 'vigilante' ); ?></option>
                    <option value="login"><?php esc_html_e( 'Login', 'vigilante' ); ?></option>
                    <option value="2fa"><?php esc_html_e( 'Two-factor', 'vigilante' ); ?></option>
                    <option value="user"><?php esc_html_e( 'User', 'vigilante' ); ?></option>
                    <option value="content"><?php esc_html_e( 'Content', 'vigilante' ); ?></option>
                    <option value="plugin"><?php esc_html_e( 'Plugin', 'vigilante' ); ?></option>
                    <option value="theme"><?php esc_html_e( 'Theme', 'vigilante' ); ?></option>
                    <option value="settings"><?php esc_html_e( 'Settings', 'vigilante' ); ?></option>
                    <option value="comment"><?php esc_html_e( 'Comment', 'vigilante' ); ?></option>
                    <option value="media"><?php esc_html_e( 'Media', 'vigilante' ); ?></option>
                    <option value="firewall"><?php esc_html_e( 'Firewall', 'vigilante' ); ?></option>
                    <option value="file"><?php esc_html_e( 'File', 'vigilante' ); ?></option>
                    <option value="security"><?php esc_html_e( 'Security', 'vigilante' ); ?></option>
                    <option value="system"><?php esc_html_e( 'System', 'vigilante' ); ?></option>
                </select>
                <select id="vigilante-log-severity-filter" aria-label="<?php esc_attr_e( 'Filter the log by severity', 'vigilante' ); ?>">
                    <option value=""><?php esc_html_e( 'All Severities', 'vigilante' ); ?></option>
                    <option value="info"><?php esc_html_e( 'Info', 'vigilante' ); ?></option>
                    <option value="warning"><?php esc_html_e( 'Warning', 'vigilante' ); ?></option>
                    <option value="critical"><?php esc_html_e( 'Critical', 'vigilante' ); ?></option>
                </select>
                <select id="vigilante-log-method-filter" aria-label="<?php esc_attr_e( 'Filter the log by HTTP method', 'vigilante' ); ?>">
                    <option value=""><?php esc_html_e( 'All Methods', 'vigilante' ); ?></option>
                    <option value="GET">GET</option>
                    <option value="POST">POST</option>
                    <option value="PUT">PUT</option>
                    <option value="DELETE">DELETE</option>
                    <option value="PATCH">PATCH</option>
                    <option value="OPTIONS">OPTIONS</option>
                    <option value="HEAD">HEAD</option>
                </select>
                <button type="button" id="vigilante-log-refresh" class="button"><?php esc_html_e( 'Refresh', 'vigilante' ); ?></button>
                <?php $this->render_log_pager( $total_logs, 'vigilante-log-pagination' ); ?>
            </div>

            <div class="vigilante-log-table-wrap">
            <table id="vigilante-activity-log-table" class="wp-list-table widefat striped">
                <thead>
                    <tr>
                        <th class="column-date"><?php esc_html_e( 'Date', 'vigilante' ); ?></th>
                        <th class="column-type"><?php esc_html_e( 'Type', 'vigilante' ); ?></th>
                        <th class="column-method"><?php esc_html_e( 'Method', 'vigilante' ); ?></th>
                        <th class="column-severity"><?php esc_html_e( 'Severity', 'vigilante' ); ?></th>
                        <th class="column-message"><?php esc_html_e( 'Message', 'vigilante' ); ?></th>
                        <th class="column-user"><?php esc_html_e( 'User', 'vigilante' ); ?></th>
                        <th class="column-ip"><?php esc_html_e( 'IP', 'vigilante' ); ?></th>
                        <th class="column-details"><?php esc_html_e( 'Details', 'vigilante' ); ?></th>
                    </tr>
                </thead>
                <tbody>
                    <?php
                    if ( empty( $logs ) ) :
                        ?>
                        <tr><td colspan="8"><?php esc_html_e( 'No log entries found.', 'vigilante' ); ?></td></tr>
                    <?php else : ?>
                        <?php foreach ( $logs as $log ) :
                            $request_method = isset( $log->request_method ) ? $log->request_method : '';
                            // Prepare details as a simple object
                            $ip_val = (string) ( $log->ip_address ?? '' );
                            $ua_val = (string) ( $log->user_agent ?? '' );
                            $details = array(
                                'id'                 => (int) $log->id,
                                'type'               => (string) ( $log->event_type ?? '' ),
                                'action'             => (string) ( $log->event_action ?? '' ),
                                'message'            => Vigilante_Activity_Log::display_message( (string) ( $log->event_action ?? '' ), (string) ( $log->event_message ?? '' ) ),
                                'user'               => (string) ( $log->user_login ?? '' ),
                                'ip'                 => $ip_val,
                                'user_agent'         => $ua_val,
                                'request_method'     => (string) $request_method,
                                'request_uri'        => Vigilante_Activity_Log::extract_request_uri( $log->extra_data ?? '' ),
                                'date'               => (string) ( $log->created_at ?? '' ),
                                'severity'           => (string) ( $log->severity ?? 'info' ),
                            );
                            $details = array_merge( $details, Vigilante_Activity_Log::list_flags( $ip_val, $ua_val, $log->extra_data ?? '', $firewall_options ) );
                            // Self-protection entries carry what happened, what
                            // it means and what to do, from the same catalogue
                            // the File Integrity box uses.
                            $vg_self_event = Vigilante_Self_Integrity_Guidance::for_log_event(
                                (string) ( $log->event_action ?? '' ),
                                $log->extra_data ?? '',
                                (string) ( $log->severity ?? 'info' )
                            );
                            if ( null !== $vg_self_event ) {
                                $details['self'] = $vg_self_event;
                            }
                            $display_type = isset( $type_labels[ $log->event_type ] ) ? $type_labels[ $log->event_type ] : $log->event_type;
                            $display_severity = isset( $severity_labels[ $log->severity ] ) ? $severity_labels[ $log->severity ] : $log->severity;
                            ?>
                        <tr class="vigilante-severity-<?php echo esc_attr( $log->severity ); ?>">
                            <td><?php echo esc_html( $log->created_at ); ?></td>
                            <td><?php echo esc_html( $display_type ); ?></td>
                            <td><?php if ( ! empty( $request_method ) ) : ?><span class="vigilante-method-label vigilante-method-<?php echo esc_attr( strtolower( $request_method ) ); ?>"><?php echo esc_html( $request_method ); ?></span><?php else : ?>-<?php endif; ?></td>
                            <td><span class="vigilante-badge vigilante-badge-<?php echo esc_attr( $log->severity ); ?>"><?php echo esc_html( $display_severity ); ?></span></td>
                            <td><?php echo esc_html( $details['message'] ); ?></td>
                            <td><?php echo esc_html( $log->user_login ?? '-' ); ?></td>
                            <td><code><?php echo esc_html( $log->ip_address ); ?></code></td>
                            <td>
                                <button type="button" class="button button-small vigilante-view-log-details" 
                                    data-details='<?php echo esc_attr( wp_json_encode( $details, JSON_HEX_APOS | JSON_HEX_QUOT ) ); ?>'>
                                    <?php esc_html_e( 'View', 'vigilante' ); ?>
                                </button>
                            </td>
                        </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
            </div>
            <div class="vigilante-log-pagination-bottom"><?php $this->render_log_pager( $total_logs, 'vigilante-log-pagination-bottom' ); ?></div>

            <!-- Log Details Modal -->
            <div id="vigilante-log-details-modal" class="vigilante-modal" style="display: none;">
                <div class="vigilante-modal-content">
                    <span class="vigilante-modal-close">&times;</span>
                    <h3><?php esc_html_e( 'Log Entry Details', 'vigilante' ); ?></h3>
                    <div id="vigilante-log-details-content"></div>
                </div>
            </div>

            <p>
                <button type="button" class="button vigilante-export-logs"><?php esc_html_e( 'Export Audit Log', 'vigilante' ); ?></button>
                <?php if ( ! $this->main_log_locked() ) : ?>
                <button type="button" class="button vigilante-clear-logs" style="color: #a00;"><?php esc_html_e( 'Clear All Logs', 'vigilante' ); ?></button>
                <?php endif; ?>
            </p>
        </div>
        <?php
    }

    /**
     * Render File Integrity tab
     */
    /**
     * Findings of the self-check grouped by the case that explains them, worst
     * first: ten modified files are one case with ten paths, not ten copies of
     * the same explanation.
     *
     * @param array $findings Findings from the state.
     * @return array
     */
    private function self_findings_by_case( $findings ) {
        $groups = array();
        foreach ( (array) $findings as $finding ) {
            if ( ! is_array( $finding ) || 'info' === ( $finding['severity'] ?? '' ) ) {
                continue;
            }
            $guidance = Vigilante_Self_Integrity_Guidance::for_finding( $finding );
            $key      = $guidance['key'];
            if ( ! isset( $groups[ $key ] ) ) {
                $guidance['files']    = array();
                $guidance['severity'] = 'warning';
                $groups[ $key ]       = $guidance;
            }
            $file = isset( $finding['file'] ) ? (string) $finding['file'] : '';
            if ( '' !== $file && ! in_array( $file, $groups[ $key ]['files'], true ) ) {
                $groups[ $key ]['files'][] = $file;
            }
            if ( 'critical' === ( $finding['severity'] ?? '' ) ) {
                $groups[ $key ]['severity'] = 'critical';
            }
        }
        uasort(
            $groups,
            function ( $a, $b ) {
                $rank = array( 'critical' => 0, 'warning' => 1 );
                $ra   = isset( $rank[ $a['severity'] ] ) ? $rank[ $a['severity'] ] : 2;
                $rb   = isset( $rank[ $b['severity'] ] ) ? $rank[ $b['severity'] ] : 2;
                return $ra - $rb;
            }
        );
        return $groups;
    }

    /**
     * Human label for the context that ran the last self-check.
     *
     * @param string $context Stored context.
     * @return string
     */
    private function self_context_label( $context ) {
        switch ( (string) $context ) {
            case 'scan':
                return __( 'during a file integrity scan', 'vigilante' );
            case 'upgrader':
                return __( 'right after updating Vigilant', 'vigilante' );
            case 'version_change':
                return __( 'after a version change made outside the updater', 'vigilante' );
            case 'migration':
                return __( 'while updating to this version', 'vigilante' );
            case 'activation':
                return __( 'when Vigilant was activated', 'vigilante' );
            case 'watchdog':
                return __( 'from the scheduled task watchdog', 'vigilante' );
        }
        return '';
    }

    /**
     * Short line for the badge of the box, the notices and the Dashboard strip.
     *
     * @param string $tone    Tone from Vigilante_Self_Integrity::tone().
     * @param array  $state   State.
     * @return string
     */
    private function self_integrity_headline( $tone, $state ) {
        $files   = isset( $state['files_checked'] ) ? (int) $state['files_checked'] : 0;
        $anchors = ( isset( $state['anchors'] ) && is_array( $state['anchors'] ) ) ? $state['anchors'] : array();
        switch ( $tone ) {
            case 'critical':
                $kind = Vigilante_Self_Integrity::alarm_kind( $state, Vigilante_Self_Integrity::is_on() );
                if ( 'tasks' === $kind ) {
                    return __( 'Vigilant scheduled tasks keep being removed', 'vigilante' );
                }
                if ( 'hooks' === $kind ) {
                    return __( 'Something removed the hooks of Vigilant self-protection', 'vigilante' );
                }
                return __( 'Changes detected in Vigilant own files', 'vigilante' );
            case 'warning':
                return ( $files < 1 )
                    ? __( 'Vigilant could not check its own files', 'vigilante' )
                    : __( 'Vigilant self-protection needs your attention', 'vigilante' );
            case 'off':
                return __( 'Self-protection is switched off by code', 'vigilante' );
            case 'none':
                return __( 'Vigilant has not checked its own files yet', 'vigilante' );
        }
        // On a migrated network the check is one for the whole installation,
        // made by the main site (R1, R5 and S6 of the 3.1.0 sketches).
        if ( 'normal' !== $this->screen_context() ) {
            return sprintf(
                /* translators: 1: number of files verified, 2: number of references available, out of three */
                __( 'Verified for the whole installation: %1$d files, %2$d of 3 references', 'vigilante' ),
                $files,
                count( array_filter( $anchors ) )
            );
        }

        return sprintf(
            /* translators: 1: number of files verified, 2: number of references available, out of three */
            __( 'Verified: %1$d files, %2$d of 3 references', 'vigilante' ),
            $files,
            count( array_filter( $anchors ) )
        );
    }

    /**
     * Vigilant self-protection box: the first block of the File Integrity
     * results, with its own colour by severity, what each finding means and
     * how to fix it.
     *
     * It renders whether or not a scan has been stored, because the self-check
     * also runs after every update and once a day: before 3.0.0 this lived in
     * a line above the numeric cards of the last scan, where it was invisible
     * and, without a stored scan, absent.
     *
     * @param array $fi_options File Integrity settings section.
     */
    /**
     * Everything the screens need to say about self-protection, read once:
     * the state, its findings grouped by case, and the tone that colours the
     * box, the menu counter and the notices.
     *
     * @param array|null $fi_options File Integrity settings, read if not given.
     * @return array { state, findings, groups, tone, enabled }
     */
    private function self_integrity_summary( $fi_options = null ) {
        // Four to six screens ask for this in the same page load (menu, notice,
        // box, strip, both scores). The option is cached by the core options
        // layer, but the grouping and the tone are not: memoize per request.
        static $cached = null;
        if ( null !== $cached && ! is_array( $fi_options ) ) {
            return $cached;
        }
        if ( ! is_array( $fi_options ) ) {
            $fi_options = (array) $this->settings->get_section( 'file_integrity' );
        }
        $enabled  = Vigilante_Self_Integrity::is_on();
        $state    = Vigilante_Self_Integrity::display_state();
        $findings = Vigilante_Self_Integrity::state_findings( $state, $enabled );
        $groups   = $this->self_findings_by_case( $findings );
        // Whether any case on screen is one a clean copy of the plugin fixes,
        // which is what the guidance marks as repair: the notice only sends
        // to whoever can repair then. Tasks, removed hooks, a filter and a
        // check that has not run for days are not.
        $about_files = false;
        foreach ( $groups as $group ) {
            if ( ! empty( $group['repair'] ) ) {
                $about_files = true;
                break;
            }
        }
        $summary = array(
            'state'       => $state,
            'findings'    => $findings,
            'groups'      => $groups,
            'about_files' => $about_files,
            'tone'        => Vigilante_Self_Integrity::tone( $state, $enabled ),
            'enabled'     => $enabled,
            // What the alarm is about (files, off, hooks or tasks), so no
            // text says that files changed when that is not what was found.
            'kind'        => Vigilante_Self_Integrity::alarm_kind( $state, $enabled ),
            'tasks'       => Vigilante_Self_Integrity::alarm_is_about_tasks( $state, $enabled ),
        );
        $cached = $summary;
        return $summary;
    }

    private function render_self_protection_box( $fi_options ) {
        $summary  = $this->self_integrity_summary( $fi_options );
        $enabled  = $summary['enabled'];
        $state    = $summary['state'];
        $findings = $summary['findings'];
        $groups   = $summary['groups'];
        $tone     = $summary['tone'];
        $total    = isset( $state['last_findings_total'] ) ? (int) $state['last_findings_total'] : count( $findings );
        $status   = array(
            'status'  => isset( $state['last_status'] ) ? (string) $state['last_status'] : '',
            'files'   => isset( $state['files_checked'] ) ? (int) $state['files_checked'] : 0,
            'anchors' => ( isset( $state['anchors'] ) && is_array( $state['anchors'] ) ) ? $state['anchors'] : array(),
            'enabled' => $enabled,
            'has_run' => ! empty( $state['last_check'] ),
        );

        /*
         * Nothing to do, nothing to open: one line. A card with a big icon and
         * folded sections for "everything is fine" is furniture, and furniture
         * is what made the previous version of this invisible.
         */
        if ( empty( $groups ) ) {
            $this->render_self_line( $tone, $state, $status );
            return;
        }

        $datetime_format = get_option( 'date_format' ) . ' ' . get_option( 'time_format' );
        $context_label   = $this->self_context_label( isset( $state['last_context'] ) ? $state['last_context'] : '' );
        $icon            = ( 'critical' === $tone ) ? 'dashicons-shield' : 'dashicons-warning';
        ?>
        <div id="vigilante-section-fi-self" class="vigilante-settings-section vigilante-self-box vigilante-self-box--<?php echo esc_attr( $tone ); ?>">
            <div class="vigilante-self-card">
            <div class="vigilante-self-head">
                <span class="vigilante-self-icon"><span class="dashicons <?php echo esc_attr( $icon ); ?>" aria-hidden="true"></span></span>
                <div class="vigilante-self-head-text">
                    <h2><?php echo esc_html( $this->self_integrity_headline( $tone, $state ) ); ?></h2>
                    <p class="vigilante-self-meta">
                        <?php
                        printf(
                            /* translators: %s: date and time of the last self-check */
                            esc_html__( 'Checked on %s', 'vigilante' ),
                            esc_html( wp_date( $datetime_format, (int) $state['last_check'] ) )
                        );
                        if ( '' !== $context_label ) {
                            echo ', ' . esc_html( $context_label );
                        }
                        if ( $status['files'] > 0 ) {
                            echo ', ';
                            printf(
                                /* translators: 1: number of files checked, 2: number of references available, out of three */
                                esc_html__( '%1$d files against %2$d of 3 references', 'vigilante' ),
                                (int) $status['files'],
                                (int) count( array_filter( $status['anchors'] ) )
                            );
                        }
                        ?>
                    </p>
                </div>
            </div>

            <div class="vigilante-self-cases">
                <?php
                $first = true;
                /*
                 * Reinstalling fixes files, not a filter someone wrote, a hook
                 * someone removed or a scheduled task that went missing: the
                 * button only appears when at least one of the cases on screen
                 * is one a clean copy solves. Offering it next to "switched off
                 * by code" was telling the person to fix something else. And
                 * when every case is about scheduled tasks there is nothing to
                 * repair, so the note about repairing by hand stays out too.
                 */
                $vg_offer_repair = false;
                $vg_scan_helps   = false;
                foreach ( $groups as $group ) {
                    $vg_is_task = ( 0 === strpos( (string) $group['key'], 'cron_' ) );
                    $vg_unit    = 'file';
                    if ( $vg_is_task ) {
                        $vg_unit = 'task';
                    } elseif ( 'hooks_removed' === $group['key'] ) {
                        $vg_unit = 'hook';
                    }
                    $this->render_self_case( $group, $group['files'], $group['severity'], $first, $vg_unit );
                    $first = false;
                    if ( ! empty( $group['repair'] ) ) {
                        $vg_offer_repair = true;
                    }
                    // A scan checks files: it clears nothing about a task, which
                    // closes on its own, nor about removed hooks, which the next
                    // admin page looks for again.
                    if ( ! $vg_is_task && 'hooks_removed' !== $group['key'] ) {
                        $vg_scan_helps = true;
                    }
                }

                // How to replace the files by hand is for a case a clean copy fixes.
                if ( $vg_offer_repair && in_array( $tone, array( 'critical', 'warning' ), true ) ) {
                    $can_repair = class_exists( 'Vigilante_Self_Repair' ) && Vigilante_Self_Repair::can_repair();
                    if ( ! $can_repair ) {
                        if ( class_exists( 'Vigilante_Self_Repair' ) && ! Vigilante_Self_Repair::folder_is_the_distributed_one() ) {
                            $vg_reason = 'renamed';
                        } elseif ( ! wp_is_file_mod_allowed( 'capability_update_core' ) ) {
                            // With DISALLOW_FILE_MODS nobody can do it from the admin,
                            // not even a network administrator: telling a subsite admin
                            // to ask theirs would send them to someone equally blocked.
                            $vg_reason = 'no_caps';
                        } elseif ( is_multisite() && ! current_user_can( 'update_plugins' ) ) {
                            $vg_reason = 'network';
                        } else {
                            $vg_reason = 'no_caps';
                        }
                        $this->render_self_case(
                            array(
                                'title'   => __( 'How to repair it here', 'vigilante' ),
                                'meaning' => __( 'This site does not let Vigilant replace its own files from this screen.', 'vigilante' ),
                                'steps'   => Vigilante_Self_Integrity_Guidance::manual_steps( $vg_reason ),
                            ),
                            array(),
                            '',
                            false
                        );
                    }
                }
                ?>
            </div>

            <?php // Switched off, the box only holds that case: the stored total is of the last check that ran. ?>
            <?php if ( $enabled && $total > count( $findings ) ) : ?>
            <p class="description">
                <?php
                printf(
                    /* translators: 1: findings shown, 2: findings found in total */
                    esc_html__( 'Showing %1$d of %2$d findings: the rest are of the same kind.', 'vigilante' ),
                    (int) count( $findings ),
                    (int) $total
                );
                ?>
            </p>
            <?php endif; ?>

            <p class="vigilante-self-actions">
                <?php if ( $vg_offer_repair && class_exists( 'Vigilante_Self_Repair' ) && Vigilante_Self_Repair::can_repair() ) : ?>
                    <a class="button button-primary" href="<?php echo esc_url( Vigilante_Self_Repair::action_url() ); ?>">
                        <?php esc_html_e( 'Repair Vigilant', 'vigilante' ); ?>
                    </a>
                    <span class="description">
                        <?php esc_html_e( 'It downloads a clean copy from WordPress.org, asks before changing anything, and keeps your settings and log.', 'vigilante' ); ?>
                    </span>
                <?php elseif ( $vg_scan_helps ) : ?>
                    <span class="description">
                        <?php esc_html_e( 'After fixing it, run a new scan with the Run Scan Now button above.', 'vigilante' ); ?>
                    </span>
                <?php endif; ?>
            </p>
            </div>
        </div>
        <?php
    }

    /**
     * The same state when there is nothing to act on: one line inside the same
     * card, so the first block of the results is always the same object.
     *
     * @param string $tone   Tone from Vigilante_Self_Integrity::tone().
     * @param array  $state  State.
     * @param array  $status Arguments for the guidance catalogue.
     */
    private function render_self_line( $tone, $state, $status ) {
        $guidance = Vigilante_Self_Integrity_Guidance::for_status( $status );
        $icon     = ( 'ok' === $tone ) ? 'dashicons-yes-alt' : 'dashicons-shield';
        ?>
        <div id="vigilante-section-fi-self" class="vigilante-settings-section vigilante-self-box vigilante-self-box--<?php echo esc_attr( $tone ); ?> vigilante-self-box--quiet">
            <div class="vigilante-self-card vigilante-self-card--quiet">
            <p class="vigilante-self-line">
                <span class="dashicons <?php echo esc_attr( $icon ); ?>" aria-hidden="true"></span>
                <strong><?php esc_html_e( 'Vigilant self-protection:', 'vigilante' ); ?></strong>
                <span class="vigilante-self-line-state"><?php echo esc_html( $this->self_integrity_headline( $tone, $state ) ); ?></span>
                <?php if ( ! empty( $state['last_check'] ) ) : ?>
                    <span class="vigilante-self-line-meta">
                        <?php
                        printf(
                            /* translators: %s: human time difference, like "2 hours" */
                            esc_html__( 'checked %s ago', 'vigilante' ),
                            esc_html( human_time_diff( (int) $state['last_check'], time() ) )
                        );
                        ?>
                    </span>
                <?php endif; ?>
            </p>
            <?php if ( ! empty( $guidance['steps'] ) && 'none' === $tone ) : ?>
            <p class="description vigilante-self-line-help"><?php echo esc_html( $guidance['steps'][0] ); ?></p>
            <?php endif; ?>
            </div>
        </div>
        <?php
    }

    /**
     * One case of the self-protection box, as a row that opens: what it is, how
     * many files, its severity, and inside, the files, what it means and what to
     * do. Plain HTML details, so there is no JavaScript between a finding about
     * the security plugin and the person reading it. Since 3.0.12 the admin
     * script remembers in the browser whether a row was left open, except for
     * a critical row, which always starts as it is printed here
     * (VigilanteRemember in assets/js/admin.js).
     *
     * @param array  $guidance Guidance entry (title, meaning, steps).
     * @param array  $files    Paths this case was found in.
     * @param string $severity critical|warning, empty for the how-to-repair row.
     * @param bool   $open     Whether the row starts open.
     * @param string $unit     What is being counted, file, task or hook: a
     *                         scheduled task and a removed hook were counted
     *                         as "1 file" until 3.0.4.
     */
    private function render_self_case( $guidance, $files = array(), $severity = '', $open = false, $unit = 'file' ) {
        $shown  = array_slice( (array) $files, 0, 20 );
        $hidden = count( (array) $files ) - count( $shown );
        ?>
        <details class="vigilante-self-case vigilante-self-case--<?php echo esc_attr( '' !== $severity ? $severity : 'plain' ); ?>"<?php echo $open ? ' open' : ''; ?>>
            <summary>
                <span class="vigilante-self-case-title"><?php echo esc_html( $guidance['title'] ); ?></span>
                <?php if ( ! empty( $files ) ) : ?>
                    <span class="vigilante-self-case-count">
                        <?php
                        if ( 'task' === $unit ) {
                            printf(
                                /* translators: %d: number of scheduled tasks of this finding */
                                esc_html( _n( '%d task', '%d tasks', count( (array) $files ), 'vigilante' ) ),
                                (int) count( (array) $files )
                            );
                        } elseif ( 'hook' === $unit ) {
                            printf(
                                /* translators: %d: number of removed hooks of this finding */
                                esc_html( _n( '%d hook', '%d hooks', count( (array) $files ), 'vigilante' ) ),
                                (int) count( (array) $files )
                            );
                        } else {
                            printf(
                                /* translators: %d: number of files of this finding */
                                esc_html( _n( '%d file', '%d files', count( (array) $files ), 'vigilante' ) ),
                                (int) count( (array) $files )
                            );
                        }
                        ?>
                    </span>
                <?php endif; ?>
                <?php if ( '' !== $severity ) : ?>
                    <span class="vigilante-self-case-severity">
                        <?php echo esc_html( 'critical' === $severity ? __( 'critical', 'vigilante' ) : __( 'warning', 'vigilante' ) ); ?>
                    </span>
                <?php endif; ?>
            </summary>
            <div class="vigilante-self-case-body">
                <?php if ( ! empty( $shown ) ) : ?>
                <ul class="vigilante-self-paths">
                    <?php foreach ( $shown as $file ) : ?>
                    <li><code><?php echo esc_html( $file ); ?></code></li>
                    <?php endforeach; ?>
                    <?php if ( $hidden > 0 ) : ?>
                    <li>
                        <?php
                        printf(
                            /* translators: %d: number of additional files */
                            esc_html__( 'and %d more', 'vigilante' ),
                            (int) $hidden
                        );
                        ?>
                    </li>
                    <?php endif; ?>
                </ul>
                <?php endif; ?>
                <p class="vigilante-self-meaning">
                    <strong><?php esc_html_e( 'What it means:', 'vigilante' ); ?></strong>
                    <?php echo esc_html( $guidance['meaning'] ); ?>
                </p>
                <?php if ( ! empty( $guidance['steps'] ) ) : ?>
                <p class="vigilante-self-todo"><strong><?php esc_html_e( 'What to do:', 'vigilante' ); ?></strong></p>
                <ol class="vigilante-self-steps">
                    <?php foreach ( $guidance['steps'] as $step ) : ?>
                    <li><?php echo esc_html( $step ); ?></li>
                    <?php endforeach; ?>
                </ol>
                <?php endif; ?>
            </div>
        </details>
        <?php
    }

    /**
     * Whether a finding is of an ignored file that the scan had no time to compare
     *
     * Its row has no checkbox and no Ignore button: they would accept the file
     * as it is now, changed or not, without anybody having compared it. The
     * list is asked as well as the mark of the scan, because the file can have
     * stopped being ignored since.
     *
     * @since 3.1.1
     *
     * @param mixed    $item        Finding.
     * @param string[] $ignored_now Files that are ignored now.
     * @return bool
     */
    private function is_unchecked_ignore( $item, $ignored_now ) {
        return is_array( $item ) && ! empty( $item['ignored_unchecked'] ) && in_array( (string) ( $item['file'] ?? '' ), $ignored_now, true );
    }

    /**
     * Say what "Still ignored" means, where a list has any
     *
     * @since 3.1.1
     *
     * @param array    $items       Findings of one section of the last scan.
     * @param string[] $ignored_now Files that are ignored now.
     */
    private function render_unchecked_help( $items, $ignored_now ) {
        foreach ( (array) $items as $item ) {
            if ( $this->is_unchecked_ignore( $item, $ignored_now ) ) {
                echo '<p class="description">' . esc_html( Vigilante_File_Integrity::unchecked_texts()['help'] ) . '</p>';
                return;
            }
        }
    }

    /**
     * Print what each kind of finding in a list usually is and what to do
     *
     * One line per kind actually present in the list, from the single source
     * of that text, Vigilante_File_Integrity::finding_guidance().
     *
     * @param array $items Findings of one section of the last scan.
     */
    private function render_fi_guidance( $items ) {
        $seen   = array();
        $guides = array();

        foreach ( (array) $items as $item ) {
            $type = is_array( $item ) ? (string) ( $item['type'] ?? '' ) : '';

            if ( '' === $type || 'vigilante_self' === $type || isset( $seen[ $type ] ) ) {
                continue;
            }
            $seen[ $type ] = true;

            $guide = Vigilante_File_Integrity::finding_guidance( $type );

            if ( '' !== $guide['advice'] ) {
                // A plugin and a theme share their text: one line for both,
                // under the two names.
                $guides[ $guide['advice'] ][] = $guide['label'];
            }
        }

        if ( empty( $guides ) ) {
            return;
        }
        ?>
        <ul class="vigilante-fi-guidance" style="margin: 8px 0 12px 18px; list-style: disc;">
            <?php foreach ( $guides as $advice => $labels ) : ?>
            <li><strong><?php echo esc_html( implode( ', ', $labels ) ); ?>:</strong> <?php echo esc_html( $advice ); ?></li>
            <?php endforeach; ?>
        </ul>
        <?php
    }

    private function render_tab_file_integrity() {
        $is_disabled = $this->render_module_disabled_notice( 'file_integrity' );
        $options = $this->settings->get_section( 'file_integrity' );
        // On the main site of a network the critical-file scan is the network's
        // canary for a change to wp-config.php or the root .htaccess, so a
        // main-site admin without network rights cannot turn it off. Since
        // 2.11.8; see Vigilante_Settings::get_main_site_file_settings().
        $vg_main_locked = $this->legacy_shared_lock() && Vigilante_Settings::owns_shared_files();
        $last_scan = Vigilante_File_Integrity::stored_get( 'vigilante_last_integrity_scan' );
        // On a network that works as one, a site administrator sees the
        // findings in the site's own uploads; the rest is the network's (#78).
        // The line that counts them comes with the screens of 3.1.0 (S5).
        $vg_view       = Vigilante_File_Integrity::results_for_viewer( Vigilante_File_Integrity::stored_get( 'vigilante_last_integrity_results' ) );
        $last_results  = $vg_view['results'];
        $ignored_files = array_values( array_filter( (array) Vigilante_File_Integrity::stored_get( 'vigilante_ignored_files', array() ), array( 'Vigilante_File_Integrity', 'can_act_on_path' ) ) );

        // The whole list, and not only what this user can act on: what is in
        // it stays ignored whoever looks (3.1.1).
        $vg_ignored_now     = array_map( 'strval', (array) Vigilante_File_Integrity::stored_get( 'vigilante_ignored_files', array() ) );
        $vg_unchecked_texts = Vigilante_File_Integrity::unchecked_texts();
        // Reported folders too large to be checked whole for the email (B168, 3.2.1).
        $vg_folders_cut = Vigilante_File_Integrity::folders_cut();
        $vg_cut_note    = sprintf(
            /* translators: %s: number of files and folders */
            __( 'Too large to check whole: Vigilant compares its first %s files and folders, so a change beyond them sends no new email.', 'vigilante' ),
            number_format_i18n( Vigilante_File_Integrity::FOLDER_STATE_ENTRIES )
        );
        // A scan that started and was stopped before saving (since 3.0.8).
        $vg_unfinished = Vigilante_File_Integrity::unfinished_scan();

        /*
         * Vigilant own findings are shown in their own box, the first of the
         * results, with what each one means and how to fix it. They are taken
         * out of the generic tables here (and out of the counters above them)
         * so the same finding is not reported twice and so no row of the
         * security plugin's own files offers an Ignore button. The stored
         * results keep them: the scan email reads its own section from there.
         */
        if ( is_array( $last_results ) ) {
            foreach ( array( 'modified', 'suspicious', 'extra', 'missing' ) as $vg_bucket ) {
                if ( empty( $last_results[ $vg_bucket ] ) || ! is_array( $last_results[ $vg_bucket ] ) ) {
                    continue;
                }
                $last_results[ $vg_bucket ] = array_values(
                    array_filter(
                        $last_results[ $vg_bucket ],
                        function ( $vg_item ) {
                            return ! ( is_array( $vg_item ) && 'vigilante_self' === ( $vg_item['type'] ?? '' ) );
                        }
                    )
                );
            }
        }

        // Backward compat: convert old notify_on_changes to notify_level
        $notify_level = $options['notify_level'] ?? '';
        if ( empty( $notify_level ) ) {
            $notify_level = ! empty( $options['notify_on_changes'] ) ? 'all' : 'disabled';
        }

        // Closed + Removed plugins data. Surfaced inside Last Scan Results so the
        // user sees file findings and plugin closures together (same tier of risk,
        // same UI), and as the trigger to keep Last Scan Results open even when no
        // file scan has run yet (the daily cron may have populated this section).
        //
        // Gating by last_check_time > 0 is how "Clear Previous Results" visually
        // resets this block: the option vigilante_plugin_status_last_check is
        // deleted on Clear, but the state map and the ignored list survive so the
        // next scan reconstructs without degrading a 'removed' slug. While
        // last_check is 0, we treat the plugin_status data as if it didn't exist.
        if ( ! class_exists( 'Vigilante_Plugin_Status' ) ) {
            require_once VIGILANTE_INCLUDES_DIR . 'class-plugin-status.php';
        }
        $closed_checker    = new Vigilante_Plugin_Status( $this->settings, $this->activity_log );
        $closed_last_check = $closed_checker->get_last_check_time();
        if ( $closed_last_check > 0 ) {
            $closed_plugins         = $closed_checker->get_closed_plugins();
            $ignored_closed_plugins = $closed_checker->get_ignored_closed_plugins();
        } else {
            $closed_plugins         = array();
            $ignored_closed_plugins = array();
        }
        $has_closed      = ! empty( $closed_plugins );
        $datetime_format = get_option( 'date_format' ) . ' ' . get_option( 'time_format' );
        ?>
        <form class="vigilante-settings-form <?php echo $is_disabled ? 'vigilante-form-disabled' : ''; ?>" data-section="file_integrity" <?php echo $is_disabled ? 'inert' : ''; ?>>
            <div id="vigilante-section-fi-monitoring" class="vigilante-settings-section">
                <h2>
                    <?php esc_html_e( 'File Integrity Monitoring', 'vigilante' ); ?>
                    <span class="vigilante-method-badge php"><?php esc_html_e( 'PHP', 'vigilante' ); ?></span>
                <?php $this->render_scope_badge( 'network' ); ?></h2>
                <p><?php esc_html_e( 'Compares WordPress, and the plugins and themes that come from WordPress.org, with the official copy of each file, looks for code where there should be none (uploads and the site root) and watches wp-config.php and .htaccess for changes.', 'vigilante' ); ?></p>
                <p class="description"><?php esc_html_e( 'What it cannot compare: plugins and themes that are not on WordPress.org, must-use plugins, drop-ins (advanced-cache.php, object-cache.php and the like) and the other folders of wp-content have no official copy. They are searched for hidden code, which finds malware that disguises itself and misses most code written in the open. The results name what could not be compared.', 'vigilante' ); ?></p>

                <table class="form-table">
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Automatic Scans', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="file_integrity[auto_scan]" <?php disabled( $this->network_field_locked( 'file_integrity[auto_scan]' ) ); ?> value="1" <?php checked( ! empty( $options['auto_scan'] ) ); ?>>
                                <?php esc_html_e( 'Enable scheduled file integrity scans', 'vigilante' ); ?>
                            </label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="vigilante-f-file-integrity-scan-frequency"><?php esc_html_e( 'Scan Frequency', 'vigilante' ); ?></label></th>
                        <td>
                            <select id="vigilante-f-file-integrity-scan-frequency" name="file_integrity[scan_frequency]" <?php disabled( $this->network_field_locked( 'file_integrity[scan_frequency]' ) ); ?>>
                                <option value="daily" <?php selected( $options['scan_frequency'] ?? 'daily', 'daily' ); ?>><?php esc_html_e( 'Daily', 'vigilante' ); ?></option>
                                <option value="weekly" <?php selected( $options['scan_frequency'] ?? 'daily', 'weekly' ); ?>><?php esc_html_e( 'Weekly', 'vigilante' ); ?></option>
                            </select>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="vigilante-f-file-integrity-notify-level"><?php esc_html_e( 'Email Notifications', 'vigilante' ); ?></label></th>
                        <td>
                            <select id="vigilante-f-file-integrity-notify-level" name="file_integrity[notify_level]" <?php disabled( $this->network_field_locked( 'file_integrity[notify_level]' ) ); ?>>
                                <option value="all" <?php selected( $notify_level, 'all' ); ?>><?php esc_html_e( 'Every finding, modified files included', 'vigilante' ); ?></option>
                                <option value="suspicious_only" <?php selected( $notify_level, 'suspicious_only' ); ?>><?php esc_html_e( 'Serious findings only', 'vigilante' ); ?></option>
                                <option value="disabled" <?php selected( $notify_level, 'disabled' ); ?>><?php esc_html_e( 'Disabled', 'vigilante' ); ?></option>
                            </select>
                            <p class="description"><?php esc_html_e( 'Serious findings are suspicious and extra files, changes in wp-config.php or .htaccess and closed plugins. That is the recommended choice: a file that is only modified is rarely more than an update that did not finish. The email goes out when a scan finds something new: a finding you were already told about is not sent again, unless the file changes once more.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Instant Alert', 'vigilante' ); ?></th>
                        <td>
                            <label>
                                <input type="checkbox" name="file_integrity[instant_alert]" <?php disabled( $this->network_field_locked( 'file_integrity[instant_alert]' ) ); ?> value="1" <?php checked( ! empty( $options['instant_alert'] ) ); ?>>
                                <?php esc_html_e( 'Email every finding when a scan ends, modified files included, and email a closed plugin as soon as the daily check finds it', 'vigilante' ); ?>
                            </label>
                            <p class="description"><?php esc_html_e( 'This takes precedence over the choice above, Disabled included.', 'vigilante' ); ?></p>
                            <p class="description">
                                <?php
                                printf(
                                    /* translators: %s: Link to notification settings */
                                    esc_html__( '&#9432; Notifications are sent to the recipients configured in %s.', 'vigilante' ),
                                    '<a href="' . esc_url( admin_url( 'admin.php?page=vigilante&tab=tools' ) ) . '">' . esc_html__( 'Settings & Tools', 'vigilante' ) . '</a>'
                                );
                                ?>
                            </p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Test email', 'vigilante' ); ?></th>
                        <td>
                            <button type="button" class="button vigilante-test-email-btn" data-original-text="<?php esc_attr_e( 'Send test email', 'vigilante' ); ?>">
                                <?php esc_html_e( 'Send test email', 'vigilante' ); ?>
                            </button>
                            <span class="vigilante-test-email-result" style="margin-left:8px;"></span>
                            <p class="description"><?php esc_html_e( 'Sends a test message to the configured recipients to confirm email delivery works.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Scan Scope', 'vigilante' ); ?></th>
                        <td>
                            <fieldset>
                                <label>
                                    <input type="checkbox" name="file_integrity[scan_core]" <?php disabled( $this->network_field_locked( 'file_integrity[scan_core]' ) ); ?> value="1" <?php checked( $options['scan_core'] ?? true ); ?>>
                                    <?php esc_html_e( 'WordPress core (compared with WordPress.org) and the other files in the site root', 'vigilante' ); ?>
                                </label>
                                <br>
                                <label>
                                    <input type="checkbox" name="file_integrity[scan_plugins]" <?php disabled( $this->network_field_locked( 'file_integrity[scan_plugins]' ) ); ?> value="1" <?php checked( $options['scan_plugins'] ?? true ); ?>>
                                    <?php esc_html_e( 'Plugins (compared with WordPress.org; the rest, and the other folders of wp-content, are only searched for hidden code)', 'vigilante' ); ?>
                                </label>
                                <br>
                                <label>
                                    <input type="checkbox" name="file_integrity[scan_themes]" <?php disabled( $this->network_field_locked( 'file_integrity[scan_themes]' ) ); ?> value="1" <?php checked( $options['scan_themes'] ?? true ); ?>>
                                    <?php esc_html_e( 'Themes (compared with WordPress.org; the rest are only searched for hidden code)', 'vigilante' ); ?>
                                </label>
                                <br>
                                <label>
                                    <input type="checkbox" name="file_integrity[scan_uploads]" <?php disabled( $this->network_field_locked( 'file_integrity[scan_uploads]' ) ); ?> value="1" <?php checked( $options['scan_uploads'] ?? true ); ?>>
                                    <?php esc_html_e( 'Uploads directory (PHP and other scripts, double extensions, .htaccess and PHP configuration files)', 'vigilante' ); ?>
                                </label>
                                <br>
                                <label>
                                    <input type="checkbox" name="file_integrity[scan_critical_config]" <?php disabled( $this->network_field_locked( 'file_integrity[scan_critical_config]' ) ); ?> value="1" <?php disabled( $vg_main_locked ); ?> <?php checked( $options['scan_critical_config'] ?? true ); ?>>
                                    <?php esc_html_e( 'wp-config.php and .htaccess (any change since you last approved them)', 'vigilante' ); ?>
                                    <?php if ( $vg_main_locked ) : ?>
                                        <span class="description" style="display:block;margin-left:24px;"><?php echo esc_html( Vigilante_Settings::get_shared_files_notice() ); ?></span>
                                    <?php endif; ?>
                                </label>
                                <br>
                                <label>
                                    <input type="checkbox" name="file_integrity[check_closed_plugins]" <?php disabled( $this->network_field_locked( 'file_integrity[check_closed_plugins]' ) ); ?> value="1" <?php checked( $options['check_closed_plugins'] ?? true ); ?>>
                                    <?php esc_html_e( 'Closed plugins (daily check against the WordPress.org repository)', 'vigilante' ); ?>
                                </label>
                            </fieldset>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="vigilante-f-file-integrity-excluded-paths"><?php esc_html_e( 'Excluded Paths', 'vigilante' ); ?></label></th>
                        <td>
                            <textarea id="vigilante-f-file-integrity-excluded-paths" name="file_integrity[excluded_paths]" <?php disabled( $this->network_field_locked( 'file_integrity[excluded_paths]' ) ); ?> rows="4" class="large-text code" placeholder="wp-content/backups"><?php echo esc_textarea( implode( "\n", $options['excluded_paths'] ?? array() ) ); ?></textarea>
                            <p class="description"><?php esc_html_e( 'One path per line, relative to the WordPress root. A path such as wp-content/backups excludes exactly that folder and everything under it. A name on its own, such as backups, excludes any folder called exactly that, wherever it is. Nothing in an excluded folder is looked at, so keep the list short.', 'vigilante' ); ?></p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="vigilante-f-file-integrity-excluded-extensions"><?php esc_html_e( 'Excluded Extensions', 'vigilante' ); ?></label></th>
                        <td>
                            <textarea id="vigilante-f-file-integrity-excluded-extensions" name="file_integrity[excluded_extensions]" <?php disabled( $this->network_field_locked( 'file_integrity[excluded_extensions]' ) ); ?> rows="3" class="large-text code" placeholder=".log&#10;.po&#10;.mo&#10;.pot"><?php echo esc_textarea( implode( "\n", $options['excluded_extensions'] ?? array() ) ); ?></textarea>
                            <p class="description">
                                <?php esc_html_e( 'One extension per line (e.g. .log, .po, .mo). Files with these extensions will be skipped. Useful to avoid false positives from translation or log files.', 'vigilante' ); ?>
                                <br>
                                <?php
                                printf(
                                    /* translators: 1: opening <code>, 2: closing </code>. Placeholders wrap the scoped-extension example. */
                                    esc_html__( 'An extension on its own applies to the whole site. To limit it to one folder, write it as %1$swp-content/languages/*.json%2$s, which leaves the same extension watched everywhere else.', 'vigilante' ),
                                    '<code>',
                                    '</code>'
                                ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- HTML tags are hardcoded.
                                ?>
                            </p>
                        </td>
                    </tr>
                </table>
            </div>

            <?php $this->render_form_buttons( 'file_integrity' ); ?>
        </form>

        <div id="vigilante-scan-results" class="vigilante-settings-section" style="display:none;"></div>

        <?php $this->render_self_protection_box( $options ); ?>

        <?php
        // Whole folders of code left out of every scan. A partial scan tells
        // how to check the rest by excluding what it did check, and those
        // lines have to come out afterwards: with them in place a scan comes
        // out complete and clean without having looked there. Said for as
        // long as they are in the list, whoever put them there and why.
        $vg_fi_tool         = new Vigilante_File_Integrity( $this->settings, $this->database );
        $vg_excluded_code   = $vg_fi_tool->excluded_code_folders();
        $vg_folders_to_skip = $vg_fi_tool->folders_to_exclude( $last_results );
        ?>
        <?php if ( ! empty( $vg_excluded_code ) ) : ?>
        <div id="vigilante-fi-excluded-code" class="notice notice-warning inline">
            <p>
                <strong>
                <?php
                printf(
                    /* translators: %s: Comma separated list of folders */
                    esc_html__( 'Excluded Paths holds whole folders of plugins or themes, or the uploads folder: %s.', 'vigilante' ),
                    esc_html( implode( ', ', $vg_excluded_code ) )
                );
                ?>
                </strong>
                <?php esc_html_e( 'No scan looks inside them, the scheduled one included, and a scan can come out complete and clean without having checked them. If you added them to check the rest of a large site, take them out once that scan is done.', 'vigilante' ); ?>
            </p>
        </div>
        <?php endif; ?>

        <?php
        // Scanning and clearing go with what they produce, not with the
        // settings (#15, 3.0.12): saving does not scan and scanning does not
        // save, and with the sections folding, the save buttons fold with
        // their settings. So the results block is always there, with its two
        // buttons, also before the first scan. Outside the settings form they
        // no longer go inert with it, so they are disabled here instead when
        // the module is off.
        $vg_has_results = ( $last_scan || $has_closed || $closed_last_check > 0 || $vg_unfinished );
        // On a site of a migrated network the main site scans the whole
        // installation; a site does not, and a site administrator sees what is
        // in the site's own uploads and only counts the rest (S5 of the 3.1.0
        // sketches, #78).
        $vg_scans_here  = 'site' !== $this->screen_context() || ( Vigilante_Settings::owns_shared_files() && current_user_can( 'manage_network_options' ) );
        $vg_hidden      = (int) $vg_view['hidden'];
        // Only the date: whether the scan was complete, and what it found, is
        // said inside, where a partial scan explains itself.
        if ( ! $vg_has_results ) {
            $vg_scan_summary = __( 'No results yet', 'vigilante' );
        } elseif ( $last_scan ) {
            /* translators: %s: date and time of the last scan that finished. */
            $vg_scan_summary = sprintf( __( 'Last scan: %s', 'vigilante' ), wp_date( $datetime_format, $last_scan ) );
        } else {
            $vg_scan_summary = '';
        }
        ?>
        <div id="vigilante-section-fi-last-scan" class="vigilante-settings-section" data-vigilante-summary="<?php echo esc_attr( $vg_scan_summary ); ?>" data-vigilante-last-scan="<?php echo esc_attr( $last_scan ? wp_date( $datetime_format, $last_scan ) : '' ); ?>">
            <h2><?php esc_html_e( 'Last Scan Results', 'vigilante' ); ?></h2>
            <?php if ( $vg_scans_here ) : ?>
            <p class="vigilante-scan-actions">
                <button type="button" class="button button-primary vigilante-run-scan" <?php disabled( (bool) $is_disabled ); ?>>
                    <?php esc_html_e( 'Run Scan Now', 'vigilante' ); ?>
                </button>
                <?php if ( $vg_has_results ) : ?>
                <button type="button" class="button vigilante-clear-scan-btn vigilante-clear-scan" <?php disabled( (bool) $is_disabled ); ?>>
                    <?php esc_html_e( 'Clear Previous Results', 'vigilante' ); ?>
                </button>
                <?php endif; ?>
            </p>
            <?php endif; ?>
            <?php if ( ! $vg_has_results ) : ?>
            <p class="vigilante-scan-empty"><?php esc_html_e( 'No results yet: no scan has finished on this site.', 'vigilante' ); ?></p>
            <?php else : ?>
            <?php
            // A scan that started and was stopped before saving says so, with
            // its cause when PHP gave it. The same text as Security Check
            // (Vigilante_File_Integrity::unfinished_scan_text()).
            if ( $vg_unfinished ) :
                ?>
            <div class="notice notice-warning inline">
                <p><strong><?php esc_html_e( 'The last scan did not finish.', 'vigilante' ); ?></strong> <?php echo esc_html( Vigilante_File_Integrity::unfinished_scan_text( $vg_unfinished ) ); ?></p>
            </div>
                <?php
            // A scan the server stops halfway stores nothing, and neither
            // does one WordPress never starts: the tab kept showing the
            // last result that did finish, with nothing to say that scans
            // had stopped. Its date is the only sign.
            elseif ( $last_scan && $this->settings->is_module_enabled( 'file_integrity' ) && Vigilante_File_Integrity::is_scan_overdue( $last_scan, $options['scan_frequency'] ?? 'daily' ) ) :
                ?>
            <div class="notice notice-warning inline">
                <p><strong><?php esc_html_e( 'Scans are scheduled, and none has finished since the date below.', 'vigilante' ); ?></strong> <?php esc_html_e( 'WordPress may not be running its scheduled tasks, the server may stop the scan before it ends, or the database may not accept its result. Run a scan now: if the date below changes, the scheduled tasks are what is failing. If it does not, add large folders that need no checking to Excluded Paths.', 'vigilante' ); ?></p>
            </div>
            <?php endif; ?>
            <?php if ( $last_scan && ! $vg_scans_here ) : ?>
            <p>
                <?php
                printf(
                    /* translators: %s: date and time of the last scan */
                    esc_html__( 'The main site scans the whole installation. Last scan: %s.', 'vigilante' ),
                    esc_html( wp_date( $datetime_format, $last_scan ) )
                );
                ?>
            </p>
            <?php
            $vg_own = 0;
            foreach ( array( 'modified', 'missing', 'suspicious', 'extra', 'new' ) as $vg_bucket ) {
                if ( is_array( $last_results ) && ! empty( $last_results[ $vg_bucket ] ) && is_array( $last_results[ $vg_bucket ] ) ) {
                    $vg_own += count( $last_results[ $vg_bucket ] );
                }
            }
            if ( $vg_own > 0 && method_exists( 'Vigilante_File_Integrity', 'uploads_prefix' ) ) :
                ?>
            <p>
                <strong>
                <?php
                printf(
                    /* translators: 1: number of findings, 2: folder of the site's uploads */
                    esc_html( _n( '%1$s finding in this site\'s files (%2$s)', '%1$s findings in this site\'s files (%2$s)', $vg_own, 'vigilante' ) ),
                    esc_html( number_format_i18n( $vg_own ) ),
                    esc_html( Vigilante_File_Integrity::uploads_prefix() )
                );
                ?>
                </strong>
            </p>
            <?php endif; ?>
            <?php elseif ( $last_scan ) : ?>
            <p>
                <?php
                // Build the "X files scanned" hint inline with the date so it doesn't
                // need its own stat box (keeps the row compact when closed plugins are
                // present).
                $scanned_total = 0;
                if ( $last_results ) {
                    $scanned_total = (int) ( $last_results['ok'] ?? 0 )
                        + count( $last_results['modified'] ?? array() )
                        + count( $last_results['suspicious'] ?? array() )
                        + count( $last_results['extra'] ?? array() )
                        + count( $ignored_files );
                }
                if ( $scanned_total > 0 ) {
                    printf(
                        /* translators: 1: date and time of last scan, 2: formatted file count */
                        esc_html__( 'Last scan: %1$s (%2$s files scanned)', 'vigilante' ),
                        esc_html( wp_date( $datetime_format, $last_scan ) ),
                        esc_html( number_format_i18n( $scanned_total ) )
                    );
                } else {
                    printf(
                        /* translators: %s: date and time of last scan */
                        esc_html__( 'Last scan: %s', 'vigilante' ),
                        esc_html( wp_date( $datetime_format, $last_scan ) )
                    );
                }
                if ( $closed_last_check > 0 && $closed_last_check !== (int) $last_scan ) {
                    echo ' &middot; ';
                    printf(
                        /* translators: %s: date and time of last closed plugins check */
                        esc_html__( 'Closed plugins last checked: %s', 'vigilante' ),
                        esc_html( wp_date( $datetime_format, $closed_last_check ) )
                    );
                }
                ?>
            </p>
            <?php elseif ( $closed_last_check > 0 ) : ?>
            <p>
                <?php
                printf(
                    /* translators: %s: date and time of last closed plugins check */
                    esc_html__( 'Closed plugins last checked: %s &middot; the daily cron is running, no full integrity scan yet.', 'vigilante' ),
                    esc_html( wp_date( $datetime_format, $closed_last_check ) )
                );
                ?>
            </p>
            <?php endif; ?>
            <div id="vigilante-last-scan-results">
                <?php if ( $last_results || $has_closed ) : ?>
                    <div class="vigilante-scan-summary">
                        <?php if ( $last_results ) : ?>
                        <div class="vigilante-scan-stat vigilante-stat-ok">
                            <span class="vigilante-stat-number"><?php echo esc_html( $last_results['ok'] ?? 0 ); ?></span>
                            <span class="vigilante-stat-label"><?php esc_html_e( 'OK', 'vigilante' ); ?></span>
                        </div>
                        <div class="vigilante-scan-stat vigilante-stat-modified">
                            <span class="vigilante-stat-number"><?php echo esc_html( count( $last_results['modified'] ?? array() ) ); ?></span>
                            <span class="vigilante-stat-label"><?php esc_html_e( 'Modified', 'vigilante' ); ?></span>
                        </div>
                        <div class="vigilante-scan-stat vigilante-stat-suspicious">
                            <span class="vigilante-stat-number"><?php echo esc_html( count( $last_results['suspicious'] ?? array() ) ); ?></span>
                            <span class="vigilante-stat-label"><?php esc_html_e( 'Suspicious', 'vigilante' ); ?></span>
                        </div>
                        <div class="vigilante-scan-stat vigilante-stat-extra">
                            <span class="vigilante-stat-number"><?php echo esc_html( count( $last_results['extra'] ?? array() ) ); ?></span>
                            <span class="vigilante-stat-label"><?php esc_html_e( 'Extra', 'vigilante' ); ?></span>
                        </div>
                        <?php endif; ?>
                        <?php if ( $has_closed ) : ?>
                        <div class="vigilante-scan-stat vigilante-stat-suspicious">
                            <span class="vigilante-stat-number" style="color: #d63638;"><?php echo (int) count( $closed_plugins ); ?></span>
                            <span class="vigilante-stat-label"><?php esc_html_e( 'Closed/Removed', 'vigilante' ); ?></span>
                        </div>
                        <?php endif; ?>
                        <?php if ( ! empty( $ignored_files ) ) : ?>
                        <div class="vigilante-scan-stat vigilante-stat-ignored">
                            <span class="vigilante-stat-number"><?php echo esc_html( count( $ignored_files ) ); ?></span>
                            <span class="vigilante-stat-label"><?php esc_html_e( 'Ignored', 'vigilante' ); ?></span>
                        </div>
                        <?php endif; ?>
                    </div>

                    <?php
                    // A scan that could not finish, or could not get the official
                    // copy to compare with, checked less than it seems. Until now
                    // its errors were stored and never shown, and the tab could
                    // say that every file had passed.
                    $vg_scan_errors = ( $last_results && ! empty( $last_results['errors'] ) && is_array( $last_results['errors'] ) ) ? $last_results['errors'] : array();
                    $vg_scan_partial = ! empty( $vg_scan_errors ) || ( $last_results && ! empty( $last_results['incomplete'] ) );

                    // Files of the official copies that are not on the server. Core
                    // files under wp-content are left out: results stored before
                    // the bundled themes and plugins got their own turn list
                    // there the ones people delete on purpose.
                    $vg_missing_core = array();
                    if ( $last_results && ! empty( $last_results['missing'] ) && is_array( $last_results['missing'] ) ) {
                        foreach ( $last_results['missing'] as $item ) {
                            if ( ! is_array( $item ) || ! isset( $item['file'] ) ) {
                                continue;
                            }

                            $vg_missing_type = (string) ( $item['type'] ?? '' );

                            if ( in_array( $vg_missing_type, array( 'plugin', 'theme' ), true )
                                || ( 'core' === $vg_missing_type && 0 !== strpos( (string) $item['file'], 'wp-content/' ) ) ) {
                                $vg_missing_core[] = (string) $item['file'];
                            }
                        }
                    }
                    ?>

                    <?php if ( $last_results && ! empty( $last_results['unverified'] ) && is_array( $last_results['unverified'] ) ) : ?>
                    <p class="description">
                        <?php
                        printf(
                            /* translators: %s: Comma separated list of plugin and theme names */
                            esc_html__( 'No official copy to compare with, so only searched for hidden code: %s.', 'vigilante' ),
                            esc_html( implode( ', ', array_unique( array_map( 'strval', $last_results['unverified'] ) ) ) )
                        );
                        ?>
                    </p>
                    <?php endif; ?>

                    <?php
                    // What the scan did not get to, by name. A scan starts from
                    // the beginning every time, so on a site too large for it
                    // these are the same on every scan, and whoever reads the
                    // result has to know that nothing here was looked at.
                    $vg_scan_notes = array_merge( $vg_scan_errors, Vigilante_File_Integrity::not_checked_lines( $last_results ) );
                    ?>
                    <?php if ( $vg_scan_partial ) : ?>
                    <div class="notice notice-warning inline">
                        <p><strong><?php esc_html_e( 'The last scan could not check everything, so its result is partial.', 'vigilante' ); ?></strong></p>
                        <?php if ( ! empty( $vg_scan_notes ) ) : ?>
                        <ul style="margin: 0 0 8px 18px; list-style: disc;">
                            <?php foreach ( $vg_scan_notes as $vg_scan_note ) : ?>
                            <li><?php echo esc_html( (string) $vg_scan_note ); ?></li>
                            <?php endforeach; ?>
                        </ul>
                        <?php endif; ?>
                        <p>
                            <?php
                            printf(
                                /* translators: %d: Seconds a scan runs for at most */
                                esc_html__( 'Run the scan again: a second scan is faster, because what it downloads from WordPress.org is kept for a while. If the result is still partial, either the server cannot reach WordPress.org or the site is larger than a scan can check in its %d seconds, and then every scan leaves the same part unchecked. Adding large folders that do not need checking to Excluded Paths leaves more time for the rest.', 'vigilante' ),
                                (int) Vigilante_File_Integrity::MAX_SCAN_SECONDS
                            );
                            ?>
                        </p>
                        <?php if ( ! empty( $vg_folders_to_skip ) ) : ?>
                        <p><strong><?php esc_html_e( 'To check what was left out:', 'vigilante' ); ?></strong></p>
                        <ol style="margin: 0 0 8px 18px;">
                            <li><?php esc_html_e( 'Deal first with what this scan found in the plugins and themes it did check: the next result will not list it. Then add the lines below, which are their folders, to Excluded Paths, higher up on this page, and save.', 'vigilante' ); ?></li>
                            <li><?php esc_html_e( 'Press Run Scan Now. The scan spends its time on the rest. If it comes out partial again, repeat with the lines it gives then.', 'vigilante' ); ?></li>
                            <li><?php esc_html_e( 'Take those lines out of Excluded Paths. While they are there no scan looks inside those folders, the scheduled one included.', 'vigilante' ); ?></li>
                        </ol>
                        <textarea id="vigilante-fi-folders-to-exclude" readonly rows="<?php echo (int) min( 12, max( 3, count( $vg_folders_to_skip ) ) ); ?>" class="large-text code" style="margin-bottom: 8px;"><?php echo esc_textarea( implode( "\n", $vg_folders_to_skip ) ); ?></textarea>
                        <?php endif; ?>
                    </div>
                    <?php endif; ?>

                    <?php if ( ! empty( $vg_missing_core ) ) : ?>
                    <div class="vigilante-file-list">
                        <h3><?php esc_html_e( 'Missing Files', 'vigilante' ); ?></h3>
                        <p class="description"><?php esc_html_e( 'These files are in the official copy and not on the server. Reinstall what they belong to (WordPress from Dashboard > Updates, a plugin or a theme from its own screen) and scan again.', 'vigilante' ); ?></p>
                        <ul style="margin: 8px 0 12px 18px; list-style: disc;">
                            <?php foreach ( array_slice( $vg_missing_core, 0, 20 ) as $vg_missing_file ) : ?>
                            <li><code><?php echo esc_html( $vg_missing_file ); ?></code></li>
                            <?php endforeach; ?>
                        </ul>
                        <?php if ( count( $vg_missing_core ) > 20 ) : ?>
                        <p class="description">
                            <?php
                            /* translators: %d: Number of additional files */
                            printf( esc_html__( '... and %d more', 'vigilante' ), (int) ( count( $vg_missing_core ) - 20 ) );
                            ?>
                        </p>
                        <?php endif; ?>
                    </div>
                    <?php endif; ?>

                    <?php if ( ! empty( $last_results['suspicious'] ) ) : ?>
                    <div class="vigilante-file-list vigilante-suspicious-files vigilante-paginated-section" data-bulk-mode="ignore">
                        <h3 style="color: #d63638;"><?php esc_html_e( 'Suspicious Files', 'vigilante' ); ?></h3>
                        <p class="description" style="color: #d63638;"><?php esc_html_e( '&#9888; Files that can run code where none is expected, or that contain code written the way malware hides itself. Real infections show up here, and so do harmless files that plugins generate. Check the path and the reason before acting.', 'vigilante' ); ?></p>
                        <?php $this->render_fi_guidance( $last_results['suspicious'] ); ?>
                        <?php $this->render_unchecked_help( $last_results['suspicious'], $vg_ignored_now ); ?>
                        <div class="vigilante-fi-bulk-bar">
                            <button type="button" class="button vigilante-bulk-ignore" disabled><?php esc_html_e( 'Ignore selected', 'vigilante' ); ?></button>
                            <span class="vigilante-fi-bulk-count" aria-live="polite"></span>
                        </div>
                        <div class="vigilante-fi-pagination-wrap"></div>
                        <table class="wp-list-table widefat fixed striped vigilante-fi-paginated">
                            <thead>
                                <tr>
                                    <td class="manage-column column-cb check-column"><input type="checkbox" class="vigilante-fi-cb-all" autocomplete="off" aria-label="<?php esc_attr_e( 'Select all', 'vigilante' ); ?>"></td>
                                    <th><?php esc_html_e( 'File', 'vigilante' ); ?></th>
                                    <th style="width: 250px;"><?php esc_html_e( 'Reason', 'vigilante' ); ?></th>
                                    <th style="width: 120px;"><?php esc_html_e( 'Type', 'vigilante' ); ?></th>
                                    <th style="width: 80px;"><?php esc_html_e( 'Actions', 'vigilante' ); ?></th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php
                                foreach ( $last_results['suspicious'] as $item ) {
                                    $file_path = '';
                                    $file_reason = __( 'Unknown', 'vigilante' );
                                    $file_type = 'unknown';

                                    if ( is_array( $item ) ) {
                                        if ( isset( $item['file'] ) ) {
                                            $file_path = $item['file'];
                                        }
                                        if ( isset( $item['reason'] ) ) {
                                            $file_reason = $item['reason'];
                                        }
                                        if ( isset( $item['type'] ) ) {
                                            $file_type = $item['type'];
                                        }
                                    } else {
                                        $file_path = (string) $item;
                                    }
                                    if ( 'vigilante_self' === $file_type ) {
                                        $file_type = __( 'Vigilant (self)', 'vigilante' );
                                    } else {
                                        // A name a person can read, instead of the internal slug.
                                        $file_type = Vigilante_File_Integrity::finding_guidance( $file_type )['label'];
                                    }
                                    $vg_unchecked = $this->is_unchecked_ignore( $item, $vg_ignored_now );
                                    ?>
                                    <tr>
                                        <th scope="row" class="check-column"><?php if ( ! $vg_unchecked ) : ?><input type="checkbox" class="vigilante-fi-cb" autocomplete="off" value="<?php echo esc_attr( $file_path ); ?>"><?php endif; ?></th>
                                        <td><code style="color: #d63638;"><?php echo esc_html( $file_path ); ?></code><?php if ( in_array( (string) $file_path, $vg_folders_cut, true ) ) : ?><br><span class="description"><?php echo esc_html( $vg_cut_note ); ?></span><?php endif; ?><?php if ( $vg_unchecked ) : ?><br><span class="description"><?php echo esc_html( $vg_unchecked_texts['note'] ); ?></span><?php endif; ?></td>
                                        <td><?php echo esc_html( $file_reason ); ?></td>
                                        <td><?php echo esc_html( $file_type ); ?></td>
                                        <td><?php if ( $vg_unchecked ) : ?><?php echo esc_html( $vg_unchecked_texts['label'] ); ?><?php else : ?><button type="button" class="button button-small vigilante-ignore-file" data-file="<?php echo esc_attr( $file_path ); ?>"><?php esc_html_e( 'Ignore', 'vigilante' ); ?></button><?php endif; ?></td>
                                    </tr>
                                    <?php
                                }
                                ?>
                            </tbody>
                        </table>
                    </div>
                    <?php endif; ?>

                    <?php if ( ! empty( $last_results['extra'] ) ) : ?>
                    <div class="vigilante-file-list vigilante-extra-files vigilante-paginated-section" data-bulk-mode="ignore">
                        <h3 style="color: #b32d2e;"><?php esc_html_e( 'Extra Files', 'vigilante' ); ?></h3>
                        <p class="description"><?php esc_html_e( 'Files that are not part of WordPress, or of the plugin or theme they sit in. Many are legitimate, and an injected file looks the same from here, so confirm where each one comes from.', 'vigilante' ); ?></p>
                        <?php $this->render_fi_guidance( $last_results['extra'] ); ?>
                        <?php $this->render_unchecked_help( $last_results['extra'], $vg_ignored_now ); ?>
                        <div class="vigilante-fi-bulk-bar">
                            <button type="button" class="button vigilante-bulk-ignore" disabled><?php esc_html_e( 'Ignore selected', 'vigilante' ); ?></button>
                            <span class="vigilante-fi-bulk-count" aria-live="polite"></span>
                        </div>
                        <div class="vigilante-fi-pagination-wrap"></div>
                        <table class="wp-list-table widefat fixed striped vigilante-fi-paginated">
                            <thead>
                                <tr>
                                    <td class="manage-column column-cb check-column"><input type="checkbox" class="vigilante-fi-cb-all" autocomplete="off" aria-label="<?php esc_attr_e( 'Select all', 'vigilante' ); ?>"></td>
                                    <th><?php esc_html_e( 'File', 'vigilante' ); ?></th>
                                    <th style="width: 250px;"><?php esc_html_e( 'Reason', 'vigilante' ); ?></th>
                                    <th style="width: 120px;"><?php esc_html_e( 'Type', 'vigilante' ); ?></th>
                                    <th style="width: 80px;"><?php esc_html_e( 'Actions', 'vigilante' ); ?></th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php
                                foreach ( $last_results['extra'] as $item ) {
                                    $file_path = is_array( $item ) ? ( $item['file'] ?? '' ) : (string) $item;
                                    $file_reason = is_array( $item ) ? ( $item['reason'] ?? __( 'Unknown', 'vigilante' ) ) : __( 'Unknown', 'vigilante' );
                                    $file_type = is_array( $item ) ? ( $item['type'] ?? 'unknown' ) : 'unknown';
                                    if ( 'vigilante_self' === $file_type ) {
                                        $file_type = __( 'Vigilant (self)', 'vigilante' );
                                    } else {
                                        // A name a person can read, instead of the internal slug.
                                        $file_type = Vigilante_File_Integrity::finding_guidance( $file_type )['label'];
                                    }
                                    $vg_unchecked = $this->is_unchecked_ignore( $item, $vg_ignored_now );
                                    ?>
                                    <tr>
                                        <th scope="row" class="check-column"><?php if ( ! $vg_unchecked ) : ?><input type="checkbox" class="vigilante-fi-cb" autocomplete="off" value="<?php echo esc_attr( $file_path ); ?>"><?php endif; ?></th>
                                        <td><code style="color: #b32d2e;"><?php echo esc_html( $file_path ); ?></code><?php if ( in_array( (string) $file_path, $vg_folders_cut, true ) ) : ?><br><span class="description"><?php echo esc_html( $vg_cut_note ); ?></span><?php endif; ?><?php if ( $vg_unchecked ) : ?><br><span class="description"><?php echo esc_html( $vg_unchecked_texts['note'] ); ?></span><?php endif; ?></td>
                                        <td><?php echo esc_html( $file_reason ); ?></td>
                                        <td><?php echo esc_html( $file_type ); ?></td>
                                        <td><?php if ( $vg_unchecked ) : ?><?php echo esc_html( $vg_unchecked_texts['label'] ); ?><?php else : ?><button type="button" class="button button-small vigilante-ignore-file" data-file="<?php echo esc_attr( $file_path ); ?>"><?php esc_html_e( 'Ignore', 'vigilante' ); ?></button><?php endif; ?></td>
                                    </tr>
                                    <?php
                                }
                                ?>
                            </tbody>
                        </table>
                    </div>
                    <?php endif; ?>

                    <?php
                    // Split critical config files from regular modified files.
                    // Computed unconditionally so the three sub-sections that consume
                    // these arrays (Critical Config, Closed + Removed, Modified Files)
                    // can render independently and in the order the team picked.
                    $critical_modified = array();
                    $regular_modified  = array();
                    if ( $last_results && ! empty( $last_results['modified'] ) ) {
                        foreach ( $last_results['modified'] as $item ) {
                            if ( is_array( $item ) && isset( $item['type'] ) && 'critical_config' === $item['type'] ) {
                                $critical_modified[] = $item;
                            } else {
                                $regular_modified[] = $item;
                            }
                        }
                    }
                    // A missing file of Vigilant is critical, and the missing
                    // files of the generic scan have no table: it is listed with
                    // the modified files, or the tab said "All files passed" with
                    // a module deleted.
                    if ( $last_results && ! empty( $last_results['missing'] ) && is_array( $last_results['missing'] ) ) {
                        foreach ( $last_results['missing'] as $item ) {
                            if ( is_array( $item ) && 'vigilante_self' === ( $item['type'] ?? '' ) ) {
                                $regular_modified[] = $item;
                            }
                        }
                    }
                    ?>

                    <?php if ( ! empty( $critical_modified ) ) : ?>
                    <div class="vigilante-file-list vigilante-critical-config-files">
                        <h3 style="color: #e36210;"><?php esc_html_e( 'Critical config files modified', 'vigilante' ); ?></h3>
                        <p class="description">
                            <?php esc_html_e( 'These files changed since you last approved them. They are a common target for code injection, and they are also rewritten by cache, security and redirection plugins, often on every update. Review the changes and approve them if they belong to something you use: approving records the current content as the reference and does not touch the file. Vigilant\'s own blocks are excluded from this check, and Vigilant never restores these files by itself.', 'vigilante' ); ?>
                        </p>
                        <table class="wp-list-table widefat fixed striped">
                            <thead>
                                <tr>
                                    <th><?php esc_html_e( 'File', 'vigilante' ); ?></th>
                                    <th style="width: 200px;"><?php esc_html_e( 'Changes', 'vigilante' ); ?></th>
                                    <th style="width: 220px;"><?php esc_html_e( 'Actions', 'vigilante' ); ?></th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ( $critical_modified as $crit_item ) :
                                    $crit_file = $crit_item['file'] ?? '';
                                    $crit_baseline_size = $crit_item['baseline_size'] ?? 0;
                                    $crit_current_size = $crit_item['current_size'] ?? 0;
                                    $crit_diff = $crit_item['diff'] ?? array();
                                    $crit_id = sanitize_html_class( $crit_file );
                                    $added_count = is_array( $crit_diff ) ? count( $crit_diff['added'] ?? array() ) : 0;
                                    $removed_count = is_array( $crit_diff ) ? count( $crit_diff['removed'] ?? array() ) : 0;
                                    // The lines of a shared file are for whoever approves it. Results
                                    // stored before 2.11.8 on the main site still carry them, so the
                                    // screen asks too, not only the scan that wrote them.
                                    $diff_network     = ( is_array( $crit_diff ) && ! empty( $crit_diff['network'] ) ) || $this->critical_approval_locked();
                                    $diff_rescan      = is_array( $crit_diff ) && ! empty( $crit_diff['rescan'] );
                                    $diff_redaction   = is_array( $crit_diff ) && ! empty( $crit_diff['redaction'] );
                                    $diff_not_kept    = is_array( $crit_diff ) && ! empty( $crit_diff['not_kept'] );
                                    $diff_unavailable = $diff_network || ( is_array( $crit_diff ) && ! empty( $crit_diff['unavailable'] ) );
                                ?>
                                <tr>
                                    <td><code style="color: #e36210;"><?php echo esc_html( $crit_file ); ?></code></td>
                                    <td>
                                        <?php if ( ! $diff_unavailable ) : ?>
                                            <span style="color: #007017;">+<?php echo (int) $added_count; ?></span>
                                            <span style="color: #b32d2e;">-<?php echo (int) $removed_count; ?></span>
                                            <?php esc_html_e( 'lines', 'vigilante' ); ?><br>
                                        <?php endif; ?>
                                        <small style="color: #50575e;">
                                            <?php
                                            printf(
                                                /* translators: 1: baseline size, 2: current size */
                                                esc_html__( '%1$s &rarr; %2$s bytes', 'vigilante' ),
                                                esc_html( number_format_i18n( $crit_baseline_size ) ),
                                                esc_html( number_format_i18n( $crit_current_size ) )
                                            );
                                            ?>
                                        </small>
                                    </td>
                                    <td>
                                        <button type="button" class="button button-small vigilante-toggle-critical-content" data-target="vigilante-critical-content-<?php echo esc_attr( $crit_id ); ?>" data-label-show="<?php esc_attr_e( 'Review changes', 'vigilante' ); ?>" data-label-hide="<?php esc_attr_e( 'Hide changes', 'vigilante' ); ?>">
                                            <?php esc_html_e( 'Review changes', 'vigilante' ); ?>
                                        </button>
                                        <?php if ( $this->critical_approval_locked() ) : ?>
                                            <span class="description" style="display:block;margin-top:4px;">
                                                <?php echo esc_html( $this->critical_approval_notice() ); ?>
                                            </span>
                                        <?php else : ?>
                                            <button type="button" class="button button-small button-primary vigilante-approve-critical-file" data-file="<?php echo esc_attr( $crit_file ); ?>" data-seen="<?php echo esc_attr( (string) ( $crit_item['actual_hash'] ?? '' ) ); ?>">
                                                <?php esc_html_e( 'Approve', 'vigilante' ); ?>
                                            </button>
                                        <?php endif; ?>
                                    </td>
                                </tr>
                                <tr id="vigilante-critical-content-<?php echo esc_attr( $crit_id ); ?>" class="vigilante-critical-content-row" style="display:none;">
                                    <td colspan="3" style="padding: 0;">
                                        <div class="vigilante-critical-content" style="max-height: 400px; overflow: auto; background: #fff; padding: 10px; font-size: 12px; line-height: 1.5; font-family: Consolas, Monaco, monospace; border-top: 1px solid #c3c4c7;">
                                            <?php if ( $diff_network ) : ?>
                                                <p style="color: #50575e; font-style: italic; margin: 0;">
                                                    <?php esc_html_e( 'This file belongs to the whole network, so its line changes are only shown to network administrators, on the main site.', 'vigilante' ); ?>
                                                </p>
                                            <?php elseif ( $diff_rescan ) : ?>
                                                <p style="color: #50575e; font-style: italic; margin: 0;">
                                                    <?php esc_html_e( 'Run a new scan to see the line changes of this file.', 'vigilante' ); ?>
                                                </p>
                                            <?php elseif ( $diff_redaction ) : ?>
                                                <p style="color: #50575e; font-style: italic; margin: 0;">
                                                    <?php esc_html_e( 'The line changes of this file are not shown because a value in it could not be hidden safely. The change itself is still detected.', 'vigilante' ); ?>
                                                </p>
                                            <?php elseif ( $diff_not_kept ) : ?>
                                                <?php
                                                $vg_dropin       = Vigilante_File_Integrity::secrets_dropin_texts();
                                                $vg_dropin_event = (string) ( $crit_diff['event'] ?? 'changed' );
                                                ?>
                                                <p style="color: #50575e; font-style: italic; margin: 0;">
                                                    <?php echo esc_html( ( $vg_dropin[ $vg_dropin_event ] ?? $vg_dropin['changed'] ) . ' ' . ( empty( $crit_diff['loaded'] ) ? $vg_dropin['not_loaded'] : $vg_dropin['loaded'] ) . ' ' . $vg_dropin['not_kept'] ); ?>
                                                </p>
                                            <?php elseif ( $diff_unavailable ) : ?>
                                                <p style="color: #50575e; font-style: italic; margin: 0;">
                                                    <?php esc_html_e( 'Diff not available for this file (baseline was created before diff tracking was added). Approve to enable diff on future changes.', 'vigilante' ); ?>
                                                </p>
                                            <?php elseif ( empty( $crit_diff['added'] ) && empty( $crit_diff['removed'] ) ) : ?>
                                                <p style="color: #50575e; font-style: italic; margin: 0;">
                                                    <?php esc_html_e( 'No line-level changes detected (may be whitespace or reordering).', 'vigilante' ); ?>
                                                </p>
                                            <?php else : ?>
                                                <?php if ( ! empty( $crit_diff['removed'] ) ) : ?>
                                                    <?php foreach ( $crit_diff['removed'] as $rline ) : ?>
<div style="background: #fbeaea; color: #b32d2e; padding: 1px 4px; white-space: pre-wrap; word-wrap: break-word;"><span style="display: inline-block; width: 50px; color: #999; user-select: none;"><?php echo (int) $rline['line']; ?></span>- <?php echo esc_html( $rline['content'] ); ?></div>
                                                    <?php endforeach; ?>
                                                <?php endif; ?>
                                                <?php if ( ! empty( $crit_diff['added'] ) ) : ?>
                                                    <?php foreach ( $crit_diff['added'] as $aline ) : ?>
<div style="background: #e6f4e9; color: #007017; padding: 1px 4px; white-space: pre-wrap; word-wrap: break-word;"><span style="display: inline-block; width: 50px; color: #999; user-select: none;"><?php echo (int) $aline['line']; ?></span>+ <?php echo esc_html( $aline['content'] ); ?></div>
                                                    <?php endforeach; ?>
                                                <?php endif; ?>
                                            <?php endif; ?>
                                        </div>
                                    </td>
                                </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                    <?php endif; ?>

                    <?php if ( $has_closed ) : ?>
                    <div class="vigilante-file-list vigilante-closed-plugins">
                        <h3 id="vigilante-section-fi-closed-plugins" style="color: #d63638;"><?php esc_html_e( 'Closed + Removed Plugins', 'vigilante' ); ?></h3>
                        <p class="description" style="color: #d63638;">
                            <?php esc_html_e( '&#9888; Warning: These plugins have been closed in the WordPress.org repository. Closures usually indicate malware, security issues, guideline violations, or supply chain attacks. Uninstall and replace as soon as possible.', 'vigilante' ); ?>
                        </p>
                        <table class="wp-list-table widefat striped">
                            <thead>
                                <tr>
                                    <th><?php esc_html_e( 'Plugin', 'vigilante' ); ?></th>
                                    <th style="width: 70px;"><?php esc_html_e( 'Version', 'vigilante' ); ?></th>
                                    <th style="width: 90px;"><?php esc_html_e( 'State', 'vigilante' ); ?></th>
                                    <th style="width: 110px;"><?php esc_html_e( 'Closed date', 'vigilante' ); ?></th>
                                    <th><?php esc_html_e( 'Reason', 'vigilante' ); ?></th>
                                    <th style="width: 130px;"><?php esc_html_e( 'Detected', 'vigilante' ); ?></th>
                                    <th style="width: 90px;"><?php esc_html_e( 'Actions', 'vigilante' ); ?></th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ( $closed_plugins as $cp_slug => $cp_entry ) :
                                    $cp_state       = $cp_entry['state'] ?? '';
                                    $cp_state_label = 'closed' === $cp_state ? __( 'Closed', 'vigilante' ) : __( 'Removed', 'vigilante' );
                                    $cp_state_color = 'closed' === $cp_state ? '#d63638' : '#b32d2e';
                                    $cp_reason      = '';
                                    if ( ! empty( $cp_entry['closed_reason_text'] ) ) {
                                        $cp_reason = $cp_entry['closed_reason_text'];
                                    } elseif ( 'removed' === $cp_state ) {
                                        $cp_reason = __( 'Removed from repository (metadata hidden, typical of Security Issue closures)', 'vigilante' );
                                    }
                                    $cp_detected = isset( $cp_entry['first_detected'] ) ? (int) $cp_entry['first_detected'] : 0;
                                    ?>
                                    <tr>
                                        <td>
                                            <strong><?php echo esc_html( $cp_entry['name'] ?? $cp_slug ); ?></strong><br>
                                            <a href="<?php echo esc_url( 'https://wordpress.org/plugins/' . $cp_slug . '/' ); ?>" target="_blank" rel="noopener noreferrer"><code style="color: #50575e;"><?php echo esc_html( $cp_slug ); ?></code></a>
                                        </td>
                                        <td><?php echo esc_html( $cp_entry['version'] ?? '' ); ?></td>
                                        <td><span style="color: <?php echo esc_attr( $cp_state_color ); ?>; font-weight: 600;"><?php echo esc_html( $cp_state_label ); ?></span></td>
                                        <td><?php echo esc_html( $cp_entry['closed_date'] ?? '' ); ?></td>
                                        <td><?php echo esc_html( $cp_reason ); ?></td>
                                        <td>
                                            <?php echo $cp_detected > 0 ? esc_html( wp_date( $datetime_format, $cp_detected ) ) : '&mdash;'; ?>
                                        </td>
                                        <td>
                                            <button type="button" class="button button-small vigilante-ignore-closed-plugin" data-slug="<?php echo esc_attr( $cp_slug ); ?>">
                                                <?php esc_html_e( 'Ignore', 'vigilante' ); ?>
                                            </button>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                    <?php endif; ?>

                    <?php if ( ! empty( $regular_modified ) ) : ?>
                    <div class="vigilante-file-list vigilante-paginated-section" data-bulk-mode="ignore">
                        <h3><?php esc_html_e( 'Modified Files', 'vigilante' ); ?></h3>
                        <p class="description"><?php esc_html_e( 'These files do not match the copy WordPress.org publishes for the installed version.', 'vigilante' ); ?></p>
                        <?php $this->render_fi_guidance( $regular_modified ); ?>
                        <?php $this->render_unchecked_help( $regular_modified, $vg_ignored_now ); ?>
                        <div class="vigilante-fi-bulk-bar">
                            <button type="button" class="button vigilante-bulk-ignore" disabled><?php esc_html_e( 'Ignore selected', 'vigilante' ); ?></button>
                            <span class="vigilante-fi-bulk-count" aria-live="polite"></span>
                        </div>
                        <div class="vigilante-fi-pagination-wrap"></div>
                        <table class="wp-list-table widefat fixed striped vigilante-fi-paginated">
                            <thead>
                                <tr>
                                    <td class="manage-column column-cb check-column"><input type="checkbox" class="vigilante-fi-cb-all" autocomplete="off" aria-label="<?php esc_attr_e( 'Select all', 'vigilante' ); ?>"></td>
                                    <th><?php esc_html_e( 'File', 'vigilante' ); ?></th>
                                    <th style="width: 100px;"><?php esc_html_e( 'Type', 'vigilante' ); ?></th>
                                    <th style="width: 80px;"><?php esc_html_e( 'Actions', 'vigilante' ); ?></th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php
                                foreach ( $regular_modified as $item ) {
                                    $file_path = '';
                                    $file_type = 'unknown';

                                    if ( is_array( $item ) ) {
                                        if ( isset( $item['file'] ) ) {
                                            $file_path = $item['file'];
                                        }
                                        if ( isset( $item['type'] ) ) {
                                            $file_type = $item['type'];
                                        }
                                    } else {
                                        $file_path = (string) $item;
                                    }
                                    if ( 'vigilante_self' === $file_type ) {
                                        $file_type = __( 'Vigilant (self)', 'vigilante' );
                                    } else {
                                        // A name a person can read, instead of the internal slug.
                                        $file_type = Vigilante_File_Integrity::finding_guidance( $file_type )['label'];
                                    }
                                    $vg_unchecked = $this->is_unchecked_ignore( $item, $vg_ignored_now );
                                    ?>
                                    <tr>
                                        <th scope="row" class="check-column"><?php if ( ! $vg_unchecked ) : ?><input type="checkbox" class="vigilante-fi-cb" autocomplete="off" value="<?php echo esc_attr( $file_path ); ?>"><?php endif; ?></th>
                                        <td><code><?php echo esc_html( $file_path ); ?></code><?php if ( $vg_unchecked ) : ?><br><span class="description"><?php echo esc_html( $vg_unchecked_texts['note'] ); ?></span><?php endif; ?></td>
                                        <td><?php echo esc_html( $file_type ); ?></td>
                                        <td><?php if ( $vg_unchecked ) : ?><?php echo esc_html( $vg_unchecked_texts['label'] ); ?><?php else : ?><button type="button" class="button button-small vigilante-ignore-file" data-file="<?php echo esc_attr( $file_path ); ?>"><?php esc_html_e( 'Ignore', 'vigilante' ); ?></button><?php endif; ?></td>
                                    </tr>
                                    <?php
                                }
                                ?>
                            </tbody>
                        </table>
                    </div>
                    <?php endif; ?>

                    <?php
                    // "All files passed" is about every file, and Vigilant's own
                    // are files too: with the self-protection box in red or amber
                    // above, this line contradicted it (its findings no longer
                    // travel in the tables below).
                    $vg_self_alarm = in_array( $this->self_integrity_summary( $options )['tone'], array( 'critical', 'off', 'warning' ), true );
                    ?>
                    <?php if ( $last_results && ! $vg_self_alarm && 0 === $vg_hidden && empty( $critical_modified ) && empty( $regular_modified ) && empty( $last_results['suspicious'] ) && empty( $last_results['extra'] ) && ! $has_closed && ! $vg_scan_partial && empty( $vg_missing_core ) ) : ?>
                    <p class="vigilante-all-clear" style="color: #00a32a; font-weight: bold;">
                        <?php esc_html_e( 'Good job! Nothing to report in the files that were checked.', 'vigilante' ); ?>
                    </p>
                    <?php endif; ?>
                <?php endif; ?>
            </div>
            <?php if ( $vg_hidden > 0 ) : ?>
            <p class="vigilante-fi-shared-count">
                <?php
                printf(
                    /* translators: %s: number of findings */
                    esc_html( _n( 'There is %s more finding in files the network shares (core, plugins, themes and the root). A network administrator reviews it.', 'There are %s more findings in files the network shares (core, plugins, themes and the root). A network administrator reviews them.', $vg_hidden, 'vigilante' ) ),
                    esc_html( number_format_i18n( $vg_hidden ) )
                );
                ?>
            </p>
            <?php endif; ?>
            <?php endif; ?>
        </div>

        <?php if ( ! empty( $ignored_closed_plugins ) ) : ?>
        <?php
        /* translators: %s: number of closed or removed plugins being ignored. */
        $vg_ign_plugins_summary = sprintf( _n( '%s plugin', '%s plugins', count( $ignored_closed_plugins ), 'vigilante' ), number_format_i18n( count( $ignored_closed_plugins ) ) );
        ?>
        <div id="vigilante-section-fi-ignored-closed" class="vigilante-settings-section" data-vigilante-summary="<?php echo esc_attr( $vg_ign_plugins_summary ); ?>">
            <h2><?php esc_html_e( 'Ignored Closed + Removed Plugins', 'vigilante' ); ?></h2>
            <p class="description"><?php esc_html_e( 'These plugins remain closed/removed in WordPress.org but you have chosen to hide them from the main list and from email alerts. They are still installed on the site and still running their code &mdash; the silencing is purely cosmetic.', 'vigilante' ); ?></p>
            <table class="wp-list-table widefat fixed striped">
                <thead>
                    <tr>
                        <th><?php esc_html_e( 'Plugin', 'vigilante' ); ?></th>
                        <th style="width: 110px;"><?php esc_html_e( 'State', 'vigilante' ); ?></th>
                        <th style="width: 120px;"><?php esc_html_e( 'Closed date', 'vigilante' ); ?></th>
                        <th style="width: 130px;"><?php esc_html_e( 'Actions', 'vigilante' ); ?></th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ( $ignored_closed_plugins as $icp_slug => $icp_entry ) :
                        $icp_state       = $icp_entry['state'] ?? '';
                        $icp_state_label = 'closed' === $icp_state ? __( 'Closed', 'vigilante' ) : __( 'Removed', 'vigilante' );
                        ?>
                        <tr>
                            <td>
                                <strong><?php echo esc_html( $icp_entry['name'] ?? $icp_slug ); ?></strong><br>
                                <a href="<?php echo esc_url( 'https://wordpress.org/plugins/' . $icp_slug . '/' ); ?>" target="_blank" rel="noopener noreferrer"><code style="color: #50575e;"><?php echo esc_html( $icp_slug ); ?></code></a>
                            </td>
                            <td><?php echo esc_html( $icp_state_label ); ?></td>
                            <td><?php echo esc_html( $icp_entry['closed_date'] ?? '' ); ?></td>
                            <td>
                                <button type="button" class="button button-small vigilante-unignore-closed-plugin" data-slug="<?php echo esc_attr( $icp_slug ); ?>">
                                    <?php esc_html_e( 'Stop ignoring', 'vigilante' ); ?>
                                </button>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
            <p style="margin-top: 10px;">
                <button type="button" class="button vigilante-clear-ignored-closed-plugins"><?php esc_html_e( 'Clear All Ignored Closed + Removed Plugins', 'vigilante' ); ?></button>
            </p>
        </div>
        <?php endif; ?>

        <?php
        // Always shown, empty included (3.0.11): a section that vanished when the
        // list emptied read as the list being lost.
        $vg_ign_count = is_array( $ignored_files ) ? count( $ignored_files ) : 0;
        $vg_ign_files_summary = $vg_ign_count > 0
            /* translators: %s: number of files being ignored. */
            ? sprintf( _n( '%s file', '%s files', $vg_ign_count, 'vigilante' ), number_format_i18n( $vg_ign_count ) )
            : __( 'None', 'vigilante' );
        ?>
        <div id="vigilante-section-fi-ignored" class="vigilante-settings-section" data-vigilante-summary="<?php echo esc_attr( $vg_ign_files_summary ); ?>">
            <h2><?php esc_html_e( 'Ignored Files', 'vigilante' ); ?></h2>
            <p class="description"><?php esc_html_e( 'Each file is ignored as it was when you ignored it: its findings are hidden from scan results and email notifications, and they come back if the file changes, goes away or comes back, and the next scan takes it off this list. Files ignored with an earlier version of Vigilant show once more, to be ignored again. To stop watching a file or a folder for good, add it to Excluded Paths instead.', 'vigilante' ); ?></p>
            <p class="vigilante-ignored-empty"<?php echo $vg_ign_count > 0 ? ' hidden' : ''; ?>><?php esc_html_e( 'No files are ignored.', 'vigilante' ); ?></p>
            <?php if ( $vg_ign_count > 0 ) : ?>
            <div class="vigilante-paginated-section" data-bulk-mode="unignore">
                <div class="vigilante-fi-bulk-bar">
                    <button type="button" class="button vigilante-bulk-unignore" disabled><?php esc_html_e( 'Stop ignoring selected', 'vigilante' ); ?></button>
                    <span class="vigilante-fi-bulk-count" aria-live="polite"></span>
                </div>
                <div class="vigilante-fi-pagination-wrap"></div>
                <table class="wp-list-table widefat fixed striped vigilante-fi-paginated">
                <thead>
                    <tr>
                        <td class="manage-column column-cb check-column"><input type="checkbox" class="vigilante-fi-cb-all" autocomplete="off" aria-label="<?php esc_attr_e( 'Select all', 'vigilante' ); ?>"></td>
                        <th><?php esc_html_e( 'File', 'vigilante' ); ?></th>
                        <th style="width: 120px;"><?php esc_html_e( 'Actions', 'vigilante' ); ?></th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ( $ignored_files as $file ) : ?>
                    <tr>
                        <th scope="row" class="check-column"><input type="checkbox" class="vigilante-fi-cb" autocomplete="off" value="<?php echo esc_attr( $file ); ?>"></th>
                        <td><code><?php echo esc_html( $file ); ?></code></td>
                        <td><button type="button" class="button button-small vigilante-unignore-file" data-file="<?php echo esc_attr( $file ); ?>"><?php esc_html_e( 'Stop ignoring', 'vigilante' ); ?></button></td>
                    </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
            </div>
            <p style="margin-top: 10px;">
                <button type="button" class="button vigilante-clear-ignored"><?php echo esc_html( self::clear_ignored_label( $vg_ign_count ) ); ?></button>
            </p>
            <?php endif; ?>
        </div>
        <?php
    }

    /**
     * The label of the button that empties the whole ignore list, with how
     * many files it takes off: the selection bar sits right above it, and an
     * unnamed "Clear All" was easy to press for "the selected ones".
     *
     * @param int $count Files on the list.
     * @return string
     */
    private static function clear_ignored_label( $count ) {
        $count = (int) $count;
        return 1 === $count
            ? __( 'Stop ignoring the only file', 'vigilante' )
            /* translators: %s: number of files on the ignore list. */
            : sprintf( _n( 'Stop ignoring all %s file', 'Stop ignoring all %s files', $count, 'vigilante' ), number_format_i18n( $count ) );
    }

    /**
     * The confirmation of that button, with the count. Read by the admin
     * script as it is: a copy of the script cached from before 3.0.11 still
     * shows it right.
     *
     * @return string
     */
    private static function clear_ignored_confirm() {
        $count = Vigilante_File_Integrity::stored_get( 'vigilante_ignored_files', array() );
        $count = is_array( $count ) ? count( $count ) : 0;
        return 1 === $count
            ? __( 'Stop ignoring the only file on the list? Its findings will appear in scan results again.', 'vigilante' )
            /* translators: %s: number of files on the ignore list. */
            : sprintf( _n( 'Stop ignoring all %s file on the list, not only the selected ones? Their findings will appear in scan results again.', 'Stop ignoring all %s files on the list, not only the selected ones? Their findings will appear in scan results again.', $count, 'vigilante' ), number_format_i18n( $count ) );
    }

    /**
     * Leave a line in the activity log for every change to the ignore list,
     * with how many files and which: until 3.0.11 nothing recorded it, and an
     * emptied list could not be told from a lost one.
     *
     * @param string $event   ignored, unignored or cleared.
     * @param array  $files   The paths.
     */
    private function log_ignore_list_change( $event, $files ) {
        if ( ! $this->activity_log ) {
            return;
        }
        $files = array_values( array_filter( array_map( 'strval', (array) $files ) ) );
        $count = count( $files );
        if ( 0 === $count ) {
            return;
        }
        $shown = implode( ', ', array_slice( $files, 0, 10 ) ) . ( $count > 10 ? ', …' : '' );
        if ( 'ignored' === $event ) {
            /* translators: 1: number of files, 2: comma separated paths. */
            $message = _n( 'File Integrity: %1$s file ignored as it is now: %2$s', 'File Integrity: %1$s files ignored as they are now: %2$s', $count, 'vigilante' );
        } elseif ( 'cleared' === $event ) {
            /* translators: 1: number of files, 2: comma separated paths. */
            $message = _n( 'File Integrity: the whole ignore list was emptied (%1$s file): %2$s', 'File Integrity: the whole ignore list was emptied (%1$s files): %2$s', $count, 'vigilante' );
        } else {
            /* translators: 1: number of files, 2: comma separated paths. */
            $message = _n( 'File Integrity: %1$s file taken off the ignore list: %2$s', 'File Integrity: %1$s files taken off the ignore list: %2$s', $count, 'vigilante' );
        }
        $this->activity_log->log(
            'settings',
            'file_ignore_list_' . $event,
            sprintf( $message, number_format_i18n( $count ), $shown ),
            array(
                'count' => $count,
                'files' => array_slice( $files, 0, 50 ),
            ),
            'info'
        );
    }

    /**
     * Render sidebar with promotional widgets
     */
    private function render_sidebar() {
        $promo_banner = new Vigilante_Promo_Banner( 'vigilante' );
        $promo_banner->render();
    }

    /**
     * AJAX: Download a ZIP backup of the critical config files.
     *
     * Streams wp-config.php and .htaccess (and robots.txt if present) as a
     * downloadable archive. Config backups are no longer left as files under the
     * web root, so this hands the admin the archive directly.
     */
    public function ajax_download_files_backup() {
        check_ajax_referer( 'vigilante_admin_nonce', 'nonce' );

        if ( ! current_user_can( 'manage_options' ) ) {
            wp_die( esc_html__( 'Permission denied.', 'vigilante' ), 403 );
        }

        // The archive carries wp-config.php, which a whole network shares. On a
        // network manage_options is held by every subsite administrator, so the
        // same gate the writers use applies here.
        if ( ! Vigilante_Settings::can_write_shared_files() ) {
            wp_die( esc_html( Vigilante_Settings::get_shared_files_notice() ), 403 );
        }

        $backup_manager = new Vigilante_Backup_Manager();
        $result         = $backup_manager->stream_files_zip();

        // stream_files_zip() exits on success; only a WP_Error returns here.
        if ( is_wp_error( $result ) ) {
            wp_die( esc_html( $result->get_error_message() ), 500 );
        }
    }

    /**
     * AJAX: Save settings
     */
    public function ajax_save_settings() {
        check_ajax_referer( 'vigilante_admin_nonce', 'nonce' );

        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( __( 'Permission denied.', 'vigilante' ) );
        }

        $section = isset( $_POST['section'] ) ? sanitize_key( $_POST['section'] ) : '';
        
        // Handle $_POST['data'] based on type
        if ( isset( $_POST['data'] ) && is_array( $_POST['data'] ) ) {
            $data = map_deep( wp_unslash( $_POST['data'] ), 'sanitize_text_field' );
        } elseif ( isset( $_POST['data'] ) ) {
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
            $raw_data = wp_unslash( $_POST['data'] );
            parse_str( $raw_data, $data );
            $data = $this->sanitize_posted_settings( $data );
        } else {
            $data = array();
        }

        if ( empty( $section ) ) {
            wp_send_json_error( __( 'Invalid section.', 'vigilante' ) );
        }

        // Check if 2FA is being enabled or method changed (for notification sending)
        $send_2fa_notification = false;
        $send_login_url_notification = false;
        
        if ( 'login_security' === $section ) {
            // Read old state from DB
            $db_options = Vigilante_Settings::get_stored( array() );
            $old_2fa_enabled = ! empty( $db_options['login_security']['two_factor']['enabled'] );
            $old_method = $db_options['login_security']['two_factor']['method'] ?? 'email';
            
            // Check new state from submitted data
            $new_2fa_enabled = false;
            $notify_on_enable = false;
            $new_method = isset( $data['login_security']['two_factor']['method'] ) 
                ? sanitize_key( $data['login_security']['two_factor']['method'] ) 
                : 'email';
            
            if ( isset( $data['login_security']['two_factor']['enabled'] ) ) {
                $new_2fa_enabled = filter_var( $data['login_security']['two_factor']['enabled'], FILTER_VALIDATE_BOOLEAN );
            }
            if ( isset( $data['login_security']['two_factor']['notify_on_enable'] ) ) {
                $notify_on_enable = filter_var( $data['login_security']['two_factor']['notify_on_enable'], FILTER_VALIDATE_BOOLEAN );
            }
            
            // Send notification if:
            // 1. 2FA is being enabled (was off, now on) OR
            // 2. Method changed while 2FA is enabled
            if ( $notify_on_enable && $new_2fa_enabled ) {
                if ( ! $old_2fa_enabled || ( $old_2fa_enabled && $old_method !== $new_method ) ) {
                    $send_2fa_notification = true;
                }
            }

            // Check if login URL changed and notification is enabled
            $old_login_url = $db_options['login_security']['custom_login_url'] ?? '';
            $new_login_url = isset( $data['login_security']['custom_login_url'] )
                ? sanitize_title( $data['login_security']['custom_login_url'] )
                : '';
            $notify_on_url_change = isset( $data['login_security']['notify_on_login_url_change'] )
                ? filter_var( $data['login_security']['notify_on_login_url_change'], FILTER_VALIDATE_BOOLEAN )
                : false;

            if ( $notify_on_url_change && ! empty( $new_login_url ) && $new_login_url !== $old_login_url ) {
                $send_login_url_notification = true;
            }
        }
        
        // Get defaults
        $defaults = $this->settings->get_default_options();

        // Read ONLY saved options from database (not merged with defaults)
        $saved_options = Vigilante_Settings::get_stored( array() );

        // What is stored before this request changes anything: the shared file
        // settings this user may not change are put back from here (2.11.6).
        $stored_options = $saved_options;
        $locked         = Vigilante_Settings::get_locked_file_settings();

        if ( isset( $locked[ $section ] ) && true === $locked[ $section ] ) {
            wp_send_json_error( Vigilante_Settings::get_shared_files_notice() );
        }

        // A module switch is a single key, so refusing says more than a success
        // that changed nothing, and the dashboard puts the toggle back.
        if ( 'modules' === $section && isset( $locked['modules'], $data['modules'] ) && is_array( $locked['modules'] ) && is_array( $data['modules'] ) ) {
            foreach ( array_keys( $data['modules'] ) as $vg_module ) {
                if ( in_array( sanitize_key( $vg_module ), $locked['modules'], true ) ) {
                    // Login Security writes no file: it is locked for the
                    // login screen of the subsites (L4, phase 5).
                    wp_send_json_error( 'login_security' === sanitize_key( $vg_module ) ? self::login_module_lock_note() : Vigilante_Settings::get_shared_files_notice() );
                }
            }
        }

        $rejected_ips     = array();
        $rejected_proxies = array();
        $own_site_ips     = array();
        $ua_rejected      = array();
        $ua_warned        = array();

        // Handle modules
        if ( 'modules' === $section && isset( $data['modules'] ) ) {
            if ( ! isset( $saved_options['modules'] ) ) {
                $saved_options['modules'] = array();
            }
            foreach ( $data['modules'] as $module => $enabled ) {
                $module = sanitize_key( $module );
                $saved_options['modules'][ $module ] = in_array( $enabled, array( '1', 1, 'true', true ), true );
            }
            // Clear active preset when modules change
            update_option( 'vigilante_active_preset', '' );
        } else {
            // Process primary section
            if ( isset( $data[ $section ] ) && is_array( $data[ $section ] ) ) {
                $section_defaults = isset( $defaults[ $section ] ) ? $defaults[ $section ] : array();
                $current_section = isset( $saved_options[ $section ] ) ? $saved_options[ $section ] : array();
                
                // Process the submitted data
                $processed = $this->process_section_data( $data[ $section ], $section_defaults, $current_section, '', $section );

                // The IP boxes are free text and, until 2.9.9, whatever was typed
                // went straight into the option. An entry the matcher can never
                // match still sits in a security list looking like protection,
                // so the ones that cannot match are dropped and reported back
                // instead of being stored in silence.
                $rejected_ips = $this->filter_ip_lists( $section, $processed, $rejected_proxies, $own_site_ips );

                // A User-Agent blacklist line that normal browsers, the person
                // saving or WordPress itself also send would lock people or the
                // site out (B123). This is the explicit save of the tab, so a
                // stored line of that kind goes too, and the notice says so.
                if ( 'firewall' === $section && isset( $processed['ua_blacklist'] ) && is_array( $processed['ua_blacklist'] ) ) {
                    if ( ! class_exists( 'Vigilante_UA_Utils' ) ) {
                        require_once VIGILANTE_INCLUDES_DIR . 'class-ua-utils.php';
                    }
                    $ua_split = Vigilante_UA_Utils::filter_blacklist(
                        $processed['ua_blacklist'],
                        isset( $stored_options['firewall']['ua_blacklist'] ) ? (array) $stored_options['firewall']['ua_blacklist'] : array(),
                        Vigilante_UA_Utils::current_user_agent(),
                        true
                    );
                    $processed['ua_blacklist'] = $ua_split['kept'];
                    $ua_rejected               = $ua_split['rejected'];
                    $ua_warned                 = $ua_split['warned'];
                }

                // Save the processed section
                $saved_options[ $section ] = $processed;
                
                // Clear active preset when any section settings change
                update_option( 'vigilante_active_preset', '' );
            }
        }

        // Clear cache before saving
        Vigilante_Settings::flush_stored_cache();
        
        $saved_options = Vigilante_Settings::keep_locked_file_settings( $saved_options, $stored_options );

        // Save to database
        $this->store_from_screen( $saved_options );
        $store_report = Vigilante_Settings::last_store_report();
        
        // Clear the settings cache
        $this->settings->clear_cache();

        // Apply changes based on section
        $this->apply_section_changes( $section, $saved_options );

        // Send 2FA notifications after settings are saved
        $notification_result = null;
        if ( $send_2fa_notification ) {
            $notification_result = $this->send_2fa_enable_notifications();
        }

        // Send login URL notifications after settings are saved, and only
        // when the address that was stored is a new one: a request can carry a
        // new value that the save then kept as it was (a locked field, L4 of
        // the 3.1.0 sketches, or one store() refused), and the users would be
        // told of a change that did not happen.
        $login_url_result = null;
        if ( $send_login_url_notification ) {
            $vg_saved_login = $this->settings->get_section( 'login_security' );
            $vg_saved_slug  = ( isset( $vg_saved_login['custom_login_url'] ) && is_string( $vg_saved_login['custom_login_url'] ) ) ? sanitize_title( $vg_saved_login['custom_login_url'] ) : '';

            if ( $vg_saved_slug === sanitize_title( (string) $old_login_url ) ) {
                $send_login_url_notification = false;
            }
        }
        if ( $send_login_url_notification ) {
            $login_url_result = $this->send_login_url_notifications();
        }

        // Build success message
        $message = __( 'Settings saved successfully.', 'vigilante' );
        
        if ( $notification_result && $notification_result['sent'] > 0 ) {
            $message .= ' ' . sprintf(
                /* translators: %d: Number of emails sent */
                _n(
                    '2FA notification sent to %d user.',
                    '2FA notifications sent to %d users.',
                    $notification_result['sent'],
                    'vigilante'
                ),
                $notification_result['sent']
            );
        }

        if ( $login_url_result && $login_url_result['sent'] > 0 ) {
            $message .= ' ' . sprintf(
                /* translators: %d: Number of emails sent */
                _n(
                    'Login URL notification sent to %d user.',
                    'Login URL notifications sent to %d users.',
                    $login_url_result['sent'],
                    'vigilante'
                ),
                $login_url_result['sent']
            );
        }

        if ( ! empty( $rejected_ips ) ) {
            $message .= ' ' . sprintf(
                /* translators: %s: comma separated list of the entries that were not saved. */
                _n(
                    'This entry is not a valid IP, CIDR range or wildcard, so it was not saved: %s',
                    'These entries are not valid IPs, CIDR ranges or wildcards, so they were not saved: %s',
                    count( $rejected_ips ),
                    'vigilante'
                ),
                implode( ', ', array_map( 'esc_html', $rejected_ips ) )
            );
        }

        if ( ! empty( $rejected_proxies ) ) {
            $message .= ' ' . sprintf(
                /* translators: %s: comma separated list of the trusted proxy entries that were not saved. */
                _n(
                    'A trusted proxy must be an exact IP or a CIDR range, not a wildcard, so this entry was not saved: %s',
                    'A trusted proxy must be an exact IP or a CIDR range, not a wildcard, so these entries were not saved: %s',
                    count( $rejected_proxies ),
                    'vigilante'
                ),
                implode( ', ', array_map( 'esc_html', $rejected_proxies ) )
            );
        }

        // What there is to say about wp-config.php and .htaccess travels apart
        // from the message, and the page shows it in notices of its own.
        $toggled      = ( 'modules' === $section && isset( $data['modules'] ) && is_array( $data['modules'] ) ) ? array_map( 'sanitize_key', array_keys( $data['modules'] ) ) : array();
        $file_notices = $this->save_file_notices( $section, $toggled );

        // What was left out of the blacklist goes in the second notice, which
        // stays on screen: the message says what was saved.
        if ( ! empty( $own_site_ips ) ) {
            $own_notice = esc_html(
                sprintf(
                    /* translators: %s: comma separated list of the blacklist entries that were not saved. */
                    _n(
                        'This blacklist entry matches an address of this site, and blocking it would stop WordPress from reaching itself (WP-Cron, the REST API test of Site Health), so it was not saved: %s',
                        'These blacklist entries match an address of this site, and blocking them would stop WordPress from reaching itself (WP-Cron, the REST API test of Site Health), so they were not saved: %s',
                        count( $own_site_ips ),
                        'vigilante'
                    ),
                    implode( ', ', $own_site_ips )
                )
            );
            $file_notices['not_written'] = isset( $file_notices['not_written'] ) ? $file_notices['not_written'] . '<br>' . $own_notice : $own_notice;
        }

        // The User-Agent blacklist lines left out, and the ones stored with a
        // warning, each with the reason (B123).
        $ua_notice = $this->ua_blacklist_notice( $ua_rejected, $ua_warned );
        if ( '' !== $ua_notice ) {
            $file_notices['not_written'] = isset( $file_notices['not_written'] ) ? $file_notices['not_written'] . '<br>' . $ua_notice : $ua_notice;
        }

        // On a migrated network, the network settings a site administrator
        // sent were not stored (Vigilante_Settings::store()). Said in the notice
        // that stays, apart from the message that says what was saved; the
        // paths go to the script (3.1.0).
        if ( ! empty( $store_report['refused'] ) ) {
            $refused_notice              = esc_html( Vigilante_Settings::get_network_refused_notice() );
            $file_notices['not_written'] = isset( $file_notices['not_written'] ) ? $file_notices['not_written'] . '<br>' . $refused_notice : $refused_notice;
            $file_notices['network_refused'] = array_values( $store_report['refused'] );
        }

        // The box shows what is stored, not what was typed: the page does not
        // reload, so the script swaps in the list and its status as saved.
        if ( 'firewall' === $section && isset( $saved_options['firewall']['ua_blacklist'] ) && is_array( $saved_options['firewall']['ua_blacklist'] ) ) {
            $file_notices['ua_blacklist']        = array_values( $saved_options['firewall']['ua_blacklist'] );
            $file_notices['ua_blacklist_status'] = $this->ua_blacklist_status_html( $saved_options['firewall']['ua_blacklist'] );
        }

        if ( ! empty( $file_notices ) ) {
            wp_send_json_success( array_merge( array( 'message' => $message ), $file_notices ) );
        }

        wp_send_json_success( $message );
    }

    /**
     * The second notice of a Firewall save, for the User-Agent blacklist
     *
     * @since 3.0.11
     *
     * @param array $rejected Lines not stored, from Vigilante_UA_Utils::filter_blacklist().
     * @param array $warned   Lines stored with a warning.
     * @return string HTML, every value escaped here; '' when there is nothing to say.
     */
    private function ua_blacklist_notice( $rejected, $warned ) {
        $parts = array();

        if ( ! empty( $rejected ) ) {
            $lines = array();
            foreach ( $rejected as $entry ) {
                $lines[] = '<code>' . esc_html( Vigilante_UA_Utils::short( $entry['line'] ) ) . '</code> ' . esc_html( Vigilante_UA_Utils::explain( $entry ) );
            }
            $parts[] = esc_html(
                sprintf(
                    /* translators: %d: number of lines that were not saved. */
                    _n(
                        '%d line of the User-Agent blacklist was not saved:',
                        '%d lines of the User-Agent blacklist were not saved:',
                        count( $rejected ),
                        'vigilante'
                    ),
                    count( $rejected )
                )
            ) . '<br>' . implode( '<br>', $lines );
        }

        if ( ! empty( $warned ) ) {
            $lines = array();
            foreach ( $warned as $entry ) {
                $lines[] = '<code>' . esc_html( Vigilante_UA_Utils::short( $entry['line'] ) ) . '</code> ' . esc_html( Vigilante_UA_Utils::explain( $entry ) );
            }
            $parts[] = esc_html(
                sprintf(
                    /* translators: %d: number of lines saved with a warning. */
                    _n(
                        '%d line of the User-Agent blacklist was saved with a warning:',
                        '%d lines of the User-Agent blacklist were saved with a warning:',
                        count( $warned ),
                        'vigilante'
                    ),
                    count( $warned )
                )
            ) . '<br>' . implode( '<br>', $lines );
        }

        return implode( '<br>', $parts );
    }

    /**
     * What the stored User-Agent blacklist blocks, under its box
     *
     * Only the stored lines that normal browsers or WordPress itself also
     * send: they keep applying until the tab is saved (B123).
     *
     * @since 3.0.11
     *
     * @param array $stored Stored blacklist.
     * @return string HTML, every value escaped here; '' when no line blocks people.
     */
    private function ua_blacklist_status_html( $stored ) {
        if ( ! class_exists( 'Vigilante_UA_Utils' ) ) {
            require_once VIGILANTE_INCLUDES_DIR . 'class-ua-utils.php';
        }

        $found = Vigilante_UA_Utils::stored_lines_blocking_people( $stored );
        if ( empty( $found ) ) {
            return '';
        }

        $html  = '<div class="notice notice-error inline vigilante-ua-blacklist-flag"><p><strong>';
        $html .= esc_html(
            sprintf(
                /* translators: %d: number of saved lines. */
                _n(
                    '%d saved line blocks people and still applies:',
                    '%d saved lines block people and still apply:',
                    count( $found ),
                    'vigilante'
                ),
                count( $found )
            )
        );
        $html .= '</strong></p><ul>';
        foreach ( $found as $entry ) {
            $html .= '<li><code>' . esc_html( Vigilante_UA_Utils::short( $entry['line'] ) ) . '</code> ' . esc_html( Vigilante_UA_Utils::explain( $entry ) ) . '</li>';
        }
        $html .= '</ul><p>' . esc_html__( 'Saving this tab again leaves out every line listed here.', 'vigilante' ) . '</p></div>';

        return $html;
    }

    /**
     * Keep only the IP patterns the matcher can actually match
     *
     * @since 2.9.9
     *
     * Since 3.0.9 it also keeps out of the blacklist the entries that match
     * an address of this site, and hands them back in $own_site (B104).
     *
     * @param string $section          Section being saved.
     * @param array  $processed        Section data, edited in place.
     * @param array  $rejected_proxies Trusted proxy entries that were dropped.
     * @param array  $own_site         Blacklist entries dropped because they match an address of this site.
     * @return array Entries that were dropped, for the message back to the user.
     */
    private function filter_ip_lists( $section, &$processed, &$rejected_proxies = array(), &$own_site = array() ) {
        $rejected_proxies = array();
        $own_site         = array();

        // Trusted proxies feed an identity decision, so only exact addresses and
        // CIDR ranges belong there: a wildcard is stripped with its own message,
        // never stored looking effective. The matcher ignores it anyway (see
        // Vigilante_IP_Utils::in_list_ip_or_cidr), this stops it persisting.
        if ( 'firewall' === $section && isset( $processed['trusted_proxies'] ) && is_array( $processed['trusted_proxies'] ) ) {
            $split                          = Vigilante_IP_Utils::split_list_ip_or_cidr( $processed['trusted_proxies'] );
            $processed['trusted_proxies']   = $split['valid'];
            $rejected_proxies               = $split['rejected'];
        }

        $lists = array(
            'firewall'       => array( 'ip_whitelist', 'ip_blacklist' ),
            'login_security' => array( 'ip_whitelist' ),
        );

        if ( ! isset( $lists[ $section ] ) ) {
            return array();
        }

        $rejected = array();

        foreach ( $lists[ $section ] as $key ) {
            if ( ! isset( $processed[ $key ] ) || ! is_array( $processed[ $key ] ) ) {
                continue;
            }

            $split             = Vigilante_IP_Utils::split_list( $processed[ $key ] );
            $processed[ $key ] = $split['valid'];
            $rejected          = array_merge( $rejected, $split['rejected'] );
        }

        // The requests WordPress sends to itself come from an address of the
        // site, and the blacklist is checked before anything else, so an entry
        // that matches one stopped WP-Cron and failed the REST API test of
        // Site Health with nothing on screen to say why.
        if ( 'firewall' === $section && ! empty( $processed['ip_blacklist'] ) && is_array( $processed['ip_blacklist'] ) ) {
            $own_site = Vigilante_IP_Utils::entries_matching( $processed['ip_blacklist'], Vigilante_IP_Utils::own_site_addresses() );
            if ( ! empty( $own_site ) ) {
                $processed['ip_blacklist'] = array_values( array_diff( $processed['ip_blacklist'], $own_site ) );
            }
        }

        return array_values( array_unique( $rejected ) );
    }

    /**
     * Send 2FA enable notifications to users
     *
     * @return array Result with 'sent' and 'failed' counts.
     */
    private function send_2fa_enable_notifications() {
        $result = array(
            'sent'   => 0,
            'failed' => 0,
        );
        
        // Get settings for roles and method
        $login_security = $this->settings->get_section( 'login_security' );
        $two_factor = isset( $login_security['two_factor'] ) ? $login_security['two_factor'] : array();
        $roles  = isset( $two_factor['enforced_roles'] ) ? $two_factor['enforced_roles'] : array( 'administrator' );
        $method = isset( $two_factor['method'] ) ? $two_factor['method'] : 'email';
        
        if ( empty( $roles ) ) {
            $roles = array( 'administrator' );
        }
        
        $excluded = isset( $two_factor['excluded_users'] ) ? array_map( 'absint', $two_factor['excluded_users'] ) : array();
        
        // Get users with these roles
        $args = array(
            'role__in' => $roles,
        );
        if ( ! empty( $excluded ) ) {
            // phpcs:ignore WordPressVIPMinimum.Performance.WPQueryParams.PostNotIn_exclude -- Small excluded users list from settings.
            $args['exclude'] = $excluded;
        }
        $users = get_users( $args );
        
        if ( empty( $users ) ) {
            return $result;
        }
        
        $site_name = get_bloginfo( 'name' );
        $from_name = ! empty( $two_factor['email_from_name'] ) ? $two_factor['email_from_name'] : $site_name;
        
        if ( 'totp' === $method ) {
            // Use TOTP class for styled HTML emails
            if ( ! class_exists( 'Vigilante_Two_Factor_TOTP' ) ) {
                require_once VIGILANTE_INCLUDES_DIR . 'class-two-factor-totp.php';
            }
            $totp = new Vigilante_Two_Factor_TOTP( $this->settings, $this->database, $this->activity_log );
            
            foreach ( $users as $user ) {
                // Skip users who already have TOTP configured
                $totp_data = $this->database->get_totp_data( $user->ID );
                if ( $totp_data && ! empty( $totp_data['is_configured'] ) ) {
                    continue;
                }
                
                $sent = $totp->send_activation_email( $user, $site_name, $from_name );
                
                if ( $sent ) {
                    $this->database->mark_2fa_notified( $user->ID );
                    $result['sent']++;
                } else {
                    $result['failed']++;
                }
            }
        } else {
            // Email method - use existing email 2FA class
            if ( ! class_exists( 'Vigilante_Two_Factor_Email' ) ) {
                require_once VIGILANTE_INCLUDES_DIR . 'class-two-factor-email.php';
            }
            $email_2fa = new Vigilante_Two_Factor_Email( $this->settings, $this->database, $this->activity_log );
            return $email_2fa->send_activation_notifications( false );
        }
        
        return $result;
    }

    /**
     * Send login URL change notifications to users with admin access
     *
     * @return array Result with 'sent' and 'failed' counts.
     */
    private function send_login_url_notifications() {
        $login_options = $this->settings->get_section( 'login_security' );
        $custom_url    = ! empty( $login_options['custom_login_url'] ) ? sanitize_title( $login_options['custom_login_url'] ) : '';

        if ( empty( $custom_url ) ) {
            return array( 'sent' => 0, 'failed' => 0 );
        }

        $login_url = home_url( $custom_url . '/' );
        $site_name = get_bloginfo( 'name' );

        $admin_roles = array( 'administrator', 'editor', 'author', 'contributor' );
        $users = get_users( array( 'role__in' => $admin_roles ) );

        if ( empty( $users ) ) {
            return array( 'sent' => 0, 'failed' => 0 );
        }

        $subject = sprintf(
            /* translators: %s: Site name */
            __( '[%s] Your login URL has changed', 'vigilante' ),
            $site_name
        );

        $body  = Vigilante_Email_Template::p( __( 'The login URL for the admin area has been changed. Please save the new URL below and use it from now on.', 'vigilante' ) );
        $body .= Vigilante_Email_Template::url_box( $login_url, __( 'Your new login URL:', 'vigilante' ) );
        $body .= Vigilante_Email_Template::alert_box( __( 'The old login address (wp-login.php) will no longer work.', 'vigilante' ) );
        $body .= Vigilante_Email_Template::button( $login_url, __( 'Go to login', 'vigilante' ) );

        $sent   = 0;
        $failed = 0;

        foreach ( $users as $user ) {
            $result = Vigilante_Email_Template::send(
                $user->user_email,
                $subject,
                __( 'Login URL changed', 'vigilante' ),
                $body
            );
            if ( $result ) {
                $sent++;
            } else {
                $failed++;
            }
        }

        if ( $this->activity_log ) {
            $this->activity_log->log(
                'login',
                'login_url_notified',
                sprintf(
                    /* translators: 1: Sent count, 2: Failed count */
                    __( 'Login URL notification sent on save: %1$d sent, %2$d failed', 'vigilante' ),
                    $sent,
                    $failed
                )
            );
        }

        return array( 'sent' => $sent, 'failed' => $failed );
    }

    /**
     * Sanitize the settings a tab posted, once the serialized form is parsed
     *
     * Every value goes through sanitize_textarea_field() except the lists of
     * file paths (Vigilante_Settings::path_list_keys()). That one deletes every
     * %XX octet and, when it finds one, collapses repeated spaces, so an
     * exclusion for a folder called foto%20x was saved as fotox and excluded
     * nothing (measured on 1 oct 2026 against 3.0.1). The paths are read as
     * paths before the generic sanitizer runs and put back after it.
     *
     * @since 3.0.2
     *
     * @param array $data Parsed form: section => key => value.
     * @return array
     */
    private function sanitize_posted_settings( $data ) {
        $paths = Vigilante_Settings::take_path_lists( $data );
        $data  = map_deep( $data, 'sanitize_textarea_field' );

        return Vigilante_Settings::restore_path_lists( $data, $paths );
    }

    /**
     * Sanitize an imported settings file, once it is decoded
     *
     * Same rule as sanitize_posted_settings(): the lists of paths keep what the
     * export wrote, so an exclusion survives an export and an import.
     *
     * @since 3.0.2
     *
     * @param array $imported Decoded export.
     * @return array
     */
    private function sanitize_imported_settings( $imported ) {
        $paths = Vigilante_Settings::take_path_lists( $imported );
        $imported = map_deep( $imported, 'sanitize_text_field' );

        return Vigilante_Settings::restore_path_lists( $imported, $paths );
    }

    /**
     * Process section data maintaining proper types from defaults
     *
     * @param array  $submitted_data Data submitted from form.
     * @param array  $defaults       Default values for this section.
     * @param array  $current        Current saved values.
     * @param string $section_name   Section name for special handling.
     * @param string $field_base     Form name of this level (firewall, firewall[rate_limiting]), since 3.1.0.
     * @return array Processed data.
     */
    private function process_section_data( $submitted_data, $defaults, $current, $section_name = '', $field_base = '' ) {
        // Start with defaults, then merge current saved values. Lists are put
        // back whole afterwards: array_replace_recursive() merges them index by
        // index, so a saved list shorter than the default kept the default's
        // tail (see below, and Vigilante_Settings::array_merge_deep()).
        $result = array_replace_recursive( $defaults, $current );
        $result = $this->restore_lists( $result, $current );

        // Process each submitted value
        foreach ( $submitted_data as $key => $value ) {
            $key = sanitize_key( $key );

            if ( is_array( $value ) && $this->is_list_field( $key, $value, $defaults, $current ) ) {
                /*
                 * A list of values, not a group of settings: the roles of a
                 * checkbox group, the excluded user ids. What the form sent IS
                 * the list, so it replaces the stored one outright.
                 *
                 * Until 3.0.1 this went through the recursion below, which
                 * writes position by position and left every stored entry the
                 * new list was too short to overwrite. Unchecking Editor in
                 * "Enforce for roles" saved administrator over position 0 and
                 * kept editor in position 1, so the box came back ticked
                 * (reported on the support forum for 3.0.0, and the same bug
                 * merge_preset() was fixed for in 2.9.8).
                 *
                 * Keys are dropped on purpose: a list is data, so anything the
                 * request tried to name is not carried over. The empty string
                 * is dropped too, which is what the hidden field that marks an
                 * empty group sends.
                 */
                $list = array();
                foreach ( $value as $entry ) {
                    if ( ! is_scalar( $entry ) ) {
                        continue;
                    }
                    $entry = sanitize_text_field( (string) $entry );
                    if ( '' === $entry ) {
                        continue;
                    }
                    $list[] = $entry;
                }
                $result[ $key ] = $list;
            } elseif ( is_array( $value ) ) {
                // Nested array (like rate_limiting)
                $nested_defaults = isset( $defaults[ $key ] ) && is_array( $defaults[ $key ] ) ? $defaults[ $key ] : array();
                $nested_current = isset( $result[ $key ] ) && is_array( $result[ $key ] ) ? $result[ $key ] : array();
                $result[ $key ] = $this->process_section_data( $value, $nested_defaults, $nested_current, $key, '' === $field_base ? '' : $field_base . '[' . $key . ']' );
            } else {
                // Determine type from default value
                $default_value = isset( $defaults[ $key ] ) ? $defaults[ $key ] : null;
                
                if ( null === $default_value ) {
                    // No default, check current value type or use as string
                    $current_value = isset( $current[ $key ] ) ? $current[ $key ] : null;
                    if ( is_bool( $current_value ) ) {
                        $result[ $key ] = in_array( $value, array( '1', 1, 'true', true ), true );
                    } elseif ( is_int( $current_value ) ) {
                        $result[ $key ] = intval( $value );
                    } elseif ( is_array( $current_value ) ) {
                        $result[ $key ] = is_string( $value ) ? array_filter( array_map( 'trim', explode( "\n", $value ) ) ) : (array) $value;
                    } else {
                        $result[ $key ] = sanitize_text_field( $value );
                    }
                } elseif ( is_bool( $default_value ) ) {
                    // Boolean: '1', 1, 'true' become true; '0', 0, '', 'false' become false
                    $result[ $key ] = in_array( $value, array( '1', 1, 'true', true ), true );
                } elseif ( is_int( $default_value ) ) {
                    // Integer - with special handling for time fields shown in minutes
                    $int_value = intval( $value );
                    
                    // Convert minutes to seconds for login_security duration fields
                    // These are displayed as minutes in the form but stored as seconds
                    if ( in_array( $key, array( 'lockout_duration', 'max_lockout_duration' ), true ) ) {
                        $int_value = $int_value * 60;
                    }
                    
                    $result[ $key ] = $int_value;
                } elseif ( is_array( $default_value ) ) {
                    // Array from textarea (e.g., IP lists)
                    if ( is_string( $value ) ) {
                        $result[ $key ] = array_filter( array_map( 'trim', explode( "\n", $value ) ) );
                    } else {
                        $result[ $key ] = (array) $value;
                    }
                } else {
                    // String - preserve newlines for textarea fields
                    if ( is_string( $value ) && ( strpos( $value, "\n" ) !== false || strpos( $value, "\r" ) !== false ) ) {
                        $result[ $key ] = sanitize_textarea_field( $value );
                    } else {
                        $result[ $key ] = sanitize_text_field( $value );
                    }
                }
            }
        }
        
        // Handle unchecked checkboxes: HTML forms don't submit unchecked boxes
        // If a boolean field exists in defaults but NOT in submitted_data, set it to false
        //
        // EXCEPTION: the top-level 'enabled' flag of every section is the
        // module's master switch and is controlled by the Dashboard module
        // toggle, NOT by a checkbox inside the section's form. Treating it
        // like a regular checkbox here would silently switch the module off
        // every time the user saves the tab — see the REST API enabled=false
        // regression. We only skip it at the top level (when section_name is
        // empty); nested 'enabled' fields like security_headers.csp.enabled
        // are real checkboxes and must keep the auto-unset behaviour.
        $preserve_top_level = array( 'enabled' );

        // On a site of a migrated network every network setting is printed
        // disabled, and a disabled box does not travel (serializeFormWithCheckboxes()).
        // Reading that silence as "unticked" turned every network box that is on
        // into false, and store() then refused them as an attempt to change the
        // network: every save of a site said "Some of these settings were not
        // saved" although nobody touched them (3.1.0, seen in the browser before
        // the release). A box this screen prints disabled is left as it was.
        // Elsewhere network_field_locked() is false, so nothing changes there.
        $locked_here = function ( $name ) use ( $field_base ) {
            return '' !== $field_base && $this->network_field_locked( $field_base . $name );
        };

        foreach ( $defaults as $key => $default_value ) {
            if ( '' === $section_name && in_array( $key, $preserve_top_level, true ) ) {
                continue;
            }
            if ( is_bool( $default_value ) && ! array_key_exists( $key, $submitted_data ) ) {
                if ( $locked_here( '[' . $key . ']' ) ) {
                    continue;
                }
                $result[ $key ] = false;
            } elseif ( is_array( $default_value ) && ! isset( $submitted_data[ $key ] ) ) {
                // Check if this is a flat value list (like excluded_users, enforced_roles, ip_whitelist)
                // vs a nested settings group (like rate_limiting, two_factor)
                // Flat lists: default is empty array OR all values are scalar
                $is_value_list = empty( $default_value );
                if ( ! $is_value_list ) {
                    $is_value_list = true;
                    foreach ( $default_value as $dv ) {
                        if ( ! is_scalar( $dv ) ) {
                            $is_value_list = false;
                            break;
                        }
                    }
                }

                if ( $is_value_list ) {
                    /*
                     * A list whose key did not travel is left as it was. Until
                     * 3.0.1 it was blanked here, which read "the user unticked
                     * everything" into something the form never asked about:
                     * saving the Firewall tab blanked allowed_http_methods,
                     * which has no field on any screen, and saving Users blanked
                     * insecure_usernames. Both survived only because reading the
                     * option put the defaults back on top, and that is exactly
                     * the merge being removed in this release: with lists
                     * replaced whole, blanking here would have left a site
                     * answering 403 to every HTTP method.
                     *
                     * Emptying a group is still possible, and is now said out
                     * loud: each checkbox group prints a hidden field with an
                     * empty value, so an empty group arrives as an empty list
                     * instead of as silence. See list_sentinel().
                     */
                    continue;
                } else {
                    // Nested settings group - handle boolean children
                    foreach ( $default_value as $nested_key => $nested_default ) {
                        if ( is_bool( $nested_default ) && isset( $result[ $key ] ) && is_array( $result[ $key ] ) ) {
                            $nested_submitted = isset( $submitted_data[ $key ] ) && is_array( $submitted_data[ $key ] ) 
                                ? $submitted_data[ $key ] 
                                : array();
                            if ( ! array_key_exists( $nested_key, $nested_submitted ) && ! $locked_here( '[' . $key . '][' . $nested_key . ']' ) ) {
                                $result[ $key ][ $nested_key ] = false;
                            }
                        }
                    }
                }
            }
        }
        
        return $result;
    }

    /**
     * Whether a submitted value is a list of values rather than a group of settings
     *
     * The difference decides whether what arrived replaces the stored value or
     * is merged into it key by key, so it is answered from what the setting is
     * (its default, or what is stored today), not from the shape of the
     * request. A request that sends named keys where a list belongs gets them
     * dropped, which is one way this is narrower than what it replaces.
     *
     * @since 3.0.1
     *
     * @param string $key      Setting key, already through sanitize_key().
     * @param array  $value    Value as submitted.
     * @param array  $defaults Defaults of the section being processed.
     * @param array  $current  Stored values of the section being processed.
     * @return bool
     */
    private function is_list_field( $key, $value, $defaults, $current ) {
        $default_known = array_key_exists( $key, $defaults ) && is_array( $defaults[ $key ] );

        // The default has the first and the last word, the same rule that
        // array_merge_deep() and restore_lists() follow. Letting the stored
        // value decide, as this did until the fourth cross review of 3.0.1,
        // disagrees with them where it matters: an option corrupted into
        // two_factor = array( 'a', 'b' ) would have been treated as a list and
        // saving the tab would have replaced the whole group of settings with
        // the two values that arrived.
        if ( $default_known && array() !== $defaults[ $key ] ) {
            return Vigilante_Settings::is_list( $defaults[ $key ] );
        }

        // Nothing declares it either way (an empty default, or a key with no
        // default at all), so what is stored, and then what was submitted, is
        // all there is to go on.
        if ( isset( $current[ $key ] ) && is_array( $current[ $key ] ) && array() !== $current[ $key ] && Vigilante_Settings::is_list( $current[ $key ] ) ) {
            return true;
        }

        return Vigilante_Settings::is_list( $value );
    }

    /**
     * Put stored lists back after array_replace_recursive()
     *
     * array_replace_recursive() merges a list by position, so a stored list
     * shorter than the default comes out with the default's tail attached:
     * ['administrator'] over ['administrator','editor'] gives both back. Every
     * list that is stored is therefore restored whole before anything else is
     * processed, and only associative arrays are walked into.
     *
     * @since 3.0.1
     *
     * @param array $result  Defaults with the stored values merged over them.
     * @param array $current Stored values.
     * @return array
     */
    private function restore_lists( $result, $current ) {
        if ( ! is_array( $current ) ) {
            return $result;
        }

        foreach ( $current as $key => $value ) {
            if ( ! is_array( $value ) || ! isset( $result[ $key ] ) || ! is_array( $result[ $key ] ) ) {
                continue;
            }

            // Decided by what is in $result, which comes from the defaults, and
            // never by the stored value: array() is a list by any definition, so
            // a section stored empty would have replaced a whole group of
            // settings with nothing. Same reasoning as in array_merge_deep().
            if ( Vigilante_Settings::is_list( $result[ $key ] ) ) {
                $result[ $key ] = $value;
                continue;
            }

            $result[ $key ] = $this->restore_lists( $result[ $key ], $value );
        }

        return $result;
    }

    /**
     * Print the hidden field that lets a checkbox group arrive empty
     *
     * A checkbox group sends nothing at all when every box is unticked, which
     * is indistinguishable from a form that never had that field. Since 3.0.1
     * the save path leaves an absent list alone, so the difference has to be
     * stated: this empty entry always travels, and the save path drops empty
     * strings, so an untouched group arrives as an empty list.
     *
     * @since 3.0.1
     *
     * @param string $name Field name without the trailing [].
     */
    private function list_sentinel( $name ) {
        // Read-only, it is not sent either, like the boxes of its group (3.1.0).
        if ( $this->network_field_locked( $name ) ) {
            printf( '<input type="hidden" name="%s[]" value="" disabled>', esc_attr( $name ) );
            return;
        }

        printf( '<input type="hidden" name="%s[]" value="">', esc_attr( $name ) );
    }

    /**
     * AJAX: Export settings
     */
    public function ajax_export_settings() {
        check_ajax_referer( 'vigilante_admin_nonce', 'nonce' );

        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( __( 'Permission denied.', 'vigilante' ) );
        }

        $options = $this->settings->get_all_options();

        // On a migrated network the network admin exports the network
        // settings, and a site its own ones (3.4 of the 3.1.0 plan).
        $context = $this->screen_context();
        if ( 'network' === $context ) {
            $options = Vigilante_Settings::with_site_keys_of( $options, array() );
        } elseif ( 'site' === $context ) {
            $options = Vigilante_Settings::with_site_keys_of( array(), $options );
        }

        $filename = 'vigilante-settings-' . gmdate( 'Y-m-d-His' ) . '.json';

        wp_send_json_success( array(
            'content'  => wp_json_encode( $options, JSON_PRETTY_PRINT ),
            'filename' => $filename,
        ) );
    }

    /**
     * AJAX: Import settings
     */
    public function ajax_import_settings() {
        check_ajax_referer( 'vigilante_admin_nonce', 'nonce' );

        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( __( 'Permission denied.', 'vigilante' ) );
        }

        // Accept both 'settings' (from JS) and 'content' (legacy).
        // Do NOT run sanitize_text_field() on the raw payload: it calls
        // wp_strip_all_tags() internally, which removes any "<...>" substring
        // and turns a valid export JSON into garbage if any stored value
        // contains < or > (htaccess snippets, email templates, etc.). The
        // real sanitization happens after json_decode(), via map_deep() on
        // the parsed array.
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash
        $content = isset( $_POST['settings'] ) ? wp_unslash( $_POST['settings'] ) : '';
        if ( empty( $content ) ) {
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash
            $content = isset( $_POST['content'] ) ? wp_unslash( $_POST['content'] ) : '';
        }

        if ( empty( $content ) || ! is_string( $content ) ) {
            wp_send_json_error( __( 'No content provided.', 'vigilante' ) );
        }

        $imported = json_decode( $content, true );

        if ( json_last_error() !== JSON_ERROR_NONE || ! is_array( $imported ) ) {
            wp_send_json_error( __( 'Invalid JSON format.', 'vigilante' ) );
        }

        // Sanitize imported data recursively
        $imported = $this->sanitize_imported_settings( $imported );

        // In the network admin, what each site keeps for itself is not
        // imported, and the answer says which of those the file carried (R4).
        $ignored_site_keys = array();
        if ( 'network' === $this->screen_context() ) {
            foreach ( Vigilante_Settings::get_site_keys() as $vg_section => $vg_keys ) {
                foreach ( $vg_keys as $vg_key ) {
                    $vg_parts = explode( '.', $vg_key );
                    $vg_value = $imported[ $vg_section ] ?? null;
                    foreach ( $vg_parts as $vg_part ) {
                        $vg_value = is_array( $vg_value ) && array_key_exists( $vg_part, $vg_value ) ? $vg_value[ $vg_part ] : null;
                    }
                    if ( null !== $vg_value && array() !== $vg_value && '' !== $vg_value ) {
                        $ignored_site_keys[] = $vg_section . '.' . $vg_key;
                    }
                }
            }
        }

        // Validate structure: only sections and keys of the schema survive, and
        // every value takes the type of its default. Until 2.11.0 this was an
        // array_replace_recursive() of the file over the defaults, so any key in
        // the file, known or not, landed in vigilante_options (S7). Sections
        // the file does not carry keep their defaults; a section it does carry
        // replaces the default one whole, because validate_options() has
        // already filled in whatever the file left out.
        $defaults  = $this->settings->get_default_options();
        $validated = $this->settings->validate_options( $imported );
        $merged    = $defaults;

        foreach ( $validated as $section => $data ) {
            if ( is_array( $data ) ) {
                $merged[ $section ] = $data;
            }
        }

        // Save
        $merged = Vigilante_Settings::keep_locked_file_settings( $merged, Vigilante_Settings::get_stored( array() ) );
        $this->store_from_screen( $merged );
        $this->settings->clear_cache();

        // Re-evaluate the active preset marker. The imported config may match
        // a known preset exactly, partially, or not at all — without this step
        // the dashboard would keep showing whatever preset was active before
        // the import even if the new config no longer matches it.
        $matched_preset = $this->detect_matching_preset( $merged );
        if ( null === $matched_preset ) {
            delete_option( 'vigilante_active_preset' );
        } else {
            update_option( 'vigilante_active_preset', $matched_preset );
        }

        // Apply file changes after import
        $this->apply_all_file_changes( $merged );

        // Refresh the Security Analyzer score so the dashboard widget reflects
        // the imported config rather than the pre-import scan. Reuse the
        // post-Under-Attack scan hook (same job: full scan, async).
        if ( ! wp_next_scheduled( 'vigilante_under_attack_post_scan' ) ) {
            wp_schedule_single_event( time() + 5, 'vigilante_under_attack_post_scan' );
        }

        // validate_options() left out the firewall lines that would lock people
        // or the site out; say which and why, or the file looks imported whole.
        $dropped = $this->import_dropped_lines_notice( $imported, $validated );

        $ignored = '';
        if ( $ignored_site_keys ) {
            $ignored = ' ' . esc_html(
                sprintf(
                    /* translators: %s: list of setting names */
                    __( 'These per-site settings in the file were ignored: %s.', 'vigilante' ),
                    implode( _x( ', ', 'list separator', 'vigilante' ), array_values( array_unique( array_map( array( $this, 'setting_label' ), $ignored_site_keys ) ) ) )
                )
            );
        }

        wp_send_json_success( __( 'Settings imported successfully.', 'vigilante' ) . $this->locked_file_settings_message() . $dropped . $ignored );
    }

    /**
     * What an import left out of the firewall blacklists, and why
     *
     * validate_options() drops the new User-Agent blacklist lines that block
     * people (B123) and the new IP blacklist entries that are addresses of the
     * site (B104). The script keeps this notice on screen instead of reloading,
     * which it recognises by the class of the wrapper.
     *
     * @since 3.0.11
     *
     * @param array $imported  The imported settings, sanitized.
     * @param array $validated What validate_options() kept.
     * @return string HTML, every value escaped here; '' when nothing was left out.
     */
    private function import_dropped_lines_notice( $imported, $validated ) {
        $sent_ua = ( isset( $imported['firewall']['ua_blacklist'] ) && is_array( $imported['firewall']['ua_blacklist'] ) ) ? $imported['firewall']['ua_blacklist'] : array();
        $kept_ua = ( isset( $validated['firewall']['ua_blacklist'] ) && is_array( $validated['firewall']['ua_blacklist'] ) ) ? $validated['firewall']['ua_blacklist'] : array();
        $sent_ip = ( isset( $imported['firewall']['ip_blacklist'] ) && is_array( $imported['firewall']['ip_blacklist'] ) ) ? $imported['firewall']['ip_blacklist'] : array();
        $kept_ip = ( isset( $validated['firewall']['ip_blacklist'] ) && is_array( $validated['firewall']['ip_blacklist'] ) ) ? $validated['firewall']['ip_blacklist'] : array();

        if ( ! class_exists( 'Vigilante_UA_Utils' ) ) {
            require_once VIGILANTE_INCLUDES_DIR . 'class-ua-utils.php';
        }

        $parts = array();

        $ua_rejected = array();
        foreach ( $sent_ua as $line ) {
            if ( ! is_string( $line ) || '' === trim( $line ) || in_array( trim( $line ), $kept_ua, true ) ) {
                continue;
            }
            $ua_rejected[] = array_merge( array( 'line' => trim( $line ) ), Vigilante_UA_Utils::classify_blacklist_line( $line, Vigilante_UA_Utils::current_user_agent() ) );
        }
        if ( ! empty( $ua_rejected ) ) {
            $parts[] = $this->ua_blacklist_notice( $ua_rejected, array() );
        }

        // Only the entries left out for being an address of the site: anything
        // else validate_options() might drop is not this notice's to explain.
        $ip_dropped = array_values( array_diff( array_map( 'strval', $sent_ip ), array_map( 'strval', $kept_ip ) ) );
        if ( ! empty( $ip_dropped ) ) {
            $ip_dropped = Vigilante_IP_Utils::entries_matching( $ip_dropped, Vigilante_IP_Utils::own_site_addresses() );
        }
        if ( ! empty( $ip_dropped ) ) {
            $parts[] = esc_html(
                sprintf(
                    /* translators: %s: comma separated list of the blacklist entries that were not saved. */
                    _n(
                        'This blacklist entry matches an address of this site, and blocking it would stop WordPress from reaching itself (WP-Cron, the REST API test of Site Health), so it was not saved: %s',
                        'These blacklist entries match an address of this site, and blocking them would stop WordPress from reaching itself (WP-Cron, the REST API test of Site Health), so they were not saved: %s',
                        count( $ip_dropped ),
                        'vigilante'
                    ),
                    implode( ', ', $ip_dropped )
                )
            );
        }

        if ( empty( $parts ) ) {
            return '';
        }

        return ' <span class="vigilante-import-dropped"><br>' . implode( '<br>', $parts ) . '<br>' . esc_html__( 'Reload the page to see the imported settings.', 'vigilante' ) . '</span>';
    }

    /**
     * Detect whether a vigilante_options array matches a known preset.
     *
     * A preset matches when every field the preset explicitly declares is
     * present in the config with the same (normalised) value. Fields outside
     * the preset are ignored — they may have been modified by the user before
     * applying the preset and do not invalidate the match. This mirrors how
     * apply_preset() now layers presets on top of the user's existing config.
     *
     * @param array $options The current/imported vigilante_options.
     * @return string|null   Preset id ('standard', 'maximum') or null if custom.
     */
    private function detect_matching_preset( $options ) {
        if ( ! is_array( $options ) ) {
            return null;
        }

        $presets = $this->settings->get_presets();

        foreach ( $presets as $preset_id => $preset_data ) {
            unset( $preset_data['name'], $preset_data['description'] );
            if ( $this->preset_subset_matches( $preset_data, $options ) ) {
                return $preset_id;
            }
        }

        return null;
    }

    /**
     * Check whether every leaf value inside $preset_subset exists with the
     * same (normalised) value at the same path inside $config.
     *
     * @param mixed $preset_subset Branch of the preset definition.
     * @param mixed $config        Same branch in the live/imported config.
     * @return bool
     */
    private function preset_subset_matches( $preset_subset, $config ) {
        if ( is_array( $preset_subset ) ) {
            if ( ! is_array( $config ) ) {
                return false;
            }
            foreach ( $preset_subset as $key => $value ) {
                if ( ! array_key_exists( $key, $config ) ) {
                    return false;
                }
                if ( ! $this->preset_subset_matches( $value, $config[ $key ] ) ) {
                    return false;
                }
            }
            return true;
        }

        return $this->normalise_scalar_for_compare( $preset_subset ) === $this->normalise_scalar_for_compare( $config );
    }

    /**
     * Normalise a scalar value so that the variants WordPress and the form
     * layer routinely produce ('1' / 1 / true → "1"; '' / '0' / 0 / false /
     * null → "") compare equal. Other values become strings unchanged.
     *
     * @param mixed $value
     * @return string
     */
    private function normalise_scalar_for_compare( $value ) {
        if ( is_bool( $value ) ) {
            return $value ? '1' : '';
        }
        if ( null === $value ) {
            return '';
        }
        if ( is_int( $value ) || is_float( $value ) ) {
            return (string) $value;
        }
        if ( is_string( $value ) ) {
            if ( 'true' === $value ) {
                return '1';
            }
            if ( 'false' === $value ) {
                return '';
            }
            return $value;
        }
        // Arrays and objects shouldn't reach here (handled by recursion above),
        // but if they do, fall back to a stable comparable representation.
        return wp_json_encode( $value );
    }

    /**
     * AJAX: Apply preset
     */
    public function ajax_apply_preset() {
        check_ajax_referer( 'vigilante_admin_nonce', 'nonce' );

        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( __( 'Permission denied.', 'vigilante' ) );
        }

        $preset = isset( $_POST['preset'] ) ? sanitize_key( $_POST['preset'] ) : '';
        
        // Handle reset to defaults
        if ( 'reset' === $preset ) {
            $stored_options = Vigilante_Settings::get_stored( array() );
            $defaults       = Vigilante_Settings::get_defaults_preserving_user_data( $stored_options );
            $defaults       = Vigilante_Settings::keep_locked_file_settings( $defaults, $stored_options );
            $this->store_from_screen( $defaults );
            $this->settings->clear_cache();
            
            // Clear active preset
            update_option( 'vigilante_active_preset', '' );
            
            // Apply file changes after reset
            $this->apply_all_file_changes( $defaults );
            
            wp_send_json_success( __( 'Settings reset to defaults.', 'vigilante' ) . $this->locked_file_settings_message() );
            return;
        }
        
        $presets = $this->settings->get_presets();

        if ( ! isset( $presets[ $preset ] ) ) {
            wp_send_json_error( __( 'Invalid preset.', 'vigilante' ) );
        }

        $preset_options = $presets[ $preset ];
        unset( $preset_options['name'], $preset_options['description'] );

        // Layer the preset on top of the user's CURRENT configuration, not on
        // top of defaults. This way applying a preset only changes the fields
        // the preset explicitly mentions; everything else stays as the user
        // had it. For example, applying Maximum will not flip HSTS off if the
        // user had it on — Maximum doesn't touch HSTS, so it's left alone.
        // Use "Reset to Defaults" if a clean slate is needed.
        $current = Vigilante_Settings::get_stored( array() );
        if ( ! is_array( $current ) ) {
            $current = array();
        }
        // Make sure all known keys exist before merging — the merge does not
        // invent keys that are missing on both sides.
        $current = Vigilante_Settings::merge_preset( $this->settings->get_default_options(), $current );

        $merged = Vigilante_Settings::merge_preset( $current, $preset_options );
        $merged = Vigilante_Settings::keep_locked_file_settings( $merged, Vigilante_Settings::get_stored( array() ) );

        $this->store_from_screen( $merged );
        $this->settings->clear_cache();

        // Save active preset
        update_option( 'vigilante_active_preset', $preset );

        // Apply file changes after preset
        $this->apply_all_file_changes( $merged );

        wp_send_json_success( __( 'Preset applied successfully.', 'vigilante' ) . $this->locked_file_settings_message() );
    }

    /**
     * AJAX: Reset a specific section to defaults
     */
    public function ajax_reset_section() {
        check_ajax_referer( 'vigilante_admin_nonce', 'nonce' );

        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( __( 'Permission denied.', 'vigilante' ) );
        }

        $section = isset( $_POST['section'] ) ? sanitize_key( $_POST['section'] ) : '';
        
        if ( empty( $section ) ) {
            wp_send_json_error( __( 'No section specified.', 'vigilante' ) );
        }

        // Get current options and defaults. get_defaults_preserving_user_data()
        // applies the tweaks a fresh installation gets, so the button and a new
        // install agree, and keeps whatever the owner typed in.
        $current_options = $this->settings->get_all_options();
        $defaults        = Vigilante_Settings::get_defaults_preserving_user_data( $current_options );

        // Check if section exists in defaults
        if ( ! isset( $defaults[ $section ] ) ) {
            wp_send_json_error( __( 'Invalid section.', 'vigilante' ) );
        }

        $new_values = $defaults[ $section ];

        /*
         * On a subsite, the settings written to wp-config.php and .htaccess are
         * the main site's business. Resetting the local copy of those would only
         * make this screen disagree with the file, so they are carried over
         * untouched, and a section that is nothing but shared settings is not
         * reset at all. On the main site, a user without network rights keeps
         * the ones the shared files are built from as well (2.11.6).
         */
        $locked = Vigilante_Settings::get_locked_file_settings();

        if ( isset( $locked[ $section ] ) && true === $locked[ $section ] ) {
            wp_send_json_error( Vigilante_Settings::get_shared_files_notice() );
        }

        $current_options[ $section ] = $new_values;
        $current_options             = Vigilante_Settings::keep_locked_file_settings( $current_options, Vigilante_Settings::get_stored( array() ) );

        // Save
        $this->store_from_screen( $current_options );
        $this->settings->clear_cache();

        // Apply file changes if needed
        $this->apply_section_changes( $section, $current_options );

        wp_send_json_success( array(
            'message' => __( 'Section reset to defaults.', 'vigilante' ),
            'section' => $section,
            'reload'  => true,
        ) );
    }

    /**
     * AJAX: Clear lockouts
     */
    public function ajax_clear_lockouts() {
        check_ajax_referer( 'vigilante_admin_nonce', 'nonce' );

        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( __( 'Permission denied.', 'vigilante' ) );
        }

        // A network lockout covers every site (B146): lifting it is the
        // network administrator's call, not one site's.
        if ( $this->database->login_counter_is_shared() && ! current_user_can( 'manage_network_options' ) ) {
            wp_send_json_error( self::network_blocks_note( true ) );
        }

        $ip = isset( $_POST['ip'] ) ? sanitize_text_field( wp_unslash( $_POST['ip'] ) ) : '';
        
        if ( ! empty( $ip ) ) {
            $this->database->clear_lockout( $ip );
        } else {
            $this->database->clear_all_lockouts();
        }

        wp_send_json_success( __( 'Lockouts cleared.', 'vigilante' ) );
    }

    /**
     * AJAX: Clear logs
     */
    public function ajax_clear_logs() {
        check_ajax_referer( 'vigilante_admin_nonce', 'nonce' );

        if ( ! current_user_can( 'manage_options' ) || $this->main_log_locked() ) {
            wp_send_json_error( __( 'Permission denied.', 'vigilante' ) );
        }

        if ( $this->activity_log ) {
            $result = $this->activity_log->clear_all_logs();
            if ( $result ) {
                wp_send_json_success( __( 'Logs cleared.', 'vigilante' ) );
            } else {
                wp_send_json_error( __( 'Failed to clear logs.', 'vigilante' ) );
            }
        } else {
            wp_send_json_error( __( 'Activity log not available.', 'vigilante' ) );
        }
    }

    /**
     * AJAX: Run file integrity scan.
     *
     * Triggers the file integrity scan, which now also runs the closed plugins
     * check at the end when the `check_closed_plugins` toggle is on. Activity
     * log is passed through so Security Audit entries (both file-level and
     * plugin-status) are recorded from this entry point.
     */
    public function ajax_run_scan() {
        check_ajax_referer( 'vigilante_admin_nonce', 'nonce' );

        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( __( 'Permission denied.', 'vigilante' ) );
        }

        // On a network that works as one, the scan is the whole installation's
        // and runs from the main site (#78): a subsite neither starts it nor
        // replaces the network's results with its own.
        if ( Vigilante_Settings::network_tasks() && ( ! Vigilante_Settings::owns_shared_files() || ! current_user_can( 'manage_network_options' ) ) ) {
            wp_send_json_error( __( 'Permission denied.', 'vigilante' ) );
        }

        // Until 3.0.8 the previous results were deleted here, before the scan:
        // when the server stopped the scan halfway, the tab was left with
        // nothing. The new result replaces them when it is saved.
        //
        // admin-ajax.php does not load wp-admin/admin.php, which is what gives
        // the screens of the dashboard the memory of WP_MAX_MEMORY_LIMIT
        // (admin.php:167 in 7.1.3), and wp-cron.php already does it for the
        // scheduled scan (wp-cron.php:50). The button ran with php.ini's.
        wp_raise_memory_limit( 'admin' );

        $file_integrity = new Vigilante_File_Integrity( $this->settings, $this->database, $this->activity_log );
        $results = $file_integrity->run_scan();

        // One scan at a time (B111): the one already running saves its result.
        if ( false === $results ) {
            $minutes = max( 1, (int) ceil( ( time() - $file_integrity->running_since() ) / MINUTE_IN_SECONDS ) );
            wp_send_json_error(
                sprintf(
                    /* translators: %d: Minutes since the running scan started. */
                    _n(
                        'A scan is already running: it started %d minute ago. Its results will show here when it finishes.',
                        'A scan is already running: it started %d minutes ago. Its results will show here when it finishes.',
                        $minutes,
                        'vigilante'
                    ),
                    $minutes
                )
            );
        }

        // Save new results. When the database does not take them, the button
        // says so: «Scan completed.» reloaded the page with the previous scan
        // as if it were this one (B151, 3.2.0). The notice adds its date.
        if ( ! Vigilante_File_Integrity::save_scan( $results ) ) {
            wp_send_json_error( __( 'The scan finished, but the database did not accept its result, so it was not saved.', 'vigilante' ) );
        }

        // On the main site the scan does compute the lines of wp-config.php and
        // .htaccess, for the network administrator. Somebody without network
        // rights gets the change and its sizes, not the lines.
        if ( $this->critical_approval_locked() && ! empty( $results['modified'] ) && is_array( $results['modified'] ) ) {
            foreach ( $results['modified'] as $index => $item ) {
                if ( is_array( $item ) && 'critical_config' === ( $item['type'] ?? '' ) ) {
                    $results['modified'][ $index ]['diff'] = Vigilante_File_Integrity::network_only_diff();
                }
            }
        }

        // Only the next scan uses it, and it is stored above.
        unset( $results['update_leftovers'] );

        wp_send_json_success( array(
            'message'      => __( 'Scan completed.', 'vigilante' ),
            'results'      => $results,
            'ignored_count' => count( Vigilante_File_Integrity::stored_get( 'vigilante_ignored_files', array() ) ),
        ) );
    }

    /**
     * AJAX: Clear scan results.
     *
     * Wipes visually everything inside "Last Scan Results": file scan findings
     * (Suspicious / Modified / Extra / Critical Config), file hashes and the
     * Closed + Removed Plugins block.
     *
     * Implementation detail to keep persistence intact:
     *   - We delete the file scan options + hashes outright.
     *   - For plugin status we ONLY delete the last_check timestamp — the state
     *     map and the ignore list are preserved in DB. The render gates the
     *     plugin_status subsections on last_check > 0, so they hide after
     *     Clear (visual reset) and reappear on the next Run Scan Now with the
     *     state intact. This avoids degrading a 'removed' slug (404 without
     *     metadata) back to 'not_in_repo' on the next scan, which would
     *     silently lose the alert.
     *
     * The Ignored Files list and the Ignored Closed + Removed Plugins list
     * are preserved on purpose; each has its own explicit "Clear All …"
     * button.
     */
    public function ajax_clear_scan() {
        check_ajax_referer( 'vigilante_admin_nonce', 'nonce' );

        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( __( 'Permission denied.', 'vigilante' ) );
        }

        // The results of a network that works as one are the network's (#78).
        if ( Vigilante_Settings::network_tasks() && ! current_user_can( 'manage_network_options' ) ) {
            wp_send_json_error( __( 'Permission denied.', 'vigilante' ) );
        }

        $results   = Vigilante_File_Integrity::stored_get( 'vigilante_last_integrity_results' );
        $scanned_at = Vigilante_File_Integrity::stored_get( 'vigilante_last_integrity_scan' );

        // What the update folders held is not a result: it says which leftovers
        // two scans in a row have found, and without it the next scan said
        // «Good job!» with them still there (B150, 3.2.0).
        Vigilante_File_Integrity::keep_leftovers_memory( $results );

        Vigilante_File_Integrity::stored_delete( 'vigilante_last_integrity_results' );
        Vigilante_File_Integrity::stored_delete( 'vigilante_last_integrity_scan' );
        Vigilante_File_Integrity::stored_delete( Vigilante_File_Integrity::FOLDERS_CUT_OPTION );

        // Starting over also means being told again: the next scan emails
        // whatever it finds, as if nothing had been reported before.
        delete_option( Vigilante_File_Integrity::NOTIFIED_OPTION );

        // And a scan that did not finish goes with the results it was about:
        // left behind, its notice said that no scan had ever finished (first
        // blind review of 3.0.8).
        // The record of the one that died goes, always; the marker only when
        // it is over too (it has a cause or is too old), because a fresh one
        // is a scan running right now (second blind review of 3.0.8).
        delete_option( Vigilante_File_Integrity::UNFINISHED_OPTION );
        if ( Vigilante_File_Integrity::running_marker_is_over() ) {
            delete_option( Vigilante_File_Integrity::RUNNING_OPTION );
        }

        /*
         * A pending change to wp-config.php or the root .htaccess is closed by
         * approving it, which takes the network. Clearing the results was one
         * more way to close it without, until the next scan: the ignore list was
         * shut in 2.11.8 and this button was left open, found by the cross
         * review of 2.11.8. So for somebody who cannot approve, those entries
         * stay and everything else goes.
         */
        // The findings about Vigilant's own files stay too: they report for the
        // whole network, and ignoring them already takes network rights.
        if ( $this->critical_approval_locked() && is_array( $results ) ) {
            $kept  = array();
            $found = false;
            foreach ( array( 'modified', 'missing', 'suspicious', 'extra' ) as $bucket ) {
                $kept[ $bucket ] = array_values(
                    array_filter(
                        isset( $results[ $bucket ] ) && is_array( $results[ $bucket ] ) ? $results[ $bucket ] : array(),
                        function ( $item ) {
                            return is_array( $item ) && in_array( $item['type'] ?? '', array( 'critical_config', 'vigilante_self' ), true );
                        }
                    )
                );
                $found = $found || ! empty( $kept[ $bucket ] );
            }

            if ( $found ) {
                $results = array_merge( $results, $kept );
                Vigilante_File_Integrity::stored_update( 'vigilante_last_integrity_results', $results, false );
                Vigilante_File_Integrity::stored_update( 'vigilante_last_integrity_scan', $scanned_at ? $scanned_at : time() );
            }
        }

        if ( $this->database ) {
            $this->database->clear_file_hashes();
        }

        // Visual reset of plugin_status block without touching the state map
        // or the ignored list. See PHPDoc above for the rationale.
        delete_option( 'vigilante_plugin_status_last_check' );

        wp_send_json_success( __( 'Scan results cleared.', 'vigilante' ) );
    }

    /**
     * AJAX: Ignore a file from scan results
     */
    public function ajax_ignore_file() {
        check_ajax_referer( 'vigilante_admin_nonce', 'nonce' );

        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( __( 'Permission denied.', 'vigilante' ) );
        }

        /*
         * The path as the scan reported it, which is what the interface sends
         * back. sanitize_text_field() is the wrong reader for it: it deletes
         * every %XX octet and collapses repeated spaces, so a file named
         * foto%20nueva.php was stored as fotonueva.php, the scan compared the
         * list with the paths it finds one by one, never matched, and the
         * warning came back (measured on 1 oct 2026 against 3.0.1). The four
         * handlers of the ignore list read the path the same way.
         *
         * Known limits, found by the cross review, that only a file name with a
         * stray < in it reaches. wp_strip_all_tags() shortens such a name at the
         * < instead of refusing it, so the stored entry can match another file
         * (a.php<b is stored as a.php). The fix, if a site ever needs it, is to
         * answer with an error when wp_strip_all_tags() changes what was sent.
         * Since 3.0.10 the value ignore_file() returns is read: it refuses a
         * file it cannot read, which could not be ignored as it is. An entry the old reader stored for such a name (it wrote the
         * < as &lt;) is listed but "Stop ignoring" cannot remove it; "Clear all
         * ignored files" does.
         */
        $file = ( isset( $_POST['file'] ) && is_string( $_POST['file'] ) ) ? wp_strip_all_tags( wp_unslash( $_POST['file'] ) ) : '';

        if ( empty( $file ) ) {
            wp_send_json_error( __( 'No file specified.', 'vigilante' ) );
        }

        // On a network that works as one, the ignore list is the network's:
        // a site administrator ignores only what is in the site's own uploads
        // (#78, PLAN 4.2).
        if ( ! Vigilante_File_Integrity::can_act_on_path( $file ) ) {
            wp_send_json_error( __( 'Permission denied.', 'vigilante' ) );
        }

        // A change to a shared file is closed by approving it, and approving it
        // takes the network. Ignoring it would close the same warning without.
        // The Secrets API drop-in is one of them since 3.0.13: it lives in the
        // wp-content the whole network shares.
        if ( $this->critical_approval_locked() && in_array( $file, array( 'wp-config.php', '.htaccess', Vigilante_File_Integrity::SECRETS_DROPIN ), true ) ) {
            wp_send_json_error( $this->critical_approval_notice() );
        }

        // Vigilant's own files are never ignored, on any site: silencing the
        // check that says the security plugin was changed is the one button
        // an attacker would want on this screen. Since 3.0.0 those findings
        // are not rows of these tables either, so nothing in the interface
        // sends them here; this is the door, not the label.
        if ( Vigilante_Self_Integrity::is_own_file_path( $file ) ) {
            wp_send_json_error( __( 'Findings about Vigilant own files cannot be ignored. File Integrity explains what each one means and how to repair it.', 'vigilante' ) );
        }

        $file_integrity = new Vigilante_File_Integrity( $this->settings, $this->database );

        if ( ! $file_integrity->ignore_file( $file ) ) {
            wp_send_json_error( __( 'Vigilant cannot read this file, so it cannot be ignored as it is now. To stop watching it, add its path to Excluded Paths.', 'vigilante' ) );
        }

        // Also remove the file from stored scan results so UI updates
        $results = Vigilante_File_Integrity::stored_get( 'vigilante_last_integrity_results' );
        if ( $results ) {
            foreach ( array( 'modified', 'suspicious', 'extra' ) as $category ) {
                if ( ! empty( $results[ $category ] ) ) {
                    $results[ $category ] = array_values(
                        array_filter(
                            $results[ $category ],
                            function ( $item ) use ( $file ) {
                                return ( is_array( $item ) ? ( $item['file'] ?? '' ) : (string) $item ) !== $file;
                            }
                        )
                    );
                }
            }
            Vigilante_File_Integrity::stored_update( 'vigilante_last_integrity_results', $results, false );
        }

        $this->log_ignore_list_change( 'ignored', array( $file ) );

        // The path as stored, so the script can add its row to the table of
        // ignored files (B135). Until 3.0.12 data was the message alone; the
        // script of a page opened before updating never read it.
        wp_send_json_success(
            array(
                'message' => __( 'File added to ignored list.', 'vigilante' ),
                'file'    => $file,
            )
        );
    }

    /**
     * AJAX: Stop ignoring a file
     */
    public function ajax_unignore_file() {
        check_ajax_referer( 'vigilante_admin_nonce', 'nonce' );

        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( __( 'Permission denied.', 'vigilante' ) );
        }

        $file = ( isset( $_POST['file'] ) && is_string( $_POST['file'] ) ) ? wp_strip_all_tags( wp_unslash( $_POST['file'] ) ) : '';

        if ( empty( $file ) ) {
            wp_send_json_error( __( 'No file specified.', 'vigilante' ) );
        }

        // Same rule as ajax_ignore_file() (#78).
        if ( ! Vigilante_File_Integrity::can_act_on_path( $file ) ) {
            wp_send_json_error( __( 'Permission denied.', 'vigilante' ) );
        }

        $file_integrity = new Vigilante_File_Integrity( $this->settings, $this->database );
        $vg_was = (array) $file_integrity->get_ignored_files();
        $file_integrity->unignore_file( $file );
        if ( in_array( $file, $vg_was, true ) ) {
            $this->log_ignore_list_change( 'unignored', array( $file ) );
        }

        wp_send_json_success( __( 'File removed from ignored list.', 'vigilante' ) );
    }

    /**
     * AJAX: Bulk ignore multiple files at once
     *
     * Processes a single batch into ignored list and prunes them from the
     * stored scan results so the UI updates without a re-scan.
     */
    public function ajax_bulk_ignore_files() {
        check_ajax_referer( 'vigilante_admin_nonce', 'nonce' );

        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( __( 'Permission denied.', 'vigilante' ) );
        }

        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Sanitized below per-item.
        $raw_files = isset( $_POST['files'] ) ? wp_unslash( $_POST['files'] ) : array();
        if ( ! is_array( $raw_files ) ) {
            wp_send_json_error( __( 'Invalid request.', 'vigilante' ) );
        }

        $files  = array();
        $locked = $this->critical_approval_locked();
        $shared = $locked ? array( 'wp-config.php', '.htaccess', Vigilante_File_Integrity::SECRETS_DROPIN ) : array();
        foreach ( $raw_files as $f ) {
            $clean = is_string( $f ) ? wp_strip_all_tags( $f ) : '';
            // Same rule as ajax_ignore_file(): the two shared files when the
            // network locks them, Vigilant's own files always, and on a network
            // that works as one, what is not in the site's own uploads (#78).
            if ( '' !== $clean && ! in_array( $clean, $shared, true ) && ! Vigilante_Self_Integrity::is_own_file_path( $clean ) && Vigilante_File_Integrity::can_act_on_path( $clean ) ) {
                $files[] = $clean;
            }
        }

        if ( empty( $files ) ) {
            wp_send_json_error( __( 'No files selected.', 'vigilante' ) );
        }

        $file_integrity = new Vigilante_File_Integrity( $this->settings, $this->database );
        $count    = 0;
        $accepted = array();
        foreach ( $files as $file ) {
            // A file Vigilant cannot read is not ignored (see ajax_ignore_file()).
            if ( $file_integrity->ignore_file( $file ) ) {
                $accepted[] = $file;
                $count++;
            }
        }
        $refused = count( $files ) - $count;
        $files   = $accepted;

        // None accepted: an error, so the script keeps the rows on screen.
        if ( 0 === $count ) {
            wp_send_json_error( __( 'Vigilant cannot read the selected files, so they cannot be ignored as they are now. To stop watching them, add their paths to Excluded Paths.', 'vigilante' ) );
        }

        // Also prune the stored scan results so the UI matches the new ignore list.
        $results = Vigilante_File_Integrity::stored_get( 'vigilante_last_integrity_results' );
        if ( $results ) {
            $files_set = array_flip( $files );
            foreach ( array( 'modified', 'suspicious', 'extra' ) as $category ) {
                if ( ! empty( $results[ $category ] ) ) {
                    $results[ $category ] = array_values(
                        array_filter(
                            $results[ $category ],
                            function ( $item ) use ( $files_set ) {
                                $path = is_array( $item ) ? ( $item['file'] ?? '' ) : (string) $item;
                                return ! isset( $files_set[ $path ] );
                            }
                        )
                    );
                }
            }
            Vigilante_File_Integrity::stored_update( 'vigilante_last_integrity_results', $results, false );
        }

        $this->log_ignore_list_change( 'ignored', $files );

        wp_send_json_success(
            array(
                'count'   => $count,
                // The paths as stored, for the rows of the ignored table (B135).
                'files'   => array_values( $files ),
                'message' => sprintf(
                    /* translators: %d: number of files added to the ignored list */
                    _n( '%d file added to ignored list.', '%d files added to ignored list.', $count, 'vigilante' ),
                    $count
                ) . ( $refused > 0 ? ' ' . sprintf(
                    /* translators: %d: number of files that could not be read */
                    _n( '%d file could not be read and was not ignored: add it to Excluded Paths to stop watching it.', '%d files could not be read and were not ignored: add them to Excluded Paths to stop watching them.', $refused, 'vigilante' ),
                    $refused
                ) : '' ),
            )
        );
    }

    /**
     * AJAX: Bulk un-ignore multiple files at once
     */
    public function ajax_bulk_unignore_files() {
        check_ajax_referer( 'vigilante_admin_nonce', 'nonce' );

        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( __( 'Permission denied.', 'vigilante' ) );
        }

        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Sanitized below per-item.
        $raw_files = isset( $_POST['files'] ) ? wp_unslash( $_POST['files'] ) : array();
        if ( ! is_array( $raw_files ) ) {
            wp_send_json_error( __( 'Invalid request.', 'vigilante' ) );
        }

        $files = array();
        foreach ( $raw_files as $f ) {
            $clean = is_string( $f ) ? wp_strip_all_tags( $f ) : '';
            // Same rule as ajax_ignore_file() (#78): what the user may not act on is left out.
            if ( '' !== $clean && Vigilante_File_Integrity::can_act_on_path( $clean ) ) {
                $files[] = $clean;
            }
        }

        if ( empty( $files ) ) {
            wp_send_json_error( __( 'No files selected.', 'vigilante' ) );
        }

        $file_integrity = new Vigilante_File_Integrity( $this->settings, $this->database );
        $vg_was = (array) $file_integrity->get_ignored_files();
        $count = 0;
        foreach ( $files as $file ) {
            $file_integrity->unignore_file( $file );
            $count++;
        }
        $this->log_ignore_list_change( 'unignored', array_values( array_intersect( $files, $vg_was ) ) );

        wp_send_json_success(
            array(
                'count'   => $count,
                'message' => sprintf(
                    /* translators: %d: number of files removed from the ignored list */
                    _n( '%d file removed from ignored list.', '%d files removed from ignored list.', $count, 'vigilante' ),
                    $count
                ),
            )
        );
    }

    /**
     * AJAX: Clear all ignored files
     */
    public function ajax_clear_ignored() {
        check_ajax_referer( 'vigilante_admin_nonce', 'nonce' );

        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( __( 'Permission denied.', 'vigilante' ) );
        }

        $file_integrity = new Vigilante_File_Integrity( $this->settings, $this->database );
        $vg_was = (array) $file_integrity->get_ignored_files();

        // On a network that works as one, the list is the network's: a site
        // administrator clears the entries of the site's own uploads, the ones
        // the tab shows them, and nothing else (second blind round of 3.1.0,
        // phase 5: it emptied the whole list).
        if ( Vigilante_Settings::network_tasks() && ! current_user_can( 'manage_network_options' ) ) {
            $vg_own = array_values( array_filter( $vg_was, array( 'Vigilante_File_Integrity', 'can_act_on_path' ) ) );
            foreach ( $vg_own as $vg_path ) {
                $file_integrity->unignore_file( $vg_path );
            }
            $this->log_ignore_list_change( 'cleared', $vg_own );

            wp_send_json_success( __( 'Ignored files list cleared.', 'vigilante' ) );
        }

        $file_integrity->clear_ignored_files();
        $this->log_ignore_list_change( 'cleared', $vg_was );

        wp_send_json_success( __( 'Ignored files list cleared.', 'vigilante' ) );
    }

    /**
     * AJAX: Ignore a closed/removed plugin slug so it stops appearing in the
     * main list and email digests. The plugin keeps running on the site;
     * silencing is purely cosmetic and reversible.
     */
    public function ajax_ignore_closed_plugin() {
        check_ajax_referer( 'vigilante_admin_nonce', 'nonce' );

        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( __( 'Permission denied.', 'vigilante' ) );
        }

        // On a network that works as one, the list of closed plugins is the
        // network's, like the plugins themselves (#78).
        if ( Vigilante_Settings::network_tasks() && ! current_user_can( 'manage_network_options' ) ) {
            wp_send_json_error( __( 'Permission denied.', 'vigilante' ) );
        }

        $slug = isset( $_POST['slug'] ) ? sanitize_key( wp_unslash( $_POST['slug'] ) ) : '';
        if ( '' === $slug ) {
            wp_send_json_error( __( 'No slug specified.', 'vigilante' ) );
        }

        if ( ! class_exists( 'Vigilante_Plugin_Status' ) ) {
            require_once VIGILANTE_INCLUDES_DIR . 'class-plugin-status.php';
        }
        $checker = new Vigilante_Plugin_Status( $this->settings, $this->activity_log );
        $checker->ignore_slug( $slug );

        wp_send_json_success( __( 'Plugin added to the ignored list.', 'vigilante' ) );
    }

    /**
     * AJAX: Stop ignoring a previously-ignored closed/removed plugin slug.
     */
    public function ajax_unignore_closed_plugin() {
        check_ajax_referer( 'vigilante_admin_nonce', 'nonce' );

        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( __( 'Permission denied.', 'vigilante' ) );
        }

        // On a network that works as one, the list of closed plugins is the
        // network's, like the plugins themselves (#78).
        if ( Vigilante_Settings::network_tasks() && ! current_user_can( 'manage_network_options' ) ) {
            wp_send_json_error( __( 'Permission denied.', 'vigilante' ) );
        }

        $slug = isset( $_POST['slug'] ) ? sanitize_key( wp_unslash( $_POST['slug'] ) ) : '';
        if ( '' === $slug ) {
            wp_send_json_error( __( 'No slug specified.', 'vigilante' ) );
        }

        if ( ! class_exists( 'Vigilante_Plugin_Status' ) ) {
            require_once VIGILANTE_INCLUDES_DIR . 'class-plugin-status.php';
        }
        $checker = new Vigilante_Plugin_Status( $this->settings, $this->activity_log );
        $checker->unignore_slug( $slug );

        wp_send_json_success( __( 'Plugin removed from the ignored list.', 'vigilante' ) );
    }

    /**
     * AJAX: Clear the entire ignored-closed-plugins list.
     */
    public function ajax_clear_ignored_closed_plugins() {
        check_ajax_referer( 'vigilante_admin_nonce', 'nonce' );

        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( __( 'Permission denied.', 'vigilante' ) );
        }

        // On a network that works as one, the list of closed plugins is the
        // network's, like the plugins themselves (#78).
        if ( Vigilante_Settings::network_tasks() && ! current_user_can( 'manage_network_options' ) ) {
            wp_send_json_error( __( 'Permission denied.', 'vigilante' ) );
        }

        if ( ! class_exists( 'Vigilante_Plugin_Status' ) ) {
            require_once VIGILANTE_INCLUDES_DIR . 'class-plugin-status.php';
        }
        $checker = new Vigilante_Plugin_Status( $this->settings, $this->activity_log );
        $checker->clear_ignored();

        wp_send_json_success( __( 'Ignored closed plugins list cleared.', 'vigilante' ) );
    }

    /**
     * AJAX: Test security headers
     */
    public function ajax_test_headers() {
        check_ajax_referer( 'vigilante_admin_nonce', 'nonce' );

        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( __( 'Permission denied.', 'vigilante' ) );
        }

        $results = $this->headers_test_results();
        if ( is_wp_error( $results ) ) {
            wp_send_json_error( $results->get_error_message() );
        }

        wp_send_json_success( $results );
    }

    /**
     * What the Test Headers button shows: the headers that reach the browser
     *
     * Asks the home page and runs the header checks of Security Check on the
     * answer, so the two can never say different things about the same site.
     * Until 3.0.4 the button read the settings of the tab, graded them on a
     * scale of its own and listed them as enabled headers: on a server that
     * does not apply the rules of Vigilant it showed a B while Security
     * Check, which does look, said that no header arrived.
     *
     * @since 3.0.5
     *
     * The lists carry text read from the answer of the site (the value of a
     * header), so whoever prints them escapes them: displayHeaderResults()
     * in assets/js/admin.js.
     *
     * They travel as passed, failing and notes. The names they had until
     * 3.0.4 (headers, missing and warnings) stay in the answer, empty: a
     * page that was open when the plugin was updated still runs the script
     * it loaded, which prints those three without escaping them, and it must
     * get the grade and no text read from the site.
     *
     * @return array|WP_Error grade, score (0 to 100), passed, failing and notes.
     */
    private function headers_test_results() {
        if ( ! class_exists( 'Vigilante_Security_Analyzer' ) ) {
            require_once VIGILANTE_INCLUDES_DIR . 'class-security-analyzer.php';
        }
        // The constructor loads the checks and their helpers.
        new Vigilante_Security_Analyzer( $this->settings, $this->activity_log );
        // A new request every time: the button is pressed right after saving.
        // With no answer there is nothing to grade, and the checks would ask
        // for the page a second time. A verification screen of a firewall is
        // no answer either, and the message says whose it is (B96).
        if ( null === Vigilante_SA_Helpers::probe_home( true ) ) {
            return new WP_Error(
                'vigilante_no_answer',
                method_exists( 'Vigilante_SA_Helpers', 'with_challenge' )
                    ? Vigilante_SA_Helpers::with_challenge( __( 'Could not fetch the homepage to read response headers.', 'vigilante' ), true )
                    : __( 'Could not fetch the homepage to read response headers.', 'vigilante' )
            );
        }

        $category = new Vigilante_SA_Category_Headers( $this->settings );
        $passed   = array();
        $failed   = array();
        $notes    = array();
        $earned   = 0;
        $max      = 0;

        $row_says_report_only = false;

        foreach ( $category->run( 'slow' ) as $check ) {
            if ( 'csp' === $check->id && isset( $check->data['report_only'] ) && 'vigilant' === $check->data['report_only'] ) {
                $row_says_report_only = true;
            }
            if ( Vigilante_SA_Check_Result::STATE_SKIP === $check->state ) {
                continue;
            }
            if ( Vigilante_SA_Check_Result::STATE_INFO === $check->state ) {
                $notes[] = $check->detail;
                continue;
            }
            $earned += (int) $check->score;
            $max    += (int) $check->max;
            // The three lists are the three counters of Security Check.
            if ( Vigilante_SA_Check_Result::STATE_PASS === $check->state ) {
                $passed[] = $check->detail;
            } elseif ( Vigilante_SA_Check_Result::STATE_WARN === $check->state ) {
                $notes[] = $check->detail;
            } else {
                $failed[] = $check->detail;
            }
        }

        if ( $max < 1 ) {
            return new WP_Error( 'vigilante_no_answer', __( 'Could not fetch the homepage to read response headers.', 'vigilante' ) );
        }

        $score  = (int) round( 100 * $earned / $max );
        $sender = new Vigilante_Security_Headers( $this->settings );

        // In report-only mode the only warning about the settings is that
        // mode, and when Vigilant's policy arrives the CSP row already says it
        // with what to do: the button listed it twice (fifth blind review of
        // 3.0.8). When it does not arrive the row is about that, and the note
        // still says how the policy is set.
        $csp_notes = $row_says_report_only ? array() : $sender->get_csp_warnings();

        return array(
            'grade'    => Vigilante_SA_Helpers::grade_for_score( $score ),
            'score'    => $score,
            'passed'   => $passed,
            'failing'  => $failed,
            'notes'    => array_merge( $notes, $csp_notes ),
            // For the script of a page opened before the update: see above.
            'headers'  => array(),
            'missing'  => array(),
            'warnings' => array(),
        );
    }

    /**
     * Sanitize section data (kept for compatibility)
     *
     * @param string $section Section name.
     * @param array  $data    Section data.
     * @return array
     */
    private function sanitize_section_data( $section, $data ) {
        $sanitized = array();

        foreach ( $data as $key => $value ) {
            $key = sanitize_key( $key );
            
            if ( is_array( $value ) ) {
                $sanitized[ $key ] = $this->sanitize_section_data( $key, $value );
            } elseif ( is_numeric( $value ) ) {
                $sanitized[ $key ] = intval( $value );
            } else {
                $sanitized[ $key ] = sanitize_text_field( $value );
            }
        }

        return $sanitized;
    }

    /**
     * Apply changes after saving settings
     *
     * @param string $section     Section that was updated.
     * @param array  $all_options All options.
     */
    private function apply_section_changes( $section, $all_options ) {
        $this->file_write_failures = array();

        // Create fresh settings instance to ensure we have the latest data
        $fresh_settings = new Vigilante_Settings();

        // The shared Vigilant .htaccess block carries BOTH the firewall's
        // file-protection rules and the server-signature / fingerprinting rules
        // that are configured under Security Headers. So it must be regenerated
        // whenever either section (or the module toggles) changes, not only on
        // the firewall save — otherwise toggling "Hide server signature" or
        // "Remove fingerprinting headers" never reaches the .htaccess.
        if ( in_array( $section, array( 'firewall', 'security_headers', 'modules' ), true ) ) {
            $htaccess = new Vigilante_Htaccess_Protection( $fresh_settings );

            if ( Vigilante_Settings::needs_protection_block( $fresh_settings ) ) {
                $this->note_htaccess_write( $htaccess->apply_rules() );
            } else {
                $this->note_htaccess_write( $htaccess->remove_rules() );
            }
        }

        // Regenerate the HTTP security headers (sent by PHP) for the headers section.
        if ( 'security_headers' === $section || 'modules' === $section ) {
            $security_headers = new Vigilante_Security_Headers( $fresh_settings );
            $headers_enabled = ! empty( $all_options['modules']['security_headers'] );

            if ( $headers_enabled ) {
                $this->note_htaccess_write( $security_headers->apply_rules() );
            } else {
                $this->note_htaccess_write( $security_headers->remove_rules() );
            }
        }

        // Regenerate wp-config for wp_hardening section
        if ( 'wp_hardening' === $section || 'modules' === $section ) {
            $wpconfig = new Vigilante_Wpconfig_Security( $fresh_settings );
            $hardening_enabled = ! empty( $all_options['modules']['wp_hardening'] );
            
            if ( $hardening_enabled ) {
                $this->note_wpconfig_write( $wpconfig, $wpconfig->apply_security_constants(), true );
            } else {
                $this->note_wpconfig_write( $wpconfig, $wpconfig->remove_constants(), false );
            }

            // Apply WordPress options for comments/pingbacks
            $this->apply_discussion_options( $all_options, $hardening_enabled );
        }

        // Trim activity log entries immediately when limits change
        if ( 'activity_log' === $section && $this->activity_log ) {
            $this->activity_log->cleanup_old_logs();
        }

        // Flush rewrite rules if login URL changed
        if ( 'login_security' === $section ) {
            $login_options = $all_options['login_security'] ?? array();
            if ( ! empty( $login_options['custom_login_url'] ) ) {
                delete_option( 'vigilante_login_rules_version' );
            }
        }

        // Log the settings change with readable section name
        if ( $this->activity_log ) {
            $section_names = array(
                'firewall'         => __( 'Firewall', 'vigilante' ),
                'login_security'   => __( 'Login Security', 'vigilante' ),
                'security_headers' => __( 'Security Headers', 'vigilante' ),
                'rest_api_security'=> __( 'REST API Security', 'vigilante' ),
                'user_security'    => __( 'User Security', 'vigilante' ),
                'wp_hardening'     => __( 'WP Hardening', 'vigilante' ),
                'activity_log'     => __( 'Security Audit', 'vigilante' ),
                'file_integrity'   => __( 'File Integrity', 'vigilante' ),
                'email'            => __( 'Notification Settings', 'vigilante' ),
                'backup'           => __( 'Backup', 'vigilante' ),
                'advanced'         => __( 'Advanced', 'vigilante' ),
                'modules'          => __( 'Modules', 'vigilante' ),
            );
            $display_name = isset( $section_names[ $section ] ) ? $section_names[ $section ] : $section;

            $this->activity_log->log(
                'settings',
                'settings_updated',
                sprintf(
                    /* translators: %s: Section name */
                    __( 'Settings updated: %s', 'vigilante' ),
                    $display_name
                ),
                array( 'section' => $section ),
                'info'
            );
        }
    }

    /**
     * The WordPress discussion options that WP Hardening sets when it is saved
     *
     * On a single site, and on a network not migrated yet, from what the
     * screen saved, as always. On a migrated network these are network
     * settings: what a site screen sent may have just been refused by store(),
     * so they come from what this site reads now, and the other sites get
     * Require Moderation from Vigilante_Comment_Security as they load
     * (pingbacks and trackbacks were already closed there at runtime). Until
     * the first blind round of 3.1.0 a save in the network admin reached only
     * the main site, and an import or a preset on a subsite wrote the values
     * store() had just refused.
     *
     * @since 3.1.0
     *
     * @param array $all_options       What the screen saved.
     * @param bool  $hardening_enabled Whether WP Hardening is on in it.
     */
    private function apply_discussion_options( $all_options, $hardening_enabled ) {
        if ( is_multisite() && Vigilante_Settings::network_config_active() ) {
            Vigilante_Settings::flush_stored_cache();
            $all_options       = ( new Vigilante_Settings() )->get_all_options();
            $hardening_enabled = ! empty( $all_options['modules']['wp_hardening'] );
        }

        if ( ! $hardening_enabled ) {
            return;
        }

        $hardening_options = $all_options['wp_hardening'] ?? array();

        // Pingbacks
        if ( ! empty( $hardening_options['disable_pingbacks'] ) ) {
            update_option( 'default_pingback_flag', 0 );
        } else {
            // Restore default: pingbacks enabled
            update_option( 'default_pingback_flag', 1 );
        }

        // Trackbacks and ping status
        // Only close if either pingbacks OR trackbacks are disabled
        if ( ! empty( $hardening_options['disable_pingbacks'] ) || ! empty( $hardening_options['disable_trackbacks'] ) ) {
            update_option( 'default_ping_status', 'closed' );
        } else {
            // Restore default: pings open
            update_option( 'default_ping_status', 'open' );
        }

        // Comment moderation
        if ( ! empty( $hardening_options['require_comment_moderation'] ) ) {
            update_option( 'comment_moderation', 1 );
        } else {
            // Restore default: no moderation required
            update_option( 'comment_moderation', 0 );
        }
    }

    /**
     * Apply all file changes (htaccess, wp-config) based on current options
     *
     * Used after preset, import, or reset operations
     *
     * @param array $all_options All plugin options.
     */
    private function apply_all_file_changes( $all_options ) {
        $this->file_write_failures = array();

        // Refresh settings cache first
        $this->settings->clear_cache();

        // Create fresh settings instance
        $fresh_settings = new Vigilante_Settings();

        // Apply firewall htaccess changes. Until 3.0.6 this asked only for the
        // firewall module, so importing settings with it off removed a block
        // the server identity settings still asked for (B76).
        $htaccess = new Vigilante_Htaccess_Protection( $fresh_settings );

        if ( Vigilante_Settings::needs_protection_block( $fresh_settings ) ) {
            $this->note_htaccess_write( $htaccess->apply_rules() );
        } else {
            $this->note_htaccess_write( $htaccess->remove_rules() );
        }

        // Apply security headers htaccess changes
        $security_headers = new Vigilante_Security_Headers( $fresh_settings );
        $headers_enabled = ! empty( $all_options['modules']['security_headers'] );
        
        if ( $headers_enabled ) {
            $this->note_htaccess_write( $security_headers->apply_rules() );
        } else {
            $this->note_htaccess_write( $security_headers->remove_rules() );
        }

        // Apply wp-config changes
        $wpconfig = new Vigilante_Wpconfig_Security( $fresh_settings );
        $hardening_enabled = ! empty( $all_options['modules']['wp_hardening'] );
        
        if ( $hardening_enabled ) {
            $this->note_wpconfig_write( $wpconfig, $wpconfig->apply_security_constants(), true );
        } else {
            $this->note_wpconfig_write( $wpconfig, $wpconfig->remove_constants(), false );
        }

        // Apply WordPress options for comments/pingbacks
        $this->apply_discussion_options( $all_options, $hardening_enabled );

        // Log the change
        if ( $this->activity_log ) {
            $this->activity_log->log(
                'settings',
                'bulk_settings_applied',
                __( 'Bulk settings applied (preset/import/reset)', 'vigilante' ),
                array(),
                'info'
            );
        }
    }
}