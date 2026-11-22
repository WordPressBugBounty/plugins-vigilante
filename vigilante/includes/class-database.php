<?php
/**
 * Database Class
 *
 * Handles database operations for activity log and login attempts
 *
 * @package Vigilante
 */

// Prevent direct access
if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/**
 * Class Vigilante_Database
 *
 * Manages custom database tables
 */
class Vigilante_Database {

    /**
     * Database version for migrations
     */
    const DB_VERSION = '1.4.0';

    /**
     * Option name for storing DB version
     */
    const DB_VERSION_OPTION = 'vigilante_db_version';

    /**
     * Characters of the username column of the login attempts table
     *
     * @since 3.1.0
     */
    const LOGIN_NAME_LENGTH = 60;

    /**
     * Records that the destructive part of the 2.11.0 migration already ran.
     *
     * A marker of its own, not a point on the version chain, because what it
     * governs deletes rows. See purge_for_2_11_0().
     *
     * @since 2.11.4
     */
    const PURGE_2_11_0_OPTION = 'vigilante_purge_2_11_0_done';

    /**
     * Activity log table name (without prefix)
     *
     * @var string
     */
    private $activity_log_table = 'vigilante_activity_log';

    /**
     * Login attempts table name (without prefix)
     *
     * @var string
     */
    private $login_attempts_table = 'vigilante_login_attempts';

    /**
     * File integrity table name (without prefix)
     *
     * @var string
     */
    private $file_integrity_table = 'vigilante_file_integrity';

    /**
     * 2FA codes table name (without prefix)
     *
     * @var string
     */
    private $two_factor_codes_table = 'vigilante_2fa_codes';

    /**
     * 2FA trusted devices table name (without prefix)
     *
     * @var string
     */
    private $two_factor_devices_table = 'vigilante_2fa_trusted_devices';

    /**
     * 2FA notifications table name (without prefix)
     *
     * @var string
     */
    private $two_factor_notifications_table = 'vigilante_2fa_notifications';

    /**
     * 2FA TOTP secrets table name (without prefix)
     *
     * @var string
     */
    private $two_factor_totp_table = 'vigilante_2fa_totp';

    /**
     * WordPress database instance
     *
     * @var wpdb
     */
    private $wpdb;

    /**
     * Constructor
     */
    public function __construct() {
        global $wpdb;
        $this->wpdb = $wpdb;
    }

    /**
     * Get full table name with prefix
     *
     * @param string $table Table name without prefix.
     * @return string Full table name.
     */
    public function get_table_name( $table ) {
        return $this->wpdb->prefix . $table;
    }

    /**
     * Whether a table exists, whatever case MySQL gives its name in
     *
     * MySQL looks table names up without regard to case when
     * lower_case_table_names is 1 or 2, so WordPress works with a prefix
     * written in another case than its tables. But SHOW TABLES answers with
     * the name as stored: in lower case at 1, in the case the table was
     * created with at 2. Until 3.0.12 four checks of this class compared that
     * answer strictly, and on those servers the login attempts were never
     * recorded, so the lockout by address never started, while the activity
     * log and the file hashes stayed empty (B128). Measured in Testing with
     * the prefix in capitals: SHOW TABLES gave the lower case name.
     *
     * @since 3.0.12
     *
     * @param string $table Full table name.
     * @return bool
     */
    public function table_present( $table ) {
        $table = (string) $table;
        if ( '' === $table ) {
            return false;
        }

        // The global, not $this->wpdb, so the PreparedSQL sniff can see the
        // prepare() call (see delete_user_two_factor_rows()).
        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Table check; the table may not exist yet on this site, and a cached answer would hide a table created or dropped in this request.
        $found = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) );

        return is_string( $found ) && 0 === strcasecmp( $found, $table );
    }

    /**
     * Get activity log table name
     *
     * @return string
     */
    public function get_activity_log_table() {
        return $this->get_table_name( $this->activity_log_table );
    }

    /**
     * Get login attempts table name
     *
     * @return string
     */
    public function get_login_attempts_table() {
        return $this->get_table_name( $this->login_attempts_table );
    }

    /**
     * Get file integrity table name
     *
     * @return string
     */
    public function get_file_integrity_table() {
        return $this->get_table_name( $this->file_integrity_table );
    }

    /**
     * Get 2FA codes table name
     *
     * @return string
     */
    public function get_2fa_codes_table() {
        return $this->get_table_name( $this->two_factor_codes_table );
    }

    /**
     * Get 2FA trusted devices table name
     *
     * @return string
     */
    public function get_2fa_devices_table() {
        return $this->get_table_name( $this->two_factor_devices_table );
    }

    /**
     * Get 2FA notifications table name
     *
     * @return string
     */
    public function get_2fa_notifications_table() {
        return $this->get_table_name( $this->two_factor_notifications_table );
    }

    /**
     * Get TOTP secrets table name with prefix
     *
     * @return string
     */
    public function get_totp_table() {
        return $this->get_table_name( $this->two_factor_totp_table );
    }

    /**
     * Create all required database tables
     *
     * @return bool True on success.
     */
    public function create_tables() {
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';

        $charset_collate = $this->wpdb->get_charset_collate();
        $result = true;

        // Activity Log table
        $activity_log_sql = "CREATE TABLE {$this->get_activity_log_table()} (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            event_type varchar(50) NOT NULL,
            event_action varchar(100) NOT NULL,
            event_message text NOT NULL,
            user_id bigint(20) unsigned DEFAULT 0,
            user_login varchar(60) DEFAULT '',
            ip_address varchar(45) DEFAULT '',
            user_agent text,
            request_method varchar(10) DEFAULT '',
            object_type varchar(50) DEFAULT '',
            object_id bigint(20) unsigned DEFAULT 0,
            object_name varchar(255) DEFAULT '',
            severity varchar(20) DEFAULT 'info',
            extra_data longtext,
            created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            KEY event_type (event_type),
            KEY event_action (event_action),
            KEY user_id (user_id),
            KEY ip_address (ip_address),
            KEY severity (severity),
            KEY request_method (request_method),
            KEY created_at (created_at)
        ) $charset_collate;";

        dbDelta( $activity_log_sql );

        // Login Attempts table
        $login_attempts_sql = "CREATE TABLE {$this->get_login_attempts_table()} (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            ip_address varchar(45) NOT NULL,
            username varchar(60) NOT NULL,
            attempt_type varchar(20) NOT NULL DEFAULT 'login',
            status varchar(20) NOT NULL DEFAULT 'failed',
            user_agent text,
            lockout_until datetime DEFAULT NULL,
            attempt_count int(11) unsigned DEFAULT 1,
            last_attempt datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
            created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            KEY ip_address (ip_address),
            KEY username (username),
            KEY status (status),
            KEY lockout_until (lockout_until),
            KEY last_attempt (last_attempt),
            UNIQUE KEY ip_username (ip_address, username)
        ) $charset_collate;";

        dbDelta( $login_attempts_sql );

        // File Integrity table
        $file_integrity_sql = "CREATE TABLE {$this->get_file_integrity_table()} (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            file_path varchar(500) NOT NULL,
            file_hash varchar(64) NOT NULL,
            file_size bigint(20) unsigned NOT NULL DEFAULT 0,
            file_type varchar(50) NOT NULL DEFAULT 'core',
            status varchar(20) NOT NULL DEFAULT 'ok',
            last_checked datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
            last_modified datetime DEFAULT NULL,
            extra_data text,
            PRIMARY KEY (id),
            KEY file_type (file_type),
            KEY status (status),
            KEY last_checked (last_checked),
            UNIQUE KEY file_path (file_path(255))
        ) $charset_collate;";

        dbDelta( $file_integrity_sql );

        // 2FA Codes table
        $two_factor_codes_sql = "CREATE TABLE {$this->get_2fa_codes_table()} (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            user_id bigint(20) unsigned NOT NULL,
            code varchar(64) NOT NULL,
            created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
            expires_at datetime NOT NULL,
            attempts int(11) unsigned DEFAULT 0,
            used tinyint(1) DEFAULT 0,
            PRIMARY KEY (id),
            KEY user_id (user_id),
            KEY expires_at (expires_at)
        ) $charset_collate;";

        dbDelta( $two_factor_codes_sql );

        // 2FA Trusted Devices table
        $two_factor_devices_sql = "CREATE TABLE {$this->get_2fa_devices_table()} (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            user_id bigint(20) unsigned NOT NULL,
            device_hash varchar(64) NOT NULL,
            user_agent text,
            created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
            expires_at datetime NOT NULL,
            PRIMARY KEY (id),
            KEY user_id (user_id),
            KEY device_hash (device_hash),
            KEY expires_at (expires_at)
        ) $charset_collate;";

        dbDelta( $two_factor_devices_sql );

        // 2FA Notifications table (tracks which users have been notified)
        $two_factor_notifications_sql = "CREATE TABLE {$this->get_2fa_notifications_table()} (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            user_id bigint(20) unsigned NOT NULL,
            sent_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            UNIQUE KEY user_id (user_id)
        ) $charset_collate;";

        dbDelta( $two_factor_notifications_sql );

        // 2FA TOTP secrets table
        $two_factor_totp_sql = "CREATE TABLE {$this->get_totp_table()} (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            user_id bigint(20) unsigned NOT NULL,
            secret text NOT NULL,
            backup_codes text,
            is_configured tinyint(1) DEFAULT 0,
            configured_at datetime DEFAULT NULL,
            last_used_at datetime DEFAULT NULL,
            grace_period_expires datetime DEFAULT NULL,
            PRIMARY KEY (id),
            UNIQUE KEY user_id (user_id)
        ) $charset_collate;";

        dbDelta( $two_factor_totp_sql );

        $this->store_schema_version();

        return $result;
    }

    /**
     * Write the schema version, but never walk the stored value backwards
     *
     * vigilante_db_version is written on two different scales into the same
     * option: this class counts in schema versions, currently 1.4.0, and
     * Vigilante_Admin::run_migrations() counts in plugin versions, currently
     * 2.11.0. For version_compare, 1.4.0 is LOWER than 1.14.0, so a site whose
     * option was last written here reads as being behind almost every step of
     * that chain and runs them all again.
     *
     * That was not a corner case. create_tables() is called unconditionally by
     * the activator, so deactivating and reactivating the plugin on a perfectly
     * up-to-date site sent it back to 1.4.0 and replayed eleven migrations,
     * among them the one that empties the trusted devices and the pending
     * second-factor codes. Every user of that site had to pass the second
     * factor again, for no reason, every single time somebody toggled the
     * plugin. Reported by @calzbert, who worked it out from the code after the
     * 1.4.0 reading turned up on a site here.
     *
     * Refusing to go backwards fixes that without touching the two scales,
     * which is a separate job. A brand new site still starts here, with no
     * option at all, and that is correct: it has never run the chain.
     *
     * @since 2.11.4
     *
     * @return void
     */
    private function store_schema_version() {
        $stored = get_option( self::DB_VERSION_OPTION, '0' );

        if ( version_compare( $stored, self::DB_VERSION, '<' ) ) {
            update_option( self::DB_VERSION_OPTION, self::DB_VERSION );
        }
    }

    /**
     * Check if tables need to be updated
     *
     * @return bool True if update needed.
     */
    public function needs_update() {
        $current_version = get_option( self::DB_VERSION_OPTION, '0' );
        return version_compare( $current_version, self::DB_VERSION, '<' );
    }

    /**
     * Run database migrations
     *
     * Handles schema changes between versions.
     */
    public function run_migrations() {
        $current_version = get_option( self::DB_VERSION_OPTION, '0' );

        // v1.3.0: Add request_method column to activity log
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared -- %i placeholder requires WP 6.2+, and the sniff reports inside the multiline prepare().
        if ( version_compare( $current_version, '1.3.0', '<' ) ) {
            $table = $this->get_activity_log_table();

            // Check if column already exists
            $column_exists = $this->wpdb->get_results(
                $this->wpdb->prepare(
                    'SHOW COLUMNS FROM %i LIKE %s',
                    $table,
                    'request_method'
                )
            );

            if ( empty( $column_exists ) ) {
                $this->wpdb->query(
                    $this->wpdb->prepare(
                        'ALTER TABLE %i ADD COLUMN request_method varchar(10) DEFAULT %s AFTER user_agent',
                        $table,
                        ''
                    )
                );

                // Add index
                $this->wpdb->query(
                    $this->wpdb->prepare(
                        'ALTER TABLE %i ADD KEY request_method (request_method)',
                        $table
                    )
                );
            }
        }
        // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared

        $this->store_schema_version();
    }

    /**
     * Schema changes and purges of the 2.11.0 security release
     *
     * Called from the 2.11.0 block of Vigilante_Admin::run_migrations(), not
     * from needs_update(): the vigilante_db_version option is shared with that
     * chain and on any updated site it already holds a plugin version (2.9.9 or
     * later), so a bump of DB_VERSION would never fire. create_tables() widens
     * the code column on its own through dbDelta; this method does what dbDelta
     * cannot, which is deleting rows.
     *
     * - Trusted devices identified a browser by its User-Agent (S1). If the old
     *   rows survived, the bypass would survive with them.
     * - Email codes were stored in clear (S11). They are compared against a
     *   hash from now on, so any pending code would fail; they expire in
     *   minutes and a new one is a click away.
     *
     * @since 2.11.0
     *
     * @return bool True when it ran, false when it had already run.
     */
    public function purge_for_2_11_0() {
        /*
         * Its own one-off marker, and not a point on the version chain.
         *
         * This deletes rows, and it hung off a version comparison that could
         * walk backwards, so every reactivation replayed it. store_schema_version()
         * closes that particular door, but the lesson is more general than the
         * door: a migration that deletes rows should not depend on a version
         * number staying where it was put.
         *
         * Both the marker and the tables are per site (get_table_name() builds
         * on $wpdb->prefix), so the pair travels together and there is no case
         * where one site's marker stops another site's purge. A subsite created
         * after a network-wide activation is NOT covered by this marker, and
         * does not need to be: it has no marker, so it purges, and what it
         * purges are its own tables, created empty moments earlier.
         *
         * Marked AFTER the deletes, unlike the network sweep of the baselines,
         * and the asymmetry is deliberate. There, repeating the walk is
         * expensive and not finishing it costs only time. Here, repeating the
         * deletes costs one more prompt for the second factor, while not doing
         * them at all would leave the trusted devices that were identified by
         * User-Agent in place, which is the bypass this purge exists to close.
         * When in doubt, repeat the harmless one. Marker added in 2.11.4.
         */
        if ( get_option( self::PURGE_2_11_0_OPTION ) ) {
            return false;
        }

        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared -- %i placeholder requires WP 6.2+, and the sniff reports inside prepare(). Plugin tables, no cache to invalidate.
        $this->wpdb->query(
            $this->wpdb->prepare( 'DELETE FROM %i', $this->get_2fa_devices_table() )
        );
        $this->wpdb->query(
            $this->wpdb->prepare( 'DELETE FROM %i', $this->get_2fa_codes_table() )
        );
        // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared

        update_option( self::PURGE_2_11_0_OPTION, '1', false );

        return true;
    }

    /**
     * Drop all plugin tables
     *
     * @return bool
     */
    public function drop_tables() {
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.DirectDatabaseQuery.SchemaChange
        $tables = array(
            $this->get_activity_log_table(),
            $this->get_login_attempts_table(),
            $this->get_file_integrity_table(),
            $this->get_2fa_codes_table(),
            $this->get_2fa_devices_table(),
            $this->get_2fa_notifications_table(),
            $this->get_totp_table(),
        );

        foreach ( $tables as $table ) {
            $this->wpdb->query( $this->wpdb->prepare( 'DROP TABLE IF EXISTS %i', $table ) ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange, PluginCheck.Security.DirectDB.UnescapedDBParameter
        }
        // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange

        delete_option( self::DB_VERSION_OPTION );
        delete_option( self::PURGE_2_11_0_OPTION );

        return true;
    }

    /**
     * Add this plugin's tables to those core drops when a site is deleted
     *
     * Hooked to wpmu_drop_tables, which wp_uninitialize_site() applies to the
     * tables of the site being deleted (wp-includes/ms-site.php:822-836 in
     * 7.1.3). Every site of a network creates its seven tables the first time
     * Vigilant loads there, and until this filter existed deleting a subsite
     * left all seven behind.
     *
     * The names are built from the prefix of the site being deleted, never the
     * one in force, and only from the seven names of this class.
     *
     * Nothing is added for the main site of a network. Its tables carry the
     * base prefix and are where a network keeps its two factor enrolments by
     * default (totp_legacy_blog_ids() looks there first). Core will not drop
     * the main site from wpmu_delete_blog() (wp-admin/includes/ms.php:82-88),
     * but wp_delete_site() does not ask, so this does.
     *
     * The TOTP table stays while it holds an enrolment. Accounts belong to the
     * network, and totp_table_for_user() reads the enrolment from the table of
     * the site where it was made, wherever the login arrives. Dropping it would
     * turn an account with a second factor into one that has not set it up,
     * which is the branch of check_2fa_requirement() that lets the login
     * through with a grace period. Decided by Fernando on 26 Oct 2026.
     *
     * @since 3.0.10
     *
     * @param string[] $tables  Tables core is about to drop.
     * @param int      $site_id ID of the site being deleted. Optional because a
     *                          plugin may apply the filter with the list alone.
     * @return string[]
     */
    public function add_site_tables_to_drop( $tables, $site_id = 0 ) {
        $tables = (array) $tables;

        // get_site() only exists on a network, and nothing stops a plugin from
        // applying this filter on a single site.
        if ( ! is_multisite() ) {
            return $tables;
        }

        $site_id = (int) $site_id;
        $site    = ( $site_id > 0 ) ? get_site( $site_id ) : null;

        if ( ! $site || is_main_site( $site_id, (int) $site->network_id ) ) {
            return $tables;
        }

        $prefix = $this->wpdb->get_blog_prefix( $site_id );

        if ( $prefix === $this->wpdb->base_prefix ) {
            return $tables;
        }

        $totp = $prefix . $this->two_factor_totp_table;
        $ours = array(
            $prefix . $this->activity_log_table,
            $prefix . $this->login_attempts_table,
            $prefix . $this->file_integrity_table,
            $prefix . $this->two_factor_codes_table,
            $prefix . $this->two_factor_devices_table,
            $prefix . $this->two_factor_notifications_table,
        );

        if ( ! $this->table_holds_totp_enrolments( $totp ) ) {
            $ours[] = $totp;
        }

        foreach ( $ours as $table ) {
            if ( ! in_array( $table, $tables, true ) ) {
                $tables[] = $table;
            }
        }

        return $tables;
    }

    /**
     * Whether a TOTP table holds an enrolment, or might
     *
     * A table that is not there holds nothing. When the database cannot be
     * asked, the answer is yes: losing an enrolment on a guess is worse than
     * leaving one table behind.
     *
     * @since 3.0.10
     *
     * @param string $table Full table name.
     * @return bool
     */
    private function table_holds_totp_enrolments( $table ) {
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared -- %i placeholder requires WP 6.2+, and the sniff reports inside the multiline prepare() (measured with Plugin Check: six errors without it). Read once, while the site is being deleted.
        $found = $this->wpdb->get_var(
            $this->wpdb->prepare( 'SHOW TABLES LIKE %s', $this->wpdb->esc_like( $table ) )
        );

        if ( '' !== $this->wpdb->last_error ) {
            return true;
        }

        // Without regard to case: with lower_case_table_names at 1 or 2, MySQL
        // answers in lower case for a prefix written in capitals, and a strict
        // comparison read a table with enrolments as missing.
        if ( ! is_string( $found ) || 0 !== strcasecmp( $found, $table ) ) {
            return false;
        }

        $configured = $this->wpdb->get_var(
            $this->wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE is_configured = 1', $table )
        );
        // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared

        if ( '' !== $this->wpdb->last_error || null === $configured ) {
            return true;
        }

        return (int) $configured > 0;
    }

    // =========================================================================
    // ACTIVITY LOG METHODS
    // =========================================================================

    /**
     * Check if activity log table exists
     *
     * @return bool
     */
    private function activity_log_table_exists() {
        return $this->table_present( $this->get_activity_log_table() );
    }

    /**
     * Insert activity log entry
     *
     * @param array $data Log data.
     * @return int|false Insert ID or false on failure.
     */
    public function insert_activity_log( $data ) {
        // Verify table exists before inserting (prevents errors in Plugin Check environment)
        if ( ! $this->activity_log_table_exists() ) {
            return false;
        }

        $defaults = array(
            'event_type'     => 'general',
            'event_action'   => '',
            'event_message'  => '',
            'user_id'        => get_current_user_id(),
            'user_login'     => '',
            'ip_address'     => $this->get_client_ip(),
            'user_agent'     => isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '',
            'request_method' => isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '',
            'object_type'    => '',
            'object_id'      => 0,
            'object_name'    => '',
            'severity'       => 'info',
            'extra_data'     => '',
            'created_at'     => current_time( 'mysql' ),
        );

        $data = wp_parse_args( $data, $defaults );

        // Get username if not provided
        if ( empty( $data['user_login'] ) && $data['user_id'] > 0 ) {
            $user = get_userdata( $data['user_id'] );
            if ( $user ) {
                $data['user_login'] = $user->user_login;
            }
        }

        // Serialize extra data if array
        if ( is_array( $data['extra_data'] ) ) {
            $data['extra_data'] = wp_json_encode( $data['extra_data'] );
        }

        // Sanitize data
        $data = array(
            'event_type'     => sanitize_key( $data['event_type'] ),
            'event_action'   => sanitize_text_field( $data['event_action'] ),
            'event_message'  => sanitize_textarea_field( $data['event_message'] ),
            'user_id'        => absint( $data['user_id'] ),
            'user_login'     => sanitize_user( $data['user_login'] ),
            'ip_address'     => sanitize_text_field( $data['ip_address'] ),
            'user_agent'     => sanitize_textarea_field( substr( $data['user_agent'], 0, 500 ) ),
            'request_method' => sanitize_text_field( strtoupper( substr( $data['request_method'], 0, 10 ) ) ),
            'object_type'    => sanitize_key( $data['object_type'] ),
            'object_id'      => absint( $data['object_id'] ),
            'object_name'    => sanitize_text_field( $data['object_name'] ),
            'severity'       => sanitize_key( $data['severity'] ),
            'extra_data'     => $data['extra_data'],
            'created_at'     => $data['created_at'],
        );

        $result = $this->wpdb->insert(
            $this->get_activity_log_table(),
            $data,
            array( '%s', '%s', '%s', '%d', '%s', '%s', '%s', '%s', '%s', '%d', '%s', '%s', '%s', '%s' )
        );

        return $result ? $this->wpdb->insert_id : false;
    }

    /**
     * Get activity log entries
     *
     * @param array $args Query arguments.
     * @return array
     */
    public function get_activity_logs( $args = array() ) {
        $defaults = array(
            'per_page'       => 50,
            'page'           => 1,
            'event_type'     => '',
            'severity'       => '',
            'request_method' => '',
            'search'         => '',
            'date_from'      => '',
            'date_to'        => '',
        );

        $args = wp_parse_args( $args, $defaults );
        $table = $this->get_activity_log_table();

        // Sanitize inputs
        $event_type     = sanitize_key( $args['event_type'] );
        $severity       = sanitize_key( $args['severity'] );
        $request_method = sanitize_text_field( $args['request_method'] );
        $search         = sanitize_text_field( $args['search'] );
        
        // Use default dates for empty values (MySQL requires valid DATETIME)
        $date_from = ! empty( $args['date_from'] ) ? sanitize_text_field( $args['date_from'] ) : '1970-01-01 00:00:00';
        $date_to   = ! empty( $args['date_to'] ) ? sanitize_text_field( $args['date_to'] ) : '9999-12-31 23:59:59';

        // Calculate pagination
        $per_page = absint( $args['per_page'] );
        $offset   = ( absint( $args['page'] ) - 1 ) * $per_page;

        if ( ! empty( $search ) ) {
            $like = '%' . $this->wpdb->esc_like( $search ) . '%';
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
            $results = $this->wpdb->get_results( $this->wpdb->prepare( "SELECT * FROM %i WHERE (event_type = %s OR %s = '') AND (severity = %s OR %s = '') AND (request_method = %s OR %s = '') AND created_at >= %s AND created_at <= %s AND (event_message LIKE %s OR user_login LIKE %s OR ip_address LIKE %s OR user_agent LIKE %s OR object_name LIKE %s OR extra_data LIKE %s) ORDER BY created_at DESC LIMIT %d OFFSET %d", $table, $event_type, $event_type, $severity, $severity, $request_method, $request_method, $date_from, $date_to, $like, $like, $like, $like, $like, $like, $per_page, $offset ) );
        } else {
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
            $results = $this->wpdb->get_results( $this->wpdb->prepare( "SELECT * FROM %i WHERE (event_type = %s OR %s = '') AND (severity = %s OR %s = '') AND (request_method = %s OR %s = '') AND created_at >= %s AND created_at <= %s ORDER BY created_at DESC LIMIT %d OFFSET %d", $table, $event_type, $event_type, $severity, $severity, $request_method, $request_method, $date_from, $date_to, $per_page, $offset ) );
        }

        return $results ? $results : array();
    }

    /**
     * Get total count of activity logs
     *
     * @param array $args Query arguments (same as get_activity_logs).
     * @return int
     */
    public function get_activity_logs_count( $args = array() ) {
        $table = $this->get_activity_log_table();

        // Sanitize inputs
        $event_type     = isset( $args['event_type'] ) ? sanitize_key( $args['event_type'] ) : '';
        $severity       = isset( $args['severity'] ) ? sanitize_key( $args['severity'] ) : '';
        $request_method = isset( $args['request_method'] ) ? sanitize_text_field( $args['request_method'] ) : '';
        $search         = isset( $args['search'] ) ? sanitize_text_field( $args['search'] ) : '';
        
        // Use default dates for empty values (MySQL requires valid DATETIME)
        $date_from = ! empty( $args['date_from'] ) ? sanitize_text_field( $args['date_from'] ) : '1970-01-01 00:00:00';
        $date_to   = ! empty( $args['date_to'] ) ? sanitize_text_field( $args['date_to'] ) : '9999-12-31 23:59:59';

        if ( ! empty( $search ) ) {
            $like = '%' . $this->wpdb->esc_like( $search ) . '%';
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
            $count = $this->wpdb->get_var( $this->wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE (event_type = %s OR %s = '') AND (severity = %s OR %s = '') AND (request_method = %s OR %s = '') AND created_at >= %s AND created_at <= %s AND (event_message LIKE %s OR user_login LIKE %s OR ip_address LIKE %s OR user_agent LIKE %s OR object_name LIKE %s OR extra_data LIKE %s)", $table, $event_type, $event_type, $severity, $severity, $request_method, $request_method, $date_from, $date_to, $like, $like, $like, $like, $like, $like ) );
        } else {
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
            $count = $this->wpdb->get_var( $this->wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE (event_type = %s OR %s = '') AND (severity = %s OR %s = '') AND (request_method = %s OR %s = '') AND created_at >= %s AND created_at <= %s", $table, $event_type, $event_type, $severity, $severity, $request_method, $request_method, $date_from, $date_to ) );
        }

        return absint( $count );
    }

    /**
     * Delete old activity logs
     *
     * @param int $days Days to keep.
     * @return int Number of deleted rows.
     */
    public function cleanup_old_activity_logs( $days = 30 ) {
        $table = $this->get_activity_log_table();
        $date = gmdate( 'Y-m-d H:i:s', strtotime( "-{$days} days" ) );

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
        $deleted = $this->wpdb->query( $this->wpdb->prepare( 'DELETE FROM %i WHERE created_at < %s', $table, $date ) );

        return $deleted ? $deleted : 0;
    }

    /**
     * Truncate activity log table
     *
     * @return bool
     */
    public function truncate_activity_log() {
        $table = $this->get_activity_log_table();
        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter
        return false !== $this->wpdb->query( $this->wpdb->prepare( 'TRUNCATE TABLE %i', $table ) );
    }

    // =========================================================================
    // LOGIN ATTEMPTS METHODS
    // =========================================================================

    /**
     * Whether a site's login attempts table exists, by table name, for this request
     *
     * @since 3.1.0
     *
     * @var array<string,bool>
     */
    private static $counter_tables = array();

    /**
     * Option that marks a site whose live lockouts were copied to the network table
     *
     * @since 3.1.0
     */
    const LOCKOUTS_MOVED_OPTION = 'vigilante_lockouts_moved';

    /**
     * The table the login attempts and lockouts are counted in (B146)
     *
     * On a single site, this site's table, as always. On a network, the main
     * site's table of the main network, because the accounts and the login
     * cookie belong to the whole network: until 3.0.x each site counted in its
     * own table, so an address that was locked out on the main site after five
     * attempts got five more on each subsite, against the same accounts
     * (reproduced on 19 Nov 2026 in a subdirectory network, PLAN 4.4). The
     * schema is the same on every site, and the unique key on ip_address and
     * username adds up the attempts of every site in one row.
     *
     * When the main site has no table, because Vigilant is not active there,
     * each site counts in its own, as in 3.0.x (PLAN 4.4, condition 2). The
     * first time a subsite counts in the main site's table, its live lockouts
     * are copied there (move_lockouts_to_counter()), so updating does not lift
     * a lockout in progress.
     *
     * Only the counting and the lockouts use it. Creating and dropping tables
     * keep get_login_attempts_table(), this site's own.
     *
     * @since 3.1.0
     *
     * @return string Full table name.
     */
    public function get_login_counter_table() {
        $own = $this->get_login_attempts_table();

        if ( ! is_multisite() ) {
            return $own;
        }

        $main = $this->wpdb->get_blog_prefix( (int) get_main_site_id( (int) get_main_network_id() ) ) . $this->login_attempts_table;

        if ( $main === $own ) {
            return $own;
        }

        if ( ! isset( self::$counter_tables[ $main ] ) ) {
            self::$counter_tables[ $main ] = $this->table_present( $main );

            if ( self::$counter_tables[ $main ] ) {
                $this->move_lockouts_to_counter( $own, $main );
            }
        }

        return self::$counter_tables[ $main ] ? $main : $own;
    }

    /**
     * Whether the attempts of this site are counted in another site's table, the network one
     *
     * @since 3.1.0
     *
     * @return bool
     */
    public function login_counter_is_network() {
        return $this->get_login_counter_table() !== $this->get_login_attempts_table();
    }

    /**
     * Whether the attempts counted here are the whole network's, on any site of it
     *
     * login_counter_is_network() on a subsite, and on the main site whenever
     * its table is there, which is the table every site of the network writes.
     *
     * @since 3.1.0
     *
     * @return bool
     */
    public function login_counter_is_shared() {
        if ( ! is_multisite() ) {
            return false;
        }

        $main = $this->wpdb->get_blog_prefix( (int) get_main_site_id( (int) get_main_network_id() ) ) . $this->login_attempts_table;

        return $this->get_login_counter_table() === $main;
    }

    /**
     * Forget which tables this request found (for code that creates or drops them in the same process)
     *
     * @since 3.1.0
     */
    public static function forget_counter_tables() {
        self::$counter_tables = array();
    }

    /**
     * Copy this site's live lockouts to the network table, once
     *
     * A lockout lives in the row of its address, with lockout_until in UTC.
     * Copying the rows still locked is enough: the attempts that had not
     * reached a lockout yet start again from zero, which is what each subsite
     * did anyway in 3.0.x (PLAN 4.4, condition 2: what matters is not losing a
     * lockout in progress). The marker is per site and autoloaded, so after
     * the first time it costs no query.
     *
     * @since 3.1.0
     *
     * @param string $own     This site's table.
     * @param string $counter The network table.
     * @return int Rows copied.
     */
    private function move_lockouts_to_counter( $own, $counter ) {
        if ( get_option( self::LOCKOUTS_MOVED_OPTION ) ) {
            return 0;
        }

        $copied = 0;

        if ( $this->table_present( $own ) ) {
            /*
             * Row by row, not with INSERT ... SELECT ... ON DUPLICATE KEY UPDATE:
             * both tables have the same columns, and MySQL reads an unqualified
             * column of the UPDATE part as ambiguous, so that statement copied
             * nothing (cell L8 of poc/red-310-estado.sh, 19 Nov 2026). A site
             * has few live lockouts, and this runs once.
             */
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared -- plugin table named with %i (WordPress 6.2+, the plugin's minimum), read once per site; no cache to invalidate.
            $rows = $this->wpdb->get_results( $this->wpdb->prepare( "SELECT ip_address, username, attempt_type, user_agent, lockout_until, attempt_count, last_attempt, created_at FROM %i WHERE status = 'lockout' AND lockout_until > %s", $own, current_time( 'mysql', true ) ), ARRAY_A );

            foreach ( (array) $rows as $row ) {
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared -- same table, the row of this address and user name.
                $existing = $this->wpdb->get_row( $this->wpdb->prepare( 'SELECT id, lockout_until, attempt_count FROM %i WHERE ip_address = %s AND username = %s', $counter, $row['ip_address'], $row['username'] ), ARRAY_A );

                if ( $existing ) {
                    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter -- plugin table; the longer lockout and the higher count win.
                    $this->wpdb->update(
                        $counter,
                        array(
                            'status'        => 'lockout',
                            'lockout_until' => max( (string) $existing['lockout_until'], (string) $row['lockout_until'] ),
                            'attempt_count' => max( (int) $existing['attempt_count'], (int) $row['attempt_count'] ),
                        ),
                        array( 'id' => (int) $existing['id'] ),
                        array( '%s', '%s', '%d' ),
                        array( '%d' )
                    );
                } else {
                    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter -- plugin table; the live lockout as it was on this site.
                    $this->wpdb->insert(
                        $counter,
                        array(
                            'ip_address'    => $row['ip_address'],
                            'username'      => $row['username'],
                            'attempt_type'  => (string) $row['attempt_type'],
                            'status'        => 'lockout',
                            'user_agent'    => (string) $row['user_agent'],
                            'lockout_until' => $row['lockout_until'],
                            'attempt_count' => (int) $row['attempt_count'],
                            'last_attempt'  => $row['last_attempt'],
                            'created_at'    => $row['created_at'],
                        ),
                        array( '%s', '%s', '%s', '%s', '%s', '%s', '%d', '%s', '%s' )
                    );
                }
                ++$copied;
            }
        }

        add_option( self::LOCKOUTS_MOVED_OPTION, time(), '', true );

        return $copied;
    }

    /**
     * Whether the table the attempts are counted in exists
     *
     * @return bool
     */
    private function login_attempts_table_exists() {
        $table = $this->get_login_counter_table();

        // Already looked up in this request by get_login_counter_table().
        if ( isset( self::$counter_tables[ $table ] ) ) {
            return self::$counter_tables[ $table ];
        }

        return $this->table_present( $table );
    }

    /**
     * Record a login attempt
     *
     * @param string $ip_address IP address.
     * @param string $username   Username attempted.
     * @param string $status     Status: 'failed', 'success', 'lockout'.
     * @return int|false
     */
    public function record_login_attempt( $ip_address, $username, $status = 'failed' ) {
        // Verify table exists before inserting
        if ( ! $this->login_attempts_table_exists() ) {
            return false;
        }

        $table = $this->get_login_counter_table();
        $ip_address = sanitize_text_field( $ip_address );
        $username = self::login_attempt_name( $username );
        $status = sanitize_key( $status );
        $user_agent = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';

        /*
         * UTC, like every other timestamp this table is compared against.
         * Until 2.11.0 last_attempt was written in the site's local time while
         * get_failed_attempt_count() compared it against a UTC window and
         * set_lockout() wrote lockout_until in UTC, so the login lockout only
         * worked on sites whose timezone is UTC: with a positive offset the
         * lockout was never seen as active, with a negative one the attempts
         * were never counted (S18, found on 5 Sep 2026 while testing S8).
         */
        $now = current_time( 'mysql', true );

        // Check if record exists for this IP + username
        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
        $existing = $this->wpdb->get_row( $this->wpdb->prepare( 'SELECT * FROM %i WHERE ip_address = %s AND username = %s', $table, $ip_address, $username ), ARRAY_A );

        if ( $existing ) {
            // An active lockout keeps its status: recording a failure on top
            // of it used to flip the row back to 'failed', so the lockout
            // vanished from is_locked_out() the moment anyone tried again (S8).
            $locked = 'lockout' === $existing['status']
                && ! empty( $existing['lockout_until'] )
                && $existing['lockout_until'] > $now;

            // Update existing record
            $data = array(
                'status'        => $locked ? 'lockout' : $status,
                'attempt_count' => $existing['attempt_count'] + 1,
                'last_attempt'  => $now,
                'user_agent'    => $user_agent,
            );

            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter
            $this->wpdb->update(
                $table,
                $data,
                array(
                    'ip_address' => $ip_address,
                    'username'   => $username,
                ),
                array( '%s', '%d', '%s', '%s' ),
                array( '%s', '%s' )
            );

            return $existing['id'];
        } else {
            // Insert new record
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter
            $this->wpdb->insert(
                $table,
                array(
                    'ip_address'    => $ip_address,
                    'username'      => $username,
                    'status'        => $status,
                    'user_agent'    => $user_agent,
                    'attempt_count' => 1,
                    'last_attempt'  => $now,
                    'created_at'    => $now,
                ),
                array( '%s', '%s', '%s', '%s', '%d', '%s', '%s' )
            );

            return $this->wpdb->insert_id;
        }
    }

    /**
     * Get login attempts for an IP
     *
     * @param string $ip_address IP address.
     * @param int    $minutes    Minutes to look back.
     * @return array
     */
    public function get_login_attempts( $ip_address, $minutes = 30 ) {
        $table = $this->get_login_counter_table();
        $since = gmdate( 'Y-m-d H:i:s', strtotime( "-{$minutes} minutes" ) );

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
        $results = $this->wpdb->get_results( $this->wpdb->prepare( 'SELECT * FROM %i WHERE ip_address = %s AND last_attempt >= %s ORDER BY last_attempt DESC', $table, $ip_address, $since ), ARRAY_A );

        return $results ? $results : array();
    }

    /**
     * Get failed attempt count for an IP
     *
     * @param string $ip_address IP address.
     * @param int    $minutes    Minutes to look back.
     * @return int
     */
    public function get_failed_attempt_count( $ip_address, $minutes = 30 ) {
        $table = $this->get_login_counter_table();
        $since = gmdate( 'Y-m-d H:i:s', strtotime( "-{$minutes} minutes" ) );

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
        $count = $this->wpdb->get_var( $this->wpdb->prepare( "SELECT SUM(attempt_count) FROM %i WHERE ip_address = %s AND status = 'failed' AND last_attempt >= %s", $table, $ip_address, $since ) );

        return absint( $count );
    }

    /**
     * Set lockout for an IP
     *
     * @param string $ip_address IP address.
     * @param int    $seconds    Lockout duration in seconds.
     * @return bool
     */
    public function set_lockout( $ip_address, $seconds ) {
        $table = $this->get_login_counter_table();
        $lockout_until = gmdate( 'Y-m-d H:i:s', time() + $seconds );

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
        return false !== $this->wpdb->query( $this->wpdb->prepare( "UPDATE %i SET lockout_until = %s, status = 'lockout' WHERE ip_address = %s", $table, $lockout_until, $ip_address ) );
    }

    /**
     * Check if an IP is locked out
     *
     * @param string $ip_address IP address.
     * @return array|false Lockout data or false if not locked.
     */
    public function is_locked_out( $ip_address ) {
        $table = $this->get_login_counter_table();
        // UTC: lockout_until is written with gmdate(). See record_login_attempt() (S18).
        $now = current_time( 'mysql', true );

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
        $lockout = $this->wpdb->get_row( $this->wpdb->prepare( "SELECT * FROM %i WHERE ip_address = %s AND lockout_until > %s AND status = 'lockout' ORDER BY lockout_until DESC LIMIT 1", $table, $ip_address, $now ), ARRAY_A );

        return $lockout ? $lockout : false;
    }

    /**
     * Clear lockout for an IP
     *
     * @param string $ip_address IP address.
     * @return bool
     */
    public function clear_lockout( $ip_address ) {
        $table = $this->get_login_counter_table();

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
        return false !== $this->wpdb->query( $this->wpdb->prepare( "UPDATE %i SET lockout_until = NULL, status = 'cleared', attempt_count = 0 WHERE ip_address = %s", $table, $ip_address ) );
    }

    /**
     * Get all active lockouts
     *
     * @return array List of locked IPs with their data.
     */
    public function get_active_lockouts() {
        $table = $this->get_login_counter_table();
        // UTC: lockout_until is written with gmdate(). See record_login_attempt() (S18).
        $now = current_time( 'mysql', true );

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
        $lockouts = $this->wpdb->get_results( $this->wpdb->prepare( "SELECT ip_address, username, attempt_count as attempts, lockout_until as locked_until, last_attempt FROM %i WHERE lockout_until > %s AND status = 'lockout' ORDER BY lockout_until DESC", $table, $now ) );

        return $lockouts ? $lockouts : array();
    }

    /**
     * Clear all lockouts
     *
     * @return bool
     */
    public function clear_all_lockouts() {
        $table = $this->get_login_counter_table();

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
        return false !== $this->wpdb->query( $this->wpdb->prepare( "UPDATE %i SET lockout_until = NULL, status = 'cleared', attempt_count = 0 WHERE status = 'lockout'", $table ) );
    }

    /**
     * A typed login name as the attempts table stores it
     *
     * As wp_login_failed hands it over, which wp_authenticate() has already
     * passed through sanitize_user() (wp-includes/pluggable.php:689 in 7.1.5),
     * cut to the 60 characters of the column: a longer one, such as a long
     * email address, failed to insert without a word, so failures typed with
     * it were never counted and never locked anything out (fifth blind round
     * of 3.1.0; so since the table existed). Not through sanitize_user() a
     * second time: it is not idempotent with %XX octets (it removes one level
     * of them each time), so a name typed with them was stored as another
     * account's email address, and that account cleared those failures with
     * its own good login (eighth blind round). Tags are still stripped, for
     * anything else that fires wp_login_failed with what it was sent.
     *
     * @since 3.1.0
     *
     * @param mixed $name Name as WordPress compared it.
     * @return string
     */
    public static function login_attempt_name( $name ) {
        $name = wp_strip_all_tags( is_scalar( $name ) ? (string) $name : '' );

        return function_exists( 'mb_substr' ) ? mb_substr( $name, 0, self::LOGIN_NAME_LENGTH ) : substr( $name, 0, self::LOGIN_NAME_LENGTH );
    }

    /**
     * Reset login attempts for an IP
     *
     * @param string          $ip_address    IP address.
     * @param bool            $keep_lockouts Leave a lockout that is still running (3.1.0).
     * @param string|string[] $usernames     With $keep_lockouts, only the rows of these user names, as typed (the user
     *                                       name and the email address of one account, at most two), plus the rows of
     *                                       lockouts that ended; an empty list clears only those (3.1.0).
     * @return bool
     */
    public function reset_login_attempts( $ip_address, $keep_lockouts = false, $usernames = array() ) {
        $table = $this->get_login_counter_table();

        if ( $keep_lockouts ) {
            // Named $wpdb so the prepared query reads as one.
            $wpdb = $this->wpdb;

            // As record_login_attempt() stores them.
            $names = array_values( array_unique( array_filter( array_map( array( __CLASS__, 'login_attempt_name' ), (array) $usernames ), 'strlen' ) ) );

            if ( ! $names ) {
                // No name of the account can be trusted (both are somebody
                // else's, or fill the column): none of its failures is
                // cleared, only the rows of lockouts that ended. Until the
                // seventh blind round of 3.1.0 this fell through to clearing
                // every failure of the address, against any account, which an
                // account registered for it could reach on purpose.
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- the rows of lockouts of one address that have already ended; UTC like the rest of this table.
                return false !== $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE ip_address = %s AND lockout_until IS NOT NULL AND lockout_until < %s', $table, $ip_address, current_time( 'mysql', true ) ) );
            }

            // Also the rows of a lockout that has already ended, whoever's:
            // their count would lock the address again at the first failure
            // of anyone behind it (an office behind one address), and until
            // 3.1.0 any good login cleared them (fourth blind round). The
            // address gets a full set of attempts after each lockout, never
            // a way around the first one.
            $now = current_time( 'mysql', true );
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- the failed attempts of one address against one account, by its user name or its email address, leaving a lockout that is still running, and the rows of lockouts that ended; UTC like the rest of this table.
            return false !== $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE ip_address = %s AND ( ( ( username = %s OR username = %s ) AND ( lockout_until IS NULL OR lockout_until < %s ) ) OR ( lockout_until IS NOT NULL AND lockout_until < %s ) )', $table, $ip_address, $names[0], $names[1] ?? $names[0], $now, $now ) );
        }

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter
        return false !== $this->wpdb->delete(
            $table,
            array( 'ip_address' => $ip_address ),
            array( '%s' )
        );
    }

    /**
     * Clean up old login attempts
     *
     * @param int $hours Hours to keep.
     * @return int Number of deleted rows.
     */
    public function cleanup_old_login_attempts( $hours = 24 ) {
        $table = $this->get_login_counter_table();
        $date = gmdate( 'Y-m-d H:i:s', strtotime( "-{$hours} hours" ) );

        // UTC on both sides, like the rest of this table since 2.11.0 (S18).
        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
        $deleted = $this->wpdb->query( $this->wpdb->prepare( 'DELETE FROM %i WHERE last_attempt < %s AND (lockout_until IS NULL OR lockout_until < %s)', $table, $date, current_time( 'mysql', true ) ) );

        return $deleted ? $deleted : 0;
    }

    /**
     * Get all currently locked out IPs
     *
     * @return array
     */
    public function get_locked_out_ips() {
        $table = $this->get_login_counter_table();
        // UTC: lockout_until is written with gmdate(). See record_login_attempt() (S18).
        $now = current_time( 'mysql', true );

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
        $results = $this->wpdb->get_results( $this->wpdb->prepare( "SELECT DISTINCT ip_address, lockout_until, attempt_count, last_attempt FROM %i WHERE lockout_until > %s AND status = 'lockout' ORDER BY lockout_until DESC", $table, $now ), ARRAY_A );

        return $results ? $results : array();
    }

    // =========================================================================
    // FILE INTEGRITY METHODS
    // =========================================================================

    /**
     * Check if file integrity table exists
     *
     * @return bool
     */
    private function file_integrity_table_exists() {
        return $this->table_present( $this->get_file_integrity_table() );
    }

    /**
     * Store file hash
     *
     * @param string $file_path File path.
     * @param string $hash      File hash.
     * @param int    $size      File size.
     * @param string $type      File type: 'core', 'plugin', 'theme'.
     * @return int|false
     */
    public function store_file_hash( $file_path, $hash, $size = 0, $type = 'core' ) {
        // Verify table exists before inserting
        if ( ! $this->file_integrity_table_exists() ) {
            return false;
        }

        $table = $this->get_file_integrity_table();
        $now = current_time( 'mysql' );

        // Check if exists
        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
        $existing = $this->wpdb->get_var( $this->wpdb->prepare( 'SELECT id FROM %i WHERE file_path = %s', $table, $file_path ) );

        if ( $existing ) {
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter
            $this->wpdb->update(
                $table,
                array(
                    'file_hash'    => $hash,
                    'file_size'    => $size,
                    'file_type'    => $type,
                    'status'       => 'ok',
                    'last_checked' => $now,
                ),
                array( 'id' => $existing ),
                array( '%s', '%d', '%s', '%s', '%s' ),
                array( '%d' )
            );
            return $existing;
        }

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter
        $this->wpdb->insert(
            $table,
            array(
                'file_path'    => $file_path,
                'file_hash'    => $hash,
                'file_size'    => $size,
                'file_type'    => $type,
                'status'       => 'ok',
                'last_checked' => $now,
            ),
            array( '%s', '%s', '%d', '%s', '%s', '%s' )
        );

        return $this->wpdb->insert_id;
    }

    /**
     * Get stored file hash
     *
     * @param string $file_path File path.
     * @return array|null
     */
    public function get_file_hash( $file_path ) {
        $table = $this->get_file_integrity_table();

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
        $result = $this->wpdb->get_row( $this->wpdb->prepare( 'SELECT * FROM %i WHERE file_path = %s', $table, $file_path ), ARRAY_A );

        return $result;
    }

    /**
     * Update file status
     *
     * @param string $file_path File path.
     * @param string $status    Status: 'ok', 'modified', 'deleted', 'new'.
     * @param string $new_hash  New hash if modified.
     * @return bool
     */
    public function update_file_status( $file_path, $status, $new_hash = '' ) {
        $table = $this->get_file_integrity_table();

        $data = array(
            'status'       => $status,
            'last_checked' => current_time( 'mysql' ),
        );

        if ( ! empty( $new_hash ) ) {
            $data['file_hash'] = $new_hash;
        }

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter
        return false !== $this->wpdb->update(
            $table,
            $data,
            array( 'file_path' => $file_path ),
            array_fill( 0, count( $data ), '%s' ),
            array( '%s' )
        );
    }

    /**
     * Get files by status
     *
     * @param string $status File status.
     * @param string $type   File type (optional).
     * @return array
     */
    public function get_files_by_status( $status, $type = '' ) {
        $table  = $this->get_file_integrity_table();
        $status = sanitize_key( $status );
        $type   = sanitize_key( $type );

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
        $results = $this->wpdb->get_results( $this->wpdb->prepare( "SELECT * FROM %i WHERE status = %s AND (file_type = %s OR %s = '') ORDER BY file_path ASC", $table, $status, $type, $type ), ARRAY_A );

        return $results ? $results : array();
    }

    /**
     * Clear all file hashes
     *
     * @param string $type Optional file type to clear.
     * @return bool
     */
    public function clear_file_hashes( $type = '' ) {
        $table = $this->get_file_integrity_table();

        if ( ! empty( $type ) ) {
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter
            return false !== $this->wpdb->delete(
                $table,
                array( 'file_type' => $type ),
                array( '%s' )
            );
        }

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter
        return false !== $this->wpdb->query( $this->wpdb->prepare( 'TRUNCATE TABLE %i', $table ) );
    }

    // =========================================================================
    // UTILITY METHODS
    // =========================================================================

    /**
     * Get client IP address
     *
     * Delegates to the shared resolver, which only trusts REMOTE_ADDR unless a
     * proxy header has been explicitly declared in settings.
     *
     * @return string
     */
    public function get_client_ip() {
        return Vigilante_IP_Utils::get_client_ip();
    }

    /**
     * Get database statistics
     *
     * @return array
     */
    public function get_stats() {
        $stats = array(
            'activity_log_count'   => $this->get_activity_logs_count(),
            'locked_out_ips_count' => count( $this->get_locked_out_ips() ),
            'file_integrity_count' => 0,
            'modified_files_count' => 0,
        );

        $table = $this->get_file_integrity_table();
        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter
        $stats['file_integrity_count'] = absint( $this->wpdb->get_var( $this->wpdb->prepare( 'SELECT COUNT(*) FROM %i', $table ) ) );
        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter
        $stats['modified_files_count'] = absint( $this->wpdb->get_var( $this->wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE status != 'ok'", $table ) ) );

        return $stats;
    }

    // =========================================================================
    // TWO-FACTOR AUTHENTICATION METHODS
    // =========================================================================

    /**
     * Store 2FA verification code
     *
     * @param int    $user_id    User ID.
     * @param string $code       Verification code.
     * @param string $expires_at Expiration datetime.
     * @return int|false Insert ID or false on failure.
     */
    public function store_2fa_code( $user_id, $code, $expires_at ) {
        $table = $this->get_2fa_codes_table();

        // Delete any existing codes for this user
        $this->delete_2fa_code( $user_id );

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
        $result = $this->wpdb->insert(
            $table,
            array(
                'user_id'    => $user_id,
                'code'       => $code,
                'expires_at' => $expires_at,
                'attempts'   => 0,
                'used'       => 0,
                // In UTC, like expires_at. Left to the column default it was the
                // MySQL server's local time, and the resend limit compares it with
                // time(): on servers behind UTC it never held, and ahead of UTC it
                // refused a legitimate resend for hours (rule 19, 2.11.8).
                'created_at' => current_time( 'mysql', true ),
            ),
            array( '%d', '%s', '%s', '%d', '%d', '%s' )
        );

        return $result ? $this->wpdb->insert_id : false;
    }

    /**
     * Get 2FA code for user
     *
     * @param int $user_id User ID.
     * @return array|null Code data or null if not found.
     */
    public function get_2fa_code( $user_id ) {
        $table = $this->get_2fa_codes_table();

        // phpcs:disable WordPress.DB.PreparedSQL.NotPrepared -- %i placeholder requires WP 6.2+.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        return $this->wpdb->get_row(
            $this->wpdb->prepare(
                'SELECT * FROM %i WHERE user_id = %d AND used = 0 ORDER BY created_at DESC LIMIT 1',
                $table,
                $user_id
            ),
            ARRAY_A
        );
        // phpcs:enable WordPress.DB.PreparedSQL.NotPrepared
    }

    /**
     * Increment 2FA code attempts
     *
     * @param int $user_id User ID.
     * @return bool
     */
    public function increment_2fa_attempts( $user_id ) {
        $table = $this->get_2fa_codes_table();

        // phpcs:disable WordPress.DB.PreparedSQL.NotPrepared -- %i placeholder requires WP 6.2+.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        return false !== $this->wpdb->query(
            $this->wpdb->prepare(
                'UPDATE %i SET attempts = attempts + 1 WHERE user_id = %d AND used = 0',
                $table,
                $user_id
            )
        );
        // phpcs:enable WordPress.DB.PreparedSQL.NotPrepared
    }

    /**
     * Mark 2FA code as used
     *
     * @param int $user_id User ID.
     * @return bool
     */
    public function mark_2fa_code_used( $user_id ) {
        $table = $this->get_2fa_codes_table();

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        return false !== $this->wpdb->update(
            $table,
            array( 'used' => 1 ),
            array( 'user_id' => $user_id ),
            array( '%d' ),
            array( '%d' )
        );
    }

    /**
     * Delete 2FA code for user
     *
     * @param int $user_id User ID.
     * @return bool
     */
    public function delete_2fa_code( $user_id ) {
        $table = $this->get_2fa_codes_table();

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        return false !== $this->wpdb->delete(
            $table,
            array( 'user_id' => $user_id ),
            array( '%d' )
        );
    }

    /**
     * Remove an account's two factor rows from the tables of the current site
     *
     * Codes, trusted devices, notification marks and the TOTP enrolment
     * (secret and backup codes). Until 3.0.11 deleting a user left them behind
     * (B117): of no use to anybody while MySQL keeps the auto increment, but
     * data of an account that no longer exists. A table this site does not
     * have yet is skipped.
     *
     * With a prefix, the tables of that prefix instead (3.0.12, B129): a
     * deleted subsite keeps its TOTP table while it holds enrolments
     * (add_site_tables_to_drop()), and switch_to_blog() cannot reach a site
     * that no longer exists. Only the names of this class are built on it.
     *
     * @since 3.0.11
     *
     * @param int         $user_id User ID.
     * @param string|null $prefix  Table prefix of another site, or null for the current one.
     * @return int Rows removed.
     */
    public function delete_user_two_factor_rows( $user_id, $prefix = null ) {
        $user_id = absint( $user_id );
        if ( ! $user_id ) {
            return 0;
        }

        // The global, not $this->wpdb, so the PreparedSQL sniff can follow the
        // queries: it does not follow the property (measured with Plugin Check
        // 2.2.0, seven errors when the SHOW TABLES lived here).
        global $wpdb;

        $removed = 0;
        if ( is_string( $prefix ) && '' !== $prefix ) {
            $tables = array(
                $prefix . $this->two_factor_codes_table,
                $prefix . $this->two_factor_devices_table,
                $prefix . $this->two_factor_notifications_table,
                $prefix . $this->two_factor_totp_table,
            );
        } else {
            $tables = array(
                $this->get_2fa_codes_table(),
                $this->get_2fa_devices_table(),
                $this->get_2fa_notifications_table(),
                $this->get_totp_table(),
            );
        }

        foreach ( $tables as $table ) {
            // Without regard to case (B128): a strict comparison read the
            // tables as missing on a server that answers in lower case.
            if ( ! $this->table_present( $table ) ) {
                continue;
            }

            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- One-off delete on user deletion; nothing caches these rows.
            $count = $wpdb->delete( $table, array( 'user_id' => $user_id ), array( '%d' ) );
            if ( false !== $count ) {
                $removed += (int) $count;
            }
        }

        return $removed;
    }

    /**
     * Cleanup expired 2FA codes
     *
     * @return int Number of deleted rows.
     */
    public function cleanup_expired_2fa_codes() {
        $table = $this->get_2fa_codes_table();
        $now   = current_time( 'mysql', true );

        // phpcs:disable WordPress.DB.PreparedSQL.NotPrepared -- %i placeholder requires WP 6.2+.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $this->wpdb->query(
            $this->wpdb->prepare(
                'DELETE FROM %i WHERE expires_at < %s OR used = 1',
                $table,
                $now
            )
        );
        // phpcs:enable WordPress.DB.PreparedSQL.NotPrepared

        return $this->wpdb->rows_affected;
    }

    /**
     * Trust a device for 2FA
     *
     * @param int    $user_id     User ID.
     * @param string $device_hash Device hash.
     * @param string $user_agent  User agent.
     * @param string $expires_at  Expiration datetime.
     * @return int|false Insert ID or false on failure.
     */
    public function trust_device( $user_id, $device_hash, $user_agent, $expires_at ) {
        $table = $this->get_2fa_devices_table();

        // Delete existing entry for this device
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $this->wpdb->delete(
            $table,
            array(
                'user_id'     => $user_id,
                'device_hash' => $device_hash,
            ),
            array( '%d', '%s' )
        );

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
        $result = $this->wpdb->insert(
            $table,
            array(
                'user_id'     => $user_id,
                'device_hash' => $device_hash,
                'user_agent'  => $user_agent,
                'expires_at'  => $expires_at,
            ),
            array( '%d', '%s', '%s', '%s' )
        );

        return $result ? $this->wpdb->insert_id : false;
    }

    /**
     * Check if device is trusted
     *
     * @param int    $user_id     User ID.
     * @param string $device_hash Device hash.
     * @return bool
     */
    public function is_device_trusted( $user_id, $device_hash ) {
        $table = $this->get_2fa_devices_table();
        $now   = current_time( 'mysql', true );

        // phpcs:disable WordPress.DB.PreparedSQL.NotPrepared -- %i placeholder requires WP 6.2+.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $result = $this->wpdb->get_var(
            $this->wpdb->prepare(
                'SELECT id FROM %i WHERE user_id = %d AND device_hash = %s AND expires_at > %s LIMIT 1',
                $table,
                $user_id,
                $device_hash,
                $now
            )
        );
        // phpcs:enable WordPress.DB.PreparedSQL.NotPrepared

        return ! empty( $result );
    }

    /**
     * Get trusted devices for user
     *
     * @param int $user_id User ID.
     * @return array
     */
    public function get_trusted_devices( $user_id ) {
        $table = $this->get_2fa_devices_table();
        $now   = current_time( 'mysql', true );

        // phpcs:disable WordPress.DB.PreparedSQL.NotPrepared -- %i placeholder requires WP 6.2+.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $results = $this->wpdb->get_results(
            $this->wpdb->prepare(
                'SELECT * FROM %i WHERE user_id = %d AND expires_at > %s ORDER BY created_at DESC',
                $table,
                $user_id,
                $now
            ),
            ARRAY_A
        );
        // phpcs:enable WordPress.DB.PreparedSQL.NotPrepared

        return $results ? $results : array();
    }

    /**
     * Revoke all trusted devices for user
     *
     * @param int $user_id User ID.
     * @return bool
     */
    public function revoke_trusted_devices( $user_id ) {
        $table = $this->get_2fa_devices_table();

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        return false !== $this->wpdb->delete(
            $table,
            array( 'user_id' => $user_id ),
            array( '%d' )
        );
    }

    /**
     * Cleanup expired trusted devices
     *
     * @return int Number of deleted rows.
     */
    public function cleanup_expired_trusted_devices() {
        $table = $this->get_2fa_devices_table();
        $now   = current_time( 'mysql', true );

        // phpcs:disable WordPress.DB.PreparedSQL.NotPrepared -- %i placeholder requires WP 6.2+.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $this->wpdb->query(
            $this->wpdb->prepare(
                'DELETE FROM %i WHERE expires_at < %s',
                $table,
                $now
            )
        );
        // phpcs:enable WordPress.DB.PreparedSQL.NotPrepared

        return $this->wpdb->rows_affected;
    }

    /**
     * Mark user as notified about 2FA
     *
     * @param int $user_id User ID.
     * @return bool
     */
    public function mark_2fa_notified( $user_id ) {
        $table = $this->get_2fa_notifications_table();

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
        $result = $this->wpdb->replace(
            $table,
            array(
                'user_id' => $user_id,
                'sent_at' => current_time( 'mysql', true ),
            ),
            array( '%d', '%s' )
        );

        return false !== $result;
    }

    /**
     * Check if user was notified about 2FA
     *
     * @param int $user_id User ID.
     * @return bool
     */
    public function user_was_2fa_notified( $user_id ) {
        $table = $this->get_2fa_notifications_table();

        // phpcs:disable WordPress.DB.PreparedSQL.NotPrepared -- %i placeholder requires WP 6.2+.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $result = $this->wpdb->get_var(
            $this->wpdb->prepare(
                'SELECT id FROM %i WHERE user_id = %d LIMIT 1',
                $table,
                $user_id
            )
        );
        // phpcs:enable WordPress.DB.PreparedSQL.NotPrepared

        return ! empty( $result );
    }

    /**
     * Clear 2FA notification records
     *
     * @return bool
     */
    public function clear_2fa_notifications() {
        $table = $this->get_2fa_notifications_table();

        // phpcs:disable WordPress.DB.PreparedSQL.NotPrepared -- %i placeholder requires WP 6.2+.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        return false !== $this->wpdb->query(
            $this->wpdb->prepare( 'TRUNCATE TABLE %i', $table )
        );
        // phpcs:enable WordPress.DB.PreparedSQL.NotPrepared
    }

    // =========================================================================
    // TOTP METHODS
    // =========================================================================

    /**
     * Get TOTP data for a user
     *
     * @param int $user_id User ID.
     * @return array|null
     */
    public function get_totp_data( $user_id ) {
        return $this->get_totp_row( $this->totp_table_for_user( $user_id ), $user_id );
    }

    /**
     * The TOTP table that holds this account's enrolment
     *
     * On a network the enrolment has to be visible wherever the login arrives.
     * This table carries the blog prefix, so an account enrolled on the main site
     * had no row on a subsite: the "not set up yet" branch of
     * check_2fa_requirement() let the login through and even wrote a grace
     * placeholder there, and the cookie that came out was valid across the whole
     * network.
     *
     * Every read AND every write goes through here, which is the part the first
     * attempt got wrong: falling back only on the read meant verify_backup_code()
     * found the code on the main site and then wrote the shortened list to the
     * local table, where there is no row. wpdb::update() touches nothing, returns
     * 0, and the caller reads that as success, so a single-use backup code stayed
     * usable for ever. Found by the cross review of 2.11.10.
     *
     * A configured local row always wins, so an enrolment made on a subsite is
     * never lost or overwritten.
     *
     * The search does not stop at the main site, and that is the second
     * correction: looking only local then main left an account enrolled on one
     * subsite reading as "not set up yet" from the main site and from every
     * other subsite, which is the very branch that lets the login through. It
     * did not show while the email class was registering on every network and
     * catching those logins, and it would have become a live bypass the moment
     * that was put right, which is exactly what this release also does. The two
     * were found together by the second cross review of 2.11.10 and are fixed
     * together on purpose: fixing one alone opens the other.
     *
     * @since 2.11.10
     *
     * @param int $user_id User ID.
     * @return string Table name.
     */
    private function totp_table_for_user( $user_id ) {
        $local = $this->get_totp_table();

        if ( ! is_multisite() ) {
            return $local;
        }

        $row = $this->get_totp_row( $local, $user_id );

        if ( $row && ! empty( $row['is_configured'] ) ) {
            return $local;
        }

        /*
         * Where the enrolment is, asked of the account itself. User meta is
         * network-global, so this one row answers from any site of the network,
         * whatever its size and whoever the account is.
         */
        $marked = (int) get_user_meta( $user_id, 'vigilante_totp_site', true );

        if ( $marked > 0 ) {
            $table     = $this->wpdb->get_blog_prefix( $marked ) . $this->two_factor_totp_table;
            $candidate = ( $table === $local ) ? $row : $this->get_totp_row( $table, $user_id );

            if ( $candidate && ! empty( $candidate['is_configured'] ) ) {
                return $table;
            }
        }

        /*
         * No marker: an enrolment made before this version, or one whose site is
         * gone. Searched once, the old way, and written down when found so the
         * search never happens again for this account.
         */
        foreach ( $this->totp_legacy_blog_ids( $user_id ) as $blog_id ) {
            $table = $this->wpdb->get_blog_prefix( $blog_id ) . $this->two_factor_totp_table;

            if ( $table === $local ) {
                continue;
            }

            $candidate = $this->get_totp_row( $table, $user_id );

            if ( $candidate && ! empty( $candidate['is_configured'] ) ) {
                $this->remember_totp_site( $user_id, (int) $blog_id );
                return $table;
            }
        }

        return $local;
    }

    /**
     * Where an enrolment made before the marker existed could live
     *
     * Only for accounts with no vigilante_totp_site meta yet, and only until the
     * first time one is found, because finding it writes the marker. The main
     * site first, since that is where a network that configures two factor once
     * sets it up, then the sites the account belongs to, then the rest of the
     * network for a super administrator, who is asked for a second factor by
     * every site and is a member of almost none.
     *
     * @since 2.11.10
     *
     * @param int $user_id User ID.
     * @return int[] Blog IDs.
     */
    private function totp_legacy_blog_ids( $user_id ) {
        $ids = array( (int) get_main_site_id() );

        foreach ( get_blogs_of_user( $user_id ) as $blog ) {
            $ids[] = (int) $blog->userblog_id;
        }

        if ( is_super_admin( $user_id ) ) {
            foreach ( get_sites( array( 'fields' => 'ids', 'number' => 200 ) ) as $blog_id ) {
                $ids[] = (int) $blog_id;
            }
        }

        return array_values( array_unique( $ids ) );
    }

    /**
     * One TOTP row from a given table
     *
     * @since 2.11.10
     *
     * @param string $table   Table name.
     * @param int    $user_id User ID.
     * @return array|null
     */
    private function get_totp_row( $table, $user_id ) {
        /*
         * The table asked for may not exist: on a network Vigilant can have been
         * activated on some sites and not on others, and this is called with the
         * candidate tables of every site the account belongs to. Asking for a
         * table that is not there would print a database error on the login
         * page, so errors are silenced for the duration and a missing table
         * reads as what it means, no enrolment there.
         */
        $suppress = $this->wpdb->suppress_errors( true );

        // phpcs:disable WordPress.DB.PreparedSQL.NotPrepared -- %i placeholder requires WP 6.2+.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $row = $this->wpdb->get_row(
            $this->wpdb->prepare(
                'SELECT * FROM %i WHERE user_id = %d LIMIT 1',
                $table,
                $user_id
            ),
            ARRAY_A
        );
        // phpcs:enable WordPress.DB.PreparedSQL.NotPrepared

        $this->wpdb->suppress_errors( $suppress );

        return $row;
    }

    /**
     * Create TOTP placeholder row (grace period tracking)
     *
     * @param int    $user_id        User ID.
     * @param string $grace_expires  Grace period expiry datetime.
     * @return bool
     */
    public function create_totp_placeholder( $user_id, $grace_expires ) {
        $table = $this->totp_table_for_user( $user_id );

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
        return false !== $this->wpdb->replace(
            $table,
            array(
                'user_id'              => $user_id,
                'secret'               => '',
                'is_configured'        => 0,
                'grace_period_expires' => $grace_expires,
            ),
            array( '%d', '%s', '%d', '%s' )
        );
    }

    /**
     * Save TOTP data after successful setup
     *
     * @param int    $user_id   User ID.
     * @param string $encrypted Encrypted secret.
     * @return bool
     */
    public function save_totp_data( $user_id, $encrypted ) {
        $table = $this->totp_table_for_user( $user_id );
        $now   = current_time( 'mysql', true );

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
        $saved = false !== $this->wpdb->replace(
            $table,
            array(
                'user_id'              => $user_id,
                'secret'               => $encrypted,
                'is_configured'        => 1,
                'configured_at'        => $now,
                'grace_period_expires' => null,
            ),
            array( '%d', '%s', '%d', '%s', '%s' )
        );

        if ( $saved ) {
            $this->remember_totp_site( $user_id, $this->blog_id_of_totp_table( $table ) );
        }

        return $saved;
    }

    /**
     * Whether this account has an enrolment anywhere in the network
     *
     * With the account's vigilante_totp_site marker in place this is one or two
     * queries: the local table, and the one the marker points at. Without it,
     * which is every account with no enrolment at all, totp_table_for_user() goes
     * on to search the main site, the account's own sites and, for a super
     * administrator, up to 200 more, and it does so every time, because the
     * marker is only written once an enrolment is found. It runs at login and,
     * since 2.11.10, from the dashboard hooks of the TOTP class too; that is why
     * those ask for the election before reading the row (2.11.11).
     *
     * @since 2.11.10
     *
     * @param int $user_id User ID.
     * @return bool
     */
    public function has_totp_enrolment( $user_id ) {
        $row = $this->get_totp_data( $user_id );

        return ( $row && ! empty( $row['is_configured'] ) );
    }

    /**
     * The blog a TOTP table belongs to
     *
     * @since 2.11.10
     *
     * @param string $table Table name.
     * @return int Blog ID, 0 when it cannot be told.
     */
    private function blog_id_of_totp_table( $table ) {
        if ( ! is_multisite() ) {
            return 0;
        }

        $base = $this->wpdb->base_prefix . $this->two_factor_totp_table;

        if ( $table === $base ) {
            return (int) get_main_site_id();
        }

        if ( 1 === preg_match( '/^' . preg_quote( $this->wpdb->base_prefix, '/' ) . '(\d+)_' . preg_quote( $this->two_factor_totp_table, '/' ) . '$/', $table, $m ) ) {
            return (int) $m[1];
        }

        return 0;
    }

    /**
     * Write down which site holds this account's enrolment
     *
     * User meta is network-global, so one row says where the enrolment is from
     * anywhere. That is what makes the lookup exact instead of a search: the
     * first version walked the main site plus the account's own sites, capped at
     * 25, and any enrolment outside that set read as "not set up yet", which is
     * the branch that lets the login through. The third cross review of 2.11.10
     * measured all three ways out of it: a network with more sites than the cap,
     * an enrolment on a site the account was later removed from, and a super
     * administrator, who is asked for a second factor by every site of the
     * network and is a member of almost none.
     *
     * @since 2.11.10
     *
     * @param int $user_id User ID.
     * @param int $blog_id Blog the enrolment was written to.
     */
    private function remember_totp_site( $user_id, $blog_id ) {
        if ( ! is_multisite() || $blog_id < 1 ) {
            return;
        }

        update_user_meta( $user_id, 'vigilante_totp_site', (int) $blog_id );
    }

    /**
     * Store backup codes for a user
     *
     * @param int    $user_id      User ID.
     * @param string $hashed_codes JSON-encoded hashed codes.
     * @return bool
     */
    public function store_totp_backup_codes( $user_id, $hashed_codes ) {
        $table = $this->totp_table_for_user( $user_id );

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        return false !== $this->wpdb->update(
            $table,
            array( 'backup_codes' => $hashed_codes ),
            array( 'user_id' => $user_id ),
            array( '%s' ),
            array( '%d' )
        );
    }

    /**
     * Update TOTP last used timestamp
     *
     * @param int $user_id User ID.
     * @return bool
     */
    public function update_totp_last_used( $user_id ) {
        $table = $this->totp_table_for_user( $user_id );
        $now   = current_time( 'mysql', true );

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        return false !== $this->wpdb->update(
            $table,
            array( 'last_used_at' => $now ),
            array( 'user_id' => $user_id ),
            array( '%s' ),
            array( '%d' )
        );
    }

    /**
     * Reset TOTP data for a user (admin reset)
     *
     * @param int $user_id User ID.
     * @return bool
     */
    public function reset_totp_data( $user_id ) {
        $table = $this->totp_table_for_user( $user_id );

        // The marker goes with the row it points at, or the next login would look
        // for an enrolment that is no longer there.
        delete_user_meta( $user_id, 'vigilante_totp_site' );

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        return false !== $this->wpdb->delete(
            $table,
            array( 'user_id' => $user_id ),
            array( '%d' )
        );
    }

    /**
     * Get all users with TOTP configured
     *
     * @return array
     */
    public function get_totp_configured_users() {
        $table = $this->get_totp_table();

        // phpcs:disable WordPress.DB.PreparedSQL.NotPrepared -- %i placeholder requires WP 6.2+.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $results = $this->wpdb->get_results(
            $this->wpdb->prepare(
                'SELECT user_id, configured_at, last_used_at FROM %i WHERE is_configured = 1 ORDER BY configured_at DESC',
                $table
            ),
            ARRAY_A
        );
        // phpcs:enable WordPress.DB.PreparedSQL.NotPrepared

        return $results ? $results : array();
    }

    /**
     * Search users with TOTP configured by name or email
     *
     * @param string $query   Search query.
     * @param int    $limit   Max results.
     * @return array
     */
    public function search_totp_users( $query, $limit = 10 ) {
        $table = $this->get_totp_table();

        // phpcs:disable WordPress.DB.PreparedSQL.NotPrepared -- %i placeholder requires WP 6.2+.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $results = $this->wpdb->get_results(
            $this->wpdb->prepare(
                "SELECT t.user_id, t.configured_at, t.last_used_at, u.display_name, u.user_email
                FROM %i AS t
                INNER JOIN %i AS u ON t.user_id = u.ID
                WHERE t.is_configured = 1
                AND (u.display_name LIKE %s OR u.user_email LIKE %s OR u.user_login LIKE %s)
                ORDER BY u.display_name ASC
                LIMIT %d",
                $table,
                $this->wpdb->users,
                '%' . $this->wpdb->esc_like( $query ) . '%',
                '%' . $this->wpdb->esc_like( $query ) . '%',
                '%' . $this->wpdb->esc_like( $query ) . '%',
                $limit
            ),
            ARRAY_A
        );
        // phpcs:enable WordPress.DB.PreparedSQL.NotPrepared

        return $results ? $results : array();
    }
}