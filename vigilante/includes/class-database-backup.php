<?php
/**
 * Database Backup Class
 *
 * Handles database backup with table selection and ZIP download
 *
 * @package Vigilante
 */

// Prevent direct access
if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/**
 * Class Vigilante_Database_Backup
 *
 * Creates downloadable database backups
 */
class Vigilante_Database_Backup {

    /**
     * WordPress database instance
     *
     * @var wpdb
     */
    private $wpdb;

    /**
     * Default WordPress core tables (without prefix)
     *
     * @var array
     */
    private $core_tables = array(
        'commentmeta',
        'comments',
        'links',
        'options',
        'postmeta',
        'posts',
        'term_relationships',
        'term_taxonomy',
        'termmeta',
        'terms',
        'usermeta',
        'users',
    );

    /**
     * Constructor
     */
    public function __construct() {
        global $wpdb;
        $this->wpdb = $wpdb;
    }

    /**
     * Get all database tables grouped by type
     *
     * Returns tables organized as 'core' (WP default) and 'other' (plugins, etc.)
     *
     * @return array {
     *     @type array $core  WordPress core tables.
     *     @type array $other Plugin and custom tables.
     * }
     */
    public function get_tables() {
        $prefix = $this->wpdb->prefix;
        $tables = array(
            'core'  => array(),
            'other' => array(),
        );

        // Get all tables that match the current prefix
        // phpcs:disable WordPress.DB.PreparedSQL.NotPrepared -- %i placeholder requires WP 6.2+, and the sniff reports inside the multiline prepare().
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $all_tables = $this->wpdb->get_results(
            $this->wpdb->prepare(
                'SHOW TABLE STATUS LIKE %s',
                $this->wpdb->esc_like( $prefix ) . '%'
            )
        );
        // phpcs:enable WordPress.DB.PreparedSQL.NotPrepared

        if ( ! $all_tables ) {
            return $tables;
        }

        foreach ( $all_tables as $table ) {
            $name_without_prefix = substr( $table->Name, strlen( $prefix ) );
            $table_info = array(
                'name'  => $table->Name,
                'short' => $name_without_prefix,
                'rows'  => (int) $table->Rows,
                'size'  => $this->format_size( $table->Data_length + $table->Index_length ),
                'bytes' => (int) ( $table->Data_length + $table->Index_length ),
            );

            if ( in_array( $name_without_prefix, $this->core_tables, true ) ) {
                $tables['core'][] = $table_info;
            } else {
                $tables['other'][] = $table_info;
            }
        }

        // Sort by name
        usort( $tables['core'], array( $this, 'sort_by_name' ) );
        usort( $tables['other'], array( $this, 'sort_by_name' ) );

        return $tables;
    }

    /**
     * Generate SQL dump for selected tables
     *
     * @param array $table_names List of full table names to export.
     * @return string|WP_Error SQL content or error.
     */
    public function generate_sql_dump( $table_names ) {
        if ( empty( $table_names ) ) {
            return new WP_Error( 'no_tables', __( 'No tables selected for backup.', 'vigilante' ) );
        }

        // Validate all table names belong to this site
        $valid_tables = $this->get_valid_table_names();
        foreach ( $table_names as $table ) {
            if ( ! in_array( $table, $valid_tables, true ) ) {
                return new WP_Error(
                    'invalid_table',
                    sprintf(
                        /* translators: %s: Table name */
                        __( 'Invalid table name: %s', 'vigilante' ),
                        $table
                    )
                );
            }
        }

        $sql = '';

        // File header
        $sql .= "-- ==========================================================\n";
        $sql .= "-- Vigilante Database Backup\n";
        $sql .= '-- Generated: ' . gmdate( 'Y-m-d H:i:s' ) . " UTC\n";
        $sql .= '-- WordPress: ' . get_bloginfo( 'version' ) . "\n";
        $sql .= '-- Site: ' . esc_url( home_url() ) . "\n";
        $sql .= '-- Tables: ' . count( $table_names ) . "\n";
        $sql .= "-- ==========================================================\n\n";

        $sql .= "SET SQL_MODE = \"NO_AUTO_VALUE_ON_ZERO\";\n";
        $sql .= "SET time_zone = \"+00:00\";\n";
        $sql .= "SET NAMES utf8mb4;\n\n";

        foreach ( $table_names as $table_name ) {
            $table_sql = $this->dump_table( $table_name );
            if ( is_wp_error( $table_sql ) ) {
                return $table_sql;
            }
            $sql .= $table_sql;
        }

        $sql .= "-- End of Vigilante backup\n";

        return $sql;
    }

    /**
     * Create ZIP file with SQL dump
     *
     * @param string $sql_content SQL dump content.
     * @return string|WP_Error Path to temporary ZIP file or error.
     */
    public function create_zip( $sql_content ) {
        if ( ! class_exists( 'ZipArchive' ) ) {
            return new WP_Error(
                'zip_unavailable',
                __( 'ZipArchive extension is not available on this server.', 'vigilante' )
            );
        }

        $upload_dir = wp_upload_dir();
        $temp_dir   = trailingslashit( $upload_dir['basedir'] ) . 'vigilante-temp/';

        // Create temp directory
        if ( ! wp_mkdir_p( $temp_dir ) ) {
            return new WP_Error( 'dir_error', __( 'Cannot create temporary directory.', 'vigilante' ) );
        }

        // Protect temp directory: deny rule (Apache/LiteSpeed) plus an index so
        // it cannot be listed. The unguessable filename below is the real guard
        // on servers that ignore .htaccess.
        $htaccess_path = $temp_dir . '.htaccess';
        if ( ! file_exists( $htaccess_path ) ) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- writing a protective deny rule, not user input.
            file_put_contents( $htaccess_path, "Deny from all\n" );
        }
        $index_path = $temp_dir . 'index.php';
        if ( ! file_exists( $index_path ) ) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- writing a silence-is-golden index, not user input.
            file_put_contents( $index_path, "<?php\n// Silence is golden.\n" );
        }

        // Random suffix so the archive cannot be fetched by guessing the
        // timestamp if it is ever left behind on a server that serves uploads.
        $token        = wp_generate_password( 20, false );
        $sql_filename = 'vigilante-db-backup-' . gmdate( 'Y-m-d-His' ) . '.sql';
        $zip_filename = 'vigilante-db-backup-' . gmdate( 'Y-m-d-His' ) . '-' . $token . '.zip';
        $zip_path     = $temp_dir . $zip_filename;

        $zip = new ZipArchive();
        $result = $zip->open( $zip_path, ZipArchive::CREATE | ZipArchive::OVERWRITE );

        if ( true !== $result ) {
            return new WP_Error( 'zip_create_error', __( 'Failed to create ZIP file.', 'vigilante' ) );
        }

        $zip->addFromString( $sql_filename, $sql_content );
        $zip->close();

        if ( ! file_exists( $zip_path ) ) {
            return new WP_Error( 'zip_missing', __( 'ZIP file was not created.', 'vigilante' ) );
        }

        return $zip_path;
    }

    /**
     * Stream ZIP file to browser and clean up
     *
     * @param string $zip_path Path to ZIP file.
     * @return void|WP_Error
     */
    public function stream_download( $zip_path ) {
        if ( ! file_exists( $zip_path ) ) {
            return new WP_Error( 'file_not_found', __( 'Backup file not found.', 'vigilante' ) );
        }

        $filename = basename( $zip_path );

        // Clear output buffers
        while ( ob_get_level() ) {
            ob_end_clean();
        }

        // Send headers
        nocache_headers();
        header( 'Content-Type: application/zip' );
        header( 'Content-Disposition: attachment; filename="' . $filename . '"' );
        header( 'Content-Length: ' . filesize( $zip_path ) );
        header( 'Content-Transfer-Encoding: binary' );

        // Stream file
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_readfile
        readfile( $zip_path );

        // Clean up
        $this->cleanup_temp_files();

        exit;
    }

    /**
     * Remove temporary backup files
     */
    public function cleanup_temp_files() {
        $upload_dir = wp_upload_dir();
        $temp_dir   = trailingslashit( $upload_dir['basedir'] ) . 'vigilante-temp/';

        if ( ! is_dir( $temp_dir ) ) {
            return;
        }

        $files = glob( $temp_dir . '*' );
        if ( $files ) {
            foreach ( $files as $file ) {
                if ( is_file( $file ) ) {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
                    unlink( $file );
                }
            }
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir
        rmdir( $temp_dir );
    }

    /**
     * Dump a single table to SQL
     *
     * @param string $table_name Full table name.
     * @return string|WP_Error SQL for the table.
     */
    private function dump_table( $table_name ) {
        // phpcs:disable WordPress.DB.PreparedSQL.NotPrepared -- %i placeholder requires WP 6.2+, and the sniff reports inside the multiline prepare().
        $sql = '';
        $sql .= "-- ----------------------------------------------------------\n";
        $sql .= '-- Table: ' . $table_name . "\n";
        $sql .= "-- ----------------------------------------------------------\n\n";

        // Get CREATE TABLE statement (%i identifier placeholder, WP 6.2+)
        $create = $this->wpdb->get_row(
            $this->wpdb->prepare( 'SHOW CREATE TABLE %i', $table_name ),
            ARRAY_N
        );
        if ( ! $create ) {
            return new WP_Error(
                'table_error',
                sprintf(
                    /* translators: %s: Table name */
                    __( 'Cannot read table structure: %s', 'vigilante' ),
                    $table_name
                )
            );
        }

        $sql .= "DROP TABLE IF EXISTS `{$table_name}`;\n";
        $sql .= $create[1] . ";\n\n";

        // Column names for the INSERT statements
        $columns = $this->wpdb->get_results(
            $this->wpdb->prepare( 'SHOW COLUMNS FROM %i', $table_name ),
            ARRAY_A
        );
        if ( '' !== $this->wpdb->last_error || empty( $columns ) ) {
            return $this->rows_error( $table_name );
        }
        $col_names = array_map(
            function ( $col ) {
                return '`' . $col['Field'] . '`';
            },
            $columns
        );

        // Rows are read by primary key when it is one integer column: each
        // batch starts after the last key read, so a row that another request
        // deletes or adds while the dump runs cannot shift a later batch and
        // make the dump skip a row, which LIMIT/OFFSET did.
        $key_name     = '';
        $key_position = 0;
        $key_unsigned = false;
        $primary      = $this->wpdb->get_col(
            $this->wpdb->prepare( 'SHOW KEYS FROM %i WHERE Key_name = %s', $table_name, 'PRIMARY' ),
            4
        );
        // A server or database drop-in that cannot answer SHOW KEYS (a SQLite
        // or HyperDB layer, say) only loses the key order: the table is then
        // read by LIMIT/OFFSET, inside the snapshot when the server gives one,
        // as it was before, instead of leaving the site without a backup.
        if ( '' !== $this->wpdb->last_error || ! is_array( $primary ) ) {
            $primary = array();
        }
        if ( 1 === count( $primary ) ) {
            foreach ( $columns as $position => $col ) {
                if ( $col['Field'] === $primary[0] && preg_match( '/^(?:tiny|small|medium|big)?int\b/i', (string) $col['Type'] ) ) {
                    $key_name     = $col['Field'];
                    $key_position = $position;
                    $key_unsigned = false !== stripos( (string) $col['Type'], 'unsigned' );
                }
            }
        }

        // Tables without such a key (a composite key like term_relationships,
        // a text key or none) are still read by LIMIT/OFFSET, which only holds
        // if no batch sees a change made after the first one. So every table
        // is read inside its own consistent snapshot, which is what mysqldump
        // --single-transaction does. It covers InnoDB; MyISAM has no snapshot,
        // and there the key order above is what keeps the batches right. One
        // snapshot per table, not one for the whole dump: the transaction holds
        // a metadata lock on the table it reads, so an ALTER, OPTIMIZE or DROP
        // of that table waits until it is read, and so do the queries queued
        // behind it. Per table, that lasts as long as one table takes.
        $snapshot = $this->begin_snapshot();

        $batch_size = 500;
        $offset     = 0;
        $last_key   = null;
        $locked     = false;

        while ( true ) {
            if ( '' === $key_name ) {
                $rows = $this->wpdb->get_results(
                    $this->wpdb->prepare(
                        'SELECT * FROM %i LIMIT %d OFFSET %d',
                        $table_name,
                        $batch_size,
                        $offset
                    ),
                    ARRAY_N
                );
            } elseif ( null === $last_key ) {
                $rows = $this->wpdb->get_results(
                    $this->wpdb->prepare(
                        'SELECT * FROM %i ORDER BY %i LIMIT %d',
                        $table_name,
                        $key_name,
                        $batch_size
                    ),
                    ARRAY_N
                );
            } elseif ( $key_unsigned ) {
                // The last key travels as the string the server sent and is
                // cast back by MySQL: a BIGINT UNSIGNED above PHP_INT_MAX does
                // not fit in a PHP integer, and %d would cap it and read rows
                // already written.
                $rows = $this->wpdb->get_results(
                    $this->wpdb->prepare(
                        'SELECT * FROM %i WHERE %i > CAST(%s AS UNSIGNED) ORDER BY %i LIMIT %d',
                        $table_name,
                        $key_name,
                        $last_key,
                        $key_name,
                        $batch_size
                    ),
                    ARRAY_N
                );
            } else {
                $rows = $this->wpdb->get_results(
                    $this->wpdb->prepare(
                        'SELECT * FROM %i WHERE %i > CAST(%s AS SIGNED) ORDER BY %i LIMIT %d',
                        $table_name,
                        $key_name,
                        $last_key,
                        $key_name,
                        $batch_size
                    ),
                    ARRAY_N
                );
            }

            // A failed query returns an empty array, not null
            // (wpdb::get_results() after flush()): without this check a batch
            // that fails would end the table early and the dump would look
            // complete.
            if ( '' !== $this->wpdb->last_error ) {
                $this->end_snapshot( $snapshot );
                return $this->rows_error( $table_name );
            }
            if ( empty( $rows ) ) {
                break;
            }

            if ( ! $locked ) {
                $sql   .= 'LOCK TABLES `' . $table_name . "` WRITE;\n";
                $locked = true;
            }

            $sql .= 'INSERT INTO `' . $table_name . '` (' . implode( ', ', $col_names ) . ") VALUES\n";

            $values = array();
            foreach ( $rows as $row ) {
                $escaped = array_map(
                    function ( $value ) {
                        if ( null === $value ) {
                            return 'NULL';
                        }
                        // esc_sql() turns every "%" into the placeholder hash
                        // meant for prepare() (wpdb::add_placeholder_escape());
                        // the dump has to carry the real character, or every
                        // URL, percentage and serialized value with a "%"
                        // comes back broken on restore.
                        return "'" . $this->wpdb->remove_placeholder_escape( esc_sql( $value ) ) . "'";
                    },
                    $row
                );
                $values[] = '(' . implode( ', ', $escaped ) . ')';
            }

            $sql .= implode( ",\n", $values ) . ";\n";

            if ( count( $rows ) < $batch_size ) {
                break;
            }

            if ( '' === $key_name ) {
                $offset += $batch_size;
                continue;
            }

            // The next batch starts after the last key read, kept as the
            // digits the server sent. A key that is not an integer, or that
            // does not change (the same batch returned again), would read
            // the table wrongly or for ever, so it stops the dump instead.
            $end  = end( $rows );
            $next = (string) $end[ $key_position ];
            if ( ! preg_match( '/^-?\d+$/', $next ) || $next === $last_key ) {
                $this->end_snapshot( $snapshot );
                return $this->rows_error( $table_name );
            }
            $last_key = $next;
        }

        $this->end_snapshot( $snapshot );

        if ( $locked ) {
            $sql .= "UNLOCK TABLES;\n";
        }
        // phpcs:enable WordPress.DB.PreparedSQL.NotPrepared

        $sql .= "\n";

        return $sql;
    }

    /**
     * Start a consistent snapshot for the rows of one table.
     *
     * The isolation level is set for this transaction only, because on a
     * server set to READ COMMITTED each batch would otherwise see the table
     * as it is at that moment. SET TRANSACTION fails while another
     * transaction is open on this connection, and then nothing is started:
     * START TRANSACTION would commit someone else's work.
     *
     * @return bool Whether the snapshot was started.
     */
    private function begin_snapshot() {
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Isolation level of the next transaction only, the dump's.
        $this->wpdb->query( 'SET TRANSACTION ISOLATION LEVEL REPEATABLE READ' );
        if ( '' !== $this->wpdb->last_error ) {
            return false;
        }
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Read-only snapshot for the dump of one table.
        $this->wpdb->query( 'START TRANSACTION WITH CONSISTENT SNAPSHOT' );
        return '' === $this->wpdb->last_error;
    }

    /**
     * End the snapshot started by begin_snapshot().
     *
     * COMMIT and not ROLLBACK: the dump writes nothing, and anything another
     * hook writes on this connection while it runs is kept, as it would be
     * without the transaction.
     *
     * @param bool $started Whether begin_snapshot() started one.
     */
    private function end_snapshot( $started ) {
        if ( $started ) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Ends the dump's snapshot.
            $this->wpdb->query( 'COMMIT' );
        }
    }

    /**
     * Error for a table whose rows could not be read.
     *
     * @param string $table_name Full table name.
     * @return WP_Error
     */
    private function rows_error( $table_name ) {
        return new WP_Error(
            'table_rows_error',
            sprintf(
                /* translators: %s: Table name */
                __( 'Cannot read the rows of table: %s', 'vigilante' ),
                $table_name
            )
        );
    }

    /**
     * Get list of valid table names for this site
     *
     * @return array Full table names.
     */
    private function get_valid_table_names() {
        $prefix = $this->wpdb->prefix;

        // phpcs:disable WordPress.DB.PreparedSQL.NotPrepared -- %i placeholder requires WP 6.2+, and the sniff reports inside the multiline prepare().
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $results = $this->wpdb->get_col(
            $this->wpdb->prepare(
                'SHOW TABLES LIKE %s',
                $this->wpdb->esc_like( $prefix ) . '%'
            )
        );
        // phpcs:enable WordPress.DB.PreparedSQL.NotPrepared

        return $results ? $results : array();
    }

    /**
     * Format byte size to human readable
     *
     * @param int $bytes Size in bytes.
     * @return string Formatted size.
     */
    private function format_size( $bytes ) {
        $units = array( 'B', 'KB', 'MB', 'GB' );
        $bytes = max( $bytes, 0 );
        $pow   = floor( ( $bytes ? log( $bytes ) : 0 ) / log( 1024 ) );
        $pow   = min( $pow, count( $units ) - 1 );
        $bytes /= pow( 1024, $pow );

        return round( $bytes, 2 ) . ' ' . $units[ $pow ];
    }

    /**
     * Sort callback by table name
     *
     * @param array $a First table.
     * @param array $b Second table.
     * @return int
     */
    private function sort_by_name( $a, $b ) {
        return strcmp( $a['name'], $b['name'] );
    }
}