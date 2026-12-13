/**
 * Vigilante Admin JavaScript
 *
 * @package Vigilante
 */

(function($) {
    'use strict';

    // The network admin of a migrated network sends its requests to the main
    // site's admin-ajax.php like any other screen, so each one says where it
    // comes from: its saves go to the network settings (3.1.0). The server
    // still decides with its own gates what the request may change.
    if (typeof vigilanteAdmin !== 'undefined' && 'network' === vigilanteAdmin.context) {
        $.ajaxPrefilter(function(options) {
            if (options.url !== vigilanteAdmin.ajaxUrl) {
                return;
            }
            if (typeof FormData !== 'undefined' && options.data instanceof FormData) {
                options.data.append('vigilante_context', 'network');
            } else if (typeof options.data === 'string') {
                options.data += (options.data ? '&' : '') + 'vigilante_context=network';
            }
        });
    }

    var Vigilante_Admin = {

        /**
         * Initialize
         */
        init: function() {
            this.bindEvents();
            this.initModuleToggles();
            this.initFileIntegrityPagination();
            this.initNetworkSitesTables();

            // Activity log pagination state
            this.logPage = 1;
            this.logPerPage = 20;
            this.logSearchTimer = null;
        },

        /**
         * Bind events
         */
        bindEvents: function() {
            // Save settings forms
            $(document).on('submit', '.vigilante-settings-form', this.handleFormSubmit.bind(this));

            // The report of the migration to one configuration for the network (3.1.0, R2).
            $(document).on('click', '.vigilante-dismiss-migration-report', function(e) {
                e.preventDefault();
                $.post(vigilanteAdmin.ajaxUrl, { action: 'vigilante_dismiss_migration_report', nonce: vigilanteAdmin.nonce }, function(response) {
                    if (response && response.success) {
                        $('.vigilante-migration-report').remove();
                    } else {
                        Vigilante_Admin.showNotice('error', (response && response.data) || vigilanteAdmin.strings.error);
                    }
                });
            });
            $(document).on('click', '.vigilante-confirm-network-2fa', function(e) {
                e.preventDefault();
                var $btn = $(this).prop('disabled', true);
                $.post(vigilanteAdmin.ajaxUrl, { action: 'vigilante_confirm_network_2fa', nonce: vigilanteAdmin.nonce }, function(response) {
                    if (response && response.success) {
                        location.reload();
                    } else {
                        $btn.prop('disabled', false);
                        Vigilante_Admin.showNotice('error', (response && response.data) || vigilanteAdmin.strings.error);
                    }
                });
            });

            // Module toggles in dashboard

            // Apply preset
            $(document).on('click', '.vigilante-preset-btn', this.handleApplyPreset.bind(this));

            // Reset section to defaults
            $(document).on('click', '.vigilante-reset-section-btn', this.handleResetSection.bind(this));

            // Clear lockouts
            $(document).on('click', '.vigilante-clear-lockout', this.handleClearLockout.bind(this));
            $(document).on('click', '.vigilante-clear-all-lockouts', this.handleClearAllLockouts.bind(this));

            // Unblock firewall rate-limited IPs
            $(document).on('click', '.vigilante-unblock-firewall-ip', this.handleUnblockFirewallIp.bind(this));

            // Copy the administrator's own IP, or write it into the whitelist field (3.0.14)
            $(document).on('click', '.vigilante-copy-own-ip', this.handleCopyOwnIp.bind(this));
            $(document).on('click', '.vigilante-add-own-ip', this.handleAddOwnIp.bind(this));

            // Clear logs
            $(document).on('click', '.vigilante-clear-logs', this.handleClearLogs.bind(this));

            // Run scan
            $(document).on('click', '.vigilante-run-scan', this.handleRunScan.bind(this));
            $(document).on('click', '.vigilante-ignore-file', this.handleIgnoreFile.bind(this));
            $(document).on('click', '.vigilante-unignore-file', this.handleUnignoreFile.bind(this));
            $(document).on('click', '.vigilante-clear-ignored', this.handleClearIgnored.bind(this));

            // Closed plugins ignore controls (separate slug-based list, not file paths).
            $(document).on('click', '.vigilante-ignore-closed-plugin', this.handleIgnoreClosedPlugin.bind(this));
            $(document).on('click', '.vigilante-unignore-closed-plugin', this.handleUnignoreClosedPlugin.bind(this));
            $(document).on('click', '.vigilante-clear-ignored-closed-plugins', this.handleClearIgnoredClosedPlugins.bind(this));

            // Bulk selection inside file integrity tables
            $(document).on('change', '.vigilante-fi-cb-all', this.handleFiSelectAll.bind(this));
            $(document).on('change', '.vigilante-fi-cb', this.handleFiCheckboxChange.bind(this));
            $(document).on('click', '.vigilante-bulk-ignore', this.handleBulkIgnore.bind(this));
            $(document).on('click', '.vigilante-bulk-unignore', this.handleBulkUnignore.bind(this));

            // Clear scan results
            $(document).on('click', '.vigilante-clear-scan', this.handleClearScan.bind(this));

            // Critical config file actions
            $(document).on('click', '.vigilante-approve-critical-file', this.handleApproveCriticalFile.bind(this));
            $(document).on('click', '.vigilante-toggle-critical-content', this.handleToggleCriticalContent.bind(this));

            // Export/Import settings
            $(document).on('click', '.vigilante-export-settings', this.handleExportSettings.bind(this));
            $(document).on('click', '.vigilante-import-settings', this.handleImportSettings.bind(this));
            $(document).on('change', '#vigilante-import-file', this.handleImportFile.bind(this));

            // Reset settings
            $(document).on('click', '.vigilante-reset-settings', this.handleResetSettings.bind(this));

            // Test headers
            $(document).on('click', '.vigilante-test-headers', this.handleTestHeaders.bind(this));

            // Login URL notification
            $(document).on('click', '#vigilante_notify_login_url', this.handleNotifyLoginUrl.bind(this));
            $(document).on('input', '#vigilante_custom_login_url', this.handleLoginUrlToggle.bind(this));

            // Activity log filters
            $(document).on('change', '#vigilante-log-type-filter, #vigilante-log-severity-filter, #vigilante-log-method-filter', this.handleLogFilter.bind(this));
            $(document).on('click', '#vigilante-log-refresh', this.handleLogFilter.bind(this));

            // Activity log search (debounced, min 3 chars)
            $(document).on('input', '#vigilante-log-search', this.handleLogSearch.bind(this));

            // Activity log pagination
            // The pager below a table (P1, 3.2.1) moves the page too, and then
            // brings the top of the table back into view. Hooked before the
            // pagers, which repaint the button that was clicked.
            $(document).on('click', '#vigilante-log-pagination-bottom button', function() { Vigilante_Admin.scrollToIfAbove($('#vigilante-log-pagination')); });
            $(document).on('click', '.vigilante-fi-pagination-bottom button', function() {
                var $section = $(this).closest('.vigilante-paginated-section');
                Vigilante_Admin.scrollToIfAbove($section.find('.vigilante-fi-pagination-wrap').not('.vigilante-fi-pagination-bottom').first());
            });

            $(document).on('click', '#vigilante-log-pagination .vigilante-page-first, #vigilante-log-pagination-bottom .vigilante-page-first', function() { Vigilante_Admin.goToLogPage('first'); });
            $(document).on('click', '#vigilante-log-pagination .vigilante-page-prev, #vigilante-log-pagination-bottom .vigilante-page-prev', function() { Vigilante_Admin.goToLogPage('prev'); });
            $(document).on('click', '#vigilante-log-pagination .vigilante-page-next, #vigilante-log-pagination-bottom .vigilante-page-next', function() { Vigilante_Admin.goToLogPage('next'); });
            $(document).on('click', '#vigilante-log-pagination .vigilante-page-last, #vigilante-log-pagination-bottom .vigilante-page-last', function() { Vigilante_Admin.goToLogPage('last'); });

            // File integrity client-side pagination
            $(document).on('click', '.vigilante-fi-pagination .vigilante-page-first', function() { Vigilante_Admin.goToFilePage($(this).closest('.vigilante-paginated-section'), 'first'); });
            $(document).on('click', '.vigilante-fi-pagination .vigilante-page-prev', function() { Vigilante_Admin.goToFilePage($(this).closest('.vigilante-paginated-section'), 'prev'); });
            $(document).on('click', '.vigilante-fi-pagination .vigilante-page-next', function() { Vigilante_Admin.goToFilePage($(this).closest('.vigilante-paginated-section'), 'next'); });
            $(document).on('click', '.vigilante-fi-pagination .vigilante-page-last', function() { Vigilante_Admin.goToFilePage($(this).closest('.vigilante-paginated-section'), 'last'); });

            // Export logs
            $(document).on('click', '.vigilante-export-logs', this.handleExportLogs.bind(this));

            // Create backup
            $(document).on('click', '.vigilante-create-backup', this.handleCreateBackup.bind(this));

            // View log details modal
            $(document).on('click', '.vigilante-view-log-details', this.handleViewLogDetails.bind(this));
            $(document).on('click', '.vigilante-modal-close, .vigilante-modal', this.handleCloseModal.bind(this));
            $(document).on('click', '.vigilante-add-to-list', this.handleAddToFirewallList.bind(this));
            $(document).on('click', '.vigilante-modal-content', function(e) {
                e.stopPropagation();
            });

            // Under Attack mode
            $(document).on('click', '.vigilante-ua-activate', this.handleUnderAttackActivate.bind(this));
            $(document).on('click', '.vigilante-ua-deactivate', this.handleUnderAttackDeactivate.bind(this));

            // Database backup
            $(document).on('click', '.vigilante-db-backup-toggle', this.handleDbBackupToggle.bind(this));
            $(document).on('click', '.vigilante-db-backup-download', this.handleDbBackupDownload.bind(this));
            $(document).on('change', '#vigilante-db-select-all', this.handleDbSelectAll.bind(this));
            $(document).on('change', '.vigilante-db-table-check', this.handleDbTableCheck.bind(this));

            // Database prefix
            $(document).on('click', '.vigilante-db-regenerate-prefix', this.handleDbRegeneratePrefix.bind(this));
            $(document).on('change', '#vigilante-prefix-backup-confirm', this.handleDbPrefixConfirmToggle.bind(this));
            $(document).on('click', '.vigilante-db-change-prefix', this.handleDbChangePrefix.bind(this));

            // Settings search
            $(document).on('input', '#vigilante-settings-search', this.handleSettingsSearch.bind(this));
            $(document).on('focus', '#vigilante-settings-search', this.handleSettingsSearch.bind(this));
            $(document).on('keydown', '#vigilante-settings-search', this.handleSettingsSearchKey.bind(this));
            $(document).on('mouseenter', '.vigilante-search-item', this.handleSettingsSearchHover.bind(this));
            $(document).on('click', function(e) {
                if (!$(e.target).closest('.vigilante-search-wrapper').length) {
                    $('#vigilante-settings-search-results').attr('hidden', true);
                }
            });
            // Global "/" shortcut to focus search
            $(document).on('keydown', function(e) {
                if (e.key !== '/') return;
                var $t = $(e.target);
                if ($t.is('input, textarea, select') || $t.is('[contenteditable="true"]')) return;
                var $search = $('#vigilante-settings-search');
                if (!$search.length) return;
                e.preventDefault();
                $search.focus().select();
            });

            // Escape closes the popup of the Security Audit (since 3.0.8). It does
            // nothing while no popup is open, so Escape keeps its other uses.
            $(document).on('keydown', function(e) {
                if (e.key !== 'Escape') return;
                var $open = $('.vigilante-modal:visible');
                if (!$open.length) return;
                e.preventDefault();
                $open.hide();
            });

            // Start Under Attack countdown if active
            this.initUnderAttackCountdown();
        },

        /**
         * Initialize module toggles
         *
         * The only handler of a module switch. It saves and reloads, so the
         * configuration level, the recommendations and the Security Check are
         * drawn again by the server, which is the one place where they are
         * worked out. There used to be a second handler on the same event: it
         * saved the same change again and rewrote both score circles with a
         * figure of its own (modules on, out of eight) for the 0.8 seconds
         * before the reload brought the real one back.
         */
        initModuleToggles: function() {
            $(document).on('change', '.vigilante-module-item input[type="checkbox"]', function() {
                var $item = $(this).closest('.vigilante-module-item');
                var module = $(this).data('module');
                var enabled = $(this).is(':checked');

                $item.toggleClass('enabled', enabled).toggleClass('disabled', !enabled);

                // Save module state
                Vigilante_Admin.saveModuleState(module, enabled);
            });
        },

        /**
         * Put a module switch back where it was when its save did not go through
         */
        revertModuleToggle: function($item, module, enabled) {
            $item.removeClass('vigilante-saving')
                 .toggleClass('enabled', !enabled)
                 .toggleClass('disabled', enabled);
            $item.find('input[data-module="' + module + '"]').prop('checked', !enabled);
        },

        /**
         * Save module state
         */
        saveModuleState: function(module, enabled) {
            var $item = $('.vigilante-module-item input[data-module="' + module + '"]').closest('.vigilante-module-item');
            
            // Show saving state
            $item.addClass('vigilante-saving');

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_save_settings',
                    nonce: vigilanteAdmin.nonce,
                    section: 'modules',
                    data: 'modules[' + module + ']=' + (enabled ? '1' : '0')
                },
                success: function(response) {
                    if (response.success && response.data && response.data.not_written) {
                        // Saved, but a file could not be written: each thing in
                        // its own notice, and the page stays as it is so the
                        // one about the file can be read.
                        $item.removeClass('vigilante-saving').addClass('vigilante-saved');
                        Vigilante_Admin.showNotice('warning', response.data.not_written, true);
                        Vigilante_Admin.showNotice('success', vigilanteAdmin.strings.saved, false, true);
                    } else if (response.success) {
                        $item.removeClass('vigilante-saving').addClass('vigilante-saved');
                        // Show success then reload to update recommendations and all UI
                        Vigilante_Admin.showNotice('success', vigilanteAdmin.strings.saved);
                        setTimeout(function() {
                            location.reload();
                        }, 800);
                    } else {
                        Vigilante_Admin.revertModuleToggle($item, module, enabled);
                        Vigilante_Admin.showNotice('error', response.data || vigilanteAdmin.strings.error);
                    }
                },
                error: function() {
                    Vigilante_Admin.revertModuleToggle($item, module, enabled);
                    Vigilante_Admin.showNotice('error', vigilanteAdmin.strings.error);
                }
            });
        },

        /**
         * Handle form submit
         */
        handleFormSubmit: function(e) {
            e.preventDefault();

            var $form = $(e.currentTarget);
            var $btn = $form.find('.vigilante-save-btn');
            var section = $form.data('section');

            $btn.prop('disabled', true).text(vigilanteAdmin.strings.saving);
            $form.addClass('vigilante-loading');

            // Build form data including unchecked checkboxes
            var formData = Vigilante_Admin.serializeFormWithCheckboxes($form);

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_save_settings',
                    nonce: vigilanteAdmin.nonce,
                    section: section,
                    data: formData
                },
                success: function(response) {
                    if (response.success) {
                        // The administrator's IP written into the whitelist field is saved now.
                        $form.find('.vigilante-own-ip-pending').remove();
                        var msg = response.data && response.data.message ? response.data.message : (response.data || vigilanteAdmin.strings.saved);
                        // The notice of the wp-config.php section as it stands
                        // after this save, painted by the server.
                        if (response.data && typeof response.data.wpconfig_notice === 'string') {
                            $('.vigilante-wpconfig-notice-slot').html(response.data.wpconfig_notice);
                        }
                        // The User-Agent blacklist as stored, and the lines of it
                        // that block people, painted by the server (B123).
                        if (response.data && Array.isArray(response.data.ua_blacklist)) {
                            $('#vigilante-f-firewall-ua-blacklist').val(response.data.ua_blacklist.join('\n'));
                        }
                        if (response.data && typeof response.data.ua_blacklist_status === 'string') {
                            $('.vigilante-ua-blacklist-status').html(response.data.ua_blacklist_status);
                        }
                        if (response.data && response.data.not_written) {
                            // Two answers, two notices: what was saved, which
                            // goes away as usual, and what could not be
                            // written, which stays.
                            Vigilante_Admin.showNotice('warning', response.data.not_written, true);
                            Vigilante_Admin.showNotice('success', msg, false, true);
                        } else {
                            Vigilante_Admin.showNotice('success', msg);
                        }
                    } else {
                        Vigilante_Admin.showNotice('error', response.data || vigilanteAdmin.strings.error);
                    }
                },
                error: function(xhr, status, error) {
                    Vigilante_Admin.showNotice('error', vigilanteAdmin.strings.error);
                },
                complete: function() {
                    $btn.prop('disabled', false).text($btn.data('original-text') || vigilanteAdmin.strings.saved);
                    $form.removeClass('vigilante-loading');

                    // Reset button text after delay
                    setTimeout(function() {
                        $btn.text($btn.data('original-text') || vigilanteAdmin.strings.saveSettings || 'Save Settings');
                    }, 2000);
                }
            });
        },

        /**
         * Serialize form including unchecked checkboxes
         *
         * A single checkbox that is unticked sends nothing, so it is sent as 0
         * or the saved value would stay on. A GROUP of checkboxes that share one
         * name[] is a different thing: the ticked ones are the whole value, and
         * a 0 is not one of them. Adding it wrote a literal "0" into the list of
         * roles, which is what sites saving 3.0.0 have in enforced_roles, and
         * because names were de-duplicated it only happened when the FIRST box
         * of the group was unticked, which is why it looked random. The empty
         * group now travels through the hidden field the group prints.
         */
        serializeFormWithCheckboxes: function($form) {
            var data = $form.serializeArray();
            var checkboxNames = [];

            // Find all checkboxes and add unchecked ones with value 0
            $form.find('input[type="checkbox"]').each(function() {
                var name = $(this).attr('name');
                if (name && name.slice(-2) === '[]') {
                    return;
                }
                // A disabled box is read-only here (a network setting seen
                // from a site, 3.1.0): serializeArray() leaves it out, and so
                // does this, or it would travel as 0 and look like a change.
                if ($(this).is(':disabled')) {
                    return;
                }
                if (name && checkboxNames.indexOf(name) === -1) {
                    checkboxNames.push(name);
                    if (!$(this).is(':checked')) {
                        data.push({ name: name, value: '0' });
                    }
                }
            });

            // Convert to query string
            return $.param(data);
        },

        /**
         * Handle apply preset
         */
        handleApplyPreset: function(e) {
            e.preventDefault();

            var preset = $(e.currentTarget).data('preset');

            if (!confirm(vigilanteAdmin.strings.confirm + ' ' + (vigilanteAdmin.strings.confirmApplyPreset || 'Apply the "%s" preset?').replace('%s', preset))) {
                return;
            }

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_apply_preset',
                    nonce: vigilanteAdmin.nonce,
                    preset: preset
                },
                success: function(response) {
                    if (response.success) {
                        Vigilante_Admin.showNotice('success', response.data);
                        setTimeout(function() {
                            location.reload();
                        }, 1000);
                    } else {
                        Vigilante_Admin.showNotice('error', response.data);
                    }
                },
                error: function() {
                    Vigilante_Admin.showNotice('error', vigilanteAdmin.strings.error);
                }
            });
        },

        /**
         * Handle Under Attack mode activation
         */
        handleUnderAttackActivate: function(e) {
            e.preventDefault();

            if (!confirm(vigilanteAdmin.strings.underAttackConfirmActivate)) {
                return;
            }

            var $btn = $(e.currentTarget);
            $btn.prop('disabled', true).text(vigilanteAdmin.strings.underAttackActivating);

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_activate_under_attack',
                    nonce: vigilanteAdmin.nonce
                },
                success: function(response) {
                    if (response.success) {
                        Vigilante_Admin.showNotice('success', response.data.message);
                        setTimeout(function() {
                            location.reload();
                        }, 1000);
                    } else {
                        Vigilante_Admin.showNotice('error', response.data);
                        $btn.prop('disabled', false).text(vigilanteAdmin.strings.underAttackActivate || 'Activate for 4 hours');
                    }
                },
                error: function() {
                    Vigilante_Admin.showNotice('error', vigilanteAdmin.strings.error);
                    $btn.prop('disabled', false).text(vigilanteAdmin.strings.underAttackActivate || 'Activate for 4 hours');
                }
            });
        },

        /**
         * Handle Under Attack mode deactivation
         */
        handleUnderAttackDeactivate: function(e) {
            e.preventDefault();

            if (!confirm(vigilanteAdmin.strings.underAttackConfirmDeactivate)) {
                return;
            }

            var $btn = $(e.currentTarget);
            $btn.prop('disabled', true).text(vigilanteAdmin.strings.underAttackDeactivating);

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_deactivate_under_attack',
                    nonce: vigilanteAdmin.nonce
                },
                success: function(response) {
                    if (response.success) {
                        Vigilante_Admin.showNotice('success', response.data);
                        setTimeout(function() {
                            location.reload();
                        }, 1000);
                    } else {
                        Vigilante_Admin.showNotice('error', response.data);
                        $btn.prop('disabled', false).text(vigilanteAdmin.strings.deactivate || 'Deactivate');
                    }
                },
                error: function() {
                    Vigilante_Admin.showNotice('error', vigilanteAdmin.strings.error);
                    $btn.prop('disabled', false).text(vigilanteAdmin.strings.deactivate || 'Deactivate');
                }
            });
        },

        /**
         * Initialize Under Attack countdown timer
         */
        initUnderAttackCountdown: function() {
            var $countdown = $('.vigilante-ua-countdown');
            if (!$countdown.length) {
                return;
            }

            var expiresAt = parseInt($countdown.data('expires'), 10);
            if (!expiresAt) {
                return;
            }

            var $timeEl = $countdown.find('.vigilante-ua-time');

            var updateCountdown = function() {
                var now = Math.floor(Date.now() / 1000);
                var remaining = expiresAt - now;

                if (remaining <= 0) {
                    location.reload();
                    return;
                }

                var hours = Math.floor(remaining / 3600);
                var mins = Math.floor((remaining % 3600) / 60);

                var text = vigilanteAdmin.strings.underAttackRemaining || '%1$dh %2$dm remaining';
                text = text.replace('%1$d', hours).replace('%2$d', mins);
                $timeEl.text(text);
            };

            // Run immediately, then update every minute
            updateCountdown();
            setInterval(updateCountdown, 60000);
        },

        /**
         * Handle reset section to defaults
         */
        handleResetSection: function(e) {
            e.preventDefault();

            var $btn = $(e.currentTarget);
            var $form = $btn.closest('form');
            var section = $form.data('section');

            if (!section) {
                Vigilante_Admin.showNotice('error', vigilanteAdmin.strings.couldNotDetermineSection || 'Could not determine section.');
                return;
            }

            if (!confirm(vigilanteAdmin.strings.confirmResetSection || 'Reset this section to default values? This cannot be undone.')) {
                return;
            }

            var originalText = $btn.data('original-text') || $btn.text();
            $btn.prop('disabled', true).html(vigilanteAdmin.strings.loading + ' <span class="vigilante-spinner"></span>');

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_reset_section',
                    nonce: vigilanteAdmin.nonce,
                    section: section
                },
                success: function(response) {
                    if (response.success) {
                        Vigilante_Admin.showNotice('success', response.data.message || vigilanteAdmin.strings.sectionResetDefaults || 'Section reset to defaults.');
                        setTimeout(function() {
                            location.reload();
                        }, 1000);
                    } else {
                        Vigilante_Admin.showNotice('error', response.data);
                    }
                },
                error: function() {
                    Vigilante_Admin.showNotice('error', vigilanteAdmin.strings.error);
                },
                complete: function() {
                    $btn.prop('disabled', false).text(originalText);
                }
            });
        },

        /**
         * Handle clear single lockout
         */
        handleClearLockout: function(e) {
            e.preventDefault();

            var $btn = $(e.currentTarget);
            var ip = $btn.data('ip');

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_clear_lockouts',
                    nonce: vigilanteAdmin.nonce,
                    ip: ip
                },
                success: function(response) {
                    if (response.success) {
                        var $container = $btn.closest('.vigilante-paginated-section');
                        $btn.closest('tr').fadeOut(function() {
                            $(this).remove();
                            Vigilante_Admin.refreshFilePagination($container);
                        });
                    } else {
                        Vigilante_Admin.showNotice('error', response.data);
                    }
                }
            });
        },

        /**
         * Handle clear all lockouts
         */
        handleClearAllLockouts: function(e) {
            e.preventDefault();

            if (!confirm(vigilanteAdmin.strings.confirm)) {
                return;
            }

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_clear_lockouts',
                    nonce: vigilanteAdmin.nonce
                },
                success: function(response) {
                    if (response.success) {
                        location.reload();
                    } else {
                        Vigilante_Admin.showNotice('error', response.data);
                    }
                }
            });
        },

        /**
         * Handle clear logs
         */
        handleClearLogs: function(e) {
            e.preventDefault();

            if (!confirm(vigilanteAdmin.strings.confirm + ' ' + (vigilanteAdmin.strings.confirmClearLogs || 'This will delete all activity logs.'))) {
                return;
            }

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_clear_logs',
                    nonce: vigilanteAdmin.nonce
                },
                success: function(response) {
                    if (response.success) {
                        location.reload();
                    } else {
                        Vigilante_Admin.showNotice('error', response.data);
                    }
                }
            });
        },

        /**
         * Handle run scan
         */
        handleRunScan: function(e) {
            e.preventDefault();
            e.stopPropagation();

            var $btn = $(e.currentTarget);
            var $results = $('#vigilante-scan-results');
            // The buttons live in the results block since 3.0.12 (#15): hide
            // what it shows, never its heading or the button that is scanning.
            var $lastResults = $('#vigilante-section-fi-last-scan').children().not('h2, .vigilante-scan-actions');

            // Hide previous results section
            $lastResults.hide();
            $results.empty().hide();

            $btn.prop('disabled', true).html(vigilanteAdmin.strings.scanning + ' <span class="vigilante-spinner"></span>');

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                timeout: 120000,
                data: {
                    action: 'vigilante_run_scan',
                    nonce: vigilanteAdmin.nonce
                },
                success: function(response) {
                    if (response.success) {
                        // Reload the page so the server-side render shows ALL findings
                        // in their canonical sections (Suspicious, Extra, Critical Config,
                        // Closed + Removed Plugins, Modified). The legacy in-place JS
                        // render only knows the file-level categories and would leave
                        // the Closed + Removed subsection hidden after a scan.
                        Vigilante_Admin.showNotice('success', vigilanteAdmin.strings.scanComplete);
                        setTimeout(function() { location.reload(); }, 600);
                    } else {
                        Vigilante_Admin.scanNotFinishedNotice(typeof response.data === 'string' && response.data ? response.data : (vigilanteAdmin.strings.scanFailed || 'Scan failed'));
                        $btn.prop('disabled', false).text(vigilanteAdmin.strings.runScanNow || 'Run Scan Now');
                        // The previous result is still saved: it was only hidden while scanning.
                        $lastResults.show();
                    }
                },
                error: function(xhr, status, error) {
                    // The status text is chosen by whoever answers (a server
                    // firewall, a proxy), so it is escaped like any other text.
                    Vigilante_Admin.scanNotFinishedNotice((vigilanteAdmin.strings.scanError || 'Scan error: %s').replace('%s', error || status || ''));
                    $btn.prop('disabled', false).text(vigilanteAdmin.strings.runScanNow || 'Run Scan Now');
                    // A scan the server stopped leaves the previous result saved, and
                    // since 3.0.8 the button no longer deletes it first: it shows again.
                    $lastResults.show();
                }
            });
        },

        /**
         * The notice of a scan the button could not finish (B140, 3.0.14).
         *
         * Until 3.0.13 it went away after five seconds and the previous results
         * came back, so a scan that failed looked like a scan that had finished
         * with the same findings. It now stays, and says that what is below is
         * the previous scan, with its date. Everything in it is escaped: the
         * text of an HTTP error comes from whoever answered the request.
         *
         * @param {string} text What went wrong, as plain text.
         */
        scanNotFinishedNotice: function(text) {
            var strings = vigilanteAdmin.strings || {};
            var last = $('#vigilante-section-fi-last-scan').attr('data-vigilante-last-scan') || '';
            var note = last
                ? (strings.scanKeptPrevious || 'What you see below is still the previous scan, from %s.').replace('%s', last)
                : (strings.scanKeptNone || 'No scan has finished on this site yet.');
            Vigilante_Admin.showNotice('error', Vigilante_Admin.escapeHtml(text) + ' ' + Vigilante_Admin.escapeHtml(note), true);
        },

        /**
         * Handle clear scan results
         */
        handleClearScan: function(e) {
            e.preventDefault();
            e.stopPropagation();
            
            if (!confirm(vigilanteAdmin.strings.confirmClearScan || 'Are you sure you want to clear all scan results?')) {
                return;
            }

            var $btn = $(e.currentTarget);
            var originalText = $btn.text();
            $btn.prop('disabled', true).text(vigilanteAdmin.strings.clearing || 'Clearing...');

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_clear_scan',
                    nonce: vigilanteAdmin.nonce
                },
                success: function(response) {
                    if (response.success) {
                        // Hide all scan results
                        $('#vigilante-scan-results').empty().hide();
                        $('#vigilante-section-fi-last-scan').children().not('h2, .vigilante-scan-actions').fadeOut();
                        Vigilante_Admin.showNotice('success', vigilanteAdmin.strings.scanResultsCleared || 'Scan results cleared. Page will reload...');
                        // Reload page to reflect changes
                        setTimeout(function() {
                            location.reload();
                        }, 1000);
                    } else {
                        Vigilante_Admin.showNotice('error', response.data || vigilanteAdmin.strings.failedClearResults || 'Failed to clear results');
                        $btn.prop('disabled', false).text(originalText);
                    }
                },
                error: function(xhr, status, error) {
                    Vigilante_Admin.showNotice('error', (vigilanteAdmin.strings.ajaxError || 'AJAX Error: %s').replace('%s', error));
                    $btn.prop('disabled', false).text(originalText);
                },
                complete: function() {
                    // Button text restored in success/error handlers
                }
            });
        },

        /**
         * Handle toggle critical file content viewer
         */
        handleToggleCriticalContent: function(e) {
            e.preventDefault();
            var $btn = $(e.currentTarget);
            var targetId = $btn.data('target');
            var $content = $('#' + targetId);

            // Use toggle instead of slideUp/slideDown because target can be a TR
            // (animations on table rows are inconsistent across browsers)
            if ($content.is(':visible')) {
                $content.hide();
                $btn.text($btn.data('label-show'));
            } else {
                $content.show();
                $btn.text($btn.data('label-hide'));
            }
        },

        /**
         * Handle approve critical file button click
         */
        handleApproveCriticalFile: function(e) {
            e.preventDefault();
            var $btn = $(e.currentTarget);
            var file = $btn.data('file');
            var strings = vigilanteAdmin.strings;
            var originalText = $btn.text();

            // The POST carries an opaque key, never the file name: WAFs like
            // ModSecurity (OWASP CRS 930130) block any request argument
            // containing the literal "wp-config.php", which made Approve fail
            // with a generic AJAX error on hardened hostings. The PHP handler
            // maps the key back against its own whitelist.
            var fileKey = { 'wp-config.php': 'cfg', '.htaccess': 'hta', 'wp-content/secrets.php': 'sec' }[ file ] || '';
            // The drop-in is approved only as the scan saw it (3.0.13).
            var seen = $btn.attr('data-seen') || '';

            $btn.prop('disabled', true).text(strings.approving || 'Approving...');

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_approve_critical_file',
                    nonce: vigilanteAdmin.nonce,
                    file_key: fileKey,
                    seen: seen
                },
                success: function(response) {
                    if (response.success) {
                        // Remove the approved file row and its diff row from the table.
                        // The diff row is the one the Review changes button of the same
                        // row opens. Until 3.0.12 its id was rebuilt here from the file
                        // name, replacing with dashes what sanitize_html_class() removes
                        // on the PHP side, so on a page painted by PHP the diff row of
                        // wp-config.php, .htaccess or secrets.php stayed after approving
                        // and the box never went (seen on 11 Nov 2026).
                        var $row = $btn.closest('tr');
                        var target = $row.find('.vigilante-toggle-critical-content').attr('data-target');
                        if (target) {
                            $(document.getElementById(target)).remove();
                        }
                        $row.fadeOut(300, function() {
                            $(this).remove();
                            // If no more critical config rows, remove the entire section
                            if ($('.vigilante-critical-config-files tbody tr').length === 0) {
                                $('.vigilante-critical-config-files').fadeOut(300, function() { $(this).remove(); });
                            }
                        });
                        Vigilante_Admin.showNotice('success', strings.criticalApproved || response.data.message);
                    } else {
                        Vigilante_Admin.showNotice('error', response.data || 'Failed to approve.');
                        $btn.prop('disabled', false).text(originalText);
                    }
                },
                error: function(xhr, status, error) {
                    Vigilante_Admin.showNotice('error', (strings.ajaxError || 'AJAX Error: %s').replace('%s', error));
                    $btn.prop('disabled', false).text(originalText);
                }
            });
        },

        /**
         * Handle ignore file button click
         */
        handleIgnoreFile: function(e) {
            e.preventDefault();
            var $btn = $(e.currentTarget);
            var file = $btn.data('file');
            var strings = vigilanteAdmin.strings;

            $btn.prop('disabled', true).text(strings.ignoring || 'Ignoring...');

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_ignore_file',
                    nonce: vigilanteAdmin.nonce,
                    file: file
                },
                success: function(response) {
                    if (response.success) {
                        var $container = $btn.closest('.vigilante-paginated-section');
                        // Remove the row from the table
                        $btn.closest('tr').fadeOut(300, function() {
                            $(this).remove();
                            // Refresh pagination after row removal
                            Vigilante_Admin.refreshFilePagination($container);
                        });
                        Vigilante_Admin.showNotice('success', strings.fileIgnored || 'File added to ignored list.');
                        Vigilante_Admin.addIgnoredRows([ (response.data && response.data.file) || file ]);
                        Vigilante_Admin.ignoredListChanged();
                    } else {
                        Vigilante_Admin.showNotice('error', response.data || 'Failed to ignore file');
                        $btn.prop('disabled', false).text(strings.ignore || 'Ignore');
                    }
                },
                error: function() {
                    $btn.prop('disabled', false).text(strings.ignore || 'Ignore');
                }
            });
        },

        /**
         * Handle stop ignoring file
         */
        handleUnignoreFile: function(e) {
            e.preventDefault();
            var $btn = $(e.currentTarget);
            var file = $btn.data('file');
            var strings = vigilanteAdmin.strings;

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_unignore_file',
                    nonce: vigilanteAdmin.nonce,
                    file: file
                },
                success: function(response) {
                    if (response.success) {
                        var $container = $btn.closest('.vigilante-paginated-section');
                        $btn.closest('tr').fadeOut(300, function() {
                            $(this).remove();
                            Vigilante_Admin.refreshFilePagination($container);
                            Vigilante_Admin.ignoredListChanged();
                        });
                        Vigilante_Admin.showNotice('success', strings.fileUnignored || 'File removed from ignored list.');
                    } else {
                        Vigilante_Admin.showNotice('error', response.data || 'Failed');
                    }
                }
            });
        },

        /**
         * Handle clear all ignored files
         */
        handleClearIgnored: function(e) {
            e.preventDefault();
            var strings = vigilanteAdmin.strings;

            var total = this.ignoredTotal();
            var ask = 1 === total ? strings.confirmClearIgnoredOne
                : (strings.confirmClearIgnoredMany ? strings.confirmClearIgnoredMany.replace('%d', total) : '');
            if (!confirm(ask || strings.confirmClearIgnored || 'Remove all files from the ignored list?')) {
                return;
            }

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_clear_ignored',
                    nonce: vigilanteAdmin.nonce
                },
                success: function(response) {
                    if (response.success) {
                        Vigilante_Admin.showNotice('success', strings.ignoredCleared || 'Ignored files list cleared. Page will reload...');
                        setTimeout(function() {
                            location.reload();
                        }, 1000);
                    }
                }
            });
        },

        /**
         * Ignore a closed/removed plugin slug. Reloads to refresh the section.
         */
        handleIgnoreClosedPlugin: function(e) {
            e.preventDefault();
            var $btn = $(e.currentTarget);
            var slug = $btn.data('slug');
            var strings = vigilanteAdmin.strings || {};

            $btn.prop('disabled', true).text(strings.ignoring || 'Ignoring…');

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_ignore_closed_plugin',
                    nonce: vigilanteAdmin.nonce,
                    slug: slug
                },
                success: function(response) {
                    if (response && response.success) {
                        Vigilante_Admin.showNotice('success', (response.data) || 'Plugin ignored.');
                        setTimeout(function() { location.reload(); }, 600);
                    } else {
                        Vigilante_Admin.showNotice('error', (response && response.data) || 'Failed.');
                        $btn.prop('disabled', false).text(strings.ignore || 'Ignore');
                    }
                },
                error: function(xhr, status, error) {
                    Vigilante_Admin.showNotice('error', (strings.ajaxError || 'AJAX Error: %s').replace('%s', error));
                    $btn.prop('disabled', false).text(strings.ignore || 'Ignore');
                }
            });
        },

        /**
         * Stop ignoring a closed/removed plugin slug.
         */
        handleUnignoreClosedPlugin: function(e) {
            e.preventDefault();
            var $btn = $(e.currentTarget);
            var slug = $btn.data('slug');
            var strings = vigilanteAdmin.strings || {};

            $btn.prop('disabled', true).text(strings.unignoring || 'Restoring…');

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_unignore_closed_plugin',
                    nonce: vigilanteAdmin.nonce,
                    slug: slug
                },
                success: function(response) {
                    if (response && response.success) {
                        Vigilante_Admin.showNotice('success', (response.data) || 'Plugin restored to the active list.');
                        setTimeout(function() { location.reload(); }, 600);
                    } else {
                        Vigilante_Admin.showNotice('error', (response && response.data) || 'Failed.');
                        $btn.prop('disabled', false).text(strings.stopIgnoring || 'Stop ignoring');
                    }
                },
                error: function(xhr, status, error) {
                    Vigilante_Admin.showNotice('error', (strings.ajaxError || 'AJAX Error: %s').replace('%s', error));
                    $btn.prop('disabled', false).text(strings.stopIgnoring || 'Stop ignoring');
                }
            });
        },

        /**
         * Clear the entire ignored closed plugins list.
         */
        handleClearIgnoredClosedPlugins: function(e) {
            e.preventDefault();
            var strings = vigilanteAdmin.strings || {};

            if (!confirm(strings.confirmClearIgnoredClosedPlugins || 'Remove all plugins from the ignored closed plugins list? They will reappear in the main list and in email alerts.')) {
                return;
            }

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_clear_ignored_closed_plugins',
                    nonce: vigilanteAdmin.nonce
                },
                success: function(response) {
                    if (response && response.success) {
                        Vigilante_Admin.showNotice('success', (response.data) || 'Ignored closed plugins list cleared.');
                        setTimeout(function() { location.reload(); }, 1000);
                    }
                }
            });
        },

        /**
         * Toggle all checkboxes inside a file integrity table when the
         * header "select all" checkbox changes. Only operates on visible
         * rows so it plays nice with client-side pagination.
         */
        handleFiSelectAll: function(e) {
            var $cb = $(e.currentTarget);
            var $section = $cb.closest('.vigilante-paginated-section');
            $section.find('table.vigilante-fi-paginated tbody tr:visible .vigilante-fi-cb').prop('checked', $cb.prop('checked'));
            this.refreshBulkBar($section);
        },

        /**
         * Refresh bulk bar state after individual checkbox change.
         */
        handleFiCheckboxChange: function(e) {
            var $section = $(e.currentTarget).closest('.vigilante-paginated-section');
            this.refreshBulkBar($section);

            // Sync the header "select all" with the current visible state
            var $allCb = $section.find('.vigilante-fi-cb-all');
            var $visible = $section.find('table.vigilante-fi-paginated tbody tr:visible .vigilante-fi-cb');
            var $checked = $visible.filter(':checked');
            $allCb.prop('checked', $visible.length > 0 && $checked.length === $visible.length);
        },

        /**
         * Update the count label and enable/disable the bulk action button.
         */
        refreshBulkBar: function($section) {
            var strings = vigilanteAdmin.strings;
            var mode = $section.data('bulk-mode'); // 'ignore' or 'unignore'
            var $checked = $section.find('.vigilante-fi-cb:checked');
            var count = $checked.length;
            var $btn = $section.find(mode === 'unignore' ? '.vigilante-bulk-unignore' : '.vigilante-bulk-ignore');
            var $count = $section.find('.vigilante-fi-bulk-count');

            $btn.prop('disabled', count === 0);

            if (count === 0) {
                $count.text('');
            } else {
                var template = (strings.bulkSelectedCount || '%d selected');
                $count.text(template.replace('%d', count));
            }
        },

        /**
         * Collect the file paths checked inside a section.
         */
        collectSelectedFiles: function($section) {
            var files = [];
            $section.find('.vigilante-fi-cb:checked').each(function() {
                var v = $(this).val();
                if (v) {
                    files.push(v);
                }
            });
            return files;
        },

        /**
         * A confirmation that names how many files a bulk action takes, which
         * includes what is selected on other pages of the table (3.0.11).
         */
        countedConfirm: function(count, oneKey, manyKey) {
            var strings = vigilanteAdmin.strings || {};
            if (1 === count) {
                return strings[oneKey] || '';
            }
            return strings[manyKey] ? strings[manyKey].replace('%d', count) : '';
        },

        /**
         * After rows leave the ignored table: its heading count, the label of
         * the button that empties it, and, once empty, the empty state in place
         * of the table. The section itself never goes (3.0.11).
         */
        /**
         * Files on the ignore list right now: the rows of its table. Until
         * 3.0.12 a file ignored from the results was only counted, its row came
         * with a reload, and the summary said 4 over a table that showed 3
         * (B135, Juan Diez). Its row is added now, by addIgnoredRows().
         */
        ignoredTotal: function() {
            return $('#vigilante-section-fi-ignored table.vigilante-fi-paginated tbody tr').length;
        },

        /**
         * Add the rows of files just ignored to the table of ignored files,
         * building the table when the list was empty, as the page does. A path
         * already in the table is not added twice: ignore_file() does not store
         * it twice either.
         *
         * @param {string[]} files Paths as stored.
         */
        addIgnoredRows: function(files) {
            var strings = vigilanteAdmin.strings || {};
            var $box = $('#vigilante-section-fi-ignored');
            if (!$box.length || !files || !files.length) {
                return;
            }

            var $section = $box.find('.vigilante-paginated-section');
            if (!$section.length) {
                $section = $('<div class="vigilante-paginated-section" data-bulk-mode="unignore"></div>');
                var $bar = $('<div class="vigilante-fi-bulk-bar"></div>');
                $bar.append($('<button type="button" class="button vigilante-bulk-unignore" disabled></button>').text(strings.stopIgnoringSelected || 'Stop ignoring selected'));
                $bar.append('<span class="vigilante-fi-bulk-count" aria-live="polite"></span>');
                var $table = $('<table class="wp-list-table widefat fixed striped vigilante-fi-paginated"><thead><tr><td class="manage-column column-cb check-column"><input type="checkbox" class="vigilante-fi-cb-all" autocomplete="off"></td><th></th><th style="width: 120px;"></th></tr></thead><tbody></tbody></table>');
                $table.find('.vigilante-fi-cb-all').attr('aria-label', strings.selectAll || 'Select all');
                $table.find('thead th').eq(0).text(strings.file || 'File');
                $table.find('thead th').eq(1).text(strings.actions || 'Actions');
                $section.append($bar, '<div class="vigilante-fi-pagination-wrap"></div>', $table);
                $section.insertAfter($box.find('.vigilante-ignored-empty'));
            }

            if (!$box.find('.vigilante-clear-ignored').length) {
                $('<p style="margin-top: 10px;"></p>')
                    .append($('<button type="button" class="button vigilante-clear-ignored"></button>'))
                    .insertAfter($section);
            }

            var $tbody = $section.find('tbody');
            var present = {};
            $tbody.find('input.vigilante-fi-cb').each(function() {
                present[String($(this).val())] = true;
            });

            $.each(files, function(i, file) {
                file = String(file);
                if ('' === file || present[file]) {
                    return;
                }
                present[file] = true;
                var $tr = $('<tr></tr>');
                $tr.append($('<th scope="row" class="check-column"></th>').append($('<input type="checkbox" class="vigilante-fi-cb" autocomplete="off">').val(file)));
                $tr.append($('<td></td>').append($('<code></code>').text(file)));
                $tr.append($('<td></td>').append($('<button type="button" class="button button-small vigilante-unignore-file"></button>').attr('data-file', file).text(strings.stopIgnoring || 'Stop ignoring')));
                $tbody.append($tr);
            });

            Vigilante_Admin.refreshFilePagination($section);
        },

        ignoredListChanged: function() {
            var strings = vigilanteAdmin.strings || {};
            var $box = $('#vigilante-section-fi-ignored');
            if (!$box.length) {
                return;
            }
            var rows = $box.find('table.vigilante-fi-paginated tbody tr').length;
            var n = this.ignoredTotal();
            if (0 === rows) {
                $box.find('.vigilante-paginated-section').remove();
            }
            if (0 === n) {
                $box.find('.vigilante-clear-ignored').closest('p').remove();
                $box.find('.vigilante-ignored-empty').prop('hidden', false);
                $box.attr('data-vigilante-summary', strings.ignoredSummaryNone || 'None');
            } else {
                $box.find('.vigilante-ignored-empty').prop('hidden', true);
                $box.attr('data-vigilante-summary', 1 === n ? (strings.ignoredSummaryOne || '1 file') : (strings.ignoredSummaryMany || '%d files').replace('%d', n));
                var label = 1 === n ? strings.clearIgnoredOne : (strings.clearIgnoredMany ? strings.clearIgnoredMany.replace('%d', n) : '');
                if (label) {
                    $box.find('.vigilante-clear-ignored').text(label);
                }
            }
            VigilanteFold.schedulePaint();
        },

        /**
         * Bulk add to ignored list.
         */
        handleBulkIgnore: function(e) {
            e.preventDefault();
            var self = this;
            var strings = vigilanteAdmin.strings;
            var $btn = $(e.currentTarget);
            var $section = $btn.closest('.vigilante-paginated-section');
            var files = this.collectSelectedFiles($section);

            if (files.length === 0) {
                Vigilante_Admin.showNotice('error', strings.bulkNoSelection || 'Select at least one file first.');
                return;
            }

            if (!confirm(this.countedConfirm(files.length, 'bulkConfirmIgnoreOne', 'bulkConfirmIgnoreMany') || strings.bulkConfirmIgnore || 'Ignore the selected files?')) {
                return;
            }

            var originalText = $btn.text();
            $btn.prop('disabled', true).text(strings.bulkProcessing || 'Processing...');

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_bulk_ignore_files',
                    nonce: vigilanteAdmin.nonce,
                    files: files
                },
                success: function(response) {
                    if (response.success) {
                        // Remove processed rows from this section
                        files.forEach(function(file) {
                            $section.find('.vigilante-fi-cb').filter(function() {
                                return $(this).val() === file;
                            }).closest('tr').remove();
                        });
                        $section.find('.vigilante-fi-cb-all').prop('checked', false);
                        Vigilante_Admin.refreshFilePagination($section);
                        self.refreshBulkBar($section);
                        Vigilante_Admin.showNotice('success', (response.data && response.data.message) || strings.fileIgnored);
                        Vigilante_Admin.addIgnoredRows((response.data && $.isArray(response.data.files)) ? response.data.files : files);
                        Vigilante_Admin.ignoredListChanged();
                    } else {
                        Vigilante_Admin.showNotice('error', (response.data && response.data.message) || response.data || 'Failed to ignore files');
                        $btn.prop('disabled', false).text(originalText);
                    }
                },
                error: function() {
                    $btn.prop('disabled', false).text(originalText);
                },
                // Restore the label on success too. refreshBulkBar() re-derives the
                // disabled state from the remaining selection but never rewrites the
                // button text, so without this the button stays on "Processing...".
                complete: function() {
                    $btn.text(originalText);
                }
            });
        },

        /**
         * Bulk remove from ignored list.
         */
        handleBulkUnignore: function(e) {
            e.preventDefault();
            var self = this;
            var strings = vigilanteAdmin.strings;
            var $btn = $(e.currentTarget);
            var $section = $btn.closest('.vigilante-paginated-section');
            var files = this.collectSelectedFiles($section);

            if (files.length === 0) {
                Vigilante_Admin.showNotice('error', strings.bulkNoSelection || 'Select at least one file first.');
                return;
            }

            if (!confirm(this.countedConfirm(files.length, 'bulkConfirmUnignoreOne', 'bulkConfirmUnignoreMany') || strings.bulkConfirmUnignore || 'Remove the selected files from ignored list?')) {
                return;
            }

            var originalText = $btn.text();
            $btn.prop('disabled', true).text(strings.bulkProcessing || 'Processing...');

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_bulk_unignore_files',
                    nonce: vigilanteAdmin.nonce,
                    files: files
                },
                success: function(response) {
                    if (response.success) {
                        files.forEach(function(file) {
                            $section.find('.vigilante-fi-cb').filter(function() {
                                return $(this).val() === file;
                            }).closest('tr').remove();
                        });
                        $section.find('.vigilante-fi-cb-all').prop('checked', false);
                        Vigilante_Admin.refreshFilePagination($section);
                        self.refreshBulkBar($section);
                        Vigilante_Admin.showNotice('success', (response.data && response.data.message) || strings.fileUnignored);

                        // The section stays, empty included (3.0.11).
                        Vigilante_Admin.ignoredListChanged();
                    } else {
                        Vigilante_Admin.showNotice('error', (response.data && response.data.message) || response.data || 'Failed');
                        $btn.prop('disabled', false).text(originalText);
                    }
                },
                error: function() {
                    $btn.prop('disabled', false).text(originalText);
                },
                // Restore the label on success too. refreshBulkBar() re-derives the
                // disabled state from the remaining selection but never rewrites the
                // button text, so without this the button stays on "Processing...".
                complete: function() {
                    $btn.text(originalText);
                }
            });
        },

        /**
         * Display scan results
         */
        displayScanResults: function(results, $container, ignoredCount) {
            // Ensure arrays exist
            results.modified = results.modified || [];
            results.suspicious = results.suspicious || [];
            results.extra = results.extra || [];
            results.missing = results.missing || [];
            
            var strings = vigilanteAdmin.strings;
            var esc = Vigilante_Admin.escapeHtml;
            
            var html = '<h2>' + strings.scanResults + '</h2>';
            html += '<div class="vigilante-scan-summary">';
            html += '<div class="vigilante-scan-stat vigilante-stat-ok">';
            html += '<span class="vigilante-stat-number">' + (results.ok || 0) + '</span>';
            html += '<span class="vigilante-stat-label">' + strings.ok + '</span>';
            html += '</div>';
            html += '<div class="vigilante-scan-stat vigilante-stat-modified">';
            html += '<span class="vigilante-stat-number">' + results.modified.length + '</span>';
            html += '<span class="vigilante-stat-label">' + strings.modified + '</span>';
            html += '</div>';
            html += '<div class="vigilante-scan-stat vigilante-stat-suspicious">';
            html += '<span class="vigilante-stat-number">' + results.suspicious.length + '</span>';
            html += '<span class="vigilante-stat-label">' + strings.suspicious + '</span>';
            html += '</div>';
            html += '<div class="vigilante-scan-stat vigilante-stat-extra">';
            html += '<span class="vigilante-stat-number">' + results.extra.length + '</span>';
            html += '<span class="vigilante-stat-label">' + (strings.extra || 'Extra') + '</span>';
            html += '</div>';
            if (ignoredCount > 0) {
                html += '<div class="vigilante-scan-stat vigilante-stat-ignored">';
                html += '<span class="vigilante-stat-number">' + ignoredCount + '</span>';
                html += '<span class="vigilante-stat-label">' + (strings.ignored || 'Ignored') + '</span>';
                html += '</div>';
            }
            html += '<div class="vigilante-scan-stat">';
            // An ignored file there was no time to compare is in its list and
            // in the count of the ignored ones: it counts once.
            var uncheckedFiles = {};
            [results.modified, results.suspicious, results.extra].forEach(function(list) {
                list.forEach(function(file) {
                    if (file && file.ignored_unchecked) {
                        uncheckedFiles[file.file] = true;
                    }
                });
            });
            var computedTotal = (results.ok || 0) + results.modified.length + results.suspicious.length + results.extra.length + (ignoredCount || 0) - Object.keys(uncheckedFiles).length;
            html += '<span class="vigilante-stat-number">' + computedTotal + '</span>';
            html += '<span class="vigilante-stat-label">' + strings.totalScanned + '</span>';
            html += '</div>';
            html += '</div>';

            var bulkBar = '<div class="vigilante-fi-bulk-bar">'
                + '<button type="button" class="button vigilante-bulk-ignore" disabled>' + (strings.bulkIgnoreSelected || 'Ignore selected') + '</button>'
                + '<span class="vigilante-fi-bulk-count" aria-live="polite"></span>'
                + '</div>';
            var selectAllCell = '<td class="manage-column column-cb check-column"><input type="checkbox" class="vigilante-fi-cb-all" autocomplete="off" aria-label="' + (strings.selectAll || 'Select all') + '"></td>';

            // No checkbox and no Ignore button on the row of an ignored file that
            // the scan had no time to compare: they would accept the file as it
            // is now, changed or not. The same rows as the PHP screen
            // (Vigilante_Admin::is_unchecked_ignore()).
            var unchecked = strings.uncheckedTexts || {};
            var checkCell = function(file) {
                return '<th scope="row" class="check-column">' + (file.ignored_unchecked ? '' : '<input type="checkbox" class="vigilante-fi-cb" autocomplete="off" value="' + esc(file.file) + '">') + '</th>';
            };
            var actionCell = function(file) {
                return '<td>' + (file.ignored_unchecked ? esc(unchecked.label || '') : '<button type="button" class="button button-small vigilante-ignore-file" data-file="' + esc(file.file) + '">' + (strings.ignore || 'Ignore') + '</button>') + '</td>';
            };
            var uncheckedNote = function(file) {
                return file.ignored_unchecked ? '<br><span class="description">' + esc(unchecked.note || '') + '</span>' : '';
            };
            var uncheckedHelp = function(list) {
                return list.some(function(file) { return file && file.ignored_unchecked; }) ? '<p class="description">' + esc(unchecked.help || '') + '</p>' : '';
            };

            // Suspicious files table
            if (results.suspicious.length > 0) {
                html += '<div class="vigilante-file-list vigilante-suspicious-files vigilante-paginated-section" data-bulk-mode="ignore">';
                html += '<h3 style="color: #d63638;">' + strings.suspiciousFiles + '</h3>';
                html += '<p class="description" style="color: #d63638;">' + strings.suspiciousWarning + '</p>';
                html += uncheckedHelp(results.suspicious);
                html += bulkBar;
                html += '<div class="vigilante-fi-pagination-wrap"></div>';
                html += '<table class="wp-list-table widefat fixed striped vigilante-fi-paginated">';
                html += '<thead><tr>' + selectAllCell + '<th>' + strings.file + '</th><th style="width: 250px;">' + strings.reason + '</th><th style="width: 120px;">' + strings.type + '</th><th style="width: 80px;">' + (strings.actions || 'Actions') + '</th></tr></thead>';
                html += '<tbody>';
                results.suspicious.forEach(function(file) {
                    html += '<tr>';
                    html += checkCell(file);
                    html += '<td><code style="color: #d63638;">' + esc(file.file) + '</code>' + uncheckedNote(file) + '</td>';
                    html += '<td>' + esc(file.reason || strings.unknown) + '</td>';
                    html += '<td>' + esc(file.type === 'vigilante_self' ? (strings.selfType || 'Vigilant (self)') : (file.type || strings.unknown)) + '</td>';
                    html += actionCell(file);
                    html += '</tr>';
                });
                html += '</tbody></table>';
                html += '</div>';
            }

            // Extra files table
            if (results.extra.length > 0) {
                html += '<div class="vigilante-file-list vigilante-extra-files vigilante-paginated-section" data-bulk-mode="ignore">';
                html += '<h3 style="color: #b32d2e;">' + (strings.extraFiles || 'Extra Files') + '</h3>';
                html += '<p class="description">' + (strings.extraDescription || 'PHP files not in original distribution.') + '</p>';
                html += uncheckedHelp(results.extra);
                html += bulkBar;
                html += '<div class="vigilante-fi-pagination-wrap"></div>';
                html += '<table class="wp-list-table widefat fixed striped vigilante-fi-paginated">';
                html += '<thead><tr>' + selectAllCell + '<th>' + strings.file + '</th><th style="width: 250px;">' + strings.reason + '</th><th style="width: 120px;">' + strings.type + '</th><th style="width: 80px;">' + (strings.actions || 'Actions') + '</th></tr></thead>';
                html += '<tbody>';
                results.extra.forEach(function(file) {
                    html += '<tr>';
                    html += checkCell(file);
                    html += '<td><code style="color: #b32d2e;">' + esc(file.file) + '</code>' + uncheckedNote(file) + '</td>';
                    html += '<td>' + esc(file.reason || strings.unknown) + '</td>';
                    html += '<td>' + esc(file.type === 'vigilante_self' ? (strings.selfType || 'Vigilant (self)') : (file.type || strings.unknown)) + '</td>';
                    html += actionCell(file);
                    html += '</tr>';
                });
                html += '</tbody></table>';
                html += '</div>';
            }

            // Split critical config from regular modified
            var criticalModified = [];
            var regularModified = [];
            results.modified.forEach(function(file) {
                if (file.type === 'critical_config') {
                    criticalModified.push(file);
                } else {
                    regularModified.push(file);
                }
            });
            // A missing file of Vigilant is critical and the generic missing
            // files have no table: list it with the modified files, or the
            // screen said "All clear" with a module deleted.
            results.missing.forEach(function(file) {
                if (file && file.type === 'vigilante_self') {
                    regularModified.push(file);
                }
            });

            // Critical config files section (same visual treatment as suspicious files)
            if (criticalModified.length > 0) {
                html += '<div class="vigilante-file-list vigilante-critical-config-files">';
                html += '<h3 style="color: #e36210;">' + (strings.criticalConfigTitle || 'Critical config files modified') + '</h3>';
                html += '<p class="description">' + (strings.criticalConfigDesc || '') + '</p>';
                html += '<table class="wp-list-table widefat fixed striped">';
                html += '<thead><tr><th>' + strings.file + '</th><th style="width: 200px;">' + (strings.changes || 'Changes') + '</th><th style="width: 220px;">' + (strings.actions || 'Actions') + '</th></tr></thead>';
                html += '<tbody>';

                // Delega en el escapador del objeto, que codifica comillas. La
                // version anterior era $('<span>').text(s).html(), que no las toca:
                // aqui solo se usa en posicion de texto, pero es el patron del
                // CVE-2026-81754 esperando a que alguien lo mueva a un atributo.
                var escHtml = Vigilante_Admin.escapeHtml;

                criticalModified.forEach(function(file) {
                    var fileId = file.file.replace(/[^a-z0-9]/gi, '-');
                    var baselineSize = file.baseline_size ? Number(file.baseline_size).toLocaleString() : '?';
                    var currentSize = file.current_size ? Number(file.current_size).toLocaleString() : '?';
                    var diff = file.diff || {};
                    var added = diff.added || [];
                    var removed = diff.removed || [];
                    var diffUnavailable = !!diff.unavailable;

                    // Main row
                    html += '<tr>';
                    html += '<td><code style="color: #e36210;">' + esc(file.file) + '</code></td>';
                    html += '<td>';
                    if (!diffUnavailable) {
                        html += '<span style="color: #007017;">+' + added.length + '</span> <span style="color: #b32d2e;">-' + removed.length + '</span> ' + (strings.diffLines || 'lines') + '<br>';
                    }
                    html += '<small style="color: #50575e;">' + baselineSize + ' &rarr; ' + currentSize + ' bytes</small>';
                    html += '</td>';
                    html += '<td>';
                    html += '<button type="button" class="button button-small vigilante-toggle-critical-content" data-target="vigilante-critical-content-' + fileId + '" data-label-show="' + (strings.reviewChanges || 'Review changes') + '" data-label-hide="' + (strings.hideChanges || 'Hide changes') + '">' + (strings.reviewChanges || 'Review changes') + '</button> ';

                    // Same gate as the AJAX handler behind the button, and as the
                    // first render in PHP. Since 2.11.3 approving these two files
                    // takes a network administrator, so painting the button to
                    // anybody else buys them a Permission denied and no reason why.
                    //
                    // Truthy test on purpose: wp_localize_script() casts every
                    // scalar to a string, so the PHP boolean arrives here as "1"
                    // or "" and never as true. Measured on the network, admin of
                    // a subsite against network admin. A === true would gate
                    // nobody and would look right.
                    if (vigilanteAdmin.approvalLocked) {
                        html += '<span class="description" style="display:block;margin-top:4px;">' + escHtml(strings.approvalLockedNotice || '') + '</span>';
                    } else {
                        html += '<button type="button" class="button button-small button-primary vigilante-approve-critical-file" data-file="' + esc(file.file) + '" data-seen="' + esc(file.actual_hash || '') + '">' + (strings.approve || 'Approve') + '</button>';
                    }
                    html += '</td>';
                    html += '</tr>';

                    // Expandable diff row
                    html += '<tr id="vigilante-critical-content-' + fileId + '" class="vigilante-critical-content-row" style="display:none;">';
                    html += '<td colspan="3" style="padding: 0;">';
                    html += '<div class="vigilante-critical-content" style="max-height: 400px; overflow: auto; background: #fff; padding: 10px; font-size: 12px; line-height: 1.5; font-family: Consolas, Monaco, monospace; border-top: 1px solid #c3c4c7;">';
                    if (diff.network) {
                        html += '<p style="color: #50575e; font-style: italic; margin: 0;">' + escHtml(strings.diffNetwork || '') + '</p>';
                    } else if (diff.rescan) {
                        html += '<p style="color: #50575e; font-style: italic; margin: 0;">' + escHtml(strings.diffRescan || '') + '</p>';
                    } else if (diff.redaction) {
                        html += '<p style="color: #50575e; font-style: italic; margin: 0;">' + escHtml(strings.diffRedaction || '') + '</p>';
                    } else if (diff.not_kept) {
                        // The Secrets API drop-in: what happened, what it is, and
                        // why there are no lines (3.0.13).
                        var dropinEvent = { appeared: strings.dropinAppeared, changed: strings.dropinChanged, rekeyed: strings.dropinRekeyed, removed: strings.dropinRemoved }[ diff.event ] || strings.dropinChanged || '';
                        html += '<p style="color: #50575e; font-style: italic; margin: 0;">' + escHtml(dropinEvent) + ' ' + escHtml(diff.loaded ? (strings.dropinLoaded || '') : (strings.dropinNotLoaded || '')) + ' ' + escHtml(strings.dropinNotKept || '') + '</p>';
                    } else if (diffUnavailable) {
                        html += '<p style="color: #50575e; font-style: italic; margin: 0;">' + (strings.diffUnavailable || 'Diff not available.') + '</p>';
                    } else if (added.length === 0 && removed.length === 0) {
                        html += '<p style="color: #50575e; font-style: italic; margin: 0;">' + (strings.diffEmpty || 'No line changes detected.') + '</p>';
                    } else {
                        removed.forEach(function(rline) {
                            html += '<div style="background: #fbeaea; color: #b32d2e; padding: 1px 4px; white-space: pre-wrap; word-wrap: break-word;"><span style="display: inline-block; width: 50px; color: #999; user-select: none;">' + (rline.line || 0) + '</span>- ' + escHtml(rline.content || '') + '</div>';
                        });
                        added.forEach(function(aline) {
                            html += '<div style="background: #e6f4e9; color: #007017; padding: 1px 4px; white-space: pre-wrap; word-wrap: break-word;"><span style="display: inline-block; width: 50px; color: #999; user-select: none;">' + (aline.line || 0) + '</span>+ ' + escHtml(aline.content || '') + '</div>';
                        });
                    }
                    html += '</div>';
                    html += '</td>';
                    html += '</tr>';
                });

                html += '</tbody></table>';
                html += '</div>';
            }

            // Regular modified files table
            if (regularModified.length > 0) {
                html += '<div class="vigilante-file-list vigilante-paginated-section" data-bulk-mode="ignore">';
                html += '<h3>' + strings.modifiedFiles + '</h3>';
                html += '<p class="description">' + strings.modifiedDescription + '</p>';
                html += uncheckedHelp(regularModified);
                html += bulkBar;
                html += '<div class="vigilante-fi-pagination-wrap"></div>';
                html += '<table class="wp-list-table widefat fixed striped vigilante-fi-paginated">';
                html += '<thead><tr>' + selectAllCell + '<th>' + strings.file + '</th><th style="width: 100px;">' + strings.type + '</th><th style="width: 80px;">' + (strings.actions || 'Actions') + '</th></tr></thead>';
                html += '<tbody>';
                regularModified.forEach(function(file) {
                    html += '<tr>';
                    html += checkCell(file);
                    html += '<td><code>' + esc(file.file) + '</code>' + uncheckedNote(file) + '</td>';
                    html += '<td>' + esc(file.type === 'vigilante_self' ? (strings.selfType || 'Vigilant (self)') : (file.type || strings.unknown)) + '</td>';
                    html += actionCell(file);
                    html += '</tr>';
                });
                html += '</tbody></table>';
                html += '</div>';
            }

            if (criticalModified.length === 0 && regularModified.length === 0 && results.suspicious.length === 0 && results.extra.length === 0) {
                html += '<div class="vigilante-all-clear"><span class="dashicons dashicons-yes-alt"></span> ' + strings.allClear + '</div>';
            }

            $container.html(html).show();

            // Initialize client-side pagination for file integrity tables
            this.initFileIntegrityPagination($container);
        },

        /**
         * Initialize client-side pagination for file integrity tables
         * Works on both PHP-rendered (last results) and JS-rendered (live scan) tables
         *
         * @param {jQuery} $scope Optional scope to limit search (for live scan results)
         */
        initFileIntegrityPagination: function($scope) {
            var perPage = 20;
            var $context = $scope || $(document);

            $context.find('table.vigilante-fi-paginated').each(function() {
                var $table = $(this);
                var $rows = $table.find('tbody tr');
                var total = $rows.length;

                if (total === 0) {
                    return;
                }

                // Store state on the parent container
                var $container = $table.closest('.vigilante-paginated-section');
                $container.data('fi-page', 1);
                $container.data('fi-per-page', perPage);
                $container.data('fi-total', total);

                // Hide rows beyond first page (only if more than perPage)
                if (total > perPage) {
                    $rows.each(function(index) {
                        $(this).toggle(index < perPage);
                    });
                }

                // Build pagination controls (always show count, buttons only when needed)
                Vigilante_Admin.paintFilePagination($container, 1, perPage, total);
            });
        },

        /**
         * Paint the pagers of a paginated section
         *
         * Above the table always; below it only when there is another page
         * to go to (P1, 3.2.1).
         */
        paintFilePagination: function($container, page, perPage, total) {
            var html = total > 0 ? this.buildFilePaginationHtml(page, perPage, total) : '';
            // The one below goes after the box that holds the table inside the
            // section, if there is one. Made here and not when the table is
            // first paginated, because a list can start empty and grow.
            if (!$container.find('.vigilante-fi-pagination-bottom').length) {
                var $table = $container.find('table.vigilante-fi-paginated').first();
                if ($table.length) {
                    var $after = $table.parentsUntil($container).last();
                    ($after.length ? $after : $table).after('<div class="vigilante-fi-pagination-wrap vigilante-fi-pagination-bottom"></div>');
                }
            }
            $container.find('.vigilante-fi-pagination-wrap').not('.vigilante-fi-pagination-bottom').html(html);
            $container.find('.vigilante-fi-pagination-bottom').html(total > perPage ? html : '');
        },

        /**
         * Scroll to an element when it is above the screen (P1, 3.2.1)
         */
        scrollToIfAbove: function($el) {
            var el = $el && $el.length ? $el[0] : null;
            if (!el || !el.getBoundingClientRect) {
                return;
            }
            var top = el.getBoundingClientRect().top;
            if (top < 0) {
                // Leave room for the admin bar.
                window.scrollTo(0, Math.max(0, window.pageYOffset + top - 50));
            }
        },

        /**
         * Build pagination HTML for file integrity tables
         */
        buildFilePaginationHtml: function(page, perPage, total) {
            var totalPages = Math.ceil(total / perPage) || 1;
            var from = total > 0 ? ((page - 1) * perPage) + 1 : 0;
            var to = Math.min(page * perPage, total);
            var needsNav = total > perPage;

            var text = total > 0
                ? (vigilanteAdmin.strings.paginationOf || '%1$d–%2$d of %3$d').replace('%1$d', from).replace('%2$d', to).replace('%3$d', total)
                : (vigilanteAdmin.strings.paginationEmpty || '0 items');

            var prevDisabled = page <= 1 ? ' disabled' : '';
            var nextDisabled = page >= totalPages ? ' disabled' : '';

            var html = '<span class="vigilante-pagination vigilante-fi-pagination">';
            if (needsNav) {
                html += '<button type="button" class="vigilante-page-first" title="First"' + prevDisabled + '>&laquo;</button>';
                html += '<button type="button" class="vigilante-page-prev" title="Previous"' + prevDisabled + '>&lsaquo;</button>';
            }
            html += '<span class="vigilante-page-info">' + text + '</span>';
            if (needsNav) {
                html += '<button type="button" class="vigilante-page-next" title="Next"' + nextDisabled + '>&rsaquo;</button>';
                html += '<button type="button" class="vigilante-page-last" title="Last"' + nextDisabled + '>&raquo;</button>';
            }
            html += '</span>';

            return html;
        },

        /**
         * Navigate file integrity table pages (client-side)
         */
        goToFilePage: function($container, direction) {
            var page = $container.data('fi-page') || 1;
            var perPage = $container.data('fi-per-page') || 20;
            var total = $container.data('fi-total') || 0;
            var totalPages = Math.ceil(total / perPage) || 1;

            switch (direction) {
                case 'first': page = 1; break;
                case 'prev':  page = Math.max(1, page - 1); break;
                case 'next':  page = Math.min(totalPages, page + 1); break;
                case 'last':  page = totalPages; break;
            }

            $container.data('fi-page', page);

            // Show/hide rows
            var start = (page - 1) * perPage;
            var end = start + perPage;
            $container.find('table.vigilante-fi-paginated tbody tr').each(function(index) {
                $(this).toggle(index >= start && index < end);
            });

            // Update controls
            this.paintFilePagination($container, page, perPage, total);

            // Sync the "select all" header with what is now visible.
            // Selections in other pages remain checked and will be included
            // in any bulk action, but the header reflects only this page.
            var $allCb = $container.find('.vigilante-fi-cb-all');
            if ($allCb.length) {
                var $visible = $container.find('table.vigilante-fi-paginated tbody tr:visible .vigilante-fi-cb');
                var $checked = $visible.filter(':checked');
                $allCb.prop('checked', $visible.length > 0 && $checked.length === $visible.length);
            }
        },

        /**
         * Refresh file integrity pagination after row removal (ignore)
         */
        refreshFilePagination: function($container) {
            var perPage = $container.data('fi-per-page') || 20;
            var $rows = $container.find('table.vigilante-fi-paginated tbody tr');
            var total = $rows.length;

            $container.data('fi-total', total);

            if (total === 0) {
                $container.find('.vigilante-fi-pagination-wrap').empty();
                return;
            }

            if (total <= perPage) {
                // Show all rows, display count only
                $rows.show();
                $container.data('fi-page', 1);
                this.paintFilePagination($container, 1, perPage, total);
                return;
            }

            // Ensure current page is still valid
            var page = $container.data('fi-page') || 1;
            var totalPages = Math.ceil(total / perPage);
            if (page > totalPages) {
                page = totalPages;
            }
            $container.data('fi-page', page);

            // Show/hide rows for current page
            var start = (page - 1) * perPage;
            var end = start + perPage;
            $rows.each(function(index) {
                $(this).toggle(index >= start && index < end);
            });

            this.paintFilePagination($container, page, perPage, total);
        },

        /**
         * Handle export settings
         */
        handleExportSettings: function(e) {
            e.preventDefault();

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_export_settings',
                    nonce: vigilanteAdmin.nonce
                },
                success: function(response) {
                    if (response.success) {
                        var blob = new Blob([response.data.content], { type: 'application/json' });
                        var url = URL.createObjectURL(blob);
                        var a = document.createElement('a');
                        a.href = url;
                        a.download = response.data.filename;
                        document.body.appendChild(a);
                        a.click();
                        document.body.removeChild(a);
                        URL.revokeObjectURL(url);
                    } else {
                        Vigilante_Admin.showNotice('error', response.data);
                    }
                }
            });
        },

        /**
         * Handle import settings click
         */
        handleImportSettings: function(e) {
            e.preventDefault();
            $('#vigilante-import-file').trigger('click');
        },

        /**
         * Handle import file selection
         */
        handleImportFile: function(e) {
            var file = e.target.files[0];
            if (!file) return;

            var reader = new FileReader();
            reader.onload = function(e) {
                if (!confirm(vigilanteAdmin.strings.confirm + ' ' + (vigilanteAdmin.strings.confirmOverwrite || 'This will overwrite your current settings.'))) {
                    return;
                }

                $.ajax({
                    url: vigilanteAdmin.ajaxUrl,
                    type: 'POST',
                    data: {
                        action: 'vigilante_import_settings',
                        nonce: vigilanteAdmin.nonce,
                        settings: e.target.result
                    },
                    success: function(response) {
                        if (response.success) {
                            // Lines the import left out (B123, B104) are told in
                            // a notice that stays: reloading would take it away.
                            if (typeof response.data === 'string' && response.data.indexOf('vigilante-import-dropped') !== -1) {
                                Vigilante_Admin.showNotice('warning', response.data, true);
                                return;
                            }
                            Vigilante_Admin.showNotice('success', response.data);
                            setTimeout(function() {
                                location.reload();
                            }, 1000);
                        } else {
                            Vigilante_Admin.showNotice('error', response.data || vigilanteAdmin.strings.importFailed);
                        }
                    },
                    error: function() {
                        Vigilante_Admin.showNotice('error', vigilanteAdmin.strings.importFailed);
                    }
                });
            };
            reader.readAsText(file);
        },

        /**
         * Handle reset settings
         */
        handleResetSettings: function(e) {
            e.preventDefault();

            if (!confirm(vigilanteAdmin.strings.confirm + ' ' + (vigilanteAdmin.strings.confirmResetAll || 'This will reset ALL settings to defaults.'))) {
                return;
            }

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_apply_preset',
                    nonce: vigilanteAdmin.nonce,
                    preset: 'reset'
                },
                success: function(response) {
                    if (response.success) {
                        Vigilante_Admin.showNotice('success', vigilanteAdmin.strings.settingsResetDefaults || 'Settings reset to defaults.');
                        setTimeout(function() {
                            location.reload();
                        }, 1000);
                    } else {
                        Vigilante_Admin.showNotice('error', response.data);
                    }
                }
            });
        },

        /**
         * Handle test headers
         */
        handleTestHeaders: function(e) {
            e.preventDefault();

            var $btn = $(e.currentTarget);
            var $results = $('#vigilante-headers-result');

            $btn.prop('disabled', true).html(vigilanteAdmin.strings.testing + ' <span class="vigilante-spinner"></span>');

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_test_headers',
                    nonce: vigilanteAdmin.nonce
                },
                success: function(response) {
                    if (response.success) {
                        Vigilante_Admin.displayHeaderResults(response.data, $results);
                    } else {
                        Vigilante_Admin.showNotice('error', response.data);
                    }
                },
                // A request that fails outright (a 500, a dropped connection)
                // used to put the button back and say nothing.
                error: function() {
                    Vigilante_Admin.showNotice('error', vigilanteAdmin.strings.error);
                },
                complete: function() {
                    $btn.prop('disabled', false).text(vigilanteAdmin.strings.testHeaders);
                }
            });
        },

        /**
         * Handle login URL notification button
         */
        handleNotifyLoginUrl: function(e) {
            e.preventDefault();

            var $btn = $(e.currentTarget);
            var $status = $btn.siblings('.vigilante-login-url-notify-status');

            $btn.prop('disabled', true).text(vigilanteAdmin.strings.sending || 'Sending...');
            $status.removeClass('success error').text('');

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_notify_login_url',
                    nonce: vigilanteAdmin.nonce
                },
                success: function(response) {
                    if (response.success) {
                        var msg = response.data.sent + ' ' + (vigilanteAdmin.strings.notificationsSent || 'notifications sent');
                        if (response.data.failed > 0) {
                            msg += ', ' + response.data.failed + ' ' + (vigilanteAdmin.strings.failed || 'failed');
                        }
                        $status.addClass('success').text(msg);
                    } else {
                        $status.addClass('error').text(response.data || 'Error');
                    }
                },
                error: function() {
                    $status.addClass('error').text('Error');
                },
                complete: function() {
                    $btn.prop('disabled', false).text(vigilanteAdmin.strings.sendNotification || 'Send notification now');
                }
            });
        },

        /**
         * Toggle login URL notification section based on URL input
         */
        handleLoginUrlToggle: function() {
            var hasUrl = $('#vigilante_custom_login_url').val().trim().length > 0;
            $('.vigilante-login-url-notify-wrapper').toggleClass('vigilante-login-url-notify-disabled', !hasUrl);
            $('.vigilante-login-url-preview').toggle(hasUrl);
        },

        /**
         * Display header test results
         */
        displayHeaderResults: function(results, $container) {
            // Every text is escaped: the lists carry the value of headers as
            // the site answered them (Server, the CSP, X-Frame-Options), and
            // that is whatever the server, a CDN or another plugin sends.
            var esc = Vigilante_Admin.escapeHtml;
            var strings = vigilanteAdmin.strings;
            var grade = String(results.grade || '');
            var gradeClass = 'vigilante-grade-' + esc(grade.toLowerCase());
            var html = '<div class="vigilante-security-score" style="text-align: center; padding: 20px;">';
            html += '<div class="vigilante-score-circle ' + gradeClass + '">';
            html += '<span class="vigilante-grade">' + esc(grade) + '</span>';
            html += '</div>';
            html += '<p style="text-align: center;"><strong>' + esc(strings.score) + ':</strong> ' + Math.round(results.score) + '%</p>';
            html += '<p class="description" style="text-align: center;">' + esc(strings.headersMeasured) + '</p>';
            html += '</div>';

            // The lists are passed, failing and notes. The server also sends
            // headers, missing and warnings, empty: those are the names this
            // function read until 3.0.4, when it printed them as they came.
            if (results.passed && results.passed.length > 0) {
                html += '<p><strong>' + esc(strings.enabledHeaders) + ':</strong></p><ul>';
                results.passed.forEach(function(header) {
                    html += '<li class="enabled">&#10003; ' + esc(header) + '</li>';
                });
                html += '</ul>';
            }

            if (results.failing && results.failing.length > 0) {
                html += '<p><strong>' + esc(strings.missingHeaders) + ':</strong></p><ul>';
                results.failing.forEach(function(header) {
                    html += '<li class="missing">&#10007; ' + esc(header) + '</li>';
                });
                html += '</ul>';
            }

            if (results.notes && results.notes.length > 0) {
                html += '<p><strong>' + esc(strings.warnings) + ':</strong></p><ul>';
                results.notes.forEach(function(warning) {
                    html += '<li class="warning">&#9888; ' + esc(warning) + '</li>';
                });
                html += '</ul>';
            }

            $container.html(html).addClass('visible');
        },

        /**
         * Handle activity log filter
         */
        handleLogFilter: function() {
            this.logPage = 1;
            this.loadActivityLogs();
        },

        /**
         * Tables of sites of the network admin (R1 and R3): search as you type
         * and page without reloading, like the Security Audit search (400 ms,
         * from 3 characters, or empty to show every site). The server paints
         * the rows (ajax_network_sites_table()), escaped there; an answer that
         * arrives after a newer request is dropped.
         */
        initNetworkSitesTables: function() {
            var self = this;
            var timers = {};

            $(document).on('input', '.vigilante-sites-block .vigilante-sites-search input[type="search"]', function() {
                var $block = $(this).closest('.vigilante-sites-block');
                var key = $block.data('table');
                var term = $(this).val().trim();
                clearTimeout(timers[key]);
                timers[key] = setTimeout(function() {
                    if (term.length >= 3 || term.length === 0) {
                        self.loadSitesTable($block, 1, term);
                    }
                }, 400);
            });

            // Enter in the search submits its own form, which is printed outside
            // the settings form (render_sites_block()): with JavaScript it loads
            // the table here instead of reloading the page.
            $(document).on('submit', 'form.vigilante-sites-search-form', function(e) {
                e.preventDefault();
                var $input = $('input[type="search"][form="' + this.id + '"]');
                var $block = $input.closest('.vigilante-sites-block');
                if (!$block.length) {
                    return;
                }
                clearTimeout(timers[$block.data('table')]);
                self.loadSitesTable($block, 1, $input.val().trim());
            });

            $(document).on('click', '.vigilante-sites-block .vigilante-sites-page-link', function(e) {
                e.preventDefault();
                var $block = $(this).closest('.vigilante-sites-block');
                // From the pager below the table (P1, 3.2.1), back to its top.
                if ($(this).closest('.vigilante-sites-tablenav-bottom').length) {
                    self.scrollToIfAbove($block);
                }
                self.loadSitesTable($block, parseInt($(this).data('vgp'), 10) || 1, $block.find('.vigilante-sites-search input[type="search"]').val().trim());
            });
        },

        loadSitesTable: function($block, paged, term) {
            var seq = ($block.data('seq') || 0) + 1;
            $block.data('seq', seq).addClass('is-loading');

            $.post(vigilanteAdmin.ajaxUrl, {
                action: 'vigilante_network_sites_table',
                nonce: vigilanteAdmin.nonce,
                table: $block.data('table'),
                paged: paged,
                s: term
            }).done(function(response) {
                if ($block.data('seq') !== seq || !response || !response.success || !response.data) {
                    return;
                }
                if ('string' === typeof response.data.pager) {
                    $block.find('.vigilante-sites-pager').replaceWith(response.data.pager);
                }
                if ('string' === typeof response.data.table) {
                    $block.find('.vigilante-sites-results').html(response.data.table);
                }
            }).always(function() {
                if ($block.data('seq') === seq) {
                    $block.removeClass('is-loading');
                }
            });
        },

        /**
         * Handle activity log search with debounce (400ms, min 3 chars)
         */
        handleLogSearch: function() {
            var self = this;
            clearTimeout(this.logSearchTimer);
            this.logSearchTimer = setTimeout(function() {
                var term = $('#vigilante-log-search').val().trim();
                // Only search with 3+ chars, or clear search when empty
                if (term.length >= 3 || term.length === 0) {
                    self.logPage = 1;
                    self.loadActivityLogs();
                }
            }, 400);
        },

        /**
         * Load activity logs via AJAX (with filters and pagination)
         */
        loadActivityLogs: function() {
            var type = $('#vigilante-log-type-filter').val();
            var severity = $('#vigilante-log-severity-filter').val();
            var method = $('#vigilante-log-method-filter').val();
            var search = $('#vigilante-log-search').val();
            var $refreshBtn = $('#vigilante-log-refresh');

            // Visual feedback
            $refreshBtn.prop('disabled', true).addClass('updating-message');

            var data = {
                action: 'vigilante_get_logs',
                nonce: vigilanteAdmin.nonce,
                per_page: this.logPerPage,
                page: this.logPage,
                type: type,
                severity: severity
            };

            if (method) {
                data.request_method = method;
            }

            if (search && search.trim().length >= 3) {
                data.search = search.trim();
            }

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: data,
                success: function(response) {
                    if (response.success) {
                        Vigilante_Admin.renderLogTable(response.data.logs);
                        Vigilante_Admin.updateLogPagination(response.data.total);
                    } else {
                        Vigilante_Admin.showNotice('error', response.data || vigilanteAdmin.strings.error);
                    }
                },
                error: function() {
                    Vigilante_Admin.showNotice('error', vigilanteAdmin.strings.error || 'Request failed');
                },
                complete: function() {
                    $refreshBtn.prop('disabled', false).removeClass('updating-message');
                }
            });
        },

        /**
         * Navigate activity log pages
         */
        goToLogPage: function(direction) {
            var $pagination = $('#vigilante-log-pagination');
            var total = parseInt($pagination.attr('data-total'), 10) || 0;
            var totalPages = Math.ceil(total / this.logPerPage) || 1;

            switch (direction) {
                case 'first': this.logPage = 1; break;
                case 'prev':  this.logPage = Math.max(1, this.logPage - 1); break;
                case 'next':  this.logPage = Math.min(totalPages, this.logPage + 1); break;
                case 'last':  this.logPage = totalPages; break;
            }

            this.loadActivityLogs();
        },

        /**
         * Update activity log pagination controls
         */
        updateLogPagination: function(total) {
            var $pagination = $('#vigilante-log-pagination');
            total = parseInt(total, 10) || 0;
            var totalPages = Math.ceil(total / this.logPerPage) || 1;
            var needsNav = total > this.logPerPage;

            $pagination.attr('data-total', total);
            $pagination.attr('data-page', this.logPage);

            var from = total > 0 ? ((this.logPage - 1) * this.logPerPage) + 1 : 0;
            var to = Math.min(this.logPage * this.logPerPage, total);

            var text = total > 0
                ? (vigilanteAdmin.strings.paginationOf || '%1$d–%2$d of %3$d').replace('%1$d', from).replace('%2$d', to).replace('%3$d', total)
                : (vigilanteAdmin.strings.paginationEmpty || '0 items');

            var prevDisabled = this.logPage <= 1 ? ' disabled' : '';
            var nextDisabled = this.logPage >= totalPages ? ' disabled' : '';

            var html = '';
            if (needsNav) {
                html += '<button type="button" class="vigilante-page-first"' + prevDisabled + '>&laquo;</button>';
                html += '<button type="button" class="vigilante-page-prev"' + prevDisabled + '>&lsaquo;</button>';
            }
            html += '<span class="vigilante-page-info">' + text + '</span>';
            if (needsNav) {
                html += '<button type="button" class="vigilante-page-next"' + nextDisabled + '>&rsaquo;</button>';
                html += '<button type="button" class="vigilante-page-last"' + nextDisabled + '>&raquo;</button>';
            }

            $pagination.html(html);

            // Below the table only when there is another page (P1, 3.2.1).
            $('#vigilante-log-pagination-bottom').attr('data-total', total).attr('data-page', this.logPage).html(needsNav ? html : '');
        },

        /**
         * Render log table
         */
        renderLogTable: function(logs) {
            var $tbody = $('#vigilante-activity-log-table tbody');
            $tbody.empty();

            if (logs.length === 0) {
                $tbody.append('<tr><td colspan="8">' + (vigilanteAdmin.strings.noLogEntries || 'No log entries found.') + '</td></tr>');
                return;
            }

            var self = this;
            var typeLabels = (vigilanteAdmin.strings && vigilanteAdmin.strings.eventTypeLabels) || {};
            var severityLabels = (vigilanteAdmin.strings && vigilanteAdmin.strings.severityLabels) || {};

            logs.forEach(function(log) {
                var details = {
                    id: log.id,
                    type: log.event_type || '',
                    action: log.event_action || '',
                    message: log.event_message || '',
                    user: log.user_login || '',
                    ip: log.ip_address || '',
                    user_agent: log.user_agent || '',
                    request_method: log.request_method || '',
                    request_uri: log.request_uri || '',
                    date: log.created_at || '',
                    severity: log.severity || 'info',
                    is_ip_whitelisted: !!log.is_ip_whitelisted,
                    is_ip_blacklisted: !!log.is_ip_blacklisted,
                    is_ua_whitelisted: !!log.is_ua_whitelisted,
                    is_ua_blacklisted: !!log.is_ua_blacklisted,
                    // The lines that match (3.0.11): without them a popup opened
                    // after paging said less than the same entry on the first page.
                    ua_whitelist_line: log.ua_whitelist_line || '',
                    ua_blacklist_line: log.ua_blacklist_line || '',
                    matched_line: log.matched_line || '',
                    self: log.self_guidance || null
                };

                var displayType = typeLabels[log.event_type] || log.event_type;
                var displaySeverity = severityLabels[log.severity] || log.severity;

                var methodHtml = '-';
                if (log.request_method) {
                    methodHtml = '<span class="vigilante-method-label vigilante-method-' + self.escapeHtml(log.request_method.toLowerCase()) + '">' + self.escapeHtml(log.request_method) + '</span>';
                }

                var row = '<tr class="vigilante-severity-' + self.escapeHtml(log.severity) + '">';
                row += '<td>' + self.escapeHtml(log.created_at) + '</td>';
                row += '<td>' + self.escapeHtml(displayType) + '</td>';
                row += '<td>' + methodHtml + '</td>';
                row += '<td><span class="vigilante-badge vigilante-badge-' + self.escapeHtml(log.severity) + '">' + self.escapeHtml(displaySeverity) + '</span></td>';
                row += '<td>' + self.escapeHtml(log.event_message) + '</td>';
                row += '<td>' + self.escapeHtml(log.user_login || '-') + '</td>';
                row += '<td><code>' + self.escapeHtml(log.ip_address) + '</code></td>';
                row += '<td><button type="button" class="button button-small vigilante-view-log-details" data-details=\'' + self.escapeHtml(JSON.stringify(details)) + '\'>' + (vigilanteAdmin.strings.view || 'View') + '</button></td>';
                row += '</tr>';
                $tbody.append(row);
            });
        },

        /**
         * Handle export logs
         */
        handleExportLogs: function(e) {
            e.preventDefault();

            var $btn = $(e.currentTarget);
            var type = $('#vigilante-log-type-filter').val();
            var severity = $('#vigilante-log-severity-filter').val();
            var method = $('#vigilante-log-method-filter').val();
            var search = $('#vigilante-log-search').val();

            var data = {
                action: 'vigilante_get_logs',
                nonce: vigilanteAdmin.nonce,
                per_page: 9999
            };

            // Only add filters if they have values
            if (type && type !== '') {
                data.type = type;
            }
            if (severity && severity !== '') {
                data.severity = severity;
            }
            if (method && method !== '') {
                data.request_method = method;
            }
            if (search && search.trim().length >= 3) {
                data.search = search.trim();
            }

            $btn.prop('disabled', true).text(vigilanteAdmin.strings.exporting || 'Exporting...');

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: data,
                success: function(response) {
                    if (response.success && response.data.logs && response.data.logs.length > 0) {
                        Vigilante_Admin.downloadCSV(response.data.logs);
                        Vigilante_Admin.showNotice('success', (vigilanteAdmin.strings.logsExported || 'Logs exported (%d entries)').replace('%d', response.data.logs.length));
                    } else {
                        Vigilante_Admin.showNotice('warning', vigilanteAdmin.strings.noLogsToExport || 'No logs to export');
                    }
                },
                error: function() {
                    Vigilante_Admin.showNotice('error', vigilanteAdmin.strings.exportFailed || 'Export failed');
                },
                complete: function() {
                    $btn.prop('disabled', false).text(vigilanteAdmin.strings.exportLogs || 'Export Logs');
                }
            });
        },

        /**
         * Download logs as CSV
         *
         * Every cell goes through csvCell(): quotes are doubled in all columns,
         * not only the message, and a value starting with = + - @ or a control
         * character gets an apostrophe in front so a spreadsheet shows it
         * instead of running it as a formula (S12). Action, address and
         * User-Agent were added for B38: the columns that help diagnose an
         * entry were exactly the ones the export left out.
         */
        downloadCSV: function(logs) {
            var csvCell = function(value) {
                var s = (value === null || value === undefined) ? '' : String(value);
                if (/^[=+\-@\t\r]/.test(s)) {
                    s = "'" + s;
                }
                return '"' + s.replace(/"/g, '""') + '"';
            };
            var csv = 'Date,Type,Action,Method,Severity,Message,User,IP,Address,User Agent\n';
            
            logs.forEach(function(log) {
                csv += [
                    csvCell(log.created_at),
                    csvCell(log.event_type),
                    csvCell(log.event_action),
                    csvCell(log.request_method),
                    csvCell(log.severity),
                    csvCell(log.event_message),
                    csvCell(log.user_login),
                    csvCell(log.ip_address),
                    csvCell(log.request_uri),
                    csvCell(log.user_agent)
                ].join(',') + '\n';
            });

            var blob = new Blob([csv], { type: 'text/csv' });
            var url = URL.createObjectURL(blob);
            var a = document.createElement('a');
            a.href = url;
            a.download = 'activity-log-' + new Date().toISOString().slice(0, 10) + '.csv';
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            URL.revokeObjectURL(url);
        },

        /**
         * Handle create backup
         */
        handleCreateBackup: function(e) {
            e.preventDefault();

            var $btn = $(e.currentTarget);
            $btn.prop('disabled', true).html(vigilanteAdmin.strings.loading + ' <span class="vigilante-spinner"></span>');

            // Direct file download via a hidden form (same pattern as the
            // database backup): the server streams a ZIP with wp-config.php and
            // .htaccess as an attachment.
            var $form = $('<form>', { method: 'POST', action: vigilanteAdmin.ajaxUrl });
            $form.append($('<input>', { type: 'hidden', name: 'action', value: 'vigilante_download_files_backup' }));
            $form.append($('<input>', { type: 'hidden', name: 'nonce', value: vigilanteAdmin.nonce }));
            $('body').append($form);
            $form.submit();
            $form.remove();

            // Re-enable the button after a short delay (download runs in the background).
            setTimeout(function() {
                $btn.prop('disabled', false).text(vigilanteAdmin.strings.createBackupNow || 'Create Backup Now');
            }, 2000);
        },

        // =================================================================
        // DATABASE BACKUP HANDLERS
        // =================================================================

        /**
         * Toggle database backup panel and load tables
         */
        handleDbBackupToggle: function(e) {
            e.preventDefault();

            var $panel = $('.vigilante-db-backup-panel');
            var $btn = $(e.currentTarget);

            if ($panel.is(':visible')) {
                $panel.slideUp(200);
                return;
            }

            $panel.slideDown(200);

            // Load tables if not already loaded
            if ($panel.find('.vigilante-db-tables-content').is(':hidden')) {
                this.loadDbTables();
            }
        },

        /**
         * Handle settings search input
         */
        searchActiveIndex: -1,

        handleSettingsSearch: function(e) {
            var query = ($('#vigilante-settings-search').val() || '').trim().toLowerCase();
            var $results = $('#vigilante-settings-search-results');
            var index = (vigilanteAdmin.searchIndex || []);

            if (query.length < 2) {
                $results.attr('hidden', true).empty();
                this.searchActiveIndex = -1;
                return;
            }

            // Score every entry and sort before cutting. It used to stop at the
            // first 30 matches in index order, so a broad query ("password"
            // already returns 19) could hide the very row the user was after
            // behind whatever happened to be declared first.
            var scored = [];
            for (var i = 0; i < index.length; i++) {
                var entry = index[i];
                var label = (entry.label || '').toLowerCase();
                var labelEn = (entry.label_en || '').toLowerCase();
                var section = (entry.section || '').toLowerCase();
                var tabLabel = (entry.tab_label || '').toLowerCase();
                var keywords = (entry.keywords || '').toLowerCase();
                var score = 0;

                if (label === query || labelEn === query) {
                    score = 100;
                } else if (label.indexOf(query) === 0 || labelEn.indexOf(query) === 0) {
                    score = 80;
                } else if (label.indexOf(query) !== -1 || labelEn.indexOf(query) !== -1) {
                    score = 60;
                } else if (section.indexOf(query) !== -1) {
                    score = 40;
                } else if (tabLabel.indexOf(query) !== -1) {
                    score = 35;
                } else if (keywords.indexOf(query) !== -1) {
                    score = 30;
                }

                if (score > 0) {
                    scored.push({ entry: entry, score: score, order: i });
                }
            }

            scored.sort(function(a, b) {
                return (b.score - a.score) || (a.order - b.order);
            });

            var matches = [];
            for (var t = 0; t < scored.length && matches.length < 30; t++) {
                matches.push(scored[t].entry);
            }
            var hiddenCount = scored.length - matches.length;

            if (!matches.length) {
                $results.html('<div class="vigilante-search-empty">' + (vigilanteAdmin.strings.searchNoResults || 'No results') + '</div>').attr('hidden', false);
                this.searchActiveIndex = -1;
                return;
            }

            // Group by tab
            var grouped = {};
            var tabOrder = [];
            for (var j = 0; j < matches.length; j++) {
                var m = matches[j];
                if (!grouped[m.tab]) {
                    grouped[m.tab] = { label: m.tab_label, items: [] };
                    tabOrder.push(m.tab);
                }
                grouped[m.tab].items.push(m);
            }

            var html = '';
            var flatIdx = 0;
            for (var k = 0; k < tabOrder.length; k++) {
                var tab = tabOrder[k];
                var group = grouped[tab];
                html += '<div class="vigilante-search-group">';
                html += '<div class="vigilante-search-group-title">' + this.escapeHtml(group.label) + '</div>';
                for (var n = 0; n < group.items.length; n++) {
                    var it = group.items[n];
                    var base = (vigilanteAdmin.adminUrl || 'admin.php?page=vigilante');
                    var href = base + '&tab=' + encodeURIComponent(it.tab) + '#' + encodeURIComponent(it.anchor);
                    var activeClass = flatIdx === 0 ? ' vigilante-search-item-active' : '';
                    html += '<a class="vigilante-search-item' + activeClass + '" data-idx="' + flatIdx + '" role="option" href="' + href + '">';
                    html += '<span class="vigilante-search-item-label">' + this.escapeHtml(it.label) + '</span>';
                    html += '<span class="vigilante-search-item-section">' + this.escapeHtml(it.section) + '</span>';
                    html += '</a>';
                    flatIdx++;
                }
                html += '</div>';
            }

            if (hiddenCount > 0) {
                var moreTpl = vigilanteAdmin.strings.searchMoreResults || '%d more results, refine the search';
                html += '<div class="vigilante-search-more">' + this.escapeHtml(moreTpl.replace('%d', hiddenCount)) + '</div>';
            }

            $results.html(html).attr('hidden', false);
            this.searchActiveIndex = 0;
        },

        /**
         * Handle keyboard navigation in search: arrows move highlight, Enter navigates, Escape closes
         */
        handleSettingsSearchKey: function(e) {
            var $items = $('#vigilante-settings-search-results .vigilante-search-item');

            if (e.key === 'Escape') {
                $('#vigilante-settings-search-results').attr('hidden', true);
                $('#vigilante-settings-search').blur();
                return;
            }

            if (!$items.length) return;

            if (e.key === 'ArrowDown') {
                e.preventDefault();
                this.searchActiveIndex = Math.min(this.searchActiveIndex + 1, $items.length - 1);
                this.updateSearchActive();
            } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                this.searchActiveIndex = Math.max(this.searchActiveIndex - 1, 0);
                this.updateSearchActive();
            } else if (e.key === 'Home') {
                e.preventDefault();
                this.searchActiveIndex = 0;
                this.updateSearchActive();
            } else if (e.key === 'End') {
                e.preventDefault();
                this.searchActiveIndex = $items.length - 1;
                this.updateSearchActive();
            } else if (e.key === 'Enter') {
                e.preventDefault();
                var idx = this.searchActiveIndex >= 0 ? this.searchActiveIndex : 0;
                var $target = $items.eq(idx);
                if ($target.length) {
                    window.location.href = $target.attr('href');
                }
            }
        },

        /**
         * Sync active highlight when user hovers a search result
         */
        handleSettingsSearchHover: function(e) {
            var idx = parseInt($(e.currentTarget).attr('data-idx'), 10);
            if (isNaN(idx)) return;
            this.searchActiveIndex = idx;
            this.updateSearchActive(false);
        },

        /**
         * Apply the active class to the current index and scroll it into view
         */
        updateSearchActive: function(scroll) {
            var $items = $('#vigilante-settings-search-results .vigilante-search-item');
            $items.removeClass('vigilante-search-item-active');
            var $active = $items.eq(this.searchActiveIndex);
            if (!$active.length) return;
            $active.addClass('vigilante-search-item-active');
            if (scroll !== false && $active[0] && typeof $active[0].scrollIntoView === 'function') {
                $active[0].scrollIntoView({ block: 'nearest' });
            }
        },

        /**
         * Format bytes as a human-readable size
         */
        formatBytes: function(bytes) {
            if (!bytes || bytes < 0) return '0 B';
            var units = ['B', 'KB', 'MB', 'GB', 'TB'];
            var i = 0;
            var n = bytes;
            while (n >= 1024 && i < units.length - 1) {
                n = n / 1024;
                i++;
            }
            return (i === 0 ? n.toFixed(0) : n.toFixed(1)) + ' ' + units[i];
        },

        /**
         * Update DB tables info: count + total size
         */
        updateDbTablesInfo: function() {
            var $boxes = $('.vigilante-db-table-check');
            var total = $boxes.length;
            if (!total) {
                $('.vigilante-db-tables-info').text('');
                return;
            }
            var $checked = $boxes.filter(':checked');
            var checkedCount = $checked.length;
            var bytes = 0;
            $checked.each(function() {
                bytes += parseInt($(this).attr('data-bytes'), 10) || 0;
            });
            var sizeStr = Vigilante_Admin.formatBytes(bytes);
            var tpl;
            if (checkedCount === total) {
                tpl = vigilanteAdmin.strings.dbTablesTotal || '%1$d tables total (%2$s)';
                $('.vigilante-db-tables-info').text(tpl.replace('%1$d', total).replace('%2$s', sizeStr));
            } else {
                tpl = vigilanteAdmin.strings.dbTablesSelected || '%1$d tables selected (%2$s)';
                $('.vigilante-db-tables-info').text(tpl.replace('%1$d', checkedCount).replace('%2$s', sizeStr));
            }
        },

        /**
         * Load database tables via AJAX
         */
        loadDbTables: function() {
            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_get_db_tables',
                    nonce: vigilanteAdmin.nonce
                },
                success: function(response) {
                    if (!response.success) {
                        Vigilante_Admin.showNotice('error', response.data);
                        return;
                    }

                    var data = response.data;
                    var coreHtml = '';
                    var otherHtml = '';

                    // Build core tables checkboxes
                    if (data.core && data.core.length) {
                        $.each(data.core, function(i, table) {
                            coreHtml += '<label class="vigilante-db-table-label">';
                            coreHtml += '<input type="checkbox" class="vigilante-db-table-check" value="' + table.name + '" data-bytes="' + (table.bytes || 0) + '" checked>';
                            coreHtml += '<span class="vigilante-db-table-name" title="' + table.name + '">' + table.short + '</span>';
                            coreHtml += '<span class="vigilante-db-table-meta">' + table.rows + ' rows &middot; ' + table.size + '</span>';
                            coreHtml += '</label>';
                        });
                    }

                    // Build other tables checkboxes
                    if (data.other && data.other.length) {
                        $.each(data.other, function(i, table) {
                            otherHtml += '<label class="vigilante-db-table-label">';
                            otherHtml += '<input type="checkbox" class="vigilante-db-table-check" value="' + table.name + '" data-bytes="' + (table.bytes || 0) + '" checked>';
                            otherHtml += '<span class="vigilante-db-table-name" title="' + table.name + '">' + table.short + '</span>';
                            otherHtml += '<span class="vigilante-db-table-meta">' + table.rows + ' rows &middot; ' + table.size + '</span>';
                            otherHtml += '</label>';
                        });
                        $('#vigilante-db-other-group').show();
                    }

                    $('#vigilante-db-core-tables').html(coreHtml);
                    $('#vigilante-db-other-tables').html(otherHtml);

                    Vigilante_Admin.updateDbTablesInfo();

                    $('.vigilante-db-tables-loading').hide();
                    $('.vigilante-db-tables-content').show();
                }
            });
        },

        /**
         * Select/deselect all tables
         */
        handleDbSelectAll: function(e) {
            var checked = $(e.currentTarget).prop('checked');
            $('.vigilante-db-table-check').prop('checked', checked);
            this.updateDbTablesInfo();
        },

        /**
         * Update select-all state when individual checkbox changes
         */
        handleDbTableCheck: function() {
            var total = $('.vigilante-db-table-check').length;
            var checked = $('.vigilante-db-table-check:checked').length;
            $('#vigilante-db-select-all').prop('checked', total === checked);
            this.updateDbTablesInfo();
        },

        /**
         * Download database backup
         */
        handleDbBackupDownload: function(e) {
            e.preventDefault();

            var tables = [];
            $('.vigilante-db-table-check:checked').each(function() {
                tables.push($(this).val());
            });

            if (tables.length === 0) {
                Vigilante_Admin.showNotice('error', vigilanteAdmin.strings.dbBackupNoTables);
                return;
            }

            var $btn = $(e.currentTarget);
            $btn.prop('disabled', true).html(vigilanteAdmin.strings.dbBackupDownloading + ' <span class="vigilante-spinner"></span>');

            // Submit via hidden form for direct file download
            var $form = $('<form>', {
                method: 'POST',
                action: vigilanteAdmin.ajaxUrl
            });

            $form.append($('<input>', { type: 'hidden', name: 'action', value: 'vigilante_download_db_backup' }));
            $form.append($('<input>', { type: 'hidden', name: 'nonce', value: vigilanteAdmin.nonce }));
            $form.append($('<input>', { type: 'hidden', name: 'tables', value: tables.join(',') }));

            $('body').append($form);
            $form.submit();
            $form.remove();

            // Re-enable button after a delay (download starts in background)
            setTimeout(function() {
                $btn.prop('disabled', false).text($btn.data('original-text') || vigilanteAdmin.strings.downloadBackup || 'Download Backup (.zip)');
                Vigilante_Admin.showNotice('success', vigilanteAdmin.strings.dbBackupSuccess);
            }, 3000);
        },

        // =================================================================
        // DATABASE PREFIX HANDLERS
        // =================================================================

        /**
         * Regenerate random prefix
         */
        handleDbRegeneratePrefix: function(e) {
            e.preventDefault();

            var $btn = $(e.currentTarget);
            $btn.prop('disabled', true);

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_generate_prefix',
                    nonce: vigilanteAdmin.nonce
                },
                success: function(response) {
                    if (response.success) {
                        $('#vigilante-new-prefix').text(response.data.prefix);
                    } else {
                        Vigilante_Admin.showNotice('error', response.data);
                    }
                },
                complete: function() {
                    $btn.prop('disabled', false);
                }
            });
        },

        /**
         * Toggle the change prefix button based on checkbox
         */
        handleDbPrefixConfirmToggle: function(e) {
            var checked = $(e.currentTarget).prop('checked');
            $('.vigilante-db-change-prefix').prop('disabled', !checked);
        },

        /**
         * Change database prefix
         */
        handleDbChangePrefix: function(e) {
            e.preventDefault();

            // Verify checkbox is checked
            if (!$('#vigilante-prefix-backup-confirm').prop('checked')) {
                Vigilante_Admin.showNotice('error', vigilanteAdmin.strings.dbPrefixCheckbox);
                return;
            }

            var newPrefix = $('#vigilante-new-prefix').text().trim();

            if (!confirm(vigilanteAdmin.strings.dbPrefixConfirm)) {
                return;
            }

            var $btn = $(e.currentTarget);
            $btn.prop('disabled', true).html(vigilanteAdmin.strings.dbPrefixChanging + ' <span class="vigilante-spinner"></span>');

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_change_prefix',
                    nonce: vigilanteAdmin.nonce,
                    prefix: newPrefix
                },
                success: function(response) {
                    if (response.success) {
                        Vigilante_Admin.showNotice('success', vigilanteAdmin.strings.dbPrefixSuccess);
                        // Reload page after prefix change (session will still work)
                        setTimeout(function() {
                            location.reload();
                        }, 2000);
                    } else {
                        Vigilante_Admin.showNotice('error', response.data);
                        $btn.prop('disabled', false).text($btn.data('original-text'));
                    }
                },
                error: function() {
                    Vigilante_Admin.showNotice('error', vigilanteAdmin.strings.error);
                    $btn.prop('disabled', false).text($btn.data('original-text'));
                }
            });
        },

        /**
         * Show notice
         */
        showNotice: function(type, message, sticky, keep) {
            // Remove any existing notices first, unless this one comes with another.
            if (!keep) {
                $('.vigilante-notice').remove();
            }

            var $notice = $('<div class="vigilante-notice vigilante-notice-' + type + '">' + message + '</div>');
            $('.vigilante-main').prepend($notice);

            // Scroll to top of the settings area so user sees the notice.
            $('html, body').animate({
                scrollTop: $('.vigilante-admin-wrap').offset().top - 50
            }, 300);

            // A notice about something that was not done stays until the next one.
            if (sticky) {
                return;
            }

            setTimeout(function() {
                $notice.fadeOut(function() {
                    $(this).remove();
                });
            }, 5000);
        },

        /**
         * Handle view log details
         */
        handleViewLogDetails: function(e) {
            e.preventDefault();
            e.stopPropagation();
            
            var $btn = $(e.currentTarget);
            var detailsStr = $btn.attr('data-details');

            if (!detailsStr) {
                return;
            }

            var details;
            try {
                details = JSON.parse(detailsStr);
            } catch (err) {
                return;
            }

            var html = '';

            var s = vigilanteAdmin.strings;
            var esc = Vigilante_Admin.escapeHtml;

            // -- Section: what happened (self-protection entries) --
            // Text only: every value below is printed as text, never as an
            // attribute, and the link is a fixed URL built with esc_url().
            if (details.self && details.self.title) {
                html += '<div class="vigilante-popup-section">';
                html += '<h4 class="vigilante-popup-section-title">' + esc(s.logWhatHappened || 'What happened') + '</h4>';
                html += '<p><strong>' + esc(details.self.title) + '</strong></p>';
                if (details.self.files && details.self.files.length) {
                    html += '<ul class="vigilante-popup-files">';
                    details.self.files.slice(0, 20).forEach(function(file) {
                        html += '<li><code>' + esc(file) + '</code></li>';
                    });
                    if (details.self.files.length > 20) {
                        html += '<li>' + esc('+' + (details.self.files.length - 20)) + '</li>';
                    }
                    html += '</ul>';
                }
                if (details.self.meaning) {
                    html += '<p><strong>' + esc(s.logWhatItMeans || 'What it means') + ':</strong> ' + esc(details.self.meaning) + '</p>';
                }
                if (details.self.steps && details.self.steps.length) {
                    html += '<p><strong>' + esc(s.logWhatToDo || 'What to do') + ':</strong></p><ol>';
                    details.self.steps.forEach(function(step) {
                        html += '<li>' + esc(step) + '</li>';
                    });
                    html += '</ol>';
                }
                if (vigilanteAdmin.selfBoxUrl) {
                    html += '<p><a href="' + esc(vigilanteAdmin.selfBoxUrl) + '">' + esc(s.logSelfSeeDetails || 'Open File Integrity for the full detail') + '</a></p>';
                }
                html += '</div>';
            }

            // -- Section: Request --
            html += '<div class="vigilante-popup-section">';
            html += '<h4 class="vigilante-popup-section-title">' + this.escapeHtml(s.logRequest || 'Request') + '</h4>';
            html += '<table class="vigilante-details-table">';
            html += '<tr><th>' + this.escapeHtml(s.logDate || 'Date') + '</th><td>' + this.escapeHtml(details.date) + '</td></tr>';
            if (details.request_method) {
                html += '<tr><th>' + this.escapeHtml(s.logMethod || 'Method') + '</th><td><span class="vigilante-method-label vigilante-method-' + this.escapeHtml(details.request_method.toLowerCase()) + '">' + this.escapeHtml(details.request_method) + '</span></td></tr>';
            }
            html += '<tr><th>' + this.escapeHtml(s.logType || 'Type') + '</th><td>' + this.escapeHtml(details.type) + '</td></tr>';
            html += '<tr><th>' + this.escapeHtml(s.logAction || 'Action') + '</th><td>' + this.escapeHtml(details.action || '-') + '</td></tr>';
            html += '<tr><th>' + this.escapeHtml(s.logSeverity || 'Severity') + '</th><td><span class="vigilante-badge vigilante-badge-' + this.escapeHtml(details.severity || 'info') + '">' + this.escapeHtml(details.severity || 'info') + '</span></td></tr>';
            html += '<tr><th>' + this.escapeHtml(s.logMessage || 'Message') + '</th><td>' + this.escapeHtml(details.message) + '</td></tr>';
            if (details.request_uri) {
                html += '<tr><th>' + this.escapeHtml(s.logRequestUri || 'Address') + '</th><td class="vigilante-ua-cell"><code>' + this.escapeHtml(details.request_uri) + '</code></td></tr>';
            }
            html += '</table>';
            html += '</div>';

            // -- Section: Client --
            html += '<div class="vigilante-popup-section">';
            html += '<h4 class="vigilante-popup-section-title">' + this.escapeHtml(s.logClient || 'Client') + '</h4>';
            html += '<table class="vigilante-details-table">';
            html += '<tr><th>' + this.escapeHtml(s.logUser || 'User') + '</th><td>' + this.escapeHtml(details.user || '-') + '</td></tr>';

            // IP with lookup link
            if (details.ip && details.ip !== '0.0.0.0') {
                var ipEscaped = this.escapeHtml(details.ip);
                html += '<tr><th>' + this.escapeHtml(s.logIpAddress || 'IP Address') + '</th><td>';
                html += '<code>' + ipEscaped + '</code> ';
                html += '<a href="https://abuseipdb.com/check/' + encodeURIComponent(details.ip) + '" target="_blank" rel="noopener noreferrer" class="vigilante-ip-lookup" title="Lookup IP">';
                html += '<span class="dashicons dashicons-search"></span></a>';
                html += '</td></tr>';
            } else {
                html += '<tr><th>' + this.escapeHtml(s.logIpAddress || 'IP Address') + '</th><td><code>' + this.escapeHtml(details.ip) + '</code></td></tr>';
            }
            
            if (details.user_agent) {
                html += '<tr><th>' + this.escapeHtml(s.logUserAgent || 'User Agent') + '</th><td class="vigilante-ua-cell"><code>' + this.escapeHtml(details.user_agent) + '</code></td></tr>';
            }
            // The blacklist line that blocked this request (since 3.0.11).
            if (details.matched_line) {
                html += '<tr><th>' + this.escapeHtml(s.logMatchedLine || 'Matching line') + '</th><td><code>' + this.escapeHtml(details.matched_line) + '</code> ' + this.escapeHtml(s.logMatchedLineList || 'from the User-Agent blacklist') + '</td></tr>';
            }
            html += '</table>';

            // Action buttons, one block for the IP and another one for the User
            // Agent, each with its name, its value and buttons that say what they
            // act on. Until 3.0.8 the four buttons sat in one row behind a small
            // "IP:" and "UA:", and people blacklisted a User Agent taking it for
            // the IP.
            html += '<div class="vigilante-popup-actions">';
            if (details.ip && details.ip !== '0.0.0.0') {
                html += '<div class="vigilante-popup-actions-group vigilante-popup-actions-ip">';
                html += '<p class="vigilante-popup-actions-label">' + this.escapeHtml(s.logIpAddress || 'IP Address') + ' <code>' + this.escapeHtml(details.ip) + '</code></p>';
                html += '<div class="vigilante-popup-actions-buttons">';
                if (details.is_ip_whitelisted) {
                    html += '<button type="button" class="button button-small vigilante-btn-added" disabled><span class="dashicons dashicons-yes-alt"></span> ' + this.escapeHtml(s.logInWhitelist || 'In whitelist') + '</button> ';
                } else {
                    html += '<button type="button" class="button button-small vigilante-add-to-list" data-item-type="ip" data-list-type="whitelist" data-value="' + this.escapeHtml(details.ip) + '"><span class="dashicons dashicons-yes-alt"></span> ' + this.escapeHtml(s.logWhitelistIp || 'Whitelist this IP') + '</button> ';
                }
                if (details.is_ip_blacklisted) {
                    html += '<button type="button" class="button button-small vigilante-btn-added" disabled><span class="dashicons dashicons-dismiss"></span> ' + this.escapeHtml(s.logInBlacklist || 'In blacklist') + '</button>';
                } else {
                    html += '<button type="button" class="button button-small vigilante-add-to-list vigilante-btn-danger" data-item-type="ip" data-list-type="blacklist" data-value="' + this.escapeHtml(details.ip) + '"><span class="dashicons dashicons-dismiss"></span> ' + this.escapeHtml(s.logBlacklistIp || 'Blacklist this IP') + '</button>';
                }
                html += '</div></div>';
            }
            if (details.user_agent) {
                html += '<div class="vigilante-popup-actions-group vigilante-popup-actions-ua">';
                html += '<p class="vigilante-popup-actions-label">' + this.escapeHtml(s.logUserAgent || 'User Agent') + ' <code>' + this.escapeHtml(details.user_agent) + '</code></p>';
                html += '<div class="vigilante-popup-actions-buttons">';
                if (details.is_ua_whitelisted) {
                    html += '<button type="button" class="button button-small vigilante-btn-added" disabled><span class="dashicons dashicons-yes-alt"></span> ' + this.listLineLabel(s.logInWhitelistLine, s.logInWhitelist || 'In whitelist', details.ua_whitelist_line) + '</button> ';
                } else {
                    html += '<button type="button" class="button button-small vigilante-add-to-list" data-item-type="ua" data-list-type="whitelist" data-value="' + this.escapeHtml(details.user_agent) + '"><span class="dashicons dashicons-yes-alt"></span> ' + this.escapeHtml(s.logWhitelistUa || 'Whitelist this User Agent') + '</button> ';
                }
                // No button to blacklist a User-Agent (since 3.0.11, B123): the
                // one this request sent may be the one of a browser that many
                // people use. The state says which line blocks it, if any.
                if (details.is_ua_blacklisted) {
                    html += '<span class="vigilante-ua-blacklisted"><span class="dashicons dashicons-dismiss"></span> ' + this.listLineLabel(s.logInBlacklistLine, s.logInBlacklist || 'In blacklist', details.ua_blacklist_line) + '</span>';
                }
                html += '</div>';
                html += '<p class="vigilante-popup-actions-note">' + this.escapeHtml(s.logUaNoBlacklist || '') + '</p>';
                html += '</div>';
            }
            html += '</div>';
            html += '<div class="vigilante-popup-feedback" style="display:none;"></div>';
            html += '</div>';

            // Event ID for reference
            html += '<div class="vigilante-popup-footer">';
            html += '<span class="vigilante-popup-id">ID: ' + this.escapeHtml(details.id) + '</span>';
            html += '</div>';

            $('#vigilante-log-details-content').html(html);
            $('#vigilante-log-details-modal').fadeIn(200);
        },

        /**
         * "In blacklist, by the line X", escaped, or the plain label when the
         * answer carries no line (an older server, or no localized string).
         */
        listLineLabel: function(template, fallback, line) {
            if (!line || !template || template.indexOf('%s') === -1) {
                return this.escapeHtml(fallback);
            }
            var code = '<code>' + this.escapeHtml(line) + '</code>';
            // A function, not a string: in a replacement string "$&" and "$'"
            // are patterns, and an escaped apostrophe in the line reads as one.
            return this.escapeHtml(template).replace('%s', function() { return code; });
        },

        /**
         * Handle adding IP or UA to firewall whitelist/blacklist
         */
        handleAddToFirewallList: function(e) {
            e.preventDefault();
            var $btn = $(e.currentTarget);
            var itemType = $btn.data('item-type');
            var listType = $btn.data('list-type');
            // attr(), not data(): jQuery runs JSON.parse on values that look like
            // JSON, so a User-Agent such as {"a":1} would arrive as an object.
            var value = $btn.attr('data-value');

            if (!itemType || !listType || !value) {
                return;
            }

            $btn.prop('disabled', true);

            var self = this;
            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_add_to_firewall_list',
                    nonce: vigilanteAdmin.nonce,
                    item_type: itemType,
                    list_type: listType,
                    value: value
                },
                success: function(response) {
                    var $feedback = $('.vigilante-popup-feedback');
                    if (response.success) {
                        $btn.text(vigilanteAdmin.strings.logAdded || 'Added!').addClass('vigilante-btn-added');
                        // Plain text from the server that carries the value
                        // added, which a request chose: escaped (3.0.11).
                        $feedback.html('<span class="vigilante-popup-msg vigilante-popup-msg-success">' + self.escapeHtml(response.data) + '</span>').slideDown(150);
                    } else {
                        $btn.prop('disabled', false);
                        $feedback.html('<span class="vigilante-popup-msg vigilante-popup-msg-warning">' + self.escapeHtml(response.data || vigilanteAdmin.strings.logErrorAddingToList || 'Error adding to list') + '</span>').slideDown(150);
                    }
                },
                error: function() {
                    $btn.prop('disabled', false);
                    $('.vigilante-popup-feedback').html('<span class="vigilante-popup-msg vigilante-popup-msg-error">' + (vigilanteAdmin.strings.logRequestFailed || 'Request failed') + '</span>').slideDown(150);
                }
            });
        },

        /**
         * Handle unblock firewall IP
         */
        handleUnblockFirewallIp: function(e) {
            var $btn = $(e.currentTarget);
            var ip = $btn.data('ip');

            if (!confirm(vigilanteAdmin.strings.confirmUnblockIp || 'Unblock this IP?')) {
                return;
            }

            $btn.prop('disabled', true).text(vigilanteAdmin.strings.loading || 'Loading...');

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_unblock_firewall_ip',
                    nonce: vigilanteAdmin.nonce,
                    ip: ip
                },
                success: function(response) {
                    if (response.success) {
                        $btn.closest('tr').fadeOut(300, function() {
                            var $tbody = $(this).closest('tbody');
                            $(this).remove();
                            // Hide the whole section if no more blocked IPs
                            if ($tbody.children('tr').length === 0) {
                                $tbody.closest('.vigilante-lockout-section').fadeOut(300);
                            }
                        });
                    } else {
                        alert(response.data || 'Error');
                        $btn.prop('disabled', false).text(vigilanteAdmin.strings.unblock || 'Unblock');
                    }
                },
                error: function() {
                    $btn.prop('disabled', false).text(vigilanteAdmin.strings.unblock || 'Unblock');
                }
            });
        },

        /**
         * Copy the administrator's own IP address
         *
         * The Clipboard API only exists on a secure origin (https or
         * localhost), so a copy through a hidden field covers the rest.
         */
        handleCopyOwnIp: function(e) {
            var $btn = $(e.currentTarget);
            var ip = String($btn.attr('data-ip') || '');
            var $feedback = $btn.closest('.vigilante-own-ip').find('.vigilante-own-ip-feedback');
            var strings = vigilanteAdmin.strings;

            var done = function(ok) {
                $feedback.text(ok ? strings.ownIpCopied : strings.ownIpCopyFailed);
                clearTimeout(Vigilante_Admin.ownIpFeedbackTimer);
                Vigilante_Admin.ownIpFeedbackTimer = setTimeout(function() {
                    $feedback.text('');
                }, ok ? 2000 : 6000);
            };

            if (!ip) {
                return;
            }

            if (navigator.clipboard && window.isSecureContext) {
                navigator.clipboard.writeText(ip).then(function() {
                    done(true);
                }, function() {
                    done(Vigilante_Admin.copyThroughField(ip));
                });
                return;
            }

            done(this.copyThroughField(ip));
        },

        /**
         * Copy a text with a hidden field, for origins without the Clipboard API
         *
         * @return {boolean} Whether the browser says it copied.
         */
        copyThroughField: function(text) {
            var $field = $('<textarea readonly></textarea>')
                .val(text)
                .css({ position: 'fixed', top: 0, left: 0, width: '1px', height: '1px', opacity: 0 });
            var ok = false;

            $('body').append($field);
            $field[0].select();

            try {
                ok = document.execCommand('copy');
            } catch (err) {
                ok = false;
            }

            $field.remove();
            return !!ok;
        },

        /**
         * Write the administrator's own IP into the whitelist field, unsaved
         *
         * Nothing is stored here: the address goes through the normal save of
         * the tab and its checks, and a notice says so until it is saved
         * (decided by Fernando on 11 Nov 2026).
         */
        handleAddOwnIp: function(e) {
            var $btn = $(e.currentTarget);
            var ip = String($btn.attr('data-ip') || '');
            var $field = $('#vigilante-f-firewall-ip-whitelist');
            var strings = vigilanteAdmin.strings;
            var $feedback = $btn.closest('.vigilante-own-ip').find('.vigilante-own-ip-feedback');

            if (!ip || !$field.length || $field.prop('disabled')) {
                return;
            }

            var lines = String($field.val() || '').split(/\r?\n/).map(function(line) {
                return $.trim(line);
            });

            if (lines.indexOf(ip) !== -1) {
                clearTimeout(Vigilante_Admin.ownIpFeedbackTimer);
                $feedback.text(strings.ownIpAlreadyListed);
                return;
            }

            if (!window.confirm(String(strings.ownIpConfirmAdd || '').replace('%s', ip))) {
                return;
            }

            var current = String($field.val() || '').replace(/\s+$/, '');
            $field.val(current === '' ? ip : current + '\n' + ip).trigger('input').trigger('change');
            $btn.prop('disabled', true);

            // One notice under the field, as text: it stays until the save goes through.
            var $notice = $field.closest('td').find('.vigilante-own-ip-pending');
            if (!$notice.length) {
                $notice = $('<div class="notice notice-warning inline vigilante-own-ip-pending"><p></p></div>');
                $field.after($notice);
            }
            $notice.find('p').text(strings.ownIpPendingSave);

            // If the address is taken out of the field again, the notice would
            // say something false: it goes, and the button comes back.
            $field.off('input.vigilanteOwnIp').on('input.vigilanteOwnIp', function() {
                var now = String($field.val() || '').split(/\r?\n/).map(function(line) {
                    return $.trim(line);
                });
                if (now.indexOf(ip) === -1) {
                    $field.off('input.vigilanteOwnIp');
                    $notice.remove();
                    $btn.prop('disabled', false);
                }
            });

            $('html, body').animate({
                scrollTop: $field.offset().top - 120
            }, 300);
            $field.trigger('focus');
        },

        /**
         * Handle close modal
         */
        handleCloseModal: function(e) {
            if ($(e.target).hasClass('vigilante-modal') || $(e.target).hasClass('vigilante-modal-close')) {
                $('.vigilante-modal').hide();
            }
        },

        /**
         * Escape HTML
         */
        escapeHtml: function(text) {
            if (text === null || text === undefined) return '';
            if (typeof text !== 'string') {
                text = String(text);
            }
            // Quotes must be encoded too: this helper is also used in attribute
            // position, where an unescaped quote closes the attribute early.
            return text
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;')
                .replace(/'/g, '&#039;');
        },

        /**
         * Debounce function
         */
        debounce: function(func, wait) {
            var timeout;
            return function() {
                var context = this, args = arguments;
                clearTimeout(timeout);
                timeout = setTimeout(function() {
                    func.apply(context, args);
                }, wait);
            };
        },

        // =================================================================
        // Force Password Reset functionality
        // =================================================================

        /**
         * Selected users for password reset
         */
        selectedPasswordResetUsers: [],

        /**
         * Initialize password reset handlers
         */
        initPasswordReset: function() {
            var self = this;

            // User search for password reset
            var searchTimeout;
            $(document).on('input', '#vigilante-password-reset-search', function() {
                var query = $(this).val();
                clearTimeout(searchTimeout);
                
                if (query.length < 2) {
                    $('#vigilante-password-reset-results').hide().empty();
                    return;
                }

                searchTimeout = setTimeout(function() {
                    self.searchUsersForPasswordReset(query);
                }, 300);
            });

            // Close search results when clicking outside
            $(document).on('click', function(e) {
                if (!$(e.target).closest('.vigilante-user-search-wrapper').length) {
                    $('#vigilante-password-reset-results').hide();
                }
            });

            // Reset selected users button
            $(document).on('click', '#vigilante-reset-selected-users', function(e) {
                e.preventDefault();
                self.forceResetSelectedUsers();
            });

            // Reset all users button
            $(document).on('click', '#vigilante-reset-all-users', function(e) {
                e.preventDefault();
                self.forceResetAllUsers();
            });

            // Reset by role - checkbox change
            $(document).on('change', '.vigilante-reset-role-checkbox', function() {
                self.updateRoleResetSummary();
            });

            // Reset by role button
            $(document).on('click', '#vigilante-reset-by-role', function(e) {
                e.preventDefault();
                self.forceResetByRoles();
            });
        },

        /**
         * Search users for password reset
         */
        searchUsersForPasswordReset: function(query) {
            var self = this;
            var $results = $('#vigilante-password-reset-results');

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_search_users_password_reset',
                    nonce: vigilanteAdmin.nonce,
                    query: query
                },
                success: function(response) {
                    if (response.success && response.data.length > 0) {
                        var html = '<ul class="vigilante-user-search-list">';
                        response.data.forEach(function(user) {
                            var isSelected = self.selectedPasswordResetUsers.indexOf(user.ID) !== -1;
                            html += '<li data-user-id="' + user.ID + '" class="' + (isSelected ? 'selected' : '') + '">';
                            html += '<img src="' + self.escapeHtml(user.avatar) + '" alt="" class="vigilante-user-avatar">';
                            html += '<div class="vigilante-user-info">';
                            html += '<strong>' + self.escapeHtml(user.display_name) + '</strong>';
                            html += '<br><small>' + self.escapeHtml(user.user_login) + ' - ' + self.escapeHtml(user.user_email) + '</small>';
                            html += '<br><small class="vigilante-user-roles">' + self.escapeHtml(user.roles) + '</small>';
                            html += '</div>';
                            html += '</li>';
                        });
                        html += '</ul>';
                        $results.html(html).show();

                        // Handle user selection
                        $results.find('li').on('click', function() {
                            var userId = parseInt($(this).data('user-id'));
                            var userName = $(this).find('strong').text();
                            var userEmail = $(this).find('small').first().text();
                            self.togglePasswordResetUser(userId, userName, userEmail);
                            $(this).toggleClass('selected');
                        });
                    } else {
                        $results.html('<p class="vigilante-no-results">' + (vigilanteAdmin.strings.noUsersFoundSearch || 'No users found') + '</p>').show();
                    }
                }
            });
        },

        /**
         * Toggle user selection for password reset
         */
        togglePasswordResetUser: function(userId, userName, userEmail) {
            var index = this.selectedPasswordResetUsers.indexOf(userId);
            var $selectedContainer = $('#vigilante-password-reset-selected');
            var $list = $selectedContainer.find('.vigilante-selected-users-list');
            var $btn = $('#vigilante-reset-selected-users');

            if (index === -1) {
                // Add user
                this.selectedPasswordResetUsers.push(userId);
                $list.append(
                    '<li data-user-id="' + userId + '">' +
                    '<span>' + this.escapeHtml(userName) + '</span>' +
                    '<button type="button" class="vigilante-remove-user" title="Remove">&times;</button>' +
                    '</li>'
                );
            } else {
                // Remove user
                this.selectedPasswordResetUsers.splice(index, 1);
                $list.find('li[data-user-id="' + userId + '"]').remove();
            }

            // Update UI
            if (this.selectedPasswordResetUsers.length > 0) {
                $selectedContainer.show();
                $btn.prop('disabled', false);
            } else {
                $selectedContainer.hide();
                $btn.prop('disabled', true);
            }

            // Handle remove button click
            $list.find('.vigilante-remove-user').off('click').on('click', function() {
                var uid = $(this).closest('li').data('user-id');
                var idx = Vigilante_Admin.selectedPasswordResetUsers.indexOf(uid);
                if (idx !== -1) {
                    Vigilante_Admin.selectedPasswordResetUsers.splice(idx, 1);
                }
                $(this).closest('li').remove();
                $('#vigilante-password-reset-results').find('li[data-user-id="' + uid + '"]').removeClass('selected');
                
                if (Vigilante_Admin.selectedPasswordResetUsers.length === 0) {
                    $selectedContainer.hide();
                    $btn.prop('disabled', true);
                }
            });
        },

        /**
         * Force reset for selected users
         */
        forceResetSelectedUsers: function() {
            var self = this;

            if (this.selectedPasswordResetUsers.length === 0) {
                return;
            }

            var currentUserId = parseInt(vigilanteAdmin.currentUserId || 0);
            var resettingSelf = this.selectedPasswordResetUsers.indexOf(currentUserId) !== -1;

            var confirmMsg = (vigilanteAdmin.strings.confirmForceReset || 'Force password reset for %d user(s)? A password reset email will be sent to each user.').replace('%d', this.selectedPasswordResetUsers.length);
            if (resettingSelf) {
                confirmMsg += '\n\n' + (vigilanteAdmin.strings.warningResettingSelf || 'WARNING: You are including yourself. Your session will end and you will need to set a new password.');
            }

            if (!confirm(confirmMsg)) {
                return;
            }

            var $btn = $('#vigilante-reset-selected-users');
            $btn.prop('disabled', true).text(vigilanteAdmin.strings.processing || 'Processing...');

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_force_password_reset',
                    nonce: vigilanteAdmin.nonce,
                    user_ids: this.selectedPasswordResetUsers
                },
                success: function(response) {
                    if (response.success) {
                        self.showNotice('success', response.data.message);
                        
                        // Clear selection
                        self.selectedPasswordResetUsers = [];
                        $('#vigilante-password-reset-selected').hide().find('.vigilante-selected-users-list').empty();
                        $('#vigilante-password-reset-search').val('');
                        $('#vigilante-password-reset-results').hide().empty();

                        // Reload if resetting self
                        if (response.data.resetting_self) {
                            setTimeout(function() {
                                window.location.href = vigilanteAdmin.logoutUrl || '/wp-login.php';
                            }, 2000);
                        } else {
                            setTimeout(function() {
                                location.reload();
                            }, 1500);
                        }
                    } else {
                        self.showNotice('error', response.data);
                    }
                },
                error: function() {
                    self.showNotice('error', vigilanteAdmin.strings.anErrorOccurred || 'An error occurred');
                },
                complete: function() {
                    $btn.prop('disabled', false).text(vigilanteAdmin.strings.forceResetSelected || 'Force Reset for Selected Users');
                }
            });
        },

        /**
         * Force reset for all users
         */
        forceResetAllUsers: function() {
            var self = this;
            var includeSelf = $('#vigilante-reset-all-include-self').is(':checked');

            var confirmMsg = vigilanteAdmin.strings.confirmForceResetAll || 'This will force ALL users to reset their password. All users will receive a password reset email. Are you sure you want to continue?';
            if (includeSelf) {
                confirmMsg += '\n\n' + (vigilanteAdmin.strings.warningResettingSelfAll || 'WARNING: You are including yourself. Your session will end immediately.');
            }

            if (!confirm(confirmMsg)) {
                return;
            }

            var $btn = $('#vigilante-reset-all-users');
            $btn.prop('disabled', true).text(vigilanteAdmin.strings.processing || 'Processing...');

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_force_password_reset_all',
                    nonce: vigilanteAdmin.nonce,
                    include_self: includeSelf ? 1 : 0
                },
                success: function(response) {
                    if (response.success) {
                        self.showNotice('success', response.data.message);
                        
                        // Reload if resetting self
                        if (response.data.resetting_self) {
                            setTimeout(function() {
                                window.location.href = vigilanteAdmin.logoutUrl || '/wp-login.php';
                            }, 2000);
                        } else {
                            setTimeout(function() {
                                location.reload();
                            }, 1500);
                        }
                    } else {
                        self.showNotice('error', response.data);
                    }
                },
                error: function() {
                    self.showNotice('error', vigilanteAdmin.strings.anErrorOccurred || 'An error occurred');
                },
                complete: function() {
                    $btn.prop('disabled', false).text(vigilanteAdmin.strings.forceResetAll || 'Force Reset for ALL Users');
                }
            });
        },

        /**
         * Update role reset summary when checkboxes change
         */
        updateRoleResetSummary: function() {
            var totalCount = 0;
            var includesSelf = false;

            $('.vigilante-reset-role-checkbox:checked').each(function() {
                totalCount += parseInt($(this).data('count') || 0);
                if ($(this).closest('label').find('em').length > 0) {
                    includesSelf = true;
                }
            });

            var $summary = $('#vigilante-reset-role-summary');
            var $selfOption = $('#vigilante-reset-role-self-option');
            var $btn = $('#vigilante-reset-by-role');

            if (totalCount > 0) {
                $('#vigilante-reset-role-count').text(totalCount);
                $summary.show();
                $btn.prop('disabled', false);
            } else {
                $summary.hide();
                $btn.prop('disabled', true);
            }

            if (includesSelf) {
                $selfOption.show();
            } else {
                $selfOption.hide();
                $('#vigilante-reset-role-include-self').prop('checked', false);
            }
        },

        /**
         * Force reset for users with selected roles
         */
        forceResetByRoles: function() {
            var self = this;
            var roles = [];

            $('.vigilante-reset-role-checkbox:checked').each(function() {
                roles.push($(this).val());
            });

            if (roles.length === 0) {
                self.showNotice('error', vigilanteAdmin.strings.noRolesSelected || 'Please select at least one role.');
                return;
            }

            var totalCount = 0;
            $('.vigilante-reset-role-checkbox:checked').each(function() {
                totalCount += parseInt($(this).data('count') || 0);
            });

            var includeSelf = $('#vigilante-reset-role-include-self').is(':checked');

            var confirmMsg = (vigilanteAdmin.strings.confirmForceResetByRole || 'Force password reset for %d user(s) with the selected roles? A password reset email will be sent to each user.').replace('%d', totalCount);
            if (includeSelf) {
                confirmMsg += '\n\n' + (vigilanteAdmin.strings.warningResettingSelfAll || 'WARNING: You are including yourself. Your session will end immediately.');
            }

            if (!confirm(confirmMsg)) {
                return;
            }

            var $btn = $('#vigilante-reset-by-role');
            $btn.prop('disabled', true).text(vigilanteAdmin.strings.processing || 'Processing...');

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_force_password_reset_by_role',
                    nonce: vigilanteAdmin.nonce,
                    roles: roles,
                    include_self: includeSelf ? 1 : 0
                },
                success: function(response) {
                    if (response.success) {
                        self.showNotice('success', response.data.message);

                        // Clear role checkboxes
                        $('.vigilante-reset-role-checkbox').prop('checked', false);
                        self.updateRoleResetSummary();

                        if (response.data.resetting_self) {
                            setTimeout(function() {
                                window.location.href = vigilanteAdmin.logoutUrl || '/wp-login.php';
                            }, 2000);
                        } else {
                            setTimeout(function() {
                                location.reload();
                            }, 1500);
                        }
                    } else {
                        self.showNotice('error', response.data);
                    }
                },
                error: function() {
                    self.showNotice('error', vigilanteAdmin.strings.anErrorOccurred || 'An error occurred');
                },
                complete: function() {
                    $btn.prop('disabled', false).text(vigilanteAdmin.strings.forceResetByRole || 'Force Reset for Selected Roles');
                }
            });
        },

        /**
         * Initialize user approval handlers
         */
        initUserApproval: function() {
            var self = this;

            // Approve user
            $(document).on('click', '.vigilante-approve-user', function() {
                var $btn = $(this);
                var userId = $btn.data('user-id');
                var $row = $btn.closest('tr');

                if (!confirm(vigilanteAdmin.strings.confirmApprove || 'Approve this user?')) {
                    return;
                }

                $btn.prop('disabled', true).text(vigilanteAdmin.strings.processing || 'Processing...');

                $.ajax({
                    url: vigilanteAdmin.ajaxUrl,
                    type: 'POST',
                    data: {
                        action: 'vigilante_approve_user',
                        nonce: vigilanteAdmin.nonce,
                        user_id: userId
                    },
                    success: function(response) {
                        if (response.success) {
                            self.showNotice('success', response.data.message);
                            $row.fadeOut(400, function() {
                                $(this).remove();
                                self.updatePendingCount();
                            });
                        } else {
                            self.showNotice('error', response.data);
                            $btn.prop('disabled', false).text(vigilanteAdmin.strings.approve || 'Approve');
                        }
                    },
                    error: function() {
                        self.showNotice('error', vigilanteAdmin.strings.error);
                        $btn.prop('disabled', false).text(vigilanteAdmin.strings.approve || 'Approve');
                    }
                });
            });

            // Reject user
            $(document).on('click', '.vigilante-reject-user', function() {
                var $btn = $(this);
                var userId = $btn.data('user-id');
                var $row = $btn.closest('tr');

                var reason = prompt(vigilanteAdmin.strings.rejectReason || 'Enter rejection reason (optional):');
                if (reason === null) {
                    return; // Cancelled
                }

                $btn.prop('disabled', true).text(vigilanteAdmin.strings.processing || 'Processing...');

                $.ajax({
                    url: vigilanteAdmin.ajaxUrl,
                    type: 'POST',
                    data: {
                        action: 'vigilante_reject_user',
                        nonce: vigilanteAdmin.nonce,
                        user_id: userId,
                        reason: reason
                    },
                    success: function(response) {
                        if (response.success) {
                            self.showNotice('success', response.data.message);
                            $row.fadeOut(400, function() {
                                $(this).remove();
                                self.updatePendingCount();
                            });
                        } else {
                            self.showNotice('error', response.data);
                            $btn.prop('disabled', false).text(vigilanteAdmin.strings.reject || 'Reject');
                        }
                    },
                    error: function() {
                        self.showNotice('error', vigilanteAdmin.strings.error);
                        $btn.prop('disabled', false).text(vigilanteAdmin.strings.reject || 'Reject');
                    }
                });
            });
        },

        /**
         * Update pending users count badge
         */
        updatePendingCount: function() {
            var $table = $('.vigilante-pending-users-table tbody tr');
            var count = $table.length;
            var str = vigilanteAdmin.strings || {};

            // Since 3.0.12 the count is the summary of the folding heading
            // (data-vigilante-summary), not an orange badge in it.
            $('.vigilante-pending-users-section').attr('data-vigilante-summary',
                0 === count ? (str.foldPendingNone || 'None pending')
                    : (1 === count ? (str.foldPendingOne || '1 pending') : (str.foldPendingMany || '%d pending').replace('%d', count)));
            VigilanteFold.schedulePaint();

            if (count === 0) {
                $('.vigilante-pending-users-table').replaceWith(
                    '<div class="vigilante-no-lockouts">' +
                    '<span class="dashicons dashicons-yes-alt"></span>' +
                    '<p>' + (vigilanteAdmin.strings.noPending || 'No pending registrations.') + '</p>' +
                    '</div>'
                );
            }
        },

        /**
         * Initialize session management handlers
         */
        initSessionManagement: function() {
            var self = this;
            var searchTimer = null;
            this.selectedSessionUserId = null;

            // Search users for session management
            $(document).on('input', '#vigilante-session-user-search', function() {
                var query = $(this).val();
                var $results = $('#vigilante-session-search-results');

                clearTimeout(searchTimer);

                if (query.length < 2) {
                    $results.hide().empty();
                    return;
                }

                searchTimer = setTimeout(function() {
                    $.ajax({
                        url: vigilanteAdmin.ajaxUrl,
                        type: 'POST',
                        data: {
                            action: 'vigilante_search_users_password_reset',
                            nonce: vigilanteAdmin.nonce,
                            query: query
                        },
                        success: function(response) {
                            if (response.success && response.data.length > 0) {
                                var html = '<ul class="vigilante-user-search-list">';
                                $.each(response.data, function(i, user) {
                                    html += '<li data-user-id="' + user.ID + '">' +
                                        '<img src="' + self.escapeHtml(user.avatar) + '" class="vigilante-user-avatar" alt="">' +
                                        '<div class="vigilante-user-info">' +
                                        '<strong>' + self.escapeHtml(user.display_name) + '</strong><br>' +
                                        '<small>' + self.escapeHtml(user.user_email) + '</small>' +
                                        '</div>' +
                                        '</li>';
                                });
                                html += '</ul>';
                                $results.html(html).show();
                            } else {
                                $results.html('<p class="vigilante-no-results">' + (vigilanteAdmin.strings.noUsers || 'No users found') + '</p>').show();
                            }
                        }
                    });
                }, 300);
            });

            // Click handler for user selection in session search
            $(document).on('click', '#vigilante-session-search-results li', function() {
                var userId = $(this).data('user-id');
                var userName = $(this).find('strong').text();
                self.loadUserSessions(userId, userName);
                $('#vigilante-session-search-results').hide();
                $('#vigilante-session-user-search').val(userName);
            });

            // Revoke single session
            $(document).on('click', '.vigilante-revoke-session', function() {
                var $btn = $(this);
                var userId = $btn.attr('data-user-id');
                var token = $btn.attr('data-token');
                var $row = $btn.closest('tr');
                var $paginatedContainer = $btn.closest('.vigilante-paginated-section');

                // Fallback to row token if button token is invalid
                if (!token || token.length < 32) {
                    token = $row.attr('data-token');
                }

                if (!token || token.length < 32) {
                    self.showNotice('error', vigilanteAdmin.strings.error || 'Invalid session token');
                    return;
                }

                if (!confirm(vigilanteAdmin.strings.confirmRevoke || 'Revoke this session?')) {
                    return;
                }

                $btn.prop('disabled', true);

                $.ajax({
                    url: vigilanteAdmin.ajaxUrl,
                    type: 'POST',
                    data: {
                        action: 'vigilante_revoke_session',
                        nonce: vigilanteAdmin.nonce,
                        user_id: userId,
                        token: token
                    },
                    success: function(response) {
                        if (response.success) {
                            self.showNotice('success', response.data.message);
                            $row.fadeOut(400, function() {
                                $(this).remove();
                                if ($paginatedContainer.length) {
                                    Vigilante_Admin.refreshFilePagination($paginatedContainer);
                                }
                            });
                        } else {
                            self.showNotice('error', response.data);
                            $btn.prop('disabled', false);
                        }
                    },
                    error: function() {
                        self.showNotice('error', vigilanteAdmin.strings.error);
                        $btn.prop('disabled', false);
                    }
                });
            });

            // Revoke all other sessions (current user)
            $(document).on('click', '.vigilante-revoke-other-sessions', function() {
                var $btn = $(this);
                var userId = $btn.data('user-id');

                if (!confirm(vigilanteAdmin.strings.confirmRevokeAll || 'Revoke all other sessions?')) {
                    return;
                }

                $btn.prop('disabled', true).text(vigilanteAdmin.strings.processing || 'Processing...');

                $.ajax({
                    url: vigilanteAdmin.ajaxUrl,
                    type: 'POST',
                    data: {
                        action: 'vigilante_revoke_all_sessions',
                        nonce: vigilanteAdmin.nonce,
                        user_id: userId,
                        include_current: 0
                    },
                    success: function(response) {
                        if (response.success) {
                            self.showNotice('success', response.data.message);
                            setTimeout(function() {
                                location.reload();
                            }, 1000);
                        } else {
                            self.showNotice('error', response.data);
                        }
                    },
                    error: function() {
                        self.showNotice('error', vigilanteAdmin.strings.error);
                    },
                    complete: function() {
                        $btn.prop('disabled', false).text(vigilanteAdmin.strings.revokeOthers || 'Revoke All Other Sessions');
                    }
                });
            });

            // Revoke all sessions for a user (admin managing other users)
            $(document).on('click', '.vigilante-revoke-all-user-sessions', function() {
                var $btn = $(this);

                if (!self.selectedSessionUserId) {
                    return;
                }

                if (!confirm(vigilanteAdmin.strings.confirmRevokeAllUser || 'Revoke ALL sessions for this user? They will be logged out everywhere.')) {
                    return;
                }

                $btn.prop('disabled', true);

                $.ajax({
                    url: vigilanteAdmin.ajaxUrl,
                    type: 'POST',
                    data: {
                        action: 'vigilante_revoke_all_sessions',
                        nonce: vigilanteAdmin.nonce,
                        user_id: self.selectedSessionUserId,
                        include_current: 1
                    },
                    success: function(response) {
                        if (response.success) {
                            self.showNotice('success', response.data.message);
                            $('#vigilante-user-sessions-container').hide();
                            $('#vigilante-session-user-search').val('');
                        } else {
                            self.showNotice('error', response.data);
                        }
                    },
                    error: function() {
                        self.showNotice('error', vigilanteAdmin.strings.error);
                    },
                    complete: function() {
                        $btn.prop('disabled', false);
                    }
                });
            });
        },

        /**
         * Load sessions for a specific user
         */
        loadUserSessions: function(userId, userName) {
            var self = this;
            this.selectedSessionUserId = userId;
            var $container = $('#vigilante-user-sessions-container');
            var $list = $('#vigilante-user-sessions-list');

            $list.html('<tr><td colspan="4">' + (vigilanteAdmin.strings.loading || 'Loading...') + '</td></tr>');
            $container.show();
            $('#vigilante-sessions-user-name').text((vigilanteAdmin.strings.sessionsFor || 'Sessions for: ') + userName);

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_get_user_sessions',
                    nonce: vigilanteAdmin.nonce,
                    user_id: userId
                },
                success: function(response) {
                    if (response.success) {
                        var sessions = response.data.sessions;
                        if (sessions.length === 0) {
                            $list.html('<tr><td colspan="4">' + (vigilanteAdmin.strings.noSessions || 'No active sessions') + '</td></tr>');
                            return;
                        }

                        var html = '';
                        $.each(sessions, function(i, session) {
                            var loginTime = session.login ? self.timeAgo(session.login) : (vigilanteAdmin.strings.unknown || 'Unknown');
                            html += '<tr data-token="' + session.token_hash + '">' +
                                '<td>' + self.escapeHtml(session.browser) + '</td>' +
                                '<td><code>' + self.escapeHtml(session.ip) + '</code></td>' +
                                '<td>' + loginTime + '</td>' +
                                '<td>' +
                                '<button type="button" class="button button-small vigilante-revoke-session" ' +
                                'data-user-id="' + userId + '" data-token="' + session.token_hash + '">' +
                                (vigilanteAdmin.strings.revoke || 'Revoke') +
                                '</button>' +
                                '</td>' +
                                '</tr>';
                        });
                        $list.html(html);
                    } else {
                        $list.html('<tr><td colspan="4">' + response.data + '</td></tr>');
                    }
                },
                error: function() {
                    $list.html('<tr><td colspan="4">' + vigilanteAdmin.strings.error + '</td></tr>');
                }
            });
        },

        /**
         * Format timestamp as time ago
         */
        timeAgo: function(timestamp) {
            var seconds = Math.floor((Date.now() / 1000) - timestamp);
            var s = vigilanteAdmin.strings;
            var intervals = [
                { label: s.timeYear || 'year', labelPlural: s.timeYears || 'years', seconds: 31536000 },
                { label: s.timeMonth || 'month', labelPlural: s.timeMonths || 'months', seconds: 2592000 },
                { label: s.timeDay || 'day', labelPlural: s.timeDays || 'days', seconds: 86400 },
                { label: s.timeHour || 'hour', labelPlural: s.timeHours || 'hours', seconds: 3600 },
                { label: s.timeMinute || 'minute', labelPlural: s.timeMinutes || 'minutes', seconds: 60 }
            ];

            for (var i = 0; i < intervals.length; i++) {
                var count = Math.floor(seconds / intervals[i].seconds);
                if (count >= 1) {
                    var unit = count > 1 ? intervals[i].labelPlural : intervals[i].label;
                    return (s.timeAgo || '%1$d %2$s ago').replace('%1$d', count).replace('%2$s', unit);
                }
            }
            return s.justNow || 'Just now';
        }
    };

    /* ---------------------------------------------------------------------
     * Collapsible sections (3.0.12, #87)
     *
     * Every settings section with an <h2> folds from its heading, and so does
     * every <h3> placed straight inside one, together with the siblings that
     * follow it up to the next heading. Nothing is moved: a section folds with
     * a class on itself and a group with a class on each of its members, so the
     * fields stay where PHP printed them, in the form, and saving is the same.
     *
     * Each heading of a settings form says, in grey, how many of its switches
     * are on. A warning or an error is marked only on the folded heading that
     * hides it, once, and never in the index: when it is in view, the notice
     * itself says it. An error opens what holds it on every load, without
     * remembering that. The state is remembered per tab in this browser.
     *
     * From three sections or groups up, the tab gets the section index of
     * Visibility (native-aeo-pack, assets/js/admin.js, napSidebar()): a column
     * on the left with Open all and Close all, the section in view marked while
     * scrolling and, on a phone, a "Go to a section" list. A link to anything
     * folded (the settings search, the fix links of Security Check, the
     * Dashboard recommendations, any #field- anchor) opens it first: reveal()
     * is called from hashFocusFlash().
     * ------------------------------------------------------------------ */
    var VigilanteFold = {

        MIN_INDEX: 3,
        tab: 'dashboard',
        units: [],
        timer: null,
        $nav: null,
        forced: null,

        s: function(key, fallback) {
            return (vigilanteAdmin.strings && vigilanteAdmin.strings[key]) || fallback;
        },

        init: function() {
            var m = /[?&]tab=([a-z0-9_-]+)/i.exec(window.location.search);
            this.tab = m ? m[1] : 'dashboard';
            var self = this;

            var $main = $('.vigilante-main').first();

            // A section: a settings or tools block with an <h2> of its own.
            $main.find('.vigilante-settings-section, .vigilante-tools-section').each(function() {
                var $h2 = $(this).children('h2').first();
                if (!$h2.length) {
                    return;
                }
                var section = self.makeUnit(this, $h2[0], 'section', null, null);

                // A form that saves only this section: its buttons fold with it
                // (File Integrity, the two forms of Security Audit, Login, REST
                // API). Where one form saves several sections, they stay.
                var form = $(this).closest('form')[0];
                if (form) {
                    var saved = $(form).find('.vigilante-settings-section').filter(function() {
                        return $(this).children('h2').length > 0;
                    }).length;
                    if (1 === saved) {
                        section.extra = $(form).children('.vigilante-submit-buttons').toArray();
                    }
                }

                // Its groups: an <h3> placed straight inside it, with what
                // follows up to the next heading...
                $(this).children('h3').each(function() {
                    var members = self.until(this, /^H[23]$/);
                    if (members.length) {
                        self.makeUnit(this, this, 'group', section, members);
                    }
                });
                // ...or a box that opens with an <h3> (the tools of Users).
                $(this).children('.vigilante-tool-box').each(function() {
                    var first = this.firstElementChild;
                    if (first && 'H3' === first.tagName) {
                        var members = $(this).children().not(first).toArray();
                        if (members.length) {
                            self.makeUnit(this, first, 'group', section, members);
                        }
                    }
                });
            });

            if (!this.units.length) {
                return;
            }

            // Document order, so the index reads like the page.
            this.units.sort(function(a, b) {
                return (a.heading.compareDocumentPosition(b.heading) & Node.DOCUMENT_POSITION_FOLLOWING) ? -1 : 1;
            });

            // Counts first, because an error decides what opens.
            this.paintAll();

            // Remembered state first, then what an error forces open.
            this.units.forEach(function(u) {
                if ('closed' === self.stored(u)) {
                    self.setOpen(u, false, false);
                }
            });
            this.units.forEach(function(u) {
                if (u.errors > 0) {
                    self.setOpen(u, true, false);
                    if (u.parent) {
                        self.setOpen(u.parent, true, false);
                    }
                }
            });

            if (this.units.length >= this.MIN_INDEX) {
                this.buildIndex();
            }

            // The marks depend on what is folded, so paint again.
            this.paintAll();

            // Repaint when a field changes or when the page swaps markup in
            // (the save of a tab paints notices and lists back).
            $(document).on('change', '.vigilante-main input, .vigilante-main select', function() {
                self.schedulePaint();
            });
            if (window.MutationObserver) {
                var main = document.querySelector('.vigilante-main');
                if (main) {
                    new MutationObserver(function(records) {
                        for (var i = 0; i < records.length; i++) {
                            var t = records[i].target;
                            if (!(t.closest && t.closest('.vigilante-fold-summary'))) {
                                self.schedulePaint();
                                return;
                            }
                        }
                    }).observe(main, { childList: true, subtree: true });
                }
            }

            $(window).on('hashchange', function() {
                VigilanteAnalyzer.hashFocusFlash();
            });

            // A field the browser finds invalid on submit stops the save, and
            // its message cannot show while the field is folded: nothing
            // happens and nothing is said. Open what holds it first, in the
            // capture phase, before the browser looks for it.
            document.addEventListener('invalid', function(e) {
                self.reveal(e.target);
            }, true);
        },

        slug: function(text) {
            return String(text).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40);
        },

        /** The siblings after a heading, up to the next heading that matches or the next section. */
        until: function(heading, stop) {
            var members = [];
            var n = heading.nextElementSibling;
            while (n && !stop.test(n.tagName) && !$(n).is('.vigilante-settings-section, .vigilante-tools-section')) {
                members.push(n);
                n = n.nextElementSibling;
            }
            return members;
        },

        makeUnit: function(el, heading, kind, parent, members) {
            var label = $(heading).clone().find('.vigilante-method-badge, .vigilante-badge, .vigilante-scope-badge, .dashicons').remove().end().text().replace(/\s+/g, ' ').trim();
            var base = parent ? parent.key + ':' : '';
            var key = base + (kind === 'section' && el.id ? el.id : this.slug(label));
            var unit = {
                el: el,
                heading: heading,
                kind: kind,
                parent: parent,
                members: members || [],
                extra: [],
                key: key,
                label: label,
                open: true,
                off: false,
                state: '',
                errors: 0,
                ownErrors: 0,
                warnings: 0
            };

            if (!heading.id) {
                heading.id = 'vigilante-fold-' + this.slug(key);
            }
            unit.anchor = heading.id;

            // The heading text goes inside a real button, unless the heading
            // holds controls of its own, which cannot live in a button: then a
            // small button goes at its end. The chevron sits on the right, as
            // in Visibility.
            var toggle = document.createElement('button');
            toggle.type = 'button';
            toggle.className = 'vigilante-fold-toggle';
            toggle.setAttribute('aria-expanded', 'true');
            var chevron = document.createElement('span');
            chevron.className = 'vigilante-fold-chevron';
            chevron.setAttribute('aria-hidden', 'true');
            var summary = document.createElement('span');
            summary.className = 'vigilante-fold-summary';

            if ($(heading).find('a, button, input, select, textarea, label').length) {
                toggle.className += ' vigilante-fold-toggle-icon';
                toggle.setAttribute('aria-label', this.s('foldToggle', 'Show or hide this section') + ': ' + label);
                toggle.appendChild(chevron);
                heading.appendChild(summary);
                heading.appendChild(toggle);
                $(heading).addClass('vigilante-fold-has-controls');
            } else {
                var text = document.createElement('span');
                text.className = 'vigilante-fold-title';
                while (heading.firstChild) {
                    text.appendChild(heading.firstChild);
                }
                toggle.appendChild(text);
                toggle.appendChild(summary);
                toggle.appendChild(chevron);
                heading.appendChild(toggle);
            }
            $(heading).addClass('vigilante-fold-heading vigilante-fold-' + kind);
            unit.toggle = toggle;
            unit.summary = summary;

            var self = this;
            toggle.addEventListener('click', function() {
                self.setOpen(unit, !unit.open, true);
                self.paintAll();
            });

            this.units.push(unit);
            return unit;
        },

        storeKey: function(u) {
            return 'vigilanteFold:' + this.tab + ':' + u.key;
        },

        stored: function(u) {
            try {
                return window.localStorage.getItem(this.storeKey(u));
            } catch (e) {
                return null;
            }
        },

        setOpen: function(u, open, remember) {
            u.open = !!open;
            u.toggle.setAttribute('aria-expanded', u.open ? 'true' : 'false');
            $(u.heading).toggleClass('is-folded', !u.open);
            if (u.members.length) {
                $(u.members).toggleClass('vigilante-fold-hidden', !u.open);
            } else {
                $(u.el).toggleClass('vigilante-fold-closed', !u.open);
            }
            $(u.extra).toggleClass('vigilante-fold-hidden', !u.open);
            if (remember) {
                try {
                    window.localStorage.setItem(this.storeKey(u), u.open ? 'open' : 'closed');
                } catch (e) { /* private mode: it just is not remembered */ }
            }
        },

        setAll: function(open) {
            var self = this;
            this.units.forEach(function(u) {
                self.setOpen(u, open, true);
            });
            // Opening or folding everything starts the tab over: its first
            // entry is the one marked, whatever the page scrolled to.
            this.forced = this.units[0] || null;
            this.paintAll();
        },

        /** The elements a unit holds, heading excluded. */
        scope: function(u) {
            if (u.members.length) {
                return $(u.members);
            }
            return $(u.el).children().not(u.heading);
        },

        /** Whether something hides an element on its own, not our fold. */
        hiddenByPage: function(el, stop) {
            for (var n = el; n && n !== stop; n = n.parentElement) {
                if (n.hidden || (n.style && 'none' === n.style.display)) {
                    return true;
                }
            }
            return false;
        },

        paintAll: function() {
            var self = this;
            this.units.forEach(function(u) {
                self.measure(u);
            });
            // The errors that are a section's own, not those of its groups:
            // each error is said where it is, once.
            this.units.forEach(function(u) {
                u.ownErrors = u.errors;
                self.units.forEach(function(c) {
                    if (c.parent === u) {
                        u.ownErrors -= c.errors;
                    }
                });
            });
            this.units.forEach(function(u) {
                self.render(u);
            });
            if (this.$nav) {
                this.paintIndex();
                this.spy();
            }
        },

        schedulePaint: function() {
            var self = this;
            clearTimeout(this.timer);
            this.timer = setTimeout(function() {
                self.paintAll();
            }, 120);
        },

        measure: function(u) {
            var self = this;
            var $scope = this.scope(u);
            // Settings, not tools: inside a settings form, or holding one (the
            // notification settings of Settings & Tools carry their form inside).
            var inForm = $(u.el).closest('form.vigilante-settings-form').length > 0 || $scope.find('form.vigilante-settings-form').addBack('form.vigilante-settings-form').length > 0;
            var state = '';

            u.off = false;
            // What the page itself declares wins: results, logs, tools and the
            // notification settings say what they hold (data-vigilante-summary).
            var declared = u.el.getAttribute ? u.el.getAttribute('data-vigilante-summary') : null;
            if (null !== declared) {
                if ('' !== declared) {
                    state = declared;
                }
            } else if (inForm) {
                var $checks = $scope.find('input[type="checkbox"]').addBack('input[type="checkbox"]').filter(function() {
                    var name = this.name || '';
                    return '' !== name && '[]' !== name.slice(-2) && !self.hiddenByPage(this, u.el);
                });
                var total = $checks.length;
                var on = $checks.filter(':checked').length;
                if (total > 0) {
                    u.off = 0 === on;
                    state = u.off ? this.s('foldAllOff', 'All disabled') : this.s('foldOnOf', '%1$d of %2$d enabled').replace('%1$d', on).replace('%2$d', total);
                } else {
                    var $lists = $scope.find('textarea').addBack('textarea').filter(function() {
                        return '' !== (this.name || '') && !self.hiddenByPage(this, u.el);
                    });
                    var $selects = $scope.find('select').addBack('select').filter(function() {
                        return '' !== (this.name || '') && !self.hiddenByPage(this, u.el);
                    });
                    if ($lists.length) {
                        // Lists: how many lines they hold between them.
                        var lines = 0;
                        $lists.each(function() {
                            lines += this.value.split('\n').filter(function(l) { return '' !== $.trim(l); }).length;
                        });
                        state = 0 === lines ? this.s('foldEntriesNone', 'No entries') : this.count(lines, 'foldEntriesOne', '1 entry', 'foldEntriesMany', '%d entries');
                    } else if (1 === $selects.length) {
                        // One mode: the one chosen, without its "(recommended)".
                        var picked = $selects.find('option:selected').text().replace(/\s+/g, ' ').replace(/\s*\([^)]*\)\s*$/, '').trim();
                        if (picked) {
                            state = picked.slice(0, 60);
                        }
                    } else if ($selects.length > 1) {
                        // Several headers, each a select: how many send something.
                        var set = $selects.filter(function() {
                            return -1 === ['', 'unsafe-none', 'disabled', 'off', '0'].indexOf(this.value);
                        }).length;
                        u.off = 0 === set;
                        state = u.off ? this.s('foldAllOff', 'All disabled') : this.s('foldOnOf', '%1$d of %2$d enabled').replace('%1$d', set).replace('%2$d', $selects.length);
                    }
                }
            }

            var visible = function() {
                return !self.hiddenByPage(this, u.el) && '' !== $.trim($(this).text());
            };
            u.errors = $scope.find('.notice-error, .vigilante-notice-error').addBack('.notice-error, .vigilante-notice-error').filter(visible).length;
            // .vigilante-inline-warning marks a description that warns, painted red
            // in place (HSTS while the site address is http).
            u.warnings = $scope.find('.notice-warning, .vigilante-notice-warning, .vigilante-inline-warning').addBack('.notice-warning, .vigilante-notice-warning, .vigilante-inline-warning').filter(visible).length;
            u.state = state;
        },

        render: function(u) {
            // Built node by node with textContent: nothing here is parsed as
            // HTML, so nothing has to be escaped.
            var parts = [];
            if (u.state) {
                parts.push(['state', u.state]);
            }

            // Nothing on a group whose section is folded: the section says it.
            if (!u.parent || u.parent.open) {
                // An error is something not working: it is said on the heading
                // of what holds it, open or folded, and on the folded section
                // that hides its group.
                var errors = u.open ? u.ownErrors : u.errors;
                if (errors > 0) {
                    parts.push(['error', this.count(errors, 'foldErrorOne', '1 error', 'foldErrorMany', '%d errors')]);
                }
                // A warning only where folding hides it.
                if (!u.open && u.warnings > 0) {
                    parts.push(['warning', this.count(u.warnings, 'foldWarningOne', '1 warning', 'foldWarningMany', '%d warnings')]);
                }
            }

            var key = JSON.stringify(parts);
            if (u.summaryKey === key) {
                return;
            }
            u.summaryKey = key;
            while (u.summary.firstChild) {
                u.summary.removeChild(u.summary.firstChild);
            }
            parts.forEach(function(part) {
                var span = document.createElement('span');
                if ('state' === part[0]) {
                    span.className = 'vigilante-fold-state';
                } else {
                    span.className = 'vigilante-fold-mark vigilante-fold-mark-' + part[0];
                    var icon = document.createElement('span');
                    icon.className = 'dashicons dashicons-warning';
                    icon.setAttribute('aria-hidden', 'true');
                    span.appendChild(icon);
                }
                span.appendChild(document.createTextNode(part[1]));
                u.summary.appendChild(span);
            });
        },


        count: function(n, oneKey, oneFallback, manyKey, manyFallback) {
            return 1 === n ? this.s(oneKey, oneFallback) : this.s(manyKey, manyFallback).replace('%d', n);
        },

        /** Go to a unit: open it (and its section), scroll and focus its toggle. */
        go: function(u) {
            this.reveal(u.heading);
            // The entry clicked is the one marked, even where the page cannot
            // scroll its heading up to the top (the last sections of a tab),
            // until the person scrolls by hand.
            this.forced = u;
            this.spy();
            if (u.heading.scrollIntoView) {
                u.heading.scrollIntoView({ behavior: 'smooth', block: 'start' });
            }
            u.toggle.focus({ preventScroll: true });
        },

        link: function(u, onDone) {
            var self = this;
            var $a = $('<a></a>').attr('href', '#' + u.anchor).text(u.label);
            if (u.kind === 'group') {
                $a.addClass('is-group');
            }
            $a.append($('<span class="screen-reader-text vigilante-secnav-off"></span>'));
            $a.append($('<span class="vigilante-secnav-mark"></span>'));
            $a.on('click', function(e) {
                e.preventDefault();
                self.go(u);
                if (onDone) {
                    onDone();
                }
            });
            return $a;
        },

        buildIndex: function() {
            var self = this;
            var $content = $('.vigilante-content').first();
            if (!$content.length) {
                return;
            }
            var title = this.s('foldIndexTitle', 'Sections');

            var $nav = $('<nav class="vigilante-secnav"></nav>').attr('aria-label', title);
            $nav.append($('<p class="vigilante-secnav-title"></p>').text(title));
            var $actions = $('<div class="vigilante-secnav-actions"></div>');
            $('<button type="button" class="vigilante-secnav-action"></button>').text(this.s('foldOpenAll', 'Open all')).on('click', function() { self.setAll(true); }).appendTo($actions);
            $('<button type="button" class="vigilante-secnav-action"></button>').text(this.s('foldCloseAll', 'Close all')).on('click', function() { self.setAll(false); }).appendTo($actions);
            $nav.append($actions);
            this.units.forEach(function(u) {
                u.$link = self.link(u);
                $nav.append(u.$link);
            });

            // The phone form of the same list, as in Visibility.
            var $details = $('<details class="vigilante-secnav-compact"></details>');
            $details.append($('<summary></summary>').text(this.s('foldGoTo', 'Go to a section')));
            var $list = $('<div class="vigilante-secnav-compact-list"></div>');
            this.units.forEach(function(u) {
                u.$compactLink = self.link(u, function() { $details.prop('open', false); });
                $list.append(u.$compactLink);
            });
            $details.append($list);

            $content.addClass('has-secnav').prepend($details).prepend($nav);
            this.$nav = $nav;

            // Scrolling by hand gives the mark back to the spy.
            $(window).on('wheel touchstart keydown', function() {
                self.forced = null;
            });

            var ticking = false;
            $(window).on('scroll resize', function() {
                if (!ticking) {
                    ticking = true;
                    window.requestAnimationFrame(function() {
                        ticking = false;
                        self.spy();
                    });
                }
            });
        },

        /**
         * A unit with every switch off is dimmed, as Visibility does with a
         * section that is off. An error gets a small icon on the entry of what
         * holds it, once (a warning, nothing).
         */
        paintIndex: function() {
            var self = this;
            var off = this.s('foldSectionOff', 'Switched off');
            this.units.forEach(function(u) {
                var mark = u.ownErrors > 0 ? self.count(u.ownErrors, 'foldErrorOne', '1 error', 'foldErrorMany', '%d errors') : '';
                [u.$link, u.$compactLink].forEach(function($a) {
                    if (!$a) {
                        return;
                    }
                    $a.toggleClass('is-off', u.off);
                    if (u.off) {
                        $a.attr('title', off);
                    } else {
                        $a.removeAttr('title');
                    }
                    $a.find('.vigilante-secnav-off').text(u.off ? ' (' + off + ')' : '');
                    var holder = $a.find('.vigilante-secnav-mark')[0];
                    if (holder && holder.getAttribute('data-mark') !== mark) {
                        holder.setAttribute('data-mark', mark);
                        while (holder.firstChild) {
                            holder.removeChild(holder.firstChild);
                        }
                        if (mark) {
                            var icon = document.createElement('span');
                            icon.className = 'dashicons dashicons-warning';
                            icon.setAttribute('aria-hidden', 'true');
                            var sr = document.createElement('span');
                            sr.className = 'screen-reader-text';
                            sr.textContent = mark;
                            holder.appendChild(icon);
                            holder.appendChild(sr);
                        }
                    }
                });
            });
        },

        /**
         * Mark one entry, the section or group being read. The one clicked,
         * until the person scrolls by hand. At the top of the page, or on a
         * page too short to scroll (every section folded), the first one,
         * which is where the tab starts. Scrolling, the last heading that went
         * past the top of the window; and at the very end of the page, where
         * the last headings can never get there, the last one in view.
         */
        spy: function() {
            if (!this.$nav) {
                return;
            }
            var here = this.forced || null;
            if (!here) {
                var height = window.innerHeight;
                var doc = document.documentElement;
                var scrolled = doc.scrollHeight - height > 2 && window.scrollY > 2;
                var atEnd = scrolled && window.scrollY + height >= doc.scrollHeight - 2;
                this.units.forEach(function(u) {
                    if (!u.heading.getClientRects().length) {
                        return;
                    }
                    if (!scrolled) {
                        here = here || u;
                        return;
                    }
                    var top = u.heading.getBoundingClientRect().top;
                    if (atEnd ? top < height : (top <= 120 || !here)) {
                        here = u;
                    }
                });
            }
            this.units.forEach(function(u) {
                if (!u.$link) {
                    return;
                }
                var is = u === here;
                u.$link.toggleClass('is-here', is);
                if (is) {
                    u.$link.attr('aria-current', 'true');
                } else {
                    u.$link.removeAttr('aria-current');
                }
            });
        },

        /** Open whatever folded unit holds an element, so a link can land on it. */
        reveal: function(el) {
            if (!el || !this.units.length) {
                return;
            }
            var self = this;
            var changed = false;
            this.units.forEach(function(u) {
                var holds = u.heading === el || $.contains(u.el, el) || u.members.some(function(m) {
                    return m === el || $.contains(m, el);
                });
                if (holds && !u.open) {
                    self.setOpen(u, true, true);
                    changed = true;
                }
            });
            if (changed) {
                this.paintAll();
            }
        }
    };

    /* ---------------------------------------------------------------------
     * Disclosures that remember (3.0.12)
     *
     * The rows of the self-protection box and Security Check (its detailed
     * breakdown and each category) open and close as before; this only
     * remembers it in this browser, like the folding sections. Without
     * JavaScript they still work, as plain details.
     *
     * A critical row of the self-protection box is left as the page sends it,
     * every time: what needs doing now is never hidden by a choice made
     * before (the rule of the folding sections for an error). A row is
     * remembered by what it says (title, count, severity), so a different
     * finding starts as the page sends it.
     * ------------------------------------------------------------------ */
    var VigilanteRemember = {

        get: function(key) {
            try {
                return window.localStorage.getItem(key);
            } catch (e) {
                return null;
            }
        },

        set: function(key, value) {
            try {
                window.localStorage.setItem(key, value);
            } catch (e) { /* private mode: it just is not remembered */ }
        },

        init: function() {
            var self = this;

            $('details.vigilante-self-case').each(function() {
                if ($(this).hasClass('vigilante-self-case--critical')) {
                    return;
                }
                var summary = $(this).children('summary').text().replace(/\s+/g, ' ').trim();
                var key = 'vigilanteSelfCase:' + VigilanteFold.slug(summary) + ':' + summary.length;
                var stored = self.get(key);
                if ('open' === stored) {
                    this.open = true;
                } else if ('closed' === stored) {
                    this.open = false;
                }
                $(this).on('toggle', function() {
                    self.set(key, this.open ? 'open' : 'closed');
                });
            });

            $('details.vigilante-analyzer-category[data-category]').each(function() {
                var key = 'vigilanteAnalyzerCategory:' + $(this).attr('data-category');
                var stored = self.get(key);
                if ('open' === stored) {
                    this.open = true;
                } else if ('closed' === stored) {
                    this.open = false;
                }
                $(this).on('toggle', function() {
                    self.set(key, this.open ? 'open' : 'closed');
                });
            });
        }
    };

    /* ---------------------------------------------------------------------
     * Security Analyzer (Dashboard widget) — v2.1.0
     * ------------------------------------------------------------------ */

    var VigilanteAnalyzer = {

        $root: null,

        init: function() {
            this.$root = $('#vigilante-analyzer');
            if (!this.$root.length) {
                // The network admin of a migrated network has only the weekly
                // settings, in Network sites (G15 of 3.1.0), saved the same way.
                var $networkWeekly = $('#vigilante-section-network-weekly');
                if ($networkWeekly.length) {
                    this.$root = $networkWeekly;
                    $(document).on('change',
                        '.vigilante-analyzer-weekly input[type="checkbox"]',
                        this.handleSettingsChange.bind(this));
                }
                // Widget not present on this page — still run hash focus in case a fix link was followed.
                this.hashFocusFlash();
                return;
            }

            // Scan button — 2-phase AJAX.
            $(document).on('click', '#vigilante-analyzer-scan', this.handleScan.bind(this));

            // Expand/collapse detailed breakdown.
            $(document).on('click', '.vigilante-analyzer-toggle', this.handleToggleDetails.bind(this));

            // Save weekly cron + email toggle on change.
            $(document).on('change',
                '.vigilante-analyzer-weekly input[type="checkbox"]',
                this.handleSettingsChange.bind(this));

            // Open as it was left last time in this browser.
            if ('open' === VigilanteRemember.get('vigilanteAnalyzerDetails')) {
                this.expandDetails(true);
            }

            // Pulse the row we landed on if we came from a fix link.
            this.hashFocusFlash();

            // Upgrade the server-rendered SVG (no-op if already correct).
            this.renderSparklineFromData();
        },

        /**
         * Kick off a scan. Phase 'fast' first for instant feedback, then 'slow' for remote checks.
         */
        handleScan: function(e) {
            e.preventDefault();
            if (this.isScanning) {
                return;
            }
            this.isScanning = true;

            var $btn = $('#vigilante-analyzer-scan');
            var originalHtml = $btn.html();
            $btn.data('original-html', originalHtml);
            $btn.prop('disabled', true)
                .html('<span class="dashicons dashicons-update vigilante-analyzer-spin"></span> '
                    + (vigilanteAdmin.strings.analyzerFastPhase || 'Running fast checks…'));

            var self = this;

            // Expand the details section so the user sees results pour in.
            this.expandDetails(true);

            this.runScanPhase('fast')
                .done(function(fastReport) {
                    self.applyReport(fastReport);
                    $btn.html('<span class="dashicons dashicons-update vigilante-analyzer-spin"></span> '
                        + (vigilanteAdmin.strings.analyzerSlowPhase || 'Running remote checks…'));

                    self.runScanPhase('slow')
                        .done(function(slowReport) {
                            self.applyReport(slowReport);
                            if (typeof Vigilante_Admin !== 'undefined' && Vigilante_Admin.showNotice) {
                                Vigilante_Admin.showNotice('success',
                                    vigilanteAdmin.strings.analyzerScanComplete || 'Security scan complete.');
                            }
                        })
                        .fail(function(msg) {
                            if (typeof Vigilante_Admin !== 'undefined' && Vigilante_Admin.showNotice) {
                                Vigilante_Admin.showNotice('error',
                                    msg || vigilanteAdmin.strings.analyzerScanFailed || 'Security scan failed.');
                            }
                        })
                        .always(function() {
                            $btn.prop('disabled', false).html($btn.data('original-html') || originalHtml);
                            self.isScanning = false;
                        });
                })
                .fail(function(msg) {
                    $btn.prop('disabled', false).html($btn.data('original-html') || originalHtml);
                    self.isScanning = false;
                    if (typeof Vigilante_Admin !== 'undefined' && Vigilante_Admin.showNotice) {
                        Vigilante_Admin.showNotice('error',
                            msg || vigilanteAdmin.strings.analyzerScanFailed || 'Security scan failed.');
                    }
                });
        },

        runScanPhase: function(phase) {
            var deferred = $.Deferred();
            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                timeout: 60000,
                data: {
                    action: 'vigilante_analyzer_run',
                    nonce: vigilanteAdmin.nonce,
                    phase: phase
                }
            }).done(function(response) {
                if (response && response.success) {
                    deferred.resolve(response.data);
                } else {
                    deferred.reject(response && response.data ? response.data : null);
                }
            }).fail(function(xhr, status, err) {
                deferred.reject(err || status);
            });
            return deferred.promise();
        },

        /**
         * Map a 0-100 score percentage to a quality tag {label, slug}, mirroring
         * Vigilante_SA_Helpers::grade_for_score() in PHP: A only at 100, B from
         * 85, C from 70, D from 50, E below. Change one, change the other.
         */
        qualityTag: function(pct) {
            pct = Math.max(0, Math.min(100, parseInt(pct, 10) || 0));
            var s = vigilanteAdmin.strings || {};
            if (pct === 100) { return { label: s.analyzerQualityExcellent || 'Excellent', slug: 'a' }; }
            if (pct >= 85)   { return { label: s.analyzerQualityGood      || 'Good',      slug: 'b' }; }
            if (pct >= 70)   { return { label: s.analyzerQualityFair      || 'Fair',      slug: 'c' }; }
            if (pct >= 50)   { return { label: s.analyzerQualityPoor      || 'Poor',      slug: 'd' }; }
            return { label: s.analyzerQualityCritical || 'Critical', slug: 'e' };
        },

        /**
         * Swap a {a,b,c,d,e} slug modifier class on an element.
         */
        setQualityClass: function($el, baseClass, slug) {
            $el.removeClass(function(i, cls) {
                return (cls.match(new RegExp('(^|\\s)' + baseClass + '-(?:[abcde]|info)(?=\\s|$)', 'g')) || []).join(' ');
            });
            $el.addClass(baseClass + '-' + slug);
        },

        /**
         * Merge a phase report into the widget DOM.
         */
        applyReport: function(report) {
            if (!report || typeof report !== 'object') {
                return;
            }
            var $root = this.$root;
            var self  = this;

            // Overall pass/warn/fail counts (summary).
            if (report.counts && typeof report.counts === 'object') {
                $root.find('[data-role="pass"]').text(report.counts.pass || 0);
                $root.find('[data-role="warn"]').text(report.counts.warn || 0);
                $root.find('[data-role="fail"]').text(report.counts.fail || 0);

                // Left out of the score, so it is said: shown only when there is any.
                var skipped = parseInt(report.counts.skip, 10) || 0;
                $root.find('[data-role="skip"]').text(skipped);
                $root.find('[data-role="skip-wrap"]').prop('hidden', skipped < 1);
            }

            // The note that says the score comes from an earlier scan, capped
            // by what self-protection found then, goes once a new scan is not
            // capped: it asks for a new scan, and it stayed after running it.
            if (report.categories && report.capped_by !== 'self_integrity') {
                $root.find('.vigilante-analyzer-capped[data-why="stored"]').remove();
            }

            // Main score circle + quality tag.
            if (report.grade) {
                var $card   = $root.find('.vigilante-analyzer-score-card');
                var $circle = $card.find('.vigilante-score-circle');
                var gradeLc = String(report.grade).toLowerCase();
                var scoreN  = parseInt(report.score, 10) || 0;

                if (!$circle.length || $circle.hasClass('vigilante-grade-empty')) {
                    $circle.remove();
                    $card.prepend(
                        '<div class="vigilante-score-circle vigilante-grade-'
                        + this.escAttr(gradeLc)
                        + '">'
                        + '<span class="vigilante-grade">' + this.esc(report.grade) + '</span>'
                        + '<span class="vigilante-score-text">' + this.esc(scoreN) + '%</span>'
                        + '</div>'
                    );
                } else {
                    $circle.removeClass(function(i, cls) {
                        return (cls.match(/(^|\s)vigilante-grade-\S+/g) || []).join(' ');
                    }).addClass('vigilante-grade-' + gradeLc);
                    $circle.find('.vigilante-grade').text(report.grade);
                    $circle.find('.vigilante-score-text').text(scoreN + '%');
                }

                // Quality tag in the score card.
                var quality = this.qualityTag(scoreN);
                var $tag    = $root.find('[data-role="quality-tag"]');
                if ($tag.length) {
                    this.setQualityClass($tag, 'vigilante-analyzer-quality', quality.slug);
                    $tag.text(quality.label);
                }
            }

            // "Last scan" label in the header.
            if (report.ran_at) {
                var $ranAt   = $root.find('[data-role="ran-at"]');
                var justNow  = vigilanteAdmin.strings.analyzerLastScanJustNow
                    || 'Last scan just now';
                $ranAt.html(
                    '<span class="dashicons dashicons-clock" aria-hidden="true"></span>'
                    + this.esc(justNow)
                );
                // A scan just ran, so the weekly check of this site is no
                // longer late (3.1.0).
                $root.find('[data-role="overdue"]').remove();
            }

            // Per-category rows: quality pill, state counts, score, bar, and check rows.
            if (report.categories && typeof report.categories === 'object') {
                $.each(report.categories, function(slug, cat) {
                    var $cat = $root.find('.vigilante-analyzer-category[data-category="' + slug + '"]');
                    if (!$cat.length) {
                        return;
                    }

                    var infoOnly = $cat.attr('data-info-only') === '1';
                    var counts   = (cat.counts && typeof cat.counts === 'object') ? cat.counts : {};

                    if (!infoOnly) {
                        var earned = parseInt(cat.earned, 10) || 0;
                        var max    = parseInt(cat.max, 10) || 0;
                        var pct    = max > 0 ? Math.round((earned / max) * 100) : 0;
                        var cq     = self.qualityTag(pct);
                        var ran    = Array.isArray(cat.checks) && cat.checks.length > 0;

                        // Checks ran and none of them could be scored: not a zero.
                        if (ran && max === 0) {
                            cq = {
                                label: (vigilanteAdmin.strings && vigilanteAdmin.strings.analyzerNotMeasured) || 'Not measured',
                                slug: 'info'
                            };
                        }

                        $cat.find('[data-role="earned"]').text(earned);
                        // The server adds the maximum up from the checks that
                        // scored, so it changes from one scan to the next.
                        if (ran) {
                            $cat.find('[data-role="max"]').text(max);
                        }

                        var $catQuality = $cat.find('[data-role="category-quality"]');
                        if ($catQuality.length) {
                            self.setQualityClass($catQuality, 'vigilante-analyzer-quality', cq.slug);
                            // Update only the label span; the pill also contains the
                            // "X/Y tests" counter so a blanket .text() would wipe it.
                            var $label = $catQuality.find('[data-role="category-quality-label"]');
                            if ($label.length) {
                                $label.text(cq.label);
                            } else {
                                $catQuality.text(cq.label);
                            }
                        }

                        // "X/Y tests" inside the pill. Total is everything that
                        // scores (pass + warn + fail), info/skip are excluded
                        // because they don't move the category score.
                        var $tests = $cat.find('[data-role="category-tests"]');
                        if ($tests.length) {
                            var passed = parseInt(counts.pass, 10) || 0;
                            var total  = passed
                                       + (parseInt(counts.warn, 10) || 0)
                                       + (parseInt(counts.fail, 10) || 0);
                            var tpl = (vigilanteAdmin.strings && vigilanteAdmin.strings.testsCounter)
                                      || '%1$d/%2$d tests';
                            $tests.text(tpl.replace('%1$d', passed).replace('%2$d', total));
                            $tests.attr('data-passed', passed);
                            $tests.attr('data-total', total);
                        }

                        // Progress bar (width + quality color).
                        var $bar = $cat.find('[data-role="category-bar"]');
                        if ($bar.length) {
                            $bar.css('width', pct + '%');
                            // Two hyphens before the slug, as the stylesheet and the server write it.
                            self.setQualityClass($bar, 'vigilante-analyzer-category-bar-fill-', cq.slug);
                        }
                    }

                    // State counts — show each chip only when count > 0.
                    // Info-only categories (like reputation) also show an info count.
                    self.updateCategoryState($cat, 'pass', parseInt(counts.pass, 10) || 0);
                    self.updateCategoryState($cat, 'warn', parseInt(counts.warn, 10) || 0);
                    self.updateCategoryState($cat, 'fail', parseInt(counts.fail, 10) || 0);
                    if (infoOnly) {
                        self.updateCategoryState($cat, 'info', parseInt(counts.info, 10) || 0);
                        // Info-only categories replace the progress bar with a status pill
                        // ("All clear" when nothing actionable, "N findings" otherwise).
                        self.updateInfoStatus($cat, counts);
                    }

                    // Replace the check rows only for checks this phase actually returned.
                    if (cat.checks && cat.checks.length) {
                        var $list = $cat.find('[data-role="check-list"]');
                        $list.find('.vigilante-analyzer-check-empty').remove();

                        $.each(cat.checks, function(i, check) {
                            var $existing = $list.find('[data-check-id="' + check.id + '"]');
                            var html = self.renderCheckRow(check);
                            if ($existing.length) {
                                $existing.replaceWith(html);
                            } else {
                                $list.append(html);
                            }
                        });
                    }
                });
            }
        },

        /**
         * Update a per-category state chip (pass/warn/fail). Adds the chip if it doesn't
         * exist yet, updates its number, or removes it when the count is zero.
         */
        updateCategoryState: function($cat, state, count) {
            var $wrap = $cat.find('[data-role="category-states"]');
            if (!$wrap.length) {
                return;
            }
            var selector = '.vigilante-analyzer-category-state--' + state;
            var $chip    = $wrap.find(selector);

            if (count > 0) {
                if (!$chip.length) {
                    var iconMap = { pass: 'yes', warn: 'warning', fail: 'no', info: 'info-outline' };
                    var titleMap = {
                        pass: 'Passing',
                        warn: 'Warning',
                        fail: 'Failing',
                        info: 'Informational'
                    };
                    var title = titleMap[state] || '';
                    $chip = $(
                        '<span class="vigilante-analyzer-category-state vigilante-analyzer-category-state--'
                        + state + '" title="' + this.escAttr(title) + '">'
                        + '<span data-role="state-' + state + '">0</span>'
                        + '<span class="dashicons dashicons-' + iconMap[state] + '" aria-hidden="true"></span>'
                        + '</span>'
                    );
                    // Keep order: pass → warn → fail → info.
                    if (state === 'pass') {
                        $wrap.prepend($chip);
                    } else if (state === 'warn') {
                        var $passChip = $wrap.find('.vigilante-analyzer-category-state--pass');
                        if ($passChip.length) { $chip.insertAfter($passChip); } else { $wrap.prepend($chip); }
                    } else if (state === 'fail') {
                        var $infoChip = $wrap.find('.vigilante-analyzer-category-state--info');
                        if ($infoChip.length) { $chip.insertBefore($infoChip); } else { $wrap.append($chip); }
                    } else {
                        $wrap.append($chip);
                    }
                }
                $chip.find('[data-role="state-' + state + '"]').text(count);
            } else if ($chip.length) {
                $chip.remove();
            }
        },

        /**
         * Refresh the "All clear" / "N findings" pill for an info-only category.
         * Runs after a scan replaces the counts on the server side.
         */
        updateInfoStatus: function($cat, counts) {
            var $status = $cat.find('[data-role="info-status"]');
            if (!$status.length) {
                return;
            }
            var warnN  = parseInt(counts.warn, 10) || 0;
            var failN  = parseInt(counts.fail, 10) || 0;
            var issues = warnN + failN;
            var strings = (vigilanteAdmin && vigilanteAdmin.strings) || {};

            if (issues > 0) {
                var template = strings.analyzerInfoFindings || '%d findings';
                var label    = template.replace('%d', issues);
                $status
                    .removeClass('vigilante-analyzer-category-status--clear')
                    .addClass('vigilante-analyzer-category-status--attention')
                    .html(
                        '<span class="dashicons dashicons-warning" aria-hidden="true"></span>'
                        + this.esc(label)
                    );
            } else {
                var clear = strings.analyzerInfoAllClear || 'All clear';
                $status
                    .removeClass('vigilante-analyzer-category-status--attention')
                    .addClass('vigilante-analyzer-category-status--clear')
                    .html(
                        '<span class="dashicons dashicons-yes-alt" aria-hidden="true"></span>'
                        + this.esc(clear)
                    );
            }
        },

        renderCheckRow: function(check) {
            var state = check.state || 'skip';
            var icons = {
                pass: 'yes-alt',
                warn: 'warning',
                fail: 'dismiss',
                info: 'info',
                skip: 'minus'
            };
            var icon = icons[state] || 'minus';

            var scoreHtml = '';
            var max = parseInt(check.max, 10) || 0;
            if (max > 0 && state !== 'info' && state !== 'skip') {
                scoreHtml = '<span class="vigilante-analyzer-check-score">'
                    + this.esc((parseInt(check.score, 10) || 0) + '/' + max)
                    + '</span>';
            }

            var fixHtml = '';
            if (check.fix_link && (state === 'fail' || state === 'warn')) {
                fixHtml = '<a href="' + this.escAttr(check.fix_link) + '" class="vigilante-analyzer-fix-link">'
                    + this.esc(vigilanteAdmin.strings.analyzerGoToSetting || 'Go to setting')
                    + '<span class="vigilante-analyzer-fix-arrow" aria-hidden="true">&rarr;</span></a>';
            } else if (check.fix_link && state === 'info') {
                var isExt = /^https?:\/\//i.test(check.fix_link);
                fixHtml = '<a href="' + this.escAttr(check.fix_link) + '" class="vigilante-analyzer-fix-link"'
                    + (isExt ? ' target="_blank" rel="noopener noreferrer"' : '') + '>'
                    + this.esc(vigilanteAdmin.strings.analyzerLearnMore || 'Learn more')
                    + '<span class="vigilante-analyzer-fix-arrow" aria-hidden="true">&rarr;</span></a>';
            }

            var detailHtml = '';
            if (check.detail) {
                detailHtml = '<p class="vigilante-analyzer-check-detail">' + this.esc(check.detail) + '</p>';
            }

            return '<li class="vigilante-analyzer-check vigilante-analyzer-check--' + this.escAttr(state) + '"'
                + ' data-check-id="' + this.escAttr(check.id || '') + '">'
                + '<span class="vigilante-analyzer-check-icon dashicons dashicons-' + this.escAttr(icon) + '" aria-hidden="true"></span>'
                + '<div class="vigilante-analyzer-check-body">'
                + '<div class="vigilante-analyzer-check-label">'
                + '<span>' + this.esc(check.label || '') + '</span>'
                + scoreHtml
                + '</div>'
                + detailHtml
                + fixHtml
                + '</div>'
                + '</li>';
        },

        /**
         * Expand or collapse the detailed breakdown section.
         */
        handleToggleDetails: function(e) {
            e.preventDefault();
            var $btn = $(e.currentTarget);
            var expanded = $btn.attr('aria-expanded') === 'true';
            this.expandDetails(!expanded);
            // Remembered in this browser (3.0.12), like the folding sections.
            VigilanteRemember.set('vigilanteAnalyzerDetails', expanded ? 'closed' : 'open');
        },

        expandDetails: function(expand) {
            var $btn = this.$root.find('.vigilante-analyzer-toggle');
            var $details = this.$root.find('.vigilante-analyzer-details');
            var show = !!expand;

            $btn.attr('aria-expanded', show ? 'true' : 'false');

            var label = show
                ? (vigilanteAdmin.strings.analyzerHideDetails || 'Hide detailed breakdown')
                : (vigilanteAdmin.strings.analyzerShowDetails || 'Show detailed breakdown');

            // Preserve the chevron element; only swap the label text.
            var $chevron = $btn.find('.vigilante-analyzer-toggle-chevron').detach();
            if (!$chevron.length) {
                $chevron = $('<span class="vigilante-analyzer-toggle-chevron" aria-hidden="true"></span>');
            }
            $btn.text(label).append(' ').append($chevron);

            if (show) {
                $details.removeAttr('hidden');
            } else {
                $details.attr('hidden', 'hidden');
            }
        },

        /**
         * Auto-save weekly scan + email toggles.
         */
        handleSettingsChange: function(e) {
            var $input = $(e.currentTarget);
            var $weekly = this.$root.find('input[name="security_analyzer[weekly_scan_enabled]"]');
            var $email = this.$root.find('input[name="security_analyzer[email_on_regression]"]');

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_analyzer_save_settings',
                    nonce: vigilanteAdmin.nonce,
                    weekly_scan_enabled: $weekly.is(':checked') ? 1 : 0,
                    email_on_regression: $email.is(':checked') ? 1 : 0
                },
                success: function(response) {
                    if (response && response.success) {
                        if (typeof Vigilante_Admin !== 'undefined' && Vigilante_Admin.showNotice) {
                            Vigilante_Admin.showNotice('success',
                                vigilanteAdmin.strings.analyzerSettingsSaved || 'Analyzer settings saved.');
                        }
                    } else {
                        if (typeof Vigilante_Admin !== 'undefined' && Vigilante_Admin.showNotice) {
                            Vigilante_Admin.showNotice('error',
                                (response && response.data) || vigilanteAdmin.strings.error);
                        }
                        $input.prop('checked', !$input.is(':checked'));
                    }
                },
                error: function() {
                    if (typeof Vigilante_Admin !== 'undefined' && Vigilante_Admin.showNotice) {
                        Vigilante_Admin.showNotice('error', vigilanteAdmin.strings.error);
                    }
                    $input.prop('checked', !$input.is(':checked'));
                }
            });
        },

        /**
         * Re-render the sparkline from data-points (no-op if no points).
         */
        renderSparklineFromData: function() {
            var $wrap = this.$root.find('[data-role="sparkline"]');
            if (!$wrap.length) {
                return;
            }
            var raw = $wrap.attr('data-points');
            if (!raw) {
                return;
            }
            try {
                var points = JSON.parse(raw);
                if (!points || points.length < 2) {
                    return;
                }
                // Only regenerate if the SVG is missing (e.g. server gave empty markup).
                if (!$wrap.find('svg').length) {
                    $wrap.html(this.buildSparklineSvg(points));
                }
                this.attachSparklineHotspots($wrap, points);
            } catch (err) { /* ignore parse errors */ }
        },

        /**
         * Inject invisible hot-spots over each sparkline point and wire up a tooltip
         * that shows the score on hover/focus.
         */
        attachSparklineHotspots: function($wrap, points) {
            if (!points || points.length < 2) {
                return;
            }
            // Idempotent: clear any previous hot-spots/tooltip first.
            $wrap.find('.vigilante-analyzer-sparkline-dot, .vigilante-analyzer-sparkline-tooltip').remove();

            var SVG_W = 280, SVG_H = 60, PAD = 4;
            var usableW = SVG_W - PAD * 2;
            var usableH = SVG_H - PAD * 2;
            var step = usableW / Math.max(1, points.length - 1);
            var max = 100;

            var $tooltip = $('<div class="vigilante-analyzer-sparkline-tooltip" aria-hidden="true"></div>');
            $wrap.append($tooltip);

            for (var i = 0; i < points.length; i++) {
                var x = PAD + (i * step);
                var y = PAD + (usableH - ((points[i] / max) * usableH));
                var xPct = (x / SVG_W) * 100;
                var yPct = (y / SVG_H) * 100;

                var $dot = $('<button type="button" class="vigilante-analyzer-sparkline-dot"></button>')
                    .css({ left: xPct + '%', top: yPct + '%' })
                    .attr('data-score', points[i])
                    .attr('data-index', i)
                    .attr('aria-label', String(points[i]));
                $wrap.append($dot);
            }

            $wrap.off('.vigSpark');
            $wrap.on('mouseenter.vigSpark focus.vigSpark', '.vigilante-analyzer-sparkline-dot', function() {
                var $dot = $(this);
                $tooltip
                    .text($dot.attr('data-score'))
                    .css({ left: $dot.css('left'), top: $dot.css('top') })
                    .addClass('is-visible');
            });
            $wrap.on('mouseleave.vigSpark blur.vigSpark', '.vigilante-analyzer-sparkline-dot', function() {
                $tooltip.removeClass('is-visible');
            });
        },

        buildSparklineSvg: function(points) {
            var width = 280;
            var height = 60;
            var padding = 4;
            var usableW = width - (padding * 2);
            var usableH = height - (padding * 2);
            var count = points.length;
            var step = usableW / Math.max(1, count - 1);
            var max = 100;

            var coords = [];
            for (var i = 0; i < count; i++) {
                var x = padding + (i * step);
                var y = padding + (usableH - ((points[i] / max) * usableH));
                coords.push(x.toFixed(2) + ',' + y.toFixed(2));
            }
            var path = 'M ' + coords.join(' L ');
            var lastX = padding + ((count - 1) * step);
            var lastY = padding + (usableH - ((points[count - 1] / max) * usableH));

            return '<svg viewBox="0 0 ' + width + ' ' + height + '" preserveAspectRatio="none" '
                + 'role="img" focusable="false">'
                + '<path d="' + path + '" fill="none" stroke="currentColor" '
                + 'stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>'
                + '<circle cx="' + lastX.toFixed(2) + '" cy="' + lastY.toFixed(2) + '" r="3" fill="currentColor"/>'
                + '</svg>';
        },

        /**
         * When landing on a fix link (#field-*, #vigilante-section-* or any
         * other #vigilante-* target), scroll smoothly and flash-highlight it.
         *
         * The pattern used to name the two families literally, which left the
         * one anchor that follows neither out in the cold: the weekly report
         * email links to #vigilante-analyzer, so that link landed on the
         * dashboard with no scroll and no flash. Widened in 2.11.1 to the
         * whole vigilante- prefix, which is still narrow enough that a hash
         * written by anything else on the page cannot reach the selector.
         */
        hashFocusFlash: function() {
            var hash = window.location.hash;
            if (!hash || hash.length < 2) {
                return;
            }
            // Accept field anchors and every anchor the plugin owns.
            if (!/^#(?:field-|vigilante-)/.test(hash)) {
                return;
            }

            setTimeout(function() {
                var $target;
                try {
                    $target = $(hash);
                } catch (err) { return; }
                if (!$target || !$target.length) {
                    return;
                }

                // A folded section or group that holds the target opens
                // first (3.0.12): scrolling to something hidden goes nowhere.
                VigilanteFold.reveal($target[0]);

                // Scroll to it smoothly.
                if ('scrollIntoView' in $target[0]) {
                    $target[0].scrollIntoView({ behavior: 'smooth', block: 'center' });
                }

                // Flash — remove any previous flash first.
                $('.vigilante-focus-flash').removeClass('vigilante-focus-flash');
                $target.addClass('vigilante-focus-flash');
                setTimeout(function() {
                    $target.removeClass('vigilante-focus-flash');
                }, 1800);

                // And once more when everything has loaded: anything that
                // changes height above the target (images, notices, the admin
                // bar on a narrow screen) moves it after the first scroll, and
                // then the link looks like it only opened the tab.
                $(window).one('load', function() {
                    if ($target[0] && 'scrollIntoView' in $target[0]) {
                        $target[0].scrollIntoView({ behavior: 'smooth', block: 'center' });
                    }
                });
            }, 150);
        },

        /** Escape text for HTML. */
        esc: function(str) {
            return String(str == null ? '' : str)
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;')
                .replace(/'/g, '&#039;');
        },

        /** Escape text for HTML attribute. */
        escAttr: function(str) {
            return this.esc(str);
        }
    };

    // Initialize on document ready
    $(document).ready(function() {
        Vigilante_Admin.init();
        VigilanteFold.init();
        VigilanteRemember.init();
        Vigilante_Admin.initPasswordReset();
        Vigilante_Admin.initUserApproval();
        Vigilante_Admin.initSessionManagement();
        VigilanteAnalyzer.init();

        // Shared "Send test email" button (Notification settings, File Integrity, Audit Alerts).
        $(document).on('click', '.vigilante-test-email-btn', function(e) {
            e.preventDefault();
            var $btn = $(this);
            var $result = $btn.siblings('.vigilante-test-email-result');
            var original = $btn.data('original-text') || $btn.text();
            $btn.prop('disabled', true).text(vigilanteAdmin.strings.sendingTest || 'Sending...');
            $result.text('').css('color', '');
            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: 'vigilante_send_test_email',
                    nonce: vigilanteAdmin.nonce
                },
                success: function(response) {
                    if (response && response.success) {
                        $result.css('color', '#00a32a').text((response.data && response.data.message) || '');
                    } else {
                        $result.css('color', '#d63638').text((response && response.data && response.data.message) || vigilanteAdmin.strings.error);
                    }
                },
                error: function() {
                    $result.css('color', '#d63638').text(vigilanteAdmin.strings.error);
                },
                complete: function() {
                    $btn.prop('disabled', false).text(original);
                }
            });
        });
    });

    /**
     * Security Headers settings recovery (2.10.0).
     *
     * Both buttons are disabled together while the request is in flight, so a
     * second click cannot fire a second restore. The page reloads afterwards
     * because the whole tab is rendered from the settings that just changed.
     */
    $(function() {
        var SELECTOR = '#vigilante-recovery-restore, #vigilante-recovery-dismiss';

        function recoveryRun(action) {
            $(SELECTOR).prop('disabled', true);

            $.ajax({
                url: vigilanteAdmin.ajaxUrl,
                type: 'POST',
                data: {
                    action: action,
                    nonce: vigilanteAdmin.nonce
                },
                success: function(response) {
                    if (response.success) {
                        Vigilante_Admin.showNotice('success', response.data);
                        setTimeout(function() {
                            location.reload();
                        }, 1200);
                        return;
                    }

                    Vigilante_Admin.showNotice('error', response.data);
                    $(SELECTOR).prop('disabled', false);
                },
                error: function() {
                    Vigilante_Admin.showNotice('error', vigilanteAdmin.strings.error);
                    $(SELECTOR).prop('disabled', false);
                }
            });
        }

        $(document).on('click', '#vigilante-recovery-restore', function(e) {
            e.preventDefault();
            recoveryRun('vigilante_headers_recovery_restore');
        });

        $(document).on('click', '#vigilante-recovery-dismiss', function(e) {
            e.preventDefault();
            recoveryRun('vigilante_headers_recovery_dismiss');
        });

        $(document).on('click', '#vigilante-recovery-undo', function(e) {
            e.preventDefault();
            $(this).prop('disabled', true);
            recoveryRun('vigilante_headers_recovery_undo');
        });
    });

})(jQuery);