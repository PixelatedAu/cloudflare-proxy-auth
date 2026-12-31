<?php
/**
 * Admin form handlers.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

use Pixelated\OriginLock\Access;
use Pixelated\OriginLock\AutoUpdates;
use Pixelated\OriginLock\Cloudflare\ApiClient;
use Pixelated\OriginLock\Cloudflare\Connector;
use Pixelated\OriginLock\Cloudflare\Detector;
use Pixelated\OriginLock\Cloudflare\Fixes;
use Pixelated\OriginLock\Cloudflare\IpRanges;
use Pixelated\OriginLock\Cloudflare\TransformRule;
use Pixelated\OriginLock\Configurator;
use Pixelated\OriginLock\Cloudflare\Activity;
use Pixelated\OriginLock\Cloudflare\EventFilter;
use Pixelated\OriginLock\Errors\ErrorCatalog;
use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\Htaccess;
use Pixelated\OriginLock\HtaccessDebug;
use Pixelated\OriginLock\KeyManager;
use Pixelated\OriginLock\Logger;
use Pixelated\OriginLock\LoginRecord;
use Pixelated\OriginLock\Notices;
use Pixelated\OriginLock\Pause;
use Pixelated\OriginLock\Scheduler;
use Pixelated\OriginLock\Settings;
use Pixelated\OriginLock\Transfer;

/**
 * Handles every admin form via admin-post.php. Each handler runs inside a
 * wrapper that checks the nonce and capability, catches every error and
 * turns it into a plain-language message.
 */
final class Actions {

	/**
	 * Action name => handler method.
	 *
	 * @var array<string, string>
	 */
	private const ACTIONS = array(
		'pxol_detect'            => 'detect',
		'pxol_save_settings'     => 'save_settings',
		'pxol_generate_key'      => 'generate_key',
		'pxol_save_token'        => 'save_token',
		'pxol_forget_token'      => 'forget_token',
		'pxol_cf_test'           => 'cf_test',
		'pxol_cf_deploy'         => 'cf_deploy',
		'pxol_rotate_now'        => 'rotate_now',
		'pxol_apply'             => 'apply',
		'pxol_refresh_ips'       => 'refresh_ips',
		'pxol_accept_ips'        => 'accept_ips',
		'pxol_restore_htaccess'  => 'restore_htaccess',
		'pxol_purge_logs'        => 'purge_logs',
		'pxol_clear_logs'        => 'clear_logs',
		'pxol_dismiss'           => 'dismiss',
		'pxol_hint'              => 'hint',
		'pxol_wizard'            => 'wizard',
		'pxol_pause'             => 'pause',
		'pxol_resume'            => 'resume',
		'pxol_auto_updates'      => 'auto_updates',
		'pxol_htaccess_debug'    => 'htaccess_debug',
		'pxol_refresh_activity'  => 'refresh_activity',
		'pxol_check_visibility'  => 'check_visibility',
		'pxol_event_visibility'  => 'event_visibility',
		'pxol_fix_review'        => 'fix_review',
		'pxol_fix_token'         => 'fix_token',
		'pxol_fix_forget'        => 'fix_forget',
		'pxol_fix_apply'         => 'fix_apply',
		'pxol_fix_undo'          => 'fix_undo',
		'pxol_fix_cancel'        => 'fix_cancel',
		'pxol_check_permissions' => 'check_permissions',
		'pxol_export'            => 'export',
		'pxol_import_review'     => 'import_review',
		'pxol_import_apply'      => 'import_apply',
		'pxol_import_cancel'     => 'import_cancel',
	);

	/**
	 * Settings that change what is blocked; changing them while protection
	 * is on re-applies the configuration (and rolls back on failure).
	 */
	private const PROTECTION_FIELDS = array( 'method', 'layer', 'server_ips', 'header_name' );

	/**
	 * Register admin-post handlers.
	 */
	public static function register(): void {
		add_action( 'wp_ajax_pxol_connect', array( self::class, 'connect_ajax' ) );
		add_action( 'wp_ajax_pxol_hint', array( self::class, 'hint_ajax' ) );
		add_action( 'wp_ajax_pxol_check_visibility', array( self::class, 'check_visibility_ajax' ) );
		add_action( 'wp_ajax_pxol_event_visibility', array( self::class, 'event_visibility_ajax' ) );
		add_action( 'wp_ajax_pxol_event_rule', array( self::class, 'event_rule_ajax' ) );
		add_action( 'wp_ajax_pxol_refresh_latest', array( self::class, 'refresh_latest_ajax' ) );
		add_action( 'wp_ajax_pxol_lookup_ray', array( self::class, 'lookup_ray_ajax' ) );
		foreach ( self::ACTIONS as $action => $method ) {
			add_action(
				'admin_post_' . $action,
				static function () use ( $action, $method ) {
					self::dispatch( $action, $method );
				}
			);
		}
	}

	/**
	 * Nonce field and action input for a form.
	 *
	 * @param string $action Action name.
	 */
	public static function fields( string $action ): void {
		echo '<input type="hidden" name="action" value="' . esc_attr( $action ) . '">';
		wp_nonce_field( $action, '_pxol_nonce' );
	}

	/**
	 * Check, run, catch, redirect.
	 *
	 * @param string $action Action name.
	 * @param string $method Handler.
	 */
	private static function dispatch( string $action, string $method ): void {
		if ( ! Access::current_user_can() ) {
			Logger::log( Logger::WARNING, Logger::CH_ACCESS, 'A user without access tried to use Origin Lock.', array( 'action' => $action ) );
			wp_die( esc_html__( 'You are not allowed to manage Origin Lock.', 'pixelated-origin-lock' ), 403 );
		}
		$redirect = self::return_url();
		if ( ! isset( $_POST['_pxol_nonce'] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['_pxol_nonce'] ) ), $action ) ) {
			Notices::flash( 'error', 'invalid_request' );
			wp_safe_redirect( $redirect );
			exit;
		}

		try {
			$override = self::$method();
			if ( is_string( $override ) && '' !== $override ) {
				$redirect = $override;
			}
		} catch ( OriginLockException $e ) {
			Notices::flash_exception( $e, Logger::CH_SETUP );
		} catch ( \Throwable $e ) {
			Notices::flash_exception( $e, Logger::CH_SYSTEM );
		}
		wp_safe_redirect( $redirect );
		exit;
	}

	/**
	 * Hide a security check that does not apply to this site, or show it again.
	 */
	private static function check_visibility(): void {
		$id   = isset( $_POST['pxol_check'] ) ? sanitize_key( wp_unslash( $_POST['pxol_check'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Checked in dispatch().
		$hide = ! empty( $_POST['pxol_hide'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Checked in dispatch().
		\Pixelated\OriginLock\Cloudflare\SecurityChecks::set_hidden( $id, $hide );
		Notices::flash( 'success', $hide ? __( 'The check is hidden. You can show it again under "Hidden checks".', 'pixelated-origin-lock' ) : __( 'The check is shown again.', 'pixelated-origin-lock' ) );
	}

	/**
	 * Hide a notable event and ones like it, or show it again.
	 */
	private static function event_visibility(): void {
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Checked in dispatch() or event_visibility_ajax().
		$id   = isset( $_POST['pxol_event'] ) ? sanitize_key( wp_unslash( $_POST['pxol_event'] ) ) : '';
		$hide = ! empty( $_POST['pxol_hide'] );
		$upto = isset( $_POST['pxol_upto'] ) ? absint( wp_unslash( $_POST['pxol_upto'] ) ) : 0;
		// phpcs:enable
		\Pixelated\OriginLock\Cloudflare\NotableEvents::set_hidden( $id, $hide, $upto );
	}

	/**
	 * The fix a form is about.
	 *
	 * @throws OriginLockException When there is no such fix or no connection.
	 */
	private static function fix_id(): string {
		$id = isset( $_POST[ FixPanel::PARAM ] ) ? sanitize_key( wp_unslash( $_POST[ FixPanel::PARAM ] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Checked in dispatch().
		if ( ! Fixes::supports( $id ) || ! Connector::connected() ) {
			throw new OriginLockException( 'invalid_request' );
		}
		return $id;
	}

	/**
	 * Prepare a fix and show what it will change. Changes nothing yet.
	 */
	private static function fix_review(): void {
		$id    = self::fix_id();
		$input = array();
		// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Checked in dispatch(). SecurityTxt::from_input() accepts only addresses, dates and codes; WordPress's sanitizers would remove %20 from addresses.
		$posted = isset( $_POST['pxol_txt'] ) && is_array( $_POST['pxol_txt'] ) ? wp_unslash( $_POST['pxol_txt'] ) : array();
		foreach ( $posted as $field => $text ) {
			if ( is_string( $text ) ) {
				$input[ sanitize_key( $field ) ] = substr( wp_check_invalid_utf8( $text ), 0, 2048 );
			}
		}
		// Kept first, so nothing has to be typed again when something is wrong.
		set_transient( FixPanel::draft_key(), $input, 30 * MINUTE_IN_SECONDS );
		Fixes::propose( $id, $input );
	}

	/**
	 * Keep a temporary token for the fixes.
	 */
	private static function fix_token(): void {
		$token = isset( $_POST['pxol_fix_token'] ) ? trim( sanitize_text_field( wp_unslash( $_POST['pxol_fix_token'] ) ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Checked in dispatch().
		Fixes::hold_token( self::fix_id(), $token );
		Notices::flash( 'success', __( 'The temporary token can read this domain. Nothing has been changed yet; whether it may make the change shows when you apply it.', 'pixelated-origin-lock' ) );
	}

	/**
	 * Delete the temporary token.
	 */
	private static function fix_forget(): void {
		Fixes::forget_token();
		Notices::flash( 'success', __( 'The temporary token was deleted from this site. If you did not give it an end date, delete it in Cloudflare® too.', 'pixelated-origin-lock' ) );
	}

	/**
	 * Go back from the preview to the answers.
	 */
	private static function fix_cancel(): void {
		Fixes::cancel();
	}

	/**
	 * Apply the prepared fix.
	 */
	private static function fix_apply(): void {
		$result = Fixes::apply( self::fix_id() );
		delete_transient( FixPanel::draft_key() );
		if ( ! $result['saved'] ) {
			Notices::flash( 'warning', __( 'Cloudflare® accepted the change, but reading it back gave something else. Check the setting in Cloudflare®, or undo it below.', 'pixelated-origin-lock' ) );
			return;
		}
		$text = __( 'Changed in Cloudflare®.', 'pixelated-origin-lock' ) . ' ';
		if ( true === $result['live'] ) {
			$text .= __( 'Your site already shows it.', 'pixelated-origin-lock' ) . ' ';
		} elseif ( false === $result['live'] ) {
			$text .= __( 'Your site does not show it yet, which can take a few minutes. Look at the site yourself then.', 'pixelated-origin-lock' ) . ' ';
		}
		Notices::flash( 'success', $text . __( 'Cloudflare® lists its own finding until it checks the domain again.', 'pixelated-origin-lock' ) );
	}

	/**
	 * Undo a fix.
	 */
	private static function fix_undo(): void {
		Fixes::undo( self::fix_id() );
		Notices::flash( 'success', __( 'The setting is as it was before.', 'pixelated-origin-lock' ) );
	}

	/**
	 * Why a refresh has to wait.
	 *
	 * @param int $wait Seconds.
	 */
	private static function wait_text( int $wait ): string {
		/* translators: %d: number of seconds */
		return sprintf( _n( 'This was updated less than a minute ago. You can refresh again in %d second.', 'This was updated less than a minute ago. You can refresh again in %d seconds.', $wait, 'pixelated-origin-lock' ), $wait );
	}

	/**
	 * AJAX version of refresh_activity() for "Latest": answers with the
	 * section as it now looks, with the filters in use, and Notable events.
	 */
	public static function refresh_latest_ajax(): void {
		if ( ! Access::current_user_can() || ! check_ajax_referer( 'pxol_refresh_activity', '_pxol_nonce', false ) ) {
			wp_send_json_error( null, 403 );
		}
		$wait     = Activity::refresh_wait();
		$snapshot = $wait ? Activity::last() : Activity::refresh();
		$error    = (string) ( $snapshot['error'] ?? '' );
		if ( ! is_array( $snapshot['events'] ?? null ) || 'no_permission' === $error ) {
			wp_send_json_error( null, 502 ); // The page explains it when it reloads.
		}
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Cleaned by EventFilter.
		$filter = new EventFilter( wp_unslash( $_POST[ EventFilter::PARAM ] ?? array() ) );
		ob_start();
		LatestTable::section( Activity::stopped_events( Activity::history() ), 1, $filter );
		$latest = (string) ob_get_clean();
		ob_start();
		NotableCard::render();
		$message = $wait ? self::wait_text( $wait ) : '';
		if ( ! $wait && '' !== $error ) {
			$message = __( 'Cloudflare® could not be asked just now, so nothing was updated. Try again in a few minutes.', 'pixelated-origin-lock' );
		}
		wp_send_json_success(
			array(
				'latest'  => $latest,
				'notable' => (string) ob_get_clean(),
				'updated' => Dashboard::updated_text( (array) $snapshot ),
				'message' => $message,
			)
		);
	}

	/**
	 * Read Cloudflare activity again now.
	 */
	private static function refresh_activity(): void {
		$wait     = Activity::refresh_wait();
		$snapshot = $wait ? Activity::last() : Activity::refresh();
		$error    = (string) ( $snapshot['error'] ?? '' );
		if ( $wait ) {
			Notices::flash( 'info', self::wait_text( $wait ) );
		} elseif ( '' === $error ) {
			Notices::flash( 'success', __( 'Cloudflare® activity is up to date.', 'pixelated-origin-lock' ) );
		} elseif ( 'no_permission' !== $error ) {
			Notices::flash( 'warning', __( 'Cloudflare® could not be asked just now. The details are below.', 'pixelated-origin-lock' ) );
		}
	}

	/**
	 * Read everything that needs an optional permission again, then report
	 * which permissions are still missing.
	 */
	private static function check_permissions(): string {
		\Pixelated\OriginLock\Cloudflare\SslMode::check();
		\Pixelated\OriginLock\Cloudflare\SecurityChecks::refresh();
		\Pixelated\OriginLock\Cloudflare\Activity::refresh();
		$missing = \Pixelated\OriginLock\Cloudflare\TokenPermissions::missing();
		if ( $missing ) {
			/* translators: %s: list of permissions */
			Notices::flash( 'warning', sprintf( __( 'Still missing: %s. Blocking is not affected.', 'pixelated-origin-lock' ), implode( ', ', array_column( $missing, 'name' ) ) ) );
		} elseif ( array_filter( \Pixelated\OriginLock\Cloudflare\TokenPermissions::all(), static fn( $p ) => 'ok' !== $p['status'] ) ) {
			Notices::flash( 'warning', __( 'Cloudflare® could not be asked about every permission just now. Try again in a few minutes.', 'pixelated-origin-lock' ) );
		} else {
			Notices::flash( 'success', __( 'Every permission works.', 'pixelated-origin-lock' ) );
		}
		return \Pixelated\OriginLock\Cloudflare\TokenPermissions::url();
	}

	/**
	 * Run all detections.
	 */
	private static function detect(): void {
		$result = Detector::run( self::server() );
		if ( ! Settings::get( 'server_ips' ) ) {
			$recommended = array_column( array_filter( $result['server_ips'], static fn( $c ) => $c['recommended'] ), 'ip' );
			Settings::update( array( 'server_ips' => $recommended ) );
		}
		Notices::flash( 'success', __( 'Checks finished. The results are below.', 'pixelated-origin-lock' ) );
	}

	/**
	 * Save settings from any settings form.
	 *
	 * @throws OriginLockException When the change is unsafe.
	 * @throws \Throwable When re-applying protection fails (after rolling back).
	 */
	private static function save_settings(): void {
		self::save_changes( self::posted_settings() );
		Notices::flash( 'success', __( 'Settings saved.', 'pixelated-origin-lock' ) );
	}

	/**
	 * Save changed settings with every safeguard: no self-lockout, a method
	 * this server supports, a valid rotation interval, no header rename that
	 * would block visitors, and protection re-applied (or rolled back).
	 *
	 * @param array<string, mixed> $changes Changes, by setting name.
	 * @throws OriginLockException When the change is unsafe.
	 * @throws \Throwable When re-applying protection fails (after rolling back).
	 */
	private static function save_changes( array $changes ): void {
		$before = Settings::all();

		self::assert_no_self_lockout( $changes, $before );
		if ( array_key_exists( 'method', $changes ) ) {
			$changes['method'] = self::method_value( $changes['method'] );
			if ( '' === $changes['method'] ) {
				throw new OriginLockException( 'method_required' );
			}
		}
		if ( isset( $changes['method'] ) && Settings::uses_ip( $changes['method'] ) && Detector::ip_method_blocked() ) {
			throw new OriginLockException( 'ip_method_unavailable' );
		}
		if ( array_key_exists( 'rotate_every', $changes ) || array_key_exists( 'rotate_unit', $changes ) ) {
			$every = trim( (string) ( $changes['rotate_every'] ?? $before['rotate_every'] ) );
			$unit  = (string) ( $changes['rotate_unit'] ?? $before['rotate_unit'] );
			if ( ! ctype_digit( $every ) || ! Settings::rotation_valid( (int) $every, $unit ) ) {
				throw new OriginLockException( 'rotation_interval_invalid' );
			}
			$changes['rotate_every'] = (int) $every;
		}
		if ( Settings::MODE_OFF !== $before['mode'] && isset( $changes['header_name'] ) && $changes['header_name'] !== $before['header_name'] && Settings::KEY_SOURCE_MANUAL === $before['key_source'] ) {
			Notices::flash( 'warning', __( 'The header name was not changed: Cloudflare® would still be sending the old name and every visitor would be blocked. Turn protection off, change the name, update the header rule in Cloudflare®, then turn protection back on.', 'pixelated-origin-lock' ) );
			unset( $changes['header_name'] );
		}

		$after = Settings::update( $changes );
		Logger::log( Logger::INFO, Logger::CH_SETUP, 'Settings saved.', array( 'changed' => array_keys( array_diff_assoc( array_map( 'wp_json_encode', $after ), array_map( 'wp_json_encode', $before ) ) ) ) );

		if ( $before['log_logins'] && ! $after['log_logins'] ) {
			LoginRecord::clear();
		}
		if ( $before['visitor_ips'] && ! $after['visitor_ips'] ) {
			Activity::forget_ips();
			LoginRecord::forget_ips();
		} elseif ( ! $before['visitor_ips'] && $after['visitor_ips'] ) {
			Activity::refresh(); // Fills in the addresses of the requests Cloudflare still lists.
		}

		$protection_changed = false;
		foreach ( self::PROTECTION_FIELDS as $field ) {
			if ( $after[ $field ] !== $before[ $field ] ) {
				$protection_changed = true;
			}
		}

		if ( $after['header_name'] !== $before['header_name'] && Settings::KEY_SOURCE_API === $after['key_source'] && ApiClient::has_token() && KeyManager::has_key() ) {
			( new TransformRule( ApiClient::from_storage() ) )->sync( KeyManager::active() );
		}
		if ( $after['cf_rule_hosts'] !== $before['cf_rule_hosts'] && Settings::KEY_SOURCE_API === $after['key_source'] && ApiClient::has_token() && KeyManager::has_key() ) {
			( new TransformRule( ApiClient::from_storage() ) )->sync( KeyManager::active() );
		}

		if ( $protection_changed && Settings::MODE_OFF !== $before['mode'] ) {
			try {
				Configurator::apply( $before['mode'], self::server() );
			} catch ( \Throwable $e ) {
				Settings::update( $before );
				Configurator::refresh_htaccess();
				Logger::log( Logger::WARNING, Logger::CH_SETUP, 'Settings change rolled back because protection could not be re-applied safely.' );
				throw $e;
			}
		}
	}

	/**
	 * Download this site's settings as an export file.
	 */
	private static function export(): void {
		$host = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		$name = 'origin-lock-settings-' . sanitize_file_name( $host ) . '-' . gmdate( 'Y-m-d' ) . '.json';
		Logger::log( Logger::INFO, Logger::CH_SETUP, 'Settings exported.' );
		nocache_headers();
		header( 'Content-Type: application/json; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="' . $name . '"' );
		header( 'X-Content-Type-Options: nosniff' );
		echo Transfer::export_json(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- JSON file download.
		exit;
	}

	/**
	 * Check an uploaded or pasted export file and keep it for review.
	 *
	 * @throws OriginLockException When the file is not a valid export.
	 */
	private static function import_review(): string {
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Verified in dispatch().
		$json = '';
		if ( isset( $_FILES['pxol_import_file']['tmp_name'], $_FILES['pxol_import_file']['error'], $_FILES['pxol_import_file']['size'] ) && UPLOAD_ERR_OK === (int) $_FILES['pxol_import_file']['error'] ) {
			$tmp = sanitize_text_field( wp_unslash( $_FILES['pxol_import_file']['tmp_name'] ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Checked with is_uploaded_file().
			if ( (int) $_FILES['pxol_import_file']['size'] > Transfer::MAX_BYTES ) {
				throw new OriginLockException( 'import_invalid', array( 'detail' => __( 'The file is too large to be an Origin Lock export.', 'pixelated-origin-lock' ) ) );
			}
			if ( is_uploaded_file( $tmp ) ) {
				$json = (string) file_get_contents( $tmp ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Uploaded file, read once.
			}
		}
		if ( '' === trim( $json ) && isset( $_POST['pxol_import_text'] ) ) {
			$json = wp_unslash( $_POST['pxol_import_text'] ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- JSON, checked strictly by Transfer::parse().
			$json = is_string( $json ) ? $json : '';
		}
		// phpcs:enable
		$groups = Transfer::parse( $json );
		$data   = json_decode( trim( $json ), true );
		$meta   = array();
		foreach ( array( 'site', 'version', 'exported' ) as $key ) {
			$meta[ $key ] = isset( $data[ $key ] ) ? sanitize_text_field( (string) $data[ $key ] ) : '';
		}
		Transfer::hold( $groups, $meta );
		return Admin::url( Admin::PAGE_SETTINGS, array( 'tab' => 'transfer' ) ) . '#pxol-import-review';
	}

	/**
	 * Apply the chosen groups of the file waiting for review.
	 *
	 * @throws OriginLockException When nothing was chosen, the file expired or a change is unsafe.
	 */
	private static function import_apply(): void {
		$held = Transfer::held();
		if ( ! $held ) {
			throw new OriginLockException( 'import_expired' );
		}
		$chosen = isset( $_POST['pxol_import_groups'] ) ? array_map( 'sanitize_key', (array) wp_unslash( $_POST['pxol_import_groups'] ) ) : array(); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Verified in dispatch().
		$review = Transfer::review( $held['groups'] );
		$labels = array();
		$change = array();
		foreach ( $review as $group => $entry ) {
			if ( in_array( $group, $chosen, true ) && $entry['available'] ) {
				$change  += $entry['changes'];
				$labels[] = $entry['label'];
			}
		}
		if ( ! $change ) {
			throw new OriginLockException( 'import_nothing_chosen' );
		}
		self::save_changes( $change );
		Transfer::release();
		Logger::log( Logger::INFO, Logger::CH_SETUP, 'Settings imported.', array( 'groups' => array_keys( array_intersect_key( $review, array_flip( $chosen ) ) ) ) );
		/* translators: %s: list of settings groups, such as "Method, Logging" */
		Notices::flash( 'success', sprintf( __( 'Imported: %s. Protection was not turned on or off: an import never changes it.', 'pixelated-origin-lock' ), implode( ', ', $labels ) ) );
	}

	/**
	 * Forget the file waiting for review.
	 */
	private static function import_cancel(): void {
		Transfer::release();
		Notices::flash( 'info', __( 'The import was cancelled. Nothing was changed.', 'pixelated-origin-lock' ) );
	}

	/**
	 * Refuse access changes that would shut out the person making them.
	 *
	 * @param array<string, mixed> $changes Posted changes.
	 * @param array<string, mixed> $before  Current settings.
	 * @throws OriginLockException When the current user would lose access.
	 */
	private static function assert_no_self_lockout( array $changes, array $before ): void {
		if ( ! isset( $changes['access_roles'] ) && ! isset( $changes['access_users'] ) ) {
			return;
		}
		$roles = $changes['access_roles'] ?? $before['access_roles'];
		$users = $changes['access_users'] ?? $before['access_users'];
		if ( ! Access::user_allowed( wp_get_current_user(), Settings::sanitize( array( 'access_roles' => $roles ) )['access_roles'], array_map( 'absint', (array) $users ), current_user_can( 'manage_options' ) ) ) {
			throw new OriginLockException( 'self_lockout_access' );
		}
	}

	/**
	 * Create a new key for manual setup.
	 */
	private static function generate_key(): void {
		KeyManager::create_pending();
		Notices::flash( 'success', __( 'A new key was created. Copy it into the header rule in Cloudflare®. Until Cloudflare® starts sending it, any existing key keeps working.', 'pixelated-origin-lock' ) );
	}

	/**
	 * Connect to Cloudflare with a token (form fallback when scripts are off;
	 * normally the page uses the AJAX version, connect_ajax()).
	 *
	 * @throws OriginLockException When the token, domain or rule cannot be set up.
	 */
	private static function save_token(): void {
		$token  = isset( $_POST['pxol_token'] ) ? trim( sanitize_text_field( wp_unslash( $_POST['pxol_token'] ) ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Verified in dispatch().
		$result = Connector::connect( $token );
		/* translators: %s: Cloudflare zone (domain) name */
		Notices::flash( 'success', sprintf( __( 'Connected to %s. The header rule is set up in Cloudflare® with a new key.', 'pixelated-origin-lock' ), $result['zone'] ) );
	}

	/**
	 * AJAX: connect to Cloudflare without leaving the page. Responds with the
	 * HTML to show above the button.
	 */
	public static function connect_ajax(): void {
		if ( ! Access::current_user_can() || ! check_ajax_referer( 'pxol_save_token', '_pxol_nonce', false ) ) {
			wp_send_json_error( array( 'html' => '<div class="notice notice-error inline"><p>' . esc_html__( 'Your session has expired. Reload the page and try again.', 'pixelated-origin-lock' ) . '</p></div>' ), 403 );
		}
		$token = isset( $_POST['pxol_token'] ) ? trim( sanitize_text_field( wp_unslash( $_POST['pxol_token'] ) ) ) : '';
		ob_start();
		try {
			$result = Connector::connect( $token );
			View::connect_success( $result['zone'], $result['hosts'] );
			View::diagnosis( false );
			wp_send_json_success( array( 'html' => ob_get_clean() ) );
		} catch ( OriginLockException $e ) {
			Logger::log( Logger::WARNING, Logger::CH_CLOUDFLARE, 'Connecting to Cloudflare® failed: ' . $e->error_code(), $e->context() );
			View::error_entry( ErrorCatalog::get( $e->error_code(), $e->context() ) );
			View::diagnosis( false );
			wp_send_json_error( array( 'html' => ob_get_clean() ) );
		} catch ( \Throwable $e ) {
			$id = Logger::exception( $e, Logger::CH_CLOUDFLARE );
			View::error_entry(
				ErrorCatalog::get(
					'unknown',
					array(
						'detail' => $e->getMessage(),
						'log_id' => $id ? $id : '?',
					)
				)
			);
			wp_send_json_error( array( 'html' => ob_get_clean() ) );
		}
	}

	/**
	 * Delete the stored API token.
	 */
	private static function forget_token(): void {
		ApiClient::forget_token();
		Fixes::forget_token();
		Settings::update( array( 'key_source' => Settings::KEY_SOURCE_MANUAL ) );
		Logger::log( Logger::INFO, Logger::CH_CLOUDFLARE, 'Cloudflare® API token deleted; switched to manual keys.' );
		Notices::flash( 'success', __( 'The token was deleted. Keys are now managed by hand, and the header rule in Cloudflare® was left as it is.', 'pixelated-origin-lock' ) );
	}

	/**
	 * Test the API token and report the rule's state.
	 */
	private static function cf_test(): void {
		$api    = ApiClient::from_storage();
		$checks = $api->diagnose( (string) wp_parse_url( home_url(), PHP_URL_HOST ), (string) Settings::get( 'cf_zone_id' ) );
		Scheduler::set_state(
			'cf_diagnosis',
			array(
				'time'   => time(),
				'checks' => $checks,
			)
		);
		\Pixelated\OriginLock\Cloudflare\SslMode::check();
		\Pixelated\OriginLock\Cloudflare\SecurityChecks::refresh();
		if ( array_filter( $checks, static fn( $check ) => 'fail' === $check['status'] ) ) {
			Notices::flash( 'warning', __( 'The connection check found a problem. The results are shown under "Connection check".', 'pixelated-origin-lock' ) );
			return;
		}
		$status = ( new TransformRule( $api ) )->status( KeyManager::active() );
		if ( ! $status['exists'] ) {
			Notices::flash( 'warning', __( 'The token works, but the header rule does not exist in Cloudflare® yet. Press "Create key in Cloudflare®" or "Update header rule in Cloudflare®", whichever is shown.', 'pixelated-origin-lock' ) );
		} elseif ( ! $status['enabled'] ) {
			Notices::flash( 'warning', __( 'The token works, but the header rule is turned off in Cloudflare®.', 'pixelated-origin-lock' ) );
		} elseif ( ! $status['matches_key'] ) {
			Notices::flash( 'warning', __( 'The token works, but the header rule in Cloudflare® holds a different key. Press "Update header rule in Cloudflare®" to correct it.', 'pixelated-origin-lock' ) );
		} else {
			Notices::flash( 'success', __( 'Everything matches: the token works and Cloudflare® is sending the current key.', 'pixelated-origin-lock' ) );
		}
	}

	/**
	 * Create or update the rule in Cloudflare with the active key.
	 */
	private static function cf_deploy(): void {
		$rule = new TransformRule( ApiClient::from_storage() );
		if ( ! KeyManager::has_key() ) {
			KeyManager::create_pending();
		}
		$rule->sync( KeyManager::active() );
		KeyManager::promote_pending( 'Cloudflare® confirmed the update' );
		Settings::update( array( 'key_source' => Settings::KEY_SOURCE_API ) );
		Notices::flash( 'success', __( 'The header rule is set up in Cloudflare® with the current key.', 'pixelated-origin-lock' ) );
	}

	/**
	 * Rotate the key now.
	 */
	private static function rotate_now(): void {
		if ( Settings::KEY_SOURCE_API === Settings::get( 'key_source' ) ) {
			KeyManager::rotate_via_api();
			Notices::flash( 'success', __( 'The key was changed and Cloudflare® was updated. The old key is accepted for one more hour.', 'pixelated-origin-lock' ) );
			return;
		}
		self::generate_key();
	}

	/**
	 * Turn protection on, to monitor mode, or off.
	 *
	 * @throws OriginLockException When the mode is invalid or unsafe.
	 */
	private static function apply(): ?string {
		$mode = isset( $_POST['pxol_mode'] ) ? sanitize_key( wp_unslash( $_POST['pxol_mode'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Verified in dispatch().
		if ( ! in_array( $mode, array( Settings::MODE_OFF, Settings::MODE_MONITOR, Settings::MODE_ENFORCE ), true ) ) {
			throw new OriginLockException( empty( $_POST['pxol_from_wizard'] ) ? 'invalid_request' : 'wizard_choice_required' ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Verified in dispatch().
		}
		$warnings = Configurator::apply( $mode, self::server() );
		foreach ( $warnings as $warning ) {
			Notices::flash( 'warning', $warning );
		}
		$messages = array(
			Settings::MODE_OFF     => __( 'Protection is off. Nothing is being blocked.', 'pixelated-origin-lock' ),
			Settings::MODE_MONITOR => __( 'Monitor mode is on. Requests that would be blocked are logged, but allowed through.', 'pixelated-origin-lock' ),
			Settings::MODE_ENFORCE => __( 'Protection is on. Requests that do not come through Cloudflare® now get a 403 error.', 'pixelated-origin-lock' ),
		);
		Notices::flash( 'success', $messages[ $mode ] );

		if ( ! empty( $_POST['pxol_from_wizard'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Verified in dispatch().
			Settings::update( array( 'wizard_completed' => true ) );
			return Admin::url( Admin::PAGE_WIZARD, array( 'step' => 'done' ) );
		}
		return null;
	}

	/**
	 * Refresh the Cloudflare IP list now.
	 */
	private static function refresh_ips(): void {
		$result = IpRanges::refresh();
		if ( $result['pending'] ) {
			Notices::flash( 'warning', __( 'The list changed a lot, so it needs your approval before it is used.', 'pixelated-origin-lock' ) );
		} elseif ( $result['changed'] ) {
			/* translators: 1: number added, 2: number removed */
			Notices::flash( 'success', sprintf( __( 'The Cloudflare® IP list was updated (%1$d added, %2$d removed).', 'pixelated-origin-lock' ), count( $result['added'] ), count( $result['removed'] ) ) );
		} else {
			Notices::flash( 'success', __( 'The Cloudflare® IP list is already up to date.', 'pixelated-origin-lock' ) );
		}
	}

	/**
	 * Accept a drastically changed IP list.
	 */
	private static function accept_ips(): void {
		if ( IpRanges::accept_pending() ) {
			Notices::flash( 'success', __( 'The new IP list is now in use.', 'pixelated-origin-lock' ) );
		}
	}

	/**
	 * Restore .htaccess from backup and turn protection off.
	 */
	private static function restore_htaccess(): void {
		Htaccess::restore_backup();
		if ( ! Htaccess::status()['has_block'] && Settings::MODE_ENFORCE === Settings::get( 'mode' ) ) {
			Settings::update( array( 'mode' => Settings::MODE_OFF ) );
		}
		Notices::flash( 'success', __( '.htaccess was restored from the backup. Protection has been turned off; turn it on again when you are ready.', 'pixelated-origin-lock' ) );
	}

	/**
	 * Purge old log entries now.
	 */
	private static function purge_logs(): void {
		$deleted = Logger::purge();
		/* translators: %d: number of entries */
		Notices::flash( 'success', sprintf( _n( 'Deleted %d old log entry.', 'Deleted %d old log entries.', $deleted, 'pixelated-origin-lock' ), $deleted ) );
	}

	/**
	 * Delete every log entry.
	 */
	private static function clear_logs(): void {
		Logger::clear();
		Logger::log( Logger::NOTICE, Logger::CH_SYSTEM, 'The log was cleared by an administrator.' );
		Notices::flash( 'success', __( 'The log was cleared.', 'pixelated-origin-lock' ) );
	}

	/**
	 * Pause blocking for a chosen time.
	 *
	 * @throws OriginLockException When the duration is not one of the offered ones.
	 */
	private static function pause(): void {
		$minutes = isset( $_POST['pxol_minutes'] ) ? (int) $_POST['pxol_minutes'] : -1; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Verified in dispatch().
		if ( ! in_array( $minutes, Pause::DURATIONS, true ) ) {
			throw new OriginLockException( 'invalid_request' );
		}
		Pause::start( $minutes );
		/* translators: %s: "until <time>" */
		Notices::flash( 'success', sprintf( __( 'Blocking is paused %s. It turns itself back on when the time is up.', 'pixelated-origin-lock' ), Pause::until_label() ) );
	}

	/**
	 * Turn automatic updates for Origin Lock on or off.
	 *
	 * @throws OriginLockException When the site does not allow automatic plugin updates.
	 */
	private static function auto_updates(): void {
		$on = ! empty( $_POST['pxol_on'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Verified in dispatch().
		AutoUpdates::set( $on );
		Notices::flash(
			'success',
			$on
				? __( 'Origin Lock will now update itself automatically when a new version is released.', 'pixelated-origin-lock' )
				: __( 'Automatic updates for Origin Lock are off. Update it from the Plugins screen when a new version is available.', 'pixelated-origin-lock' )
		);
	}

	/**
	 * Turn .htaccess debug mode on or off.
	 */
	private static function htaccess_debug(): void {
		$on = ! empty( $_POST['pxol_on'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Verified in dispatch().
		if ( $on ) {
			HtaccessDebug::enable();
			Notices::flash(
				'warning',
				sprintf(
					/* translators: %s: date and time */
					__( '.htaccess debug mode is on until %s. The next email about restored .htaccess rules will include a copy of the file. Turn it off as soon as you have found the cause.', 'pixelated-origin-lock' ),
					HtaccessDebug::date( HtaccessDebug::until() )
				)
			);
			return;
		}
		HtaccessDebug::disable( 'by ' . wp_get_current_user()->user_login );
		Notices::flash( 'success', __( '.htaccess debug mode is off. Alert emails no longer include a copy of .htaccess.', 'pixelated-origin-lock' ) );
	}

	/**
	 * End a pause.
	 */
	private static function resume(): void {
		Pause::resume( 'resumed by ' . wp_get_current_user()->user_login );
		Notices::flash( 'success', __( 'Blocking is back on.', 'pixelated-origin-lock' ) );
	}


	/**
	 * Dismiss an active problem.
	 */
	private static function dismiss(): void {
		$code = isset( $_POST['pxol_code'] ) ? sanitize_key( wp_unslash( $_POST['pxol_code'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Verified in dispatch().
		Notices::remove( $code );
	}

	/**
	 * Close or ignore an in-page hint for the current user.
	 */
	private static function hint(): void {
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Verified in dispatch() / hint_ajax().
		$key  = isset( $_POST['pxol_hint'] ) ? sanitize_key( wp_unslash( $_POST['pxol_hint'] ) ) : '';
		$how  = isset( $_POST['pxol_how'] ) ? sanitize_key( wp_unslash( $_POST['pxol_how'] ) ) : '';
		$time = isset( $_POST['pxol_check_time'] ) ? absint( $_POST['pxol_check_time'] ) : 0;
		// phpcs:enable
		Hints::dismiss( $key, $how, $time );
	}

	/**
	 * Look up a Ray ID for the pop-up on the Cloudflare activity page;
	 * answers with what was found, as HTML. Read-only.
	 */
	public static function lookup_ray_ajax(): void {
		if ( ! ( Access::current_user_can() || Access::viewer() ) || ! check_ajax_referer( 'pxol_lookup_ray', '_pxol_nonce', false ) ) {
			wp_send_json_error( null, 403 );
		}
		$ray = isset( $_POST['ray'] ) ? sanitize_text_field( wp_unslash( $_POST['ray'] ) ) : '';
		ob_start();
		View::ray_result( $ray );
		wp_send_json_success( array( 'html' => (string) ob_get_clean() ) );
	}

	/**
	 * Hide or show a security check without reloading the page; answers
	 * with the card as it now looks.
	 */
	public static function check_visibility_ajax(): void {
		if ( ! Access::current_user_can() || ! check_ajax_referer( 'pxol_check_visibility', '_pxol_nonce', false ) ) {
			wp_send_json_error( null, 403 );
		}
		$id   = isset( $_POST['pxol_check'] ) ? sanitize_key( wp_unslash( $_POST['pxol_check'] ) ) : '';
		$hide = ! empty( $_POST['pxol_hide'] );
		\Pixelated\OriginLock\Cloudflare\SecurityChecks::set_hidden( $id, $hide );
		ob_start();
		View::security_checks_card();
		wp_send_json_success( array( 'html' => (string) ob_get_clean() ) );
	}

	/**
	 * AJAX version of event_visibility(); answers with the card as it now looks.
	 */
	public static function event_visibility_ajax(): void {
		if ( ! Access::current_user_can() || ! check_ajax_referer( 'pxol_event_visibility', '_pxol_nonce', false ) ) {
			wp_send_json_error( null, 403 );
		}
		self::event_visibility();
		ob_start();
		NotableCard::render();
		wp_send_json_success( array( 'html' => (string) ob_get_clean() ) );
	}

	/**
	 * Read a notable event's rule from Cloudflare and answer with it as HTML.
	 * Only managers: a rule can hold addresses and secrets.
	 */
	public static function event_rule_ajax(): void {
		if ( ! Access::current_user_can() || ! check_ajax_referer( 'pxol_event_rule', '_pxol_nonce', false ) ) {
			wp_send_json_error( null, 403 );
		}
		$id = isset( $_POST['pxol_event'] ) ? sanitize_key( wp_unslash( $_POST['pxol_event'] ) ) : '';
		foreach ( \Pixelated\OriginLock\Cloudflare\NotableEvents::all() as $item ) {
			if ( $item['id'] === $id ) {
				ob_start();
				NotableCard::rule( $item['event'] );
				wp_send_json_success( array( 'html' => (string) ob_get_clean() ) );
			}
		}
		wp_send_json_error( null, 404 );
	}

	/**
	 * AJAX version of hint(), so the page does not reload.
	 */
	public static function hint_ajax(): void {
		if ( ! Access::current_user_can() || ! check_ajax_referer( 'pxol_hint', '_pxol_nonce', false ) ) {
			wp_send_json_error( null, 403 );
		}
		self::hint();
		wp_send_json_success();
	}

	/**
	 * Save a wizard step and move to the next one.
	 *
	 * @throws OriginLockException When the choice is unavailable.
	 */
	private static function wizard(): string {
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Verified in dispatch().
		$step = isset( $_POST['pxol_step'] ) ? sanitize_key( wp_unslash( $_POST['pxol_step'] ) ) : '';
		$back = isset( $_POST['pxol_direction'] ) && 'back' === sanitize_key( wp_unslash( $_POST['pxol_direction'] ) );
		// phpcs:enable
		$posted = self::posted_settings();
		foreach ( array( 'access_roles', 'access_users' ) as $field ) {
			if ( array_key_exists( $field, $posted ) && null === $posted[ $field ] ) {
				$posted[ $field ] = array(); // Nothing ticked means "all administrators".
			}
		}
		$changes = array_filter( $posted, static fn( $value ) => null !== $value );
		if ( array_key_exists( 'method', $changes ) ) {
			$changes['method'] = self::method_value( $changes['method'] );
			if ( '' === $changes['method'] ) {
				unset( $changes['method'] ); // Nothing ticked: no choice made.
			}
		}
		$required = Wizard::required_field( $step );

		// Going forward needs the step's choice; going back keeps whatever was picked.
		if ( ! $back && '' !== $required && ! isset( $changes[ $required ] ) ) {
			throw new OriginLockException( 'wizard_choice_required' );
		}
		if ( isset( $changes['method'] ) && Settings::uses_ip( $changes['method'] ) && Detector::ip_method_blocked() ) {
			throw new OriginLockException( 'ip_method_unavailable' );
		}
		if ( 'connect' === $step && ! $back && Settings::uses_key() && ! KeyManager::has_key() ) {
			throw new OriginLockException( 'key_missing' );
		}
		self::assert_no_self_lockout( $changes, Settings::all() );
		if ( $changes ) {
			Settings::update( $changes );
		}
		$chosen = array_intersect( array_keys( $changes ), array_values( Wizard::CHOICES ) );
		if ( $chosen ) {
			Wizard::mark_chosen( $chosen );
		}

		$target = $back ? Wizard::previous_step( $step ) : Wizard::next_step( $step );
		return Admin::url( Admin::PAGE_WIZARD, array( 'step' => '' !== $target ? $target : 'check' ) );
	}

	/**
	 * Read settings fields from the posted form. Only fields the form
	 * declares in pxol_fields are read, so unchecked boxes count as "off".
	 *
	 * @return array<string, mixed>
	 */
	private static function posted_settings(): array {
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Verified in dispatch().
		$declared = isset( $_POST['pxol_fields'] ) ? array_map( 'sanitize_key', explode( ',', sanitize_text_field( wp_unslash( $_POST['pxol_fields'] ) ) ) ) : array();
		$posted   = isset( $_POST['pxol'] ) && is_array( $_POST['pxol'] ) ? map_deep( wp_unslash( $_POST['pxol'] ), 'sanitize_text_field' ) : array();
		// phpcs:enable
		$allowed = array_keys( Settings::defaults() );
		$out     = array();
		foreach ( $declared as $field ) {
			if ( ! in_array( $field, $allowed, true ) || in_array( $field, array( 'mode', 'paused_until', 'htaccess_debug_until' ), true ) ) {
				continue;
			}
			$value = $posted[ $field ] ?? null;
			if ( in_array( $field, array( 'server_ips', 'cf_rule_hosts' ), true ) ) {
				$extra = isset( $posted[ $field . '_extra' ] ) ? preg_split( '/[\s,]+/', (string) $posted[ $field . '_extra' ] ) : array();
				$value = array_merge( (array) $value, (array) $extra );
			}
			$out[ $field ] = $value;
		}
		return $out;
	}

	/**
	 * A posted method: the ticked checks ("key", "ip") as key, ip or both,
	 * or '' when none is ticked.
	 *
	 * @param mixed $value Posted value.
	 */
	private static function method_value( $value ): string {
		if ( is_array( $value ) ) {
			return Settings::method_from_parts( $value );
		}
		return is_string( $value ) ? $value : '';
	}

	/**
	 * Where to send the user after the action.
	 */
	private static function return_url(): string {
		$fallback = Admin::url( Admin::PAGE_DASHBOARD );
		$url      = isset( $_POST['_pxol_return'] ) ? esc_url_raw( wp_unslash( $_POST['_pxol_return'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Only used for a safe redirect.
		return '' !== $url && 0 === strpos( $url, admin_url() ) ? $url : $fallback;
	}

	/**
	 * The current request's server variables (the admin's own request).
	 *
	 * @return array<string, mixed>
	 */
	private static function server(): array {
		return $_SERVER; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Read-only observation; values are validated where used.
	}
}
