<?php
/**
 * Activation, deactivation and uninstall.
 *
 * @package Pixelated\OriginLock
 */

namespace Pixelated\OriginLock;

use Pixelated\OriginLock\Cloudflare\ApiClient;
use Pixelated\OriginLock\Cloudflare\TransformRule;
use Pixelated\OriginLock\Support\Store;

/**
 * Plugin lifecycle hooks.
 */
final class Lifecycle {

	/**
	 * On activation: create the table, schedule tasks, restore .htaccess rules.
	 *
	 * @param bool $network_wide Whether activated network-wide.
	 */
	public static function activate( $network_wide = false ): void {
		if ( is_multisite() && $network_wide ) {
			// Multisite is a future phase; refuse network activation with an explanation.
			deactivate_plugins( plugin_basename( PLUGIN_FILE ), true, true );
			$entry = Errors\ErrorCatalog::get( 'multisite_unsupported' );
			wp_die(
				esc_html( $entry['explanation'] ),
				esc_html( $entry['title'] ),
				array( 'back_link' => true )
			);
		}

		Schema::install();
		Settings::update( array() );
		Scheduler::schedule();
		Configurator::refresh_htaccess();
		if ( MuLoader::enabled() ) {
			try {
				MuLoader::install();
			} catch ( Errors\OriginLockException $e ) {
				Notices::add( 'mu_loader_write_failed', $e->context() );
			}
		}
		Logger::log( Logger::INFO, Logger::CH_SYSTEM, 'Plugin activated.', array( 'version' => VERSION ) );
	}

	/**
	 * On deactivation: remove the .htaccess rules (so deactivating is always
	 * a way out) and stop scheduled tasks. Settings and keys are kept.
	 */
	public static function deactivate(): void {
		self::guard_access();
		Pause::clear();

		// A deliberate deactivation really switches the plugin off. The
		// setting is kept, so activating again puts the loader back.
		try {
			MuLoader::remove();
		} catch ( Errors\OriginLockException $e ) {
			Logger::log( Logger::ERROR, Logger::CH_SYSTEM, 'Could not remove the must-use loader on deactivation.', $e->context() );
			Notices::add( 'mu_remove_failed', $e->context() );
		}

		if ( self::keep_rules_on_deactivate() ) {
			Scheduler::unschedule();
			Logger::log( Logger::NOTICE, Logger::CH_SYSTEM, 'Plugin deactivated; the .htaccess rules were kept, so the site stays protected. Keys will not rotate and the IP list will not refresh while the plugin is off.' );
			return;
		}

		try {
			$removed = Htaccess::remove_block();
			Logger::log(
				Logger::INFO,
				Logger::CH_SYSTEM,
				$removed
					? 'Plugin deactivated; .htaccess rules removed. Settings were kept.'
					: 'Plugin deactivated; there were no rules in .htaccess to remove. Settings were kept.'
			);
		} catch ( \Throwable $e ) {
			Logger::log( Logger::ERROR, Logger::CH_HTACCESS, 'Could not remove the .htaccess rules on deactivation: ' . $e->getMessage() );
			self::warn_rules_left( $e );
		}
		Scheduler::unschedule();
	}

	/**
	 * Only people who manage the plugin may deactivate it from the admin.
	 * (Silent deactivations by WordPress itself do not run this hook.)
	 */
	private static function guard_access(): void {
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || ! is_admin() || ! is_user_logged_in() || Access::current_user_can() ) {
			return;
		}
		Logger::log( Logger::WARNING, Logger::CH_ACCESS, 'A user without access to Origin Lock tried to deactivate it.', array( 'user' => wp_get_current_user()->user_login ) );
		wp_die(
			esc_html__( 'Only the people chosen to manage Origin Lock can deactivate it.', 'pixelated-origin-lock' ),
			esc_html__( 'Origin Lock', 'pixelated-origin-lock' ),
			array(
				'response'  => 403,
				'back_link' => true,
			)
		);
	}

	/**
	 * Whether to leave the .htaccess rules in place: the choice made in the
	 * deactivation dialog, else the saved setting. Only possible while the
	 * .htaccess layer is enforcing.
	 */
	public static function keep_rules_on_deactivate(): bool {
		$settings = Settings::all();
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Core verifies the deactivation nonce.
		$choice = isset( $_GET['pxol_on_deactivate'] ) ? sanitize_key( wp_unslash( $_GET['pxol_on_deactivate'] ) ) : $settings['on_deactivate'];
		return Settings::ON_DEACTIVATE_KEEP === $choice
			&& Settings::MODE_ENFORCE === $settings['mode']
			&& Settings::LAYER_HTACCESS === $settings['layer']
			&& ! Guard::bypassed()
			&& Htaccess::status()['has_block'];
	}

	/**
	 * The rules could not be removed: stop and explain, unless the person has
	 * already chosen to deactivate anyway. Left-over rules keep blocking
	 * visitors who do not come through Cloudflare, and nothing would remind
	 * anyone they are there once the plugin is off.
	 *
	 * @param \Throwable $e Why removal failed.
	 */
	private static function warn_rules_left( \Throwable $e ): void {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			\WP_CLI::warning( 'Could not remove the Origin Lock rules from .htaccess. Remove the block between "# BEGIN ' . Rules::MARKER . '" and "# END ' . Rules::MARKER . '" by hand.' );
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Core verifies the deactivation nonce; this only skips a warning.
		if ( ! empty( $_GET['pxol_leave_rules'] ) || wp_doing_ajax() || ! is_admin() ) {
			return;
		}
		$basename = plugin_basename( PLUGIN_FILE );
		$anyway   = add_query_arg(
			'pxol_leave_rules',
			'1',
			wp_nonce_url( admin_url( 'plugins.php?action=deactivate&plugin=' . rawurlencode( $basename ) ), 'deactivate-plugin_' . $basename )
		);
		$detail   = $e instanceof Errors\OriginLockException ? Errors\ErrorCatalog::get( $e->error_code(), $e->context() ) : null;

		$html  = '<h1>' . esc_html__( 'The .htaccess rules could not be removed', 'pixelated-origin-lock' ) . '</h1>';
		$html .= '<p>' . esc_html__( 'Deactivating Origin Lock normally removes its rules from .htaccess, but this time the file could not be changed. If you deactivate anyway, the rules stay in place and keep blocking visitors who do not come through Cloudflare, with nothing in WordPress to remind you they are there.', 'pixelated-origin-lock' ) . '</p>';
		if ( $detail ) {
			$html .= '<p><strong>' . esc_html( $detail['title'] ) . '</strong><br>' . esc_html( $detail['explanation'] ) . '</p>';
		}
		$html .= '<p>' . esc_html(
			sprintf(
				/* translators: 1: file path, 2: begin marker, 3: end marker */
				__( 'To remove them by hand, open %1$s and delete everything from "%2$s" to "%3$s", including those two lines.', 'pixelated-origin-lock' ),
				Htaccess::path(),
				'# BEGIN ' . Rules::MARKER,
				'# END ' . Rules::MARKER
			)
		) . '</p>';
		$html .= '<p><a class="button button-primary" href="' . esc_url( admin_url( 'plugins.php' ) ) . '">' . esc_html__( 'Keep the plugin active', 'pixelated-origin-lock' ) . '</a> ';
		$html .= '<a class="button" href="' . esc_url( $anyway ) . '">' . esc_html__( 'Deactivate anyway and leave the rules', 'pixelated-origin-lock' ) . '</a></p>';

		wp_die( wp_kses_post( $html ), esc_html__( 'Origin Lock', 'pixelated-origin-lock' ), array( 'response' => 200 ) );
	}

	/**
	 * On uninstall: remove everything, including the Cloudflare rule if the
	 * plugin created it.
	 */
	public static function uninstall(): void {
		try {
			Htaccess::remove_block();
		} catch ( \Throwable $e ) {
			// The user may have to remove the block by hand; nothing else to do here.
			unset( $e );
		}
		if ( Settings::KEY_SOURCE_API === Settings::get( 'key_source' ) && ApiClient::has_token() ) {
			try {
				( new TransformRule( ApiClient::from_storage() ) )->remove();
			} catch ( \Throwable $e ) {
				// Leaving the rule in Cloudflare is harmless: it only adds a header.
				unset( $e );
			}
		}
		Scheduler::unschedule();
		Schema::drop();
		foreach ( Store::all_names() as $name ) {
			Store::delete( $name );
		}
		self::delete_transients();
	}

	/**
	 * Remove the plugin's short-lived values (probe tokens, flash messages,
	 * rate-limit counters). With a persistent object cache they are not in the
	 * database and simply expire.
	 */
	private static function delete_transients(): void {
		global $wpdb;
		foreach ( array( '_transient_pxol_', '_transient_timeout_pxol_' ) as $prefix ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Uninstall clean-up; no API deletes by prefix.
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s", $wpdb->esc_like( $prefix ) . '%' ) );
		}
	}
}
