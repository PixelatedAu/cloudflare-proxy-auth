<?php
/**
 * Bootstrap.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock;

/**
 * Wires the plugin into WordPress.
 */
final class Plugin {

	/**
	 * Whether boot() already ran.
	 *
	 * @var bool
	 */
	private static bool $booted = false;

	/**
	 * Start the plugin. The guard runs first, before anything else loads.
	 */
	public static function boot(): void {
		if ( self::$booted ) {
			return;
		}
		self::$booted = true;

		Pause::maybe_expire();
		Guard::run();

		Access::register();
		LoginRecord::register();
		add_action( Scheduler::HOOK, array( Scheduler::class, 'tick' ) );
		add_action( Pause::HOOK, array( Pause::class, 'maybe_expire' ) );
		add_action( 'pxol_keys_changed', array( Configurator::class, 'refresh_htaccess' ) );
		add_action( 'pxol_ip_ranges_changed', array( Configurator::class, 'refresh_htaccess' ) );
		add_action( 'admin_init', array( self::class, 'admin_init' ) );

		Abilities::register();
		if ( is_admin() ) {
			Admin\Admin::register();
		}
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			\WP_CLI::add_command( 'origin-lock', Cli::class );
		}
	}

	/**
	 * Self-healing tasks on admin page loads.
	 */
	public static function admin_init(): void {
		Schema::maybe_upgrade();
		Scheduler::schedule();
		MuLoader::cleanup();
		HtaccessDebug::maybe_expire();
		Changelog::maybe_flag_update();

		// The emergency switch also removes the .htaccess rules, so the site is reachable again.
		if ( Guard::bypassed() && Htaccess::status()['has_block'] ) {
			try {
				Htaccess::remove_block();
				Logger::log( Logger::WARNING, Logger::CH_SETUP, 'PXOL_EMERGENCY_DISABLE is set in wp-config.php: removed the .htaccess rules and stopped blocking.' );
			} catch ( \Throwable $e ) {
				Logger::log( Logger::ERROR, Logger::CH_HTACCESS, 'Emergency switch: could not remove the .htaccess rules: ' . $e->getMessage() );
			}
		}
	}
}
