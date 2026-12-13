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
		Logger::log( Logger::INFO, Logger::CH_SYSTEM, 'Plugin activated.', array( 'version' => VERSION ) );
	}

	/**
	 * On deactivation: remove the .htaccess rules (so deactivating is always
	 * a way out) and stop scheduled tasks. Settings and keys are kept.
	 */
	public static function deactivate(): void {
		try {
			Htaccess::remove_block();
		} catch ( \Throwable $e ) {
			Logger::log( Logger::ERROR, Logger::CH_HTACCESS, 'Could not remove the .htaccess rules on deactivation: ' . $e->getMessage() );
		}
		Scheduler::unschedule();
		Logger::log( Logger::INFO, Logger::CH_SYSTEM, 'Plugin deactivated; .htaccess rules removed. Settings were kept.' );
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
	}
}
