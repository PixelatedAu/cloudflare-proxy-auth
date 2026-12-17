<?php
/**
 * .htaccess debug mode: attach the file as it was before a self-repair to
 * the alert email, to help find what keeps changing it.
 *
 * Off by default and switched off automatically after a few days, because
 * a copy of .htaccess sent by email can hold sensitive settings. Origin
 * Lock's own keys are replaced with labels before the file is attached;
 * anything else in the file (other plugins' rules, the host's settings) is
 * sent as it is.
 *
 * Only matters when blocking is done in .htaccess: with blocking inside
 * WordPress (including every Nginx site) the plugin never writes or repairs
 * .htaccess, so there is nothing to attach.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock;

/**
 * Turns the debug mode on and off, and prepares the attachment.
 */
final class HtaccessDebug {

	/**
	 * How long the mode stays on before it turns itself off.
	 */
	public const DAYS = 7;

	/**
	 * Notice shown on the dashboard while it is on.
	 */
	public const NOTICE = 'htaccess_debug_on';

	/**
	 * When it turns itself off (0 when off).
	 */
	public static function until(): int {
		return (int) Settings::get( 'htaccess_debug_until' );
	}

	/**
	 * Whether it is on now.
	 */
	public static function active(): bool {
		return self::until() > time();
	}

	/**
	 * Whether it can do anything with the current settings: only when the
	 * plugin writes and repairs .htaccess.
	 */
	public static function applies(): bool {
		return Settings::LAYER_HTACCESS === Settings::get( 'layer' );
	}

	/**
	 * Turn it on for DAYS days.
	 */
	public static function enable(): void {
		$until = time() + self::DAYS * DAY_IN_SECONDS;
		Settings::update( array( 'htaccess_debug_until' => $until ) );
		Notices::add( self::NOTICE, array( 'until' => self::date( $until ) ) );
		Logger::log(
			Logger::WARNING,
			Logger::CH_HTACCESS,
			'.htaccess debug mode turned on: alert emails about restored .htaccess rules will include a copy of the file.',
			array(
				'by'    => wp_get_current_user()->user_login,
				'until' => gmdate( 'c', $until ),
			)
		);
	}

	/**
	 * Turn it off.
	 *
	 * @param string $why For the log.
	 */
	public static function disable( string $why = '' ): void {
		$was_on = self::until() > 0;
		Settings::update( array( 'htaccess_debug_until' => 0 ) );
		Notices::remove( self::NOTICE );
		if ( $was_on ) {
			Logger::log( Logger::INFO, Logger::CH_HTACCESS, '.htaccess debug mode turned off' . ( '' !== $why ? ' (' . $why . ')' : '' ) . '.' );
		}
	}

	/**
	 * Turn it off once its time is up (admin page loads and the hourly task).
	 */
	public static function maybe_expire(): void {
		$until = self::until();
		if ( $until > 0 && $until <= time() ) {
			self::disable( 'automatically, after ' . self::DAYS . ' days' );
		}
	}

	/**
	 * A date and time in the site's format.
	 *
	 * @param int $time Timestamp.
	 */
	public static function date( int $time ): string {
		return wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $time );
	}

	/**
	 * The file's contents with Origin Lock's keys replaced by labels. Any
	 * other value in a header check (RewriteCond %{HTTP:...}) is removed too,
	 * in case it is an older key or another plugin's secret.
	 *
	 * @param string $contents .htaccess contents.
	 */
	public static function redact( string $contents ): string {
		$state  = KeyManager::state();
		$labels = array(
			'current'  => '[current Origin Lock key removed]',
			'pending'  => '[new Origin Lock key removed]',
			'previous' => '[previous Origin Lock key removed]',
		);
		foreach ( $labels as $slot => $label ) {
			$key = (string) ( $state[ $slot ] ?? '' );
			if ( '' !== $key ) {
				$contents = str_replace( array( preg_quote( $key, '/' ), $key ), $label, $contents );
			}
		}
		return (string) preg_replace_callback(
			'/(RewriteCond\s+%\{HTTP:[^}]+\}\s+!?\^?\(?)([^)\n]*)(\)?\$?)/i',
			static function ( array $m ): string {
				$values = array_map(
					static fn( string $v ): string => ( '' === $v || 0 === strpos( $v, '[' ) ) ? $v : '[value removed]',
					explode( '|', $m[2] )
				);
				return $m[1] . implode( '|', $values ) . $m[3];
			},
			$contents
		);
	}

	/**
	 * Write the redacted copy to a temporary file for the email.
	 *
	 * @param string $contents .htaccess contents before the repair.
	 * @param string $file     Path of .htaccess.
	 * @return string|null File path, or null when it could not be written.
	 */
	public static function attachment( string $contents, string $file ): ?string {
		$dir = trailingslashit( get_temp_dir() ) . 'pxol-' . wp_generate_password( 12, false );
		if ( ! wp_mkdir_p( $dir ) ) {
			return null;
		}
		$path   = $dir . '/htaccess-before-restore-' . wp_date( 'Ymd-His' ) . '.txt';
		$header = array(
			/* translators: 1: file path, 2: date and time */
			'# ' . sprintf( __( 'Copy of %1$s as it was before Origin Lock restored its rules (%2$s).', 'pixelated-origin-lock' ), $file, wp_date( 'c' ) ),
			'# ' . __( 'Sent because .htaccess debug mode is on. Origin Lock\'s keys have been replaced with labels; other settings in the file have not been changed.', 'pixelated-origin-lock' ),
			'',
			'',
		);
		$body   = '' === $contents ? '# ' . __( '(The file was missing or empty.)', 'pixelated-origin-lock' ) . "\n" : self::redact( $contents );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Temporary file for wp_mail().
		return false !== file_put_contents( $path, implode( "\n", $header ) . $body ) ? $path : null;
	}

	/**
	 * Delete a temporary attachment and its folder.
	 *
	 * @param string $path File path.
	 */
	public static function cleanup( string $path ): void {
		wp_delete_file( $path );
		$dir = dirname( $path );
		if ( is_dir( $dir ) && 0 === strpos( basename( $dir ), 'pxol-' ) ) {
			rmdir( $dir ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- Our own empty temporary folder.
		}
	}
}
