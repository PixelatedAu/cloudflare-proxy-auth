<?php
/**
 * Request enforcement inside WordPress.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock;

use Pixelated\OriginLock\Cloudflare\IpRanges;
use Pixelated\OriginLock\Support\IpUtils;

/**
 * Decides whether a request may continue, and blocks it if not.
 *
 * Runs as soon as the plugin is loaded, before themes and most plugins. In
 * .htaccess mode it still runs as a backup, and reports when a request got
 * past rules that should have stopped it.
 */
final class Guard {

	/**
	 * Decide whether a request is allowed. Pure function: no side effects.
	 *
	 * @param array<string, mixed>     $server    $_SERVER.
	 * @param array<string, mixed>     $settings  Settings.
	 * @param callable(string): string $key_match Returns the matching key slot or ''.
	 * @param callable(string): bool   $is_cf_ip  Whether an address is Cloudflare's.
	 * @return array{allow: bool, reason: string, slot: string, remote: string}
	 */
	public static function evaluate( array $server, array $settings, callable $key_match, callable $is_cf_ip ): array {
		// The connection's own address: where the server put the visitor's address in
		// REMOTE_ADDR, the confirmed peer variable still holds Cloudflare's.
		$remote = Probe::connecting_address( $server, (string) ( $settings['peer_var'] ?? '' ) );
		$result = array(
			'allow'  => false,
			'reason' => '',
			'slot'   => '',
			'remote' => $remote,
		);

		if ( '' !== $remote && IpUtils::is_loopback( $remote ) ) {
			return array_merge(
				$result,
				array(
					'allow'  => true,
					'reason' => 'loopback',
				)
			);
		}
		if ( '' !== $remote && in_array( $remote, (array) $settings['server_ips'], true ) ) {
			return array_merge(
				$result,
				array(
					'allow'  => true,
					'reason' => 'server_ip',
				)
			);
		}

		$method = (string) $settings['method'];
		if ( Settings::uses_ip( $method ) ) {
			if ( '' === $remote || ! $is_cf_ip( $remote ) ) {
				$peer_var = (string) ( $settings['peer_var'] ?? '' );
				$missing  = '' !== $peer_var && '' === (string) ( $server[ $peer_var ] ?? '' ) && ! empty( $server['HTTP_CF_RAY'] );
				return array_merge( $result, array( 'reason' => $missing ? 'peer_address_missing' : 'not_cloudflare_ip' ) );
			}
			if ( ! Settings::uses_key( $method ) ) {
				return array_merge(
					$result,
					array(
						'allow'  => true,
						'reason' => 'cloudflare_ip',
					)
				);
			}
		}

		$presented = (string) ( $server[ Probe::header_server_key( (string) $settings['header_name'] ) ] ?? '' );
		$slot      = $key_match( $presented );
		if ( '' !== $slot ) {
			return array_merge(
				$result,
				array(
					'allow'  => true,
					'reason' => 'valid_key',
					'slot'   => $slot,
				)
			);
		}
		return array_merge( $result, array( 'reason' => '' === $presented ? 'missing_key' : 'invalid_key' ) );
	}

	/**
	 * Run the guard for the current request.
	 */
	public static function run(): void {
		if ( 'cli' === PHP_SAPI || ( defined( 'WP_CLI' ) && WP_CLI ) || wp_installing() ) {
			return;
		}
		// Every superglobal read here is validated or compared, never output.
		$server   = $_SERVER; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$settings = Settings::all();

		if ( Settings::MODE_OFF === $settings['mode'] || self::bypassed() ) {
			Probe::maybe_respond( $server, $_GET ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Probe uses its own one-time token.
			return;
		}

		$decision = self::evaluate(
			$server,
			$settings,
			array( KeyManager::class, 'match' ),
			array( IpRanges::class, 'contains' )
		);

		if ( $decision['allow'] ) {
			if ( 'pending' === $decision['slot'] ) {
				KeyManager::promote_pending( 'Cloudflare® started sending it' );
			}
			Probe::maybe_respond( $server, $_GET ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Probe uses its own one-time token.
			return;
		}

		$context = array(
			'reason'     => $decision['reason'],
			'method'     => (string) ( $server['REQUEST_METHOD'] ?? '' ),
			'host'       => substr( (string) ( $server['HTTP_HOST'] ?? '' ), 0, 100 ),
			'user_agent' => substr( (string) ( $server['HTTP_USER_AGENT'] ?? '' ), 0, 200 ),
			'cf_ray'     => ! empty( $server['HTTP_CF_RAY'] ),
		);

		$paused = Settings::MODE_ENFORCE === $settings['mode'] && Pause::active();
		if ( Settings::MODE_MONITOR === $settings['mode'] || $paused ) {
			Logger::blocked( sprintf( 'Would have blocked a request from %s (%s). %s: it was allowed.', $decision['remote'], self::reason_label( $decision['reason'] ), $paused ? 'Blocking is paused' : 'Monitor mode' ), $context, (bool) $settings['log_blocked'] );
			Probe::maybe_respond( $server, $_GET ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Probe uses its own one-time token.
			return;
		}

		Logger::blocked( sprintf( 'Blocked a request from %s (%s).', $decision['remote'], self::reason_label( $decision['reason'] ) ), $context, (bool) $settings['log_blocked'] );
		if ( Settings::LAYER_HTACCESS === $settings['layer'] ) {
			self::report_htaccess_bypass( $decision['remote'] );
		}
		self::deny();
	}

	/**
	 * Whether the emergency switch in wp-config.php is on.
	 */
	public static function bypassed(): bool {
		return defined( 'PXOL_EMERGENCY_DISABLE' ) && PXOL_EMERGENCY_DISABLE;
	}

	/**
	 * Human label for a decision reason.
	 *
	 * @param string $reason Reason code.
	 */
	public static function reason_label( string $reason ): string {
		$labels = array(
			'missing_key'          => 'no secret header',
			'invalid_key'          => 'wrong secret header',
			'not_cloudflare_ip'    => 'not a Cloudflare® address',
			'peer_address_missing' => 'the web server no longer provides the connection address the IP check uses; run the checks again ("Check now" on the Origin Lock dashboard)',
		);
		return $labels[ $reason ] ?? $reason;
	}

	/**
	 * Note that a request got past the .htaccess rules (at most once an hour).
	 *
	 * @param string $remote Address.
	 */
	private static function report_htaccess_bypass( string $remote ): void {
		if ( get_transient( 'pxol_htaccess_bypass_noted' ) ) {
			return;
		}
		set_transient( 'pxol_htaccess_bypass_noted', 1, HOUR_IN_SECONDS );
		Notices::add( 'htaccess_rules_not_applied', array( 'ip' => $remote ) );
		Logger::log( Logger::WARNING, Logger::CH_HTACCESS, 'A request the .htaccess rules should have blocked reached WordPress. The server may be ignoring .htaccess.', array( 'ip' => $remote ) );
	}

	/**
	 * Send the 403 response and stop.
	 */
	private static function deny(): void {
		if ( ! headers_sent() ) {
			status_header( 403 );
			nocache_headers();
			header( 'Content-Type: text/html; charset=utf-8' );
		}
		$message = apply_filters( 'pxol_block_message', 'Direct access to this server is not allowed.' );
		echo '<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="robots" content="noindex"><title>403 Forbidden</title></head><body><h1>403 Forbidden</h1><p>' . esc_html( $message ) . '</p></body></html>';
		exit;
	}
}
