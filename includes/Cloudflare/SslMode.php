<?php
/**
 * Reads Cloudflare's SSL/TLS encryption mode and explains it.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Cloudflare;

use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\Logger;
use Pixelated\OriginLock\Scheduler;
use Pixelated\OriginLock\Settings;

/**
 * Cloudflare's SSL/TLS mode decides how Cloudflare connects to this server:
 * not at all over HTTPS (Off, Flexible), encrypted without checking the
 * certificate (Full), or encrypted and verified (Full (strict)). Reading it
 * needs the optional Zone > Zone Settings > Read token permission.
 */
final class SslMode {

	public const OFF         = 'off';
	public const FLEXIBLE    = 'flexible';
	public const FULL        = 'full';
	public const STRICT      = 'strict';
	public const ORIGIN_PULL = 'origin_pull';

	/**
	 * Read the mode now (only when connected to Cloudflare) and remember it.
	 *
	 * Never throws.
	 *
	 * @return array<string, mixed>|null Result, or null when not connected.
	 */
	public static function check(): ?array {
		if ( ! Connector::connected() ) {
			return null;
		}
		try {
			$read = ApiClient::from_storage()->ssl_mode( (string) Settings::get( 'cf_zone_id' ) );
		} catch ( OriginLockException $e ) {
			$read = array(
				'value'  => '',
				'error'  => 'failed',
				'detail' => (string) ( $e->context()['detail'] ?? $e->error_code() ),
			);
		}
		$result = array_merge( array( 'time' => time() ), $read );
		Scheduler::set_state( 'ssl_mode', $result );
		Logger::log( Logger::INFO, Logger::CH_CLOUDFLARE, 'Checked the Cloudflare® SSL/TLS mode.', $result );
		return $result;
	}

	/**
	 * The last result, or null if never checked.
	 *
	 * @return array<string, mixed>|null
	 */
	public static function last(): ?array {
		$last = Scheduler::state( 'ssl_mode' );
		return is_array( $last ) ? $last : null;
	}

	/**
	 * Name of a mode as Cloudflare's dashboard shows it.
	 *
	 * @param string $value Mode.
	 */
	public static function label( string $value ): string {
		$labels = array(
			self::OFF         => __( 'Off (not secure)', 'pixelated-origin-lock' ),
			self::FLEXIBLE    => __( 'Flexible', 'pixelated-origin-lock' ),
			self::FULL        => __( 'Full', 'pixelated-origin-lock' ),
			self::STRICT      => __( 'Full (strict)', 'pixelated-origin-lock' ),
			self::ORIGIN_PULL => __( 'Strict (SSL-Only Origin Pull)', 'pixelated-origin-lock' ),
		);
		return $labels[ $value ] ?? $value;
	}

	/**
	 * Whether a mode makes Cloudflare verify this server's certificate.
	 *
	 * @param string $value Mode.
	 */
	public static function verifies( string $value ): bool {
		return in_array( $value, array( self::STRICT, self::ORIGIN_PULL ), true );
	}

	/**
	 * Whether the certificate this server presents would pass "Full (strict)".
	 *
	 * @param array<string, mixed>|null $certificate Last origin certificate check.
	 */
	public static function certificate_ready( ?array $certificate ): bool {
		return $certificate
			&& empty( $certificate['mismatch'] )
			&& ! empty( $certificate['covers'] )
			&& in_array( $certificate['type'] ?? '', array( OriginCertificate::CLOUDFLARE, OriginCertificate::PUBLIC ), true )
			&& ( empty( $certificate['expires'] ) || (int) $certificate['expires'] > time() );
	}

	/**
	 * How to switch to "Full (strict)", as plain text.
	 */
	public static function switch_steps(): string {
		/* translators: 1: "SSL/TLS", 2: "Configure" (Cloudflare dashboard names) */
		return sprintf( __( 'In Cloudflare®, open %1$s, choose %2$s next to the encryption mode, and select "Full (strict)".', 'pixelated-origin-lock' ), 'SSL/TLS', '"Configure"' );
	}

	/**
	 * The same steps with "Configure" linked to the encryption mode page.
	 */
	public static function switch_steps_html(): string {
		return sprintf(
			/* translators: 1: "SSL/TLS", 2: "Configure" (Cloudflare dashboard names) */
			esc_html__( 'In Cloudflare®, open %1$s, choose %2$s next to the encryption mode, and select "Full (strict)".', 'pixelated-origin-lock' ),
			'SSL/TLS',
			DashboardLinks::html( DashboardLinks::SSL_TLS_CONFIG, '"Configure"' )
		);
	}

	/**
	 * Level and plain-language advice for the mode, taking the certificate
	 * into account. Null when the mode is unknown.
	 *
	 * @param array<string, mixed>|null $mode        Last mode check.
	 * @param array<string, mixed>|null $certificate Last origin certificate check.
	 * @return array{level: string, summary: string, advice: string, switch: bool}|null
	 */
	public static function assess( ?array $mode, ?array $certificate ): ?array {
		$value = (string) ( $mode['value'] ?? '' );
		if ( ! $mode || '' === $value ) {
			return null;
		}
		$ready  = self::certificate_ready( $certificate );
		$switch = self::switch_steps();
		$label  = self::label( $value );
		/* translators: %s: mode name */
		$summary = static fn( string $state ) => sprintf( $state, $label );

		if ( self::verifies( $value ) ) {
			return array(
				'level'   => 'good',
				/* translators: %s: mode name */
				'summary' => $summary( __( 'Encrypted and verified (Cloudflare® SSL/TLS mode: %s)', 'pixelated-origin-lock' ) ),
				'advice'  => __( 'Cloudflare® checks this server\'s certificate on every connection, so traffic between Cloudflare® and this server is encrypted and verified. As long as your site loads, the certificate is valid.', 'pixelated-origin-lock' ),
				'switch'  => false,
			);
		}
		if ( self::FULL === $value ) {
			return array(
				'level'   => 'warning',
				/* translators: %s: mode name */
				'summary' => $summary( __( 'Encrypted, but the certificate is not checked (Cloudflare® SSL/TLS mode: %s)', 'pixelated-origin-lock' ) ),
				'advice'  => $ready
					? __( 'Traffic between Cloudflare® and this server is encrypted, but Cloudflare® does not check the certificate, so it cannot tell this server from an impostor. Your certificate already works with "Full (strict)", so you can switch now.', 'pixelated-origin-lock' ) . ' ' . $switch
					: __( 'Traffic between Cloudflare® and this server is encrypted, but Cloudflare® does not check the certificate. Before switching to "Full (strict)", make sure this server has a valid certificate for your domain: a free Cloudflare® Origin Certificate is the simplest. If the site shows Cloudflare® error 526 after switching, switch back and check the certificate.', 'pixelated-origin-lock' ),
				'switch'  => $ready,
			);
		}
		if ( self::FLEXIBLE === $value ) {
			return array(
				'level'   => 'error',
				/* translators: %s: mode name */
				'summary' => $summary( __( 'Not encrypted (Cloudflare® SSL/TLS mode: %s)', 'pixelated-origin-lock' ) ),
				'advice'  => __( 'Cloudflare® connects to this server over plain HTTP, so traffic between them is not encrypted, and sites that redirect to HTTPS can get stuck in a redirect loop.', 'pixelated-origin-lock' ) . ' ' . ( $ready
					? __( 'Your certificate already works with "Full (strict)", so you can switch now.', 'pixelated-origin-lock' ) . ' ' . $switch
					: __( 'Install a Cloudflare® Origin Certificate on this server (or ask your host to), then switch to "Full (strict)".', 'pixelated-origin-lock' ) ),
				'switch'  => $ready,
			);
		}
		if ( self::OFF === $value ) {
			return array(
				'level'   => 'error',
				/* translators: %s: mode name */
				'summary' => $summary( __( 'HTTPS is turned off (Cloudflare® SSL/TLS mode: %s)', 'pixelated-origin-lock' ) ),
				'advice'  => __( 'Cloudflare® is not using HTTPS for this site, so visitors\' connections are not encrypted. Turn on HTTPS in the Cloudflare® SSL/TLS settings and choose "Full (strict)", with a Cloudflare® Origin Certificate on this server.', 'pixelated-origin-lock' ),
				'switch'  => $ready,
			);
		}
		return array(
			'level'   => 'info',
			/* translators: %s: mode name */
			'summary' => $summary( __( 'Unrecognised Cloudflare® SSL/TLS mode (%s)', 'pixelated-origin-lock' ) ),
			'advice'  => __( 'The plugin does not recognise this mode. Check it in the Cloudflare® SSL/TLS settings.', 'pixelated-origin-lock' ),
			'switch'  => false,
		);
	}
}
