<?php
/**
 * Checks the certificate this server presents to Cloudflare.
 *
 * @package Pixelated\OriginLock
 */

namespace Pixelated\OriginLock\Cloudflare;

use Pixelated\OriginLock\Logger;
use Pixelated\OriginLock\Scheduler;
use Pixelated\OriginLock\Settings;

/**
 * Connects to this server directly (not through Cloudflare) on port 443,
 * reads the certificate it presents for the site's domain, and works out
 * whether it is a Cloudflare Origin Certificate, a publicly trusted one, a
 * self-signed one, or missing.
 *
 * The SSL/TLS mode set in Cloudflare (Flexible, Full, Full strict) is not
 * visible to the plugin, because the API token only has Zone Read and
 * Transform Rules permissions; the advice explains which mode fits.
 */
final class OriginCertificate {

	public const CLOUDFLARE  = 'cloudflare';
	public const PUBLIC      = 'public';
	public const SELF_SIGNED = 'self_signed';
	public const UNTRUSTED   = 'untrusted';
	public const NONE        = 'none';

	/**
	 * Replaces the network read in tests: fn( string $host ): array{connected: bool, cert: ?array, trusted: bool, address: string, error: string}.
	 *
	 * @var callable|null
	 */
	public static $reader = null;

	/**
	 * Check now and remember the result.
	 *
	 * @return array<string, mixed>
	 */
	public static function check(): array {
		$host   = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		$read   = self::$reader ? ( self::$reader )( $host ) : self::read( $host );
		$result = self::classify( $read, $host, time() );
		Scheduler::set_state( 'origin_certificate', $result );
		Logger::log( Logger::INFO, Logger::CH_DETECTION, 'Checked the certificate this server presents to Cloudflare.', array_intersect_key( $result, array_flip( array( 'type', 'issuer', 'expires', 'address' ) ) ) );
		return $result;
	}

	/**
	 * The last result, or null if never checked.
	 *
	 * @return array<string, mixed>|null
	 */
	public static function last(): ?array {
		$last = Scheduler::state( 'origin_certificate' );
		return is_array( $last ) ? $last : null;
	}

	/**
	 * Work out what kind of certificate was found.
	 *
	 * @param array<string, mixed> $read Result of read().
	 * @param string               $host Site hostname.
	 * @param int                  $now  Current time.
	 * @return array<string, mixed>
	 */
	public static function classify( array $read, string $host, int $now ): array {
		$result = array(
			'time'    => $now,
			'type'    => self::NONE,
			'issuer'  => '',
			'expires' => 0,
			'covers'  => false,
			'address' => (string) ( $read['address'] ?? '' ),
			'error'   => (string) ( $read['error'] ?? '' ),
		);
		$cert   = $read['cert'] ?? null;
		if ( empty( $read['connected'] ) || ! is_array( $cert ) ) {
			return $result;
		}

		$issuer  = (array) ( $cert['issuer'] ?? array() );
		$subject = (array) ( $cert['subject'] ?? array() );
		$flat    = strtolower( implode( ' ', array_map( static fn( $v ) => is_array( $v ) ? implode( ' ', $v ) : (string) $v, $issuer ) ) );

		$result['issuer']  = (string) ( $issuer['O'] ?? $issuer['CN'] ?? '' );
		$result['expires'] = (int) ( $cert['validTo_time_t'] ?? 0 );
		$result['covers']  = self::covers( $cert, $host );

		if ( str_contains( $flat, 'cloudflare' ) && str_contains( $flat, 'origin' ) ) {
			$result['type'] = self::CLOUDFLARE;
		} elseif ( ! empty( $read['trusted'] ) ) {
			$result['type'] = self::PUBLIC;
		} elseif ( $issuer === $subject ) {
			$result['type'] = self::SELF_SIGNED;
		} else {
			$result['type'] = self::UNTRUSTED;
		}
		return $result;
	}

	/**
	 * Whether the certificate names the host (exactly or by wildcard).
	 *
	 * @param array<string, mixed> $cert Parsed certificate.
	 * @param string               $host Hostname.
	 */
	public static function covers( array $cert, string $host ): bool {
		$names = array();
		foreach ( explode( ',', (string) ( $cert['extensions']['subjectAltName'] ?? '' ) ) as $entry ) {
			$entry = trim( $entry );
			if ( str_starts_with( $entry, 'DNS:' ) ) {
				$names[] = strtolower( substr( $entry, 4 ) );
			}
		}
		if ( ! $names && isset( $cert['subject']['CN'] ) ) {
			$names[] = strtolower( (string) $cert['subject']['CN'] );
		}
		$host = strtolower( $host );
		foreach ( $names as $name ) {
			if ( $name === $host ) {
				return true;
			}
			if ( str_starts_with( $name, '*.' ) && substr_count( $host, '.' ) === substr_count( $name, '.' ) && str_ends_with( $host, substr( $name, 1 ) ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * How serious the result is: good, warning, error or info.
	 *
	 * @param array<string, mixed> $result Result.
	 */
	public static function level( array $result ): string {
		if ( self::NONE === $result['type'] ) {
			return 'info';
		}
		if ( ! $result['covers'] || ( $result['expires'] && $result['expires'] < time() ) ) {
			return 'error';
		}
		if ( in_array( $result['type'], array( self::CLOUDFLARE, self::PUBLIC ), true ) ) {
			return $result['expires'] && $result['expires'] < time() + 14 * DAY_IN_SECONDS && self::PUBLIC !== $result['type'] ? 'warning' : 'good';
		}
		return 'warning';
	}

	/**
	 * One line for tables.
	 *
	 * @param array<string, mixed> $result Result.
	 */
	public static function summary( array $result ): string {
		$labels = array(
			self::CLOUDFLARE  => __( 'Cloudflare Origin Certificate', 'pixelated-origin-lock' ),
			self::PUBLIC      => __( 'Publicly trusted certificate', 'pixelated-origin-lock' ),
			self::SELF_SIGNED => __( 'Self-signed certificate', 'pixelated-origin-lock' ),
			self::UNTRUSTED   => __( 'Certificate not from a trusted authority', 'pixelated-origin-lock' ),
			self::NONE        => __( 'Could not be checked', 'pixelated-origin-lock' ),
		);
		$text   = $labels[ $result['type'] ] ?? $labels[ self::NONE ];
		if ( self::NONE !== $result['type'] && $result['expires'] ) {
			$text .= $result['expires'] < time()
				/* translators: %s: date */
				? ' ' . sprintf( __( '(expired %s)', 'pixelated-origin-lock' ), wp_date( get_option( 'date_format' ), (int) $result['expires'] ) )
				/* translators: %s: date */
				: ' ' . sprintf( __( '(valid until %s)', 'pixelated-origin-lock' ), wp_date( get_option( 'date_format' ), (int) $result['expires'] ) );
		}
		return $text;
	}

	/**
	 * Plain-language explanation and advice.
	 *
	 * @param array<string, mixed> $result Result.
	 */
	public static function advice( array $result ): string {
		$host = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		if ( self::NONE === $result['type'] ) {
			return __( 'The plugin could not connect to this server on port 443 to read its certificate. Either the server has no HTTPS certificate (then Cloudflare can only reach it over plain HTTP, the "Flexible" mode, and the last step is not encrypted), or the host does not allow the server to connect to itself. Your host can tell you which.', 'pixelated-origin-lock' );
		}
		if ( $result['expires'] && $result['expires'] < time() ) {
			return __( 'The certificate has expired. With Cloudflare\'s "Full (strict)" mode, visitors will see an error page. Renew it, or replace it with a Cloudflare Origin Certificate.', 'pixelated-origin-lock' );
		}
		if ( ! $result['covers'] ) {
			/* translators: %s: hostname */
			return sprintf( __( 'The certificate does not include %s. With Cloudflare\'s "Full (strict)" mode, visitors will see an error page. Ask your host to issue one for this domain, or install a Cloudflare Origin Certificate.', 'pixelated-origin-lock' ), $host );
		}
		switch ( $result['type'] ) {
			case self::CLOUDFLARE:
				return __( 'This server uses a Cloudflare Origin Certificate, so the connection between Cloudflare and this server is encrypted and verified. In Cloudflare, set SSL/TLS encryption to "Full (strict)". Browsers do not trust this certificate directly, which is fine while all traffic goes through Cloudflare (as this plugin makes sure it does).', 'pixelated-origin-lock' );
			case self::PUBLIC:
				/* translators: %s: issuer */
				return sprintf( __( 'This server uses a publicly trusted certificate (from %s), which works with Cloudflare\'s recommended "Full (strict)" mode. A Cloudflare Origin Certificate is an alternative that lasts up to 15 years, so there is nothing to renew.', 'pixelated-origin-lock' ), $result['issuer'] ? $result['issuer'] : __( 'a certificate authority', 'pixelated-origin-lock' ) );
			case self::SELF_SIGNED:
				return __( 'This server uses a self-signed certificate. The connection from Cloudflare is encrypted, but only with the "Full" mode, which does not check the certificate. For a verified connection, install a free Cloudflare Origin Certificate and switch to "Full (strict)".', 'pixelated-origin-lock' );
			default:
				return __( 'This server\'s certificate is not from a public certificate authority or from Cloudflare, so it only works with the "Full" mode, which does not check the certificate. For a verified connection, install a free Cloudflare Origin Certificate and switch to "Full (strict)".', 'pixelated-origin-lock' );
		}
	}

	/**
	 * Read the certificate from this server, trying the loopback address and
	 * then the server's own public addresses.
	 *
	 * @param string $host Hostname to ask for (SNI).
	 * @return array{connected: bool, cert: ?array, trusted: bool, address: string, error: string}
	 */
	private static function read( string $host ): array {
		$out = array(
			'connected' => false,
			'cert'      => null,
			'trusted'   => false,
			'address'   => '',
			'error'     => '',
		);
		if ( ! function_exists( 'stream_socket_client' ) || ! function_exists( 'openssl_x509_parse' ) ) {
			$out['error'] = 'openssl unavailable';
			return $out;
		}
		$addresses = array_unique( array_merge( array( '127.0.0.1' ), (array) Settings::get( 'server_ips' ) ) );
		foreach ( $addresses as $address ) {
			$cert = self::connect( $address, $host, false );
			if ( null === $cert ) {
				continue;
			}
			$out['connected'] = true;
			$out['cert']      = openssl_x509_parse( $cert ) ? openssl_x509_parse( $cert ) : null;
			$out['address']   = $address;
			$out['trusted']   = null !== self::connect( $address, $host, true );
			return $out;
		}
		$out['error'] = 'no connection on port 443';
		return $out;
	}

	/**
	 * Open a TLS connection and return the peer certificate.
	 *
	 * @param string $address IP address.
	 * @param string $host    SNI hostname.
	 * @param bool   $verify  Verify against public certificate authorities.
	 * @return mixed OpenSSL certificate, or null.
	 */
	private static function connect( string $address, string $host, bool $verify ) {
		$target  = str_contains( $address, ':' ) ? '[' . $address . ']' : $address;
		$context = stream_context_create(
			array(
				'ssl' => array(
					'peer_name'         => $host,
					'SNI_enabled'       => true,
					'capture_peer_cert' => true,
					'verify_peer'       => $verify,
					'verify_peer_name'  => $verify,
					'allow_self_signed' => ! $verify,
					'cafile'            => ABSPATH . WPINC . '/certificates/ca-bundle.crt',
				),
			)
		);
		$errno   = 0;
		$errstr  = '';
		$socket  = @stream_socket_client( 'ssl://' . $target . ':443', $errno, $errstr, 5, STREAM_CLIENT_CONNECT, $context ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Failure is an expected answer here.
		if ( ! $socket ) {
			return null;
		}
		$params = stream_context_get_params( $socket );
		fclose( $socket ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Network socket.
		return $params['options']['ssl']['peer_certificate'] ?? null;
	}
}
