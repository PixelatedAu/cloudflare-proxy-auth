<?php
/**
 * Outgoing HTTP with friendly error mapping.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Support;

use Pixelated\OriginLock\Errors\OriginLockException;

/**
 * Wraps wp_remote_request() and turns transport failures into catalogue errors.
 */
final class Http {

	/**
	 * Send a request.
	 *
	 * @param string               $url  URL.
	 * @param array<string, mixed> $args wp_remote_request() arguments.
	 * @return array{status: int, body: string, headers: array<string, string>}
	 * @throws OriginLockException On transport failure.
	 */
	public static function request( string $url, array $args = array() ): array {
		$args = array_merge(
			array(
				'timeout'     => 15,
				'redirection' => 0,
				'user-agent'  => 'PixelatedOriginLock/' . \Pixelated\OriginLock\VERSION . '; WordPress/' . get_bloginfo( 'version' ),
			),
			$args
		);

		$response = wp_remote_request( $url, $args );
		if ( is_wp_error( $response ) ) {
			throw self::map_error( $response, $url );
		}

		$headers = array();
		foreach ( wp_remote_retrieve_headers( $response ) as $name => $value ) {
			$headers[ strtolower( (string) $name ) ] = is_array( $value ) ? implode( ', ', $value ) : (string) $value;
		}

		return array(
			'status'  => (int) wp_remote_retrieve_response_code( $response ),
			'body'    => (string) wp_remote_retrieve_body( $response ),
			'headers' => $headers,
		);
	}

	/**
	 * Turn a WP_Error from the HTTP API into a catalogue exception.
	 *
	 * @param \WP_Error $error WordPress error.
	 * @param string    $url   The URL requested.
	 */
	public static function map_error( \WP_Error $error, string $url ): OriginLockException {
		$host    = (string) wp_parse_url( $url, PHP_URL_HOST );
		$message = $error->get_error_message();
		$context = array(
			'host'   => $host,
			'detail' => $message,
		);

		if ( defined( 'WP_HTTP_BLOCK_EXTERNAL' ) && WP_HTTP_BLOCK_EXTERNAL && false !== stripos( $message, 'blocked' ) ) {
			return new OriginLockException( 'egress_blocked_by_wordpress', $context );
		}
		if ( preg_match( '/cURL error (\d+)/', $message, $m ) ) {
			switch ( (int) $m[1] ) {
				case 6:
					return new OriginLockException( 'dns_failure', $context );
				case 7:
					return new OriginLockException( 'no_egress', $context );
				case 28:
					return new OriginLockException( 'connection_timeout', $context );
				case 35:
				case 51:
				case 58:
				case 60:
				case 77:
					return new OriginLockException( 'ssl_failure', $context );
			}
		}
		if ( preg_match( '/could not resolve|getaddrinfo|name or service not known/i', $message ) ) {
			return new OriginLockException( 'dns_failure', $context );
		}
		if ( preg_match( '/timed out/i', $message ) ) {
			return new OriginLockException( 'connection_timeout', $context );
		}
		if ( preg_match( '/connection refused|failed to connect|network is unreachable|no route to host/i', $message ) ) {
			return new OriginLockException( 'no_egress', $context );
		}
		if ( preg_match( '/ssl|certificate/i', $message ) ) {
			return new OriginLockException( 'ssl_failure', $context );
		}
		return new OriginLockException( 'http_error', $context );
	}
}
