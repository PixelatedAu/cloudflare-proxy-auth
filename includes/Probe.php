<?php
/**
 * Self-test probe.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock;

use Pixelated\OriginLock\Cloudflare\IpRanges;
use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\Support\Http;
use Pixelated\OriginLock\Support\IpUtils;

/**
 * Lets the plugin see a request exactly as the server receives it.
 *
 * The server requests its own home page with a one-time token
 * (?pxol_probe=TOKEN). When that request arrives, the plugin answers with
 * what it observed: the connecting address, Cloudflare headers and whether
 * the secret key was present. If the domain is behind Cloudflare, the request
 * travels through Cloudflare, so this shows what real visitors look like.
 */
final class Probe {

	public const QUERY_VAR = 'pxol_probe';

	/**
	 * Server variables that some web servers fill with the address of the
	 * connection itself when they replace REMOTE_ADDR with the visitor's
	 * (LiteSpeed's "Use Client IP in Header" sets PROXY_REMOTE_ADDR). A
	 * visitor cannot set these: request headers only reach $_SERVER as HTTP_*.
	 */
	public const PEER_VARS = array( 'PROXY_REMOTE_ADDR' );

	/**
	 * The address the request's connection came from: the confirmed peer
	 * variable when the server provides it, otherwise REMOTE_ADDR.
	 *
	 * @param array<string, mixed> $server   $_SERVER.
	 * @param string               $peer_var Confirmed peer variable, or ''.
	 */
	public static function connecting_address( array $server, string $peer_var ): string {
		if ( '' !== $peer_var && in_array( $peer_var, self::PEER_VARS, true ) ) {
			$peer = IpUtils::normalize( (string) ( $server[ $peer_var ] ?? '' ) );
			if ( null !== $peer ) {
				return $peer;
			}
		}
		return IpUtils::normalize( (string) ( $server['REMOTE_ADDR'] ?? '' ) ) ?? '';
	}

	/**
	 * Describe a request: where it came from and whether it carried the key.
	 *
	 * @param array<string, mixed> $server $_SERVER.
	 * @return array<string, mixed>
	 */
	public static function observe( array $server ): array {
		$remote      = (string) ( $server['REMOTE_ADDR'] ?? '' );
		$remote_cf   = IpRanges::contains( $remote );
		$cf_ray      = (string) ( $server['HTTP_CF_RAY'] ?? '' );
		$cf_client   = (string) ( $server['HTTP_CF_CONNECTING_IP'] ?? '' );
		$cdn_loop    = (string) ( $server['HTTP_CDN_LOOP'] ?? '' );
		$header_var  = self::header_server_key( (string) Settings::get( 'header_name' ) );
		$presented   = (string) ( $server[ $header_var ] ?? '' );
		$has_cf_mark = '' !== $cf_ray || false !== stripos( $cdn_loop, 'cloudflare' );
		$via_cf      = $remote_cf || $has_cf_mark;

		// The server rewrote REMOTE_ADDR to the visitor's address if Cloudflare's headers are
		// present but the connecting address is not one of Cloudflare's.
		$rewritten = $has_cf_mark && ! $remote_cf && '' !== $remote && ! IpUtils::is_loopback( $remote );

		// Where the server keeps the connection's own address, it must be one of Cloudflare's.
		$peer_var = '';
		$peer     = '';
		foreach ( self::PEER_VARS as $name ) {
			$value = IpUtils::normalize( (string) ( $server[ $name ] ?? '' ) );
			if ( null !== $value && IpRanges::contains( $value ) ) {
				$peer_var = $name;
				$peer     = $value;
				break;
			}
		}

		return array(
			'remote_addr'       => IpUtils::normalize( $remote ) ?? '',
			'remote_is_cf'      => $remote_cf,
			'cf_ray'            => '' !== $cf_ray,
			'cf_connecting_ip'  => IpUtils::normalize( $cf_client ) ?? '',
			'via_cloudflare'    => $via_cf,
			'ip_rewritten'      => $rewritten,
			'rewrite_confirmed' => $rewritten && '' !== $cf_client && IpUtils::normalize( $cf_client ) === IpUtils::normalize( $remote ),
			'peer_var'          => $peer_var,
			'peer_addr'         => $peer,
			'header_present'    => '' !== $presented,
			'key_slot'          => KeyManager::match( $presented ),
			'server_software'   => substr( (string) ( $server['SERVER_SOFTWARE'] ?? '' ), 0, 100 ),
			'x_forwarded_for'   => substr( (string) ( $server['HTTP_X_FORWARDED_FOR'] ?? '' ), 0, 200 ),
		);
	}

	/**
	 * $_SERVER key for an HTTP header name.
	 *
	 * @param string $header Header name.
	 */
	public static function header_server_key( string $header ): string {
		return 'HTTP_' . strtoupper( str_replace( '-', '_', $header ) );
	}

	/**
	 * Answer a probe request, if this is one with a valid token. Ends the request.
	 *
	 * @param array<string, mixed> $server $_SERVER.
	 * @param array<string, mixed> $query  $_GET.
	 */
	public static function maybe_respond( array $server, array $query ): void {
		if ( empty( $query[ self::QUERY_VAR ] ) || ! is_string( $query[ self::QUERY_VAR ] ) ) {
			return;
		}
		$token = preg_replace( '/[^A-Za-z0-9]/', '', $query[ self::QUERY_VAR ] );
		if ( '' === $token || ! get_transient( 'pxol_probe_' . $token ) ) {
			return;
		}
		delete_transient( 'pxol_probe_' . $token );

		nocache_headers();
		header( 'Content-Type: application/json; charset=utf-8' );
		header( 'X-Robots-Tag: noindex' );
		header( 'Cache-Control: no-store, private' );
		echo wp_json_encode( array( 'pxol_probe' => self::observe( $server ) ) );
		exit;
	}

	/**
	 * Request the site from itself and read what the probe saw.
	 *
	 * @param bool $log Whether to log the outcome.
	 * @return array{ok: bool, status: int, data: array<string, mixed>|null, response_via_cf: bool, error: string, context: array<string, mixed>}
	 */
	public static function self_request( bool $log = true ): array {
		$token = wp_generate_password( 32, false, false );
		set_transient( 'pxol_probe_' . $token, 1, 2 * MINUTE_IN_SECONDS );

		$url    = add_query_arg( self::QUERY_VAR, $token, home_url( '/' ) );
		$result = array(
			'ok'              => false,
			'status'          => 0,
			'data'            => null,
			'response_via_cf' => false,
			'error'           => '',
			'context'         => array(),
		);

		try {
			$response = Http::request(
				$url,
				array(
					'method'    => 'GET',
					'timeout'   => 15,
					'sslverify' => apply_filters( 'https_local_ssl_verify', false ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core filter for loopback requests.
					'headers'   => array( 'Cache-Control' => 'no-cache' ),
				)
			);
		} catch ( OriginLockException $e ) {
			delete_transient( 'pxol_probe_' . $token );
			$result['error']   = $e->error_code();
			$result['context'] = $e->context();
			if ( $log ) {
				Logger::log( Logger::WARNING, Logger::CH_DETECTION, 'The server could not request its own site.', $e->context() );
			}
			return $result;
		}

		$result['status']          = $response['status'];
		$result['response_via_cf'] = isset( $response['headers']['cf-ray'] ) || false !== stripos( $response['headers']['server'] ?? '', 'cloudflare' );
		$data                      = json_decode( $response['body'], true );
		if ( 200 === $response['status'] && is_array( $data ) && isset( $data['pxol_probe'] ) && is_array( $data['pxol_probe'] ) ) {
			$result['ok']   = true;
			$result['data'] = $data['pxol_probe'];
		} else {
			delete_transient( 'pxol_probe_' . $token );
			$result['error'] = 403 === $response['status'] ? 'blocked' : 'unexpected';
		}

		if ( $log ) {
			Logger::log(
				$result['ok'] ? Logger::DEBUG : Logger::WARNING,
				Logger::CH_DETECTION,
				$result['ok'] ? 'Self-test request succeeded.' : sprintf( 'Self-test request returned HTTP %d.', $response['status'] ),
				array(
					'status'          => $response['status'],
					'response_via_cf' => $result['response_via_cf'],
					'observed'        => $result['data'],
				)
			);
		}
		return $result;
	}
}
