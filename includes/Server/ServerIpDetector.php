<?php
/**
 * Finds the server's own IP addresses.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Server;

use Pixelated\OriginLock\Cloudflare\IpRanges;
use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\Logger;
use Pixelated\OriginLock\Probe;
use Pixelated\OriginLock\Support\Http;
use Pixelated\OriginLock\Support\IpUtils;

/**
 * Collects candidate addresses for "the server itself" from several sources.
 *
 * The server calls itself for scheduled tasks (wp-cron), Site Health,
 * backups and so on. Those calls do not go through Cloudflare, so they must
 * be allowed by address. A server can have several addresses (public,
 * private, IPv4 and IPv6), and the one it uses to reach itself is not always
 * obvious, so every source is reported with a note and the user confirms.
 */
final class ServerIpDetector {

	/**
	 * Detect candidates.
	 *
	 * @return array<int, array{ip: string, source: string, note: string, recommended: bool, kind: string}>
	 */
	public static function detect(): array {
		$found = array();
		$add   = static function ( $ip, string $source, string $note, bool $recommended, string $kind ) use ( &$found ) {
			$normal = IpUtils::normalize( (string) $ip );
			if ( null === $normal || IpUtils::is_loopback( $normal ) ) {
				return;
			}
			if ( IpRanges::contains( $normal ) ) {
				Logger::log( Logger::DEBUG, Logger::CH_DETECTION, sprintf( 'Ignored %s from %s: it belongs to Cloudflare®.', $normal, $source ) );
				return;
			}
			if ( isset( $found[ $normal ] ) ) {
				$found[ $normal ]['source']     .= ', ' . $source;
				$found[ $normal ]['recommended'] = $found[ $normal ]['recommended'] || $recommended;
				return;
			}
			$found[ $normal ] = array(
				'ip'          => $normal,
				'source'      => $source,
				'note'        => $note,
				'recommended' => $recommended,
				'kind'        => $kind,
			);
		};

		// 1. The local address this request arrived on.
		// phpcs:disable WordPress.Security.ValidatedSanitizedInput -- Values are validated as IP addresses by $add.
		if ( ! empty( $_SERVER['SERVER_ADDR'] ) ) {
			$add( wp_unslash( $_SERVER['SERVER_ADDR'] ), __( 'web server address', 'pixelated-origin-lock' ), __( 'The address your web server received this request on.', 'pixelated-origin-lock' ), true, 'server' );
		}
		if ( ! empty( $_SERVER['LOCAL_ADDR'] ) ) {
			$add( wp_unslash( $_SERVER['LOCAL_ADDR'] ), __( 'web server address', 'pixelated-origin-lock' ), __( 'The address your web server received this request on.', 'pixelated-origin-lock' ), true, 'server' );
		}
		// phpcs:enable

		// 2. The address the server's own request to itself arrives from.
		$probe = Probe::self_request( false );
		if ( $probe['ok'] && ! empty( $probe['data']['remote_addr'] ) ) {
			$add( $probe['data']['remote_addr'], __( 'self-test', 'pixelated-origin-lock' ), __( 'The address your server\'s own requests to the site arrive from. Scheduled tasks use this.', 'pixelated-origin-lock' ), true, 'self' );
		}

		// 3. The machine's hostname.
		$hostname = function_exists( 'gethostname' ) ? gethostname() : false;
		if ( $hostname ) {
			$by_name = gethostbynamel( $hostname );
			foreach ( is_array( $by_name ) ? $by_name : array() as $ip ) {
				$add( $ip, __( 'server hostname', 'pixelated-origin-lock' ), __( 'An address the server\'s own name resolves to.', 'pixelated-origin-lock' ), false, 'hostname' );
			}
		}

		// 4. Public outgoing address (as seen by Cloudflare).
		try {
			$trace = Http::request( 'https://www.cloudflare.com/cdn-cgi/trace', array( 'timeout' => 8 ) );
			if ( 200 === $trace['status'] && preg_match( '/^ip=(.+)$/m', $trace['body'], $m ) ) {
				$add( trim( $m[1] ), __( 'outgoing address', 'pixelated-origin-lock' ), __( 'The public address your server uses for outgoing connections. Needed if the server reaches itself over the internet.', 'pixelated-origin-lock' ), true, 'outgoing' );
			}
		} catch ( OriginLockException $e ) {
			Logger::log( Logger::INFO, Logger::CH_DETECTION, 'Could not look up the server\'s outgoing address.', $e->context() );
		}

		// 5. The site's DNS records, when they point straight at this server (not proxied).
		$host = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		$dns  = $host ? gethostbynamel( $host ) : false;
		foreach ( is_array( $dns ) ? $dns : array() as $ip ) {
			$add( $ip, __( 'site DNS', 'pixelated-origin-lock' ), __( 'Your domain resolves directly to this address (not through Cloudflare®).', 'pixelated-origin-lock' ), false, 'dns' );
		}

		$list = array_values( $found );
		foreach ( $list as &$item ) {
			if ( IpUtils::is_private( $item['ip'] ) ) {
				$item['note'] .= ' ' . __( '(Private network address.)', 'pixelated-origin-lock' );
			}
		}
		unset( $item );

		Logger::log( Logger::INFO, Logger::CH_DETECTION, sprintf( 'Detected %d possible server address(es).', count( $list ) ), array( 'candidates' => $list ) );
		return $list;
	}

	/**
	 * The public address visitors' requests would reach this server on, for
	 * the "confirm it from outside" test. Prefers the address the origin
	 * certificate check found serving this site, then the address the web
	 * server received a request on, the site's own DNS, and the outgoing
	 * address (on most hosting the same as the incoming one).
	 *
	 * @param array<int, array<string, mixed>> $candidates  Detected addresses (Detector results).
	 * @param array<string, mixed>|null        $certificate Last origin certificate check.
	 * @return array{ip: string, kind: string}|null
	 */
	public static function public_address( array $candidates, ?array $certificate ): ?array {
		$public = static fn( string $ip ): bool => IpUtils::is_ip( $ip ) && ! IpUtils::is_loopback( $ip ) && ! IpUtils::is_private( $ip ) && ! IpRanges::contains( $ip );
		if ( $certificate && ! empty( $certificate['covers'] ) && empty( $certificate['mismatch'] ) && $public( (string) ( $certificate['address'] ?? '' ) ) ) {
			return array(
				'ip'   => (string) $certificate['address'],
				'kind' => 'certificate',
			);
		}
		$ranked = array();
		foreach ( $candidates as $candidate ) {
			$ip = (string) ( $candidate['ip'] ?? '' );
			if ( ! $public( $ip ) ) {
				continue;
			}
			$order    = array_search( $candidate['kind'] ?? '', array( 'server', 'dns', 'outgoing', 'self', 'hostname' ), true );
			$ranked[] = array( false === $order ? 9 : $order, count( $ranked ), $ip, (string) ( $candidate['kind'] ?? '' ) );
		}
		if ( ! $ranked ) {
			return null;
		}
		sort( $ranked );
		return array(
			'ip'   => $ranked[0][2],
			'kind' => $ranked[0][3],
		);
	}
}
