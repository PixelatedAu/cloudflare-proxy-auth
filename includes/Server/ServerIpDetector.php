<?php
/**
 * Finds the server's own IP addresses.
 *
 * @package Pixelated\OriginLock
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
	 * @return array<int, array{ip: string, source: string, note: string, recommended: bool}>
	 */
	public static function detect(): array {
		$found = array();
		$add   = static function ( $ip, string $source, string $note, bool $recommended ) use ( &$found ) {
			$normal = IpUtils::normalize( (string) $ip );
			if ( null === $normal || IpUtils::is_loopback( $normal ) ) {
				return;
			}
			if ( IpRanges::contains( $normal ) ) {
				Logger::log( Logger::DEBUG, Logger::CH_DETECTION, sprintf( 'Ignored %s from %s: it belongs to Cloudflare.', $normal, $source ) );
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
			);
		};

		// 1. The local address this request arrived on.
		// phpcs:disable WordPress.Security.ValidatedSanitizedInput -- Values are validated as IP addresses by $add.
		if ( ! empty( $_SERVER['SERVER_ADDR'] ) ) {
			$add( wp_unslash( $_SERVER['SERVER_ADDR'] ), __( 'web server address', 'pixelated-origin-lock' ), __( 'The address your web server received this request on.', 'pixelated-origin-lock' ), true );
		}
		if ( ! empty( $_SERVER['LOCAL_ADDR'] ) ) {
			$add( wp_unslash( $_SERVER['LOCAL_ADDR'] ), __( 'web server address', 'pixelated-origin-lock' ), __( 'The address your web server received this request on.', 'pixelated-origin-lock' ), true );
		}
		// phpcs:enable

		// 2. The address the server's own request to itself arrives from.
		$probe = Probe::self_request( false );
		if ( $probe['ok'] && ! empty( $probe['data']['remote_addr'] ) ) {
			$add( $probe['data']['remote_addr'], __( 'self-test', 'pixelated-origin-lock' ), __( 'The address your server\'s own requests to the site arrive from. Scheduled tasks use this.', 'pixelated-origin-lock' ), true );
		}

		// 3. The machine's hostname.
		$hostname = function_exists( 'gethostname' ) ? gethostname() : false;
		if ( $hostname ) {
			$by_name = gethostbynamel( $hostname );
			foreach ( is_array( $by_name ) ? $by_name : array() as $ip ) {
				$add( $ip, __( 'server hostname', 'pixelated-origin-lock' ), __( 'An address the server\'s own name resolves to.', 'pixelated-origin-lock' ), false );
			}
		}

		// 4. Public outgoing address (as seen by Cloudflare).
		try {
			$trace = Http::request( 'https://www.cloudflare.com/cdn-cgi/trace', array( 'timeout' => 8 ) );
			if ( 200 === $trace['status'] && preg_match( '/^ip=(.+)$/m', $trace['body'], $m ) ) {
				$add( trim( $m[1] ), __( 'outgoing address', 'pixelated-origin-lock' ), __( 'The public address your server uses for outgoing connections. Needed if the server reaches itself over the internet.', 'pixelated-origin-lock' ), true );
			}
		} catch ( OriginLockException $e ) {
			Logger::log( Logger::INFO, Logger::CH_DETECTION, 'Could not look up the server\'s outgoing address.', $e->context() );
		}

		// 5. The site's DNS records, when they point straight at this server (not proxied).
		$host = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		$dns  = $host ? gethostbynamel( $host ) : false;
		foreach ( is_array( $dns ) ? $dns : array() as $ip ) {
			$add( $ip, __( 'site DNS', 'pixelated-origin-lock' ), __( 'Your domain resolves directly to this address (not through Cloudflare).', 'pixelated-origin-lock' ), false );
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
}
