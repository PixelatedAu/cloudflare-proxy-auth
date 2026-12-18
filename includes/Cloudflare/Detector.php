<?php
/**
 * Detects Cloudflare and the server's setup.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Cloudflare;

use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\Htaccess;
use Pixelated\OriginLock\Logger;
use Pixelated\OriginLock\Notices;
use Pixelated\OriginLock\Probe;
use Pixelated\OriginLock\Server\Environment;
use Pixelated\OriginLock\Server\ServerIpDetector;
use Pixelated\OriginLock\Support\IpUtils;
use Pixelated\OriginLock\Support\Store;

/**
 * Runs every automatic check and records the results.
 */
final class Detector {

	public const OPTION = 'pxol_detection';

	/**
	 * Run all checks.
	 *
	 * @param array<string, mixed> $browser_request $_SERVER of the admin's own request.
	 * @return array<string, mixed> Results.
	 */
	public static function run( array $browser_request ): array {
		$skipped = array();
		$result  = array(
			'time'        => time(),
			'server'      => Environment::server(),
			'egress'      => null,
			'behind_cf'   => null,
			'evidence'    => array(),
			'ip_rewrite'  => false,
			'peer_var'    => '',
			'rewrite_via' => '',
			'rewrite_by'  => '',
			'browser'     => Probe::observe( $browser_request ),
			'self_probe'  => null,
			'dns_cf'      => null,
			'server_ips'  => array(),
			'htaccess'    => Htaccess::status(),
		);

		// Outgoing connections (also refreshes the IP list when it is old).
		try {
			if ( IpRanges::is_stale() ) {
				IpRanges::refresh();
			} else {
				\Pixelated\OriginLock\Support\Http::request( IpRanges::API_URL, array( 'timeout' => 10 ) );
			}
			$result['egress'] = true;
			Notices::remove( 'no_egress' );
			Notices::remove( 'egress_blocked_by_wordpress' );
		} catch ( OriginLockException $e ) {
			if ( in_array( $e->error_code(), array( 'no_egress', 'egress_blocked_by_wordpress', 'dns_failure', 'connection_timeout', 'ssl_failure' ), true ) ) {
				$result['egress'] = false;
				Notices::add( 'no_egress' === $e->error_code() ? 'no_egress' : $e->error_code(), $e->context() );
				$skipped[] = __( 'internet access from the server', 'pixelated-origin-lock' );
			} else {
				$result['egress'] = true;
			}
		}

		// The admin's own request.
		if ( $result['browser']['via_cloudflare'] ) {
			$result['evidence'][] = __( 'Your browser\'s request to this page came through Cloudflare®.', 'pixelated-origin-lock' );
		}

		// The server's request to itself through the public URL.
		$probe                = Probe::self_request();
		$result['self_probe'] = $probe;
		if ( $probe['ok'] && ! empty( $probe['data']['via_cloudflare'] ) ) {
			$result['evidence'][] = __( 'The server\'s test request to its own address travelled through Cloudflare®.', 'pixelated-origin-lock' );
		} elseif ( $probe['response_via_cf'] ) {
			$result['evidence'][] = __( 'Responses to the server\'s test request carry Cloudflare® headers.', 'pixelated-origin-lock' );
		} elseif ( ! $probe['ok'] ) {
			$skipped[] = __( 'a test request from the server to itself', 'pixelated-origin-lock' );
		}

		// DNS.
		$host = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		$ips  = $host ? gethostbynamel( $host ) : false;
		if ( is_array( $ips ) && $ips ) {
			$cf_ips           = array_filter( $ips, array( IpRanges::class, 'contains' ) );
			$result['dns_cf'] = count( $cf_ips ) === count( $ips );
			if ( $result['dns_cf'] ) {
				$result['evidence'][] = sprintf(
					/* translators: %s: domain name */
					__( '%s resolves to Cloudflare® addresses (orange cloud).', 'pixelated-origin-lock' ),
					$host
				);
			}
		} else {
			$skipped[] = __( 'a DNS lookup of your domain', 'pixelated-origin-lock' );
		}

		$result['behind_cf'] = (bool) $result['evidence'];

		// Is the server replacing Cloudflare's address with the visitor's?
		foreach ( array(
			'browser' => $result['browser'],
			'probe'   => $probe['data'] ?? null,
		) as $source => $observed ) {
			if ( is_array( $observed ) && ! empty( $observed['ip_rewritten'] ) ) {
				$result['ip_rewrite']  = true;
				$result['rewrite_by']  = ! empty( $observed['rewrite_confirmed'] ) && in_array( $result['server'], array( Environment::LITESPEED, Environment::OPENLITE ), true ) ? 'litespeed' : '';
				$result['rewrite_via'] = ! empty( $observed['rewrite_confirmed'] )
					? self::rewrite_source( $result['server'] )
					: __( 'a proxy or load balancer between Cloudflare® and your web server, or a server setting that trusts the Cloudflare® visitor-IP header', 'pixelated-origin-lock' );
				if ( '' !== (string) ( $observed['peer_var'] ?? '' ) ) {
					$result['peer_var'] = (string) $observed['peer_var'];
				}
				Logger::log( Logger::NOTICE, Logger::CH_DETECTION, 'The web server replaces the Cloudflare® address with the visitor\'s address.', array( 'seen_in' => $source ) );
			}
		}
		if ( $result['ip_rewrite'] && '' !== $result['peer_var'] ) {
			Logger::log( Logger::INFO, Logger::CH_DETECTION, sprintf( 'The connection\'s own address is still available in %s, so the Cloudflare® IP check can be done in WordPress.', $result['peer_var'] ) );
		}
		self::save_peer_var( $result );

		// Server addresses.
		$result['server_ips'] = ServerIpDetector::detect();

		// The certificate this server presents to Cloudflare.
		try {
			OriginCertificate::check();
			SslMode::check();
			SecurityChecks::refresh();
		} catch ( \Throwable $e ) {
			Logger::exception( $e, Logger::CH_DETECTION );
		}

		// Notices.
		$result['behind_cf'] ? Notices::remove( 'not_behind_cloudflare' ) : Notices::add( 'not_behind_cloudflare' );
		Notices::remove( 'ip_rewrite_detected' ); // Shown in the checks table instead (older versions raised a notice).
		$result['server_ips'] ? Notices::remove( 'server_ip_not_found' ) : Notices::add( 'server_ip_not_found' );
		if ( $skipped ) {
			Notices::add( 'detection_inconclusive', array( 'detail' => implode( ', ', $skipped ) ) );
		} else {
			Notices::remove( 'detection_inconclusive' );
		}
		if ( ! Environment::supports_htaccess( $result['server'] ) ) {
			Notices::add( 'htaccess_unsupported_server', array( 'server' => Environment::label( $result['server'] ) ) );
		} else {
			Notices::remove( 'htaccess_unsupported_server' );
		}

		$result['skipped'] = $skipped;
		Store::set( self::OPTION, $result );
		Logger::log(
			Logger::INFO,
			Logger::CH_DETECTION,
			$result['behind_cf'] ? 'Detection finished: the site is behind Cloudflare®.' : 'Detection finished: Cloudflare® was not detected.',
			array(
				'server'     => $result['server'],
				'egress'     => $result['egress'],
				'ip_rewrite' => $result['ip_rewrite'],
				'evidence'   => $result['evidence'],
				'skipped'    => $skipped,
			)
		);
		return $result;
	}

	/**
	 * The last detection results, or null if never run.
	 *
	 * @return array<string, mixed>|null
	 */
	public static function last(): ?array {
		$stored = Store::get( self::OPTION, null );
		return is_array( $stored ) ? $stored : null;
	}

	/**
	 * Whether the IP method is ruled out by address rewriting: the server
	 * replaces the Cloudflare® address and does not keep it anywhere else.
	 */
	public static function ip_method_blocked(): bool {
		$last = self::last();
		return is_array( $last ) && ! empty( $last['ip_rewrite'] ) && '' === (string) ( $last['peer_var'] ?? '' );
	}

	/**
	 * Whether the IP check is only possible in WordPress: the server replaces
	 * the Cloudflare® address before .htaccess sees it, but keeps the
	 * connection's address in a variable PHP can read.
	 */
	public static function ip_check_in_wordpress_only(): bool {
		$last = self::last();
		return is_array( $last ) && ! empty( $last['ip_rewrite'] ) && '' !== (string) ( $last['peer_var'] ?? '' );
	}

	/**
	 * Remember which variable holds the connection's address, for the guard.
	 * Changed only on evidence: address rewriting seen (with or without the
	 * variable), or a request through Cloudflare® that kept its address.
	 *
	 * @param array<string, mixed> $result Detection results.
	 */
	private static function save_peer_var( array $result ): void {
		$untouched = array_filter(
			array( $result['browser'], $result['self_probe']['data'] ?? null ),
			static fn( $o ) => is_array( $o ) && ! empty( $o['remote_is_cf'] )
		);
		if ( $result['ip_rewrite'] || $untouched ) {
			\Pixelated\OriginLock\Settings::update( array( 'peer_var' => $result['ip_rewrite'] ? (string) $result['peer_var'] : '' ) );
		}
	}

	/**
	 * Likely cause of address rewriting for a server type.
	 *
	 * @param string $server Server type.
	 */
	private static function rewrite_source( string $server ): string {
		if ( in_array( $server, array( Environment::LITESPEED, Environment::OPENLITE ), true ) ) {
			return __( 'LiteSpeed\'s "Use Client IP in Header" setting', 'pixelated-origin-lock' );
		}
		if ( Environment::APACHE === $server ) {
			return __( 'Apache\'s mod_remoteip or mod_cloudflare (most likely)', 'pixelated-origin-lock' );
		}
		return __( 'a server setting that trusts the Cloudflare® visitor-IP header', 'pixelated-origin-lock' );
	}

	/**
	 * Whether an address looks like this server (for log messages).
	 *
	 * @param string $ip Address.
	 */
	public static function is_known_server_ip( string $ip ): bool {
		return IpUtils::is_loopback( $ip ) || in_array( $ip, (array) \Pixelated\OriginLock\Settings::get( 'server_ips' ), true );
	}
}
