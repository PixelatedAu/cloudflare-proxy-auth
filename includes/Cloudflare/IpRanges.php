<?php
/**
 * Cloudflare's published IP ranges.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Cloudflare;

use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\Logger;
use Pixelated\OriginLock\Notices;
use Pixelated\OriginLock\Support\Http;
use Pixelated\OriginLock\Support\IpUtils;
use Pixelated\OriginLock\Support\Store;

/**
 * Keeps an up-to-date, validated copy of Cloudflare's IP list.
 *
 * Strategy: a bundled snapshot is always available, so the plugin works
 * without network access. A weekly refresh downloads the live list, which is
 * only used if it passes sanity checks; a drastic change waits for approval.
 */
final class IpRanges {

	public const OPTION      = 'pxol_ip_ranges';
	public const API_URL     = 'https://api.cloudflare.com/client/v4/ips';
	public const TEXT_URL_V4 = 'https://www.cloudflare.com/ips-v4';
	public const TEXT_URL_V6 = 'https://www.cloudflare.com/ips-v6';
	public const MAX_AGE     = WEEK_IN_SECONDS;

	/**
	 * The bundled snapshot.
	 *
	 * @return array{date: string, v4: string[], v6: string[]}
	 */
	public static function bundled(): array {
		return require dirname( __DIR__, 2 ) . '/data/cloudflare-ips.php';
	}

	/**
	 * The ranges in use: the last good download, or the bundled snapshot.
	 *
	 * @return array{v4: string[], v6: string[], source: string, fetched_at: int, date: string, pending?: array}
	 */
	public static function current(): array {
		$stored = Store::get( self::OPTION, array() );
		if ( is_array( $stored ) && ! empty( $stored['v4'] ) && ! empty( $stored['v6'] ) ) {
			return $stored;
		}
		$bundled = self::bundled();
		return array(
			'v4'         => $bundled['v4'],
			'v6'         => $bundled['v6'],
			'source'     => 'bundled',
			'fetched_at' => 0,
			'date'       => $bundled['date'],
		);
	}

	/**
	 * Every range, IPv4 then IPv6.
	 *
	 * @return string[]
	 */
	public static function all(): array {
		$current = self::current();
		return array_merge( $current['v4'], $current['v6'] );
	}

	/**
	 * Whether an address belongs to Cloudflare.
	 *
	 * @param string $ip Address.
	 */
	public static function contains( string $ip ): bool {
		return '' !== $ip && IpUtils::in_any( $ip, self::all() );
	}

	/**
	 * Whether the stored list is older than the refresh interval.
	 */
	public static function is_stale(): bool {
		$current = self::current();
		return ( time() - (int) $current['fetched_at'] ) > self::MAX_AGE;
	}

	/**
	 * Download the live list and apply it if it is sane.
	 *
	 * @return array{changed: bool, added: string[], removed: string[], pending: bool}
	 * @throws OriginLockException When the download fails or the list is invalid.
	 */
	public static function refresh(): array {
		try {
			$fresh = self::download();
			self::validate( $fresh['v4'], $fresh['v6'] );
		} catch ( OriginLockException $e ) {
			$current = self::current();
			if ( 'ip_list_invalid' !== $e->error_code() ) {
				Notices::add(
					'ip_list_fetch_failed',
					array(
						'bundled_date' => self::bundled()['date'],
						'source_date'  => $current['date'],
					)
				);
			} else {
				Notices::add( 'ip_list_invalid', $e->context() );
			}
			Logger::log( Logger::WARNING, Logger::CH_IP_RANGES, 'Could not refresh Cloudflare® IP list: ' . $e->getMessage(), $e->context() );
			throw $e;
		}

		Notices::remove( 'ip_list_fetch_failed' );
		Notices::remove( 'ip_list_invalid' );
		return self::apply( $fresh['v4'], $fresh['v6'], false );
	}

	/**
	 * Apply a downloaded list, holding drastic changes for approval.
	 *
	 * @param string[] $v4    IPv4 ranges.
	 * @param string[] $v6    IPv6 ranges.
	 * @param bool     $force Apply even a drastic change.
	 * @return array{changed: bool, added: string[], removed: string[], pending: bool}
	 */
	public static function apply( array $v4, array $v6, bool $force ): array {
		$current = self::current();
		$old     = array_merge( $current['v4'], $current['v6'] );
		$new     = array_merge( $v4, $v6 );
		$added   = array_values( array_diff( $new, $old ) );
		$removed = array_values( array_diff( $old, $new ) );
		$changed = $added || $removed;

		if ( ! $force && count( $removed ) > count( $old ) / 2 ) {
			$current['pending'] = array(
				'v4' => $v4,
				'v6' => $v6,
			);
			Store::set( self::OPTION, $current, true );
			$context = array(
				'added'   => count( $added ),
				'removed' => count( $removed ),
			);
			Notices::add( 'ip_list_large_change', $context );
			Logger::log( Logger::WARNING, Logger::CH_IP_RANGES, 'Cloudflare® IP list changed drastically; waiting for approval.', array_merge( $context, compact( 'added', 'removed' ) ) );
			return array(
				'changed' => false,
				'added'   => $added,
				'removed' => $removed,
				'pending' => true,
			);
		}

		Store::set(
			self::OPTION,
			array(
				'v4'         => array_values( $v4 ),
				'v6'         => array_values( $v6 ),
				'source'     => 'cloudflare',
				'fetched_at' => time(),
				'date'       => gmdate( 'Y-m-d' ),
			),
			true
		);
		Notices::remove( 'ip_list_large_change' );

		if ( $changed ) {
			Logger::log( Logger::NOTICE, Logger::CH_IP_RANGES, 'Cloudflare® IP list updated.', compact( 'added', 'removed' ) );
			/**
			 * Fires when the Cloudflare IP list changes, so .htaccess rules can be regenerated.
			 */
			do_action( 'pxol_ip_ranges_changed' );
		} else {
			Logger::log( Logger::DEBUG, Logger::CH_IP_RANGES, 'Cloudflare® IP list checked; no changes.' );
		}

		return array(
			'changed' => (bool) $changed,
			'added'   => $added,
			'removed' => $removed,
			'pending' => false,
		);
	}

	/**
	 * Accept a list held back for approval.
	 *
	 * @return bool Whether there was one to accept.
	 */
	public static function accept_pending(): bool {
		$current = self::current();
		if ( empty( $current['pending'] ) ) {
			return false;
		}
		self::apply( $current['pending']['v4'], $current['pending']['v6'], true );
		Logger::log( Logger::NOTICE, Logger::CH_IP_RANGES, 'Drastically changed Cloudflare® IP list accepted by an administrator.' );
		return true;
	}

	/**
	 * Check a list is plausible before trusting it.
	 *
	 * @param string[] $v4 IPv4 ranges.
	 * @param string[] $v6 IPv6 ranges.
	 * @throws OriginLockException With code ip_list_invalid.
	 */
	public static function validate( array $v4, array $v6 ): void {
		$fail = static function ( string $detail ) {
			throw new OriginLockException( 'ip_list_invalid', array( 'detail' => $detail ) );
		};

		if ( count( $v4 ) < 5 || count( $v6 ) < 3 ) {
			$fail( sprintf( 'only %d IPv4 and %d IPv6 ranges', count( $v4 ), count( $v6 ) ) );
		}
		if ( count( $v4 ) > 100 || count( $v6 ) > 100 ) {
			$fail( 'too many ranges' );
		}
		foreach ( $v4 as $range ) {
			if ( ! IpUtils::is_cidr( $range ) || IpUtils::is_ipv6( explode( '/', $range )[0] ) ) {
				$fail( 'invalid IPv4 range ' . substr( (string) $range, 0, 50 ) );
			}
			$prefix = (int) explode( '/', $range . '/32' )[1];
			if ( $prefix < 8 ) {
				$fail( 'IPv4 range too broad: ' . $range );
			}
			if ( IpUtils::is_private( explode( '/', $range )[0] ) ) {
				$fail( 'private IPv4 range: ' . $range );
			}
		}
		foreach ( $v6 as $range ) {
			if ( ! IpUtils::is_cidr( $range ) || ! IpUtils::is_ipv6( explode( '/', $range )[0] ) ) {
				$fail( 'invalid IPv6 range ' . substr( (string) $range, 0, 50 ) );
			}
			$prefix = (int) explode( '/', $range . '/128' )[1];
			if ( $prefix < 16 ) {
				$fail( 'IPv6 range too broad: ' . $range );
			}
		}
	}

	/**
	 * Download the list: JSON API first, plain-text lists as a fallback.
	 *
	 * @return array{v4: string[], v6: string[]}
	 * @throws OriginLockException On failure.
	 */
	private static function download(): array {
		try {
			$response = Http::request( self::API_URL, array( 'method' => 'GET' ) );
			$data     = json_decode( $response['body'], true );
			if ( 200 === $response['status'] && is_array( $data ) && ! empty( $data['success'] )
				&& isset( $data['result']['ipv4_cidrs'], $data['result']['ipv6_cidrs'] ) ) {
				return array(
					'v4' => array_map( 'trim', (array) $data['result']['ipv4_cidrs'] ),
					'v6' => array_map( 'trim', (array) $data['result']['ipv6_cidrs'] ),
				);
			}
			Logger::log( Logger::DEBUG, Logger::CH_IP_RANGES, 'IP list API gave an unexpected answer; trying the text lists.', array( 'status' => $response['status'] ) );
		} catch ( OriginLockException $e ) {
			Logger::log( Logger::DEBUG, Logger::CH_IP_RANGES, 'IP list API unreachable; trying the text lists.', $e->context() );
		}

		$v4 = Http::request( self::TEXT_URL_V4, array( 'method' => 'GET' ) );
		$v6 = Http::request( self::TEXT_URL_V6, array( 'method' => 'GET' ) );
		if ( 200 !== $v4['status'] || 200 !== $v6['status'] ) {
			throw new OriginLockException(
				'http_error',
				array(
					'host'   => 'www.cloudflare.com',
					'detail' => sprintf( 'HTTP %d / %d', $v4['status'], $v6['status'] ),
				)
			);
		}
		$split = static function ( string $body ): array {
			return array_values( array_filter( array_map( 'trim', preg_split( '/\R/', $body ) ) ) );
		};
		return array(
			'v4' => $split( $v4['body'] ),
			'v6' => $split( $v6['body'] ),
		);
	}
}
