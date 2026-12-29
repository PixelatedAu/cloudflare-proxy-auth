<?php
/**
 * Whose address do the server and other plugins see?
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Integrations;

use Pixelated\OriginLock\Cloudflare\IpRanges;
use Pixelated\OriginLock\KeyManager;
use Pixelated\OriginLock\Probe;
use Pixelated\OriginLock\Settings;
use Pixelated\OriginLock\Support\IpUtils;

/**
 * Compares the address a plugin records with the visitor address Cloudflare
 * gave, on the current request only. Behind Cloudflare, a plugin that reads
 * the connection's address records one of Cloudflare's, which many visitors
 * share: one lockout then shuts out all of them.
 *
 * Works in memory: addresses are never stored, logged or returned.
 */
final class VisitorAddress {

	/** The visitor's own address. */
	public const VISITOR = 'visitor';

	/** One of Cloudflare's addresses. */
	public const CLOUDFLARE = 'cloudflare';

	/** Some other address: this server's or a proxy's. */
	public const OTHER = 'other';

	/** Not compared: nothing to compare, or the request is not verified. */
	public const UNKNOWN = 'unknown';

	/**
	 * The visitor's address, or '' unless the request verifiably came
	 * through Cloudflare (anyone can send the header otherwise).
	 *
	 * @param array<string, mixed> $server $_SERVER.
	 */
	private static function real( array $server ): string {
		$from_cf = IpRanges::contains( Probe::connecting_address( $server, (string) Settings::get( 'peer_var' ) ) );
		$header  = Probe::header_server_key( (string) Settings::get( 'header_name' ) );
		if ( ! $from_cf && '' === KeyManager::match( (string) ( $server[ $header ] ?? '' ) ) ) {
			return '';
		}
		$ip = IpUtils::normalize( (string) ( $server['HTTP_CF_CONNECTING_IP'] ?? '' ) ) ?? '';
		// A request made by a Cloudflare service has a Cloudflare address of its own: nothing to tell apart.
		return IpRanges::contains( $ip ) ? '' : $ip;
	}

	/**
	 * Whether this request can be used for comparing.
	 *
	 * @param array<string, mixed> $server $_SERVER.
	 */
	public static function verified( array $server ): bool {
		return '' !== self::real( $server );
	}

	/**
	 * Whose address something saw.
	 *
	 * @param string|null          $seen   The address it saw.
	 * @param array<string, mixed> $server $_SERVER.
	 */
	public static function compare( ?string $seen, array $server ): string {
		$real = self::real( $server );
		$seen = IpUtils::normalize( (string) $seen ) ?? '';
		if ( '' === $real || '' === $seen ) {
			return self::UNKNOWN;
		}
		if ( $seen === $real ) {
			return self::VISITOR;
		}
		return IpRanges::contains( $seen ) ? self::CLOUDFLARE : self::OTHER;
	}

	/**
	 * Whether a request through Cloudflare reached WordPress from this server
	 * itself, as it does through a Cloudflare Tunnel or a local proxy. Origin
	 * Lock lets such requests through, because the server's own requests look
	 * the same.
	 *
	 * @param array<string, mixed> $server $_SERVER.
	 */
	public static function arrives_locally( array $server ): bool {
		$remote = Probe::connecting_address( $server, (string) Settings::get( 'peer_var' ) );
		return ! empty( $server['HTTP_CF_RAY'] ) && '' !== $remote
			&& ( IpUtils::is_loopback( $remote ) || in_array( $remote, (array) Settings::get( 'server_ips' ), true ) );
	}
}
