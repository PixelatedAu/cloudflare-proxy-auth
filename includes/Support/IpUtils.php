<?php
/**
 * IP address and CIDR helpers.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Support;

/**
 * Validation and CIDR matching for IPv4 and IPv6.
 */
final class IpUtils {

	/**
	 * Whether a string is a valid IPv4 or IPv6 address.
	 *
	 * @param string $ip Candidate address.
	 */
	public static function is_ip( string $ip ): bool {
		return false !== filter_var( $ip, FILTER_VALIDATE_IP );
	}

	/**
	 * Whether a string is a valid CIDR range (or a bare IP).
	 *
	 * @param string $cidr Candidate range, e.g. 103.21.244.0/22.
	 */
	public static function is_cidr( string $cidr ): bool {
		$parts = explode( '/', $cidr );
		if ( count( $parts ) > 2 || ! self::is_ip( $parts[0] ) ) {
			return false;
		}
		if ( 1 === count( $parts ) ) {
			return true;
		}
		if ( ! ctype_digit( $parts[1] ) ) {
			return false;
		}
		$max = self::is_ipv6( $parts[0] ) ? 128 : 32;
		return (int) $parts[1] >= 0 && (int) $parts[1] <= $max;
	}

	/**
	 * Whether an address is IPv6.
	 *
	 * @param string $ip Address.
	 */
	public static function is_ipv6( string $ip ): bool {
		return false !== filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 );
	}

	/**
	 * Whether an address is loopback (127.0.0.0/8 or ::1).
	 *
	 * @param string $ip Address.
	 */
	public static function is_loopback( string $ip ): bool {
		return self::in_cidr( $ip, '127.0.0.0/8' ) || self::in_cidr( $ip, '::1/128' );
	}

	/**
	 * Whether an address is private or reserved (RFC 1918, link-local, ULA, etc).
	 *
	 * @param string $ip Address.
	 */
	public static function is_private( string $ip ): bool {
		if ( ! self::is_ip( $ip ) ) {
			return false;
		}
		return false === filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE );
	}

	/**
	 * Whether an address falls inside a CIDR range.
	 *
	 * @param string $ip   Address.
	 * @param string $cidr Range, or a bare address for an exact match.
	 */
	public static function in_cidr( string $ip, string $cidr ): bool {
		$parts  = explode( '/', $cidr, 2 );
		$ip_bin = self::to_binary( $ip );
		$net    = self::to_binary( $parts[0] );
		if ( null === $ip_bin || null === $net || strlen( $ip_bin ) !== strlen( $net ) ) {
			return false;
		}
		$bits = isset( $parts[1] ) ? (int) $parts[1] : strlen( $net ) * 8;
		if ( $bits < 0 || $bits > strlen( $net ) * 8 ) {
			return false;
		}
		$full_bytes = intdiv( $bits, 8 );
		if ( 0 !== strncmp( $ip_bin, $net, $full_bytes ) ) {
			return false;
		}
		$remaining = $bits % 8;
		if ( 0 === $remaining ) {
			return true;
		}
		$mask = ( 0xFF << ( 8 - $remaining ) ) & 0xFF;
		return ( ord( $ip_bin[ $full_bytes ] ) & $mask ) === ( ord( $net[ $full_bytes ] ) & $mask );
	}

	/**
	 * Whether an address falls inside any of the given ranges.
	 *
	 * @param string   $ip     Address.
	 * @param string[] $ranges CIDR ranges.
	 */
	public static function in_any( string $ip, array $ranges ): bool {
		foreach ( $ranges as $range ) {
			if ( self::in_cidr( $ip, (string) $range ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Normalise an address to its canonical text form, or null if invalid.
	 *
	 * @param string $ip Address.
	 */
	public static function normalize( string $ip ): ?string {
		$ip  = trim( $ip, " \t\n\r\0\x0B[]" );
		$bin = self::to_binary( $ip );
		if ( null === $bin ) {
			return null;
		}
		$text = inet_ntop( $bin );
		return false === $text ? null : $text;
	}

	/**
	 * Convert an address to packed binary, or null if invalid.
	 *
	 * @param string $ip Address.
	 */
	private static function to_binary( string $ip ): ?string {
		if ( ! self::is_ip( $ip ) ) {
			return null;
		}
		$bin = inet_pton( $ip );
		return false === $bin ? null : $bin;
	}
}
