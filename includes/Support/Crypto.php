<?php
/**
 * Encryption for stored secrets.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Support;

/**
 * Encrypts secrets (the Cloudflare API token) at rest with libsodium,
 * keyed from the site's own salts. A database dump alone does not reveal
 * the token; someone with both the database and wp-config.php could.
 */
final class Crypto {

	private const PREFIX = 'pxol1:';

	/**
	 * Encrypt a string.
	 *
	 * @param string $plain Plain text.
	 */
	public static function encrypt( string $plain ): string {
		$nonce  = random_bytes( SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
		$cipher = sodium_crypto_secretbox( $plain, $nonce, self::key() );
		return self::PREFIX . base64_encode( $nonce . $cipher ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- Encoding ciphertext for storage.
	}

	/**
	 * Decrypt a string produced by encrypt().
	 *
	 * @param string $stored Stored value.
	 * @return string|null Plain text, or null if it cannot be decrypted (e.g. salts changed).
	 */
	public static function decrypt( string $stored ): ?string {
		if ( 0 !== strpos( $stored, self::PREFIX ) ) {
			return null;
		}
		$raw = base64_decode( substr( $stored, strlen( self::PREFIX ) ), true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Decoding stored ciphertext.
		if ( false === $raw || strlen( $raw ) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ) {
			return null;
		}
		$nonce  = substr( $raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
		$cipher = substr( $raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
		$plain  = sodium_crypto_secretbox_open( $cipher, $nonce, self::key() );
		return false === $plain ? null : $plain;
	}

	/**
	 * Derive the encryption key from the site's salts.
	 */
	private static function key(): string {
		return hash( 'sha256', wp_salt( 'secure_auth' ) . '|pixelated-origin-lock', true );
	}
}
