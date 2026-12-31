<?php
/**
 * The security.txt file Cloudflare can serve for the domain.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Cloudflare;

use Pixelated\OriginLock\Errors\OriginLockException;

/**
 * Values of a security.txt file (RFC 9116) as Cloudflare's API keeps them:
 * reading them, checking what a person typed and showing them.
 */
final class SecurityTxt {

	/**
	 * Fields holding a list, in the order the file shows them (API name =>
	 * name in the file).
	 */
	private const LISTS = array(
		'contact'         => 'Contact',
		'encryption'      => 'Encryption',
		'acknowledgments' => 'Acknowledgments',
		'canonical'       => 'Canonical',
		'policy'          => 'Policy',
		'hiring'          => 'Hiring',
	);

	/**
	 * Cloudflare's limit on the request, in bytes.
	 */
	private const MAX_BYTES = 2048;

	/**
	 * Days before the file expires that the check asks to renew it.
	 */
	private const RENEW_DAYS = 30;

	/**
	 * What the API answered in one fixed shape, or null when nothing is saved.
	 *
	 * @param mixed $result API result.
	 * @return array{enabled: bool, contact: string[], expires: string, encryption: string[], acknowledgments: string[], canonical: string[], policy: string[], hiring: string[], preferred_languages: string}|null
	 */
	public static function normalise( $result ): ?array {
		if ( ! is_array( $result ) || ( empty( $result['contact'] ) && empty( $result['expires'] ) ) ) {
			return null;
		}
		$time = strtotime( (string) ( $result['expires'] ?? '' ) );
		$out  = array(
			'enabled'             => ! empty( $result['enabled'] ),
			'expires'             => false === $time ? '' : gmdate( 'Y-m-d\TH:i:s\Z', $time ),
			'preferred_languages' => implode( ', ', self::words( (string) ( $result['preferred_languages'] ?? '' ) ) ),
		);
		foreach ( array_keys( self::LISTS ) as $field ) {
			$out[ $field ] = array_values( array_filter( array_map( 'strval', array_filter( (array) ( $result[ $field ] ?? array() ), 'is_scalar' ) ), 'strlen' ) );
		}
		ksort( $out );
		return $out;
	}

	/**
	 * Values from the form.
	 *
	 * @param array<string, string> $input Texts as typed; lists have one entry per line. expires is a date.
	 * @return array<string, mixed> Like normalise(), turned on.
	 * @throws OriginLockException When something is missing or not usable.
	 */
	public static function from_input( array $input ): array {
		$values = array( 'enabled' => true );
		foreach ( array_keys( self::LISTS ) as $field ) {
			$values[ $field ] = array();
			foreach ( (array) preg_split( '/\R/', (string) ( $input[ $field ] ?? '' ) ) as $line ) {
				$line = trim( (string) $line );
				if ( '' !== $line ) {
					$values[ $field ][] = self::uri( $field, $line );
				}
			}
		}
		if ( ! $values['contact'] ) {
			self::refuse( __( 'Contact is empty. Researchers need at least one way to reach you.', 'pixelated-origin-lock' ) );
		}
		$expires = trim( (string) ( $input['expires'] ?? '' ) );
		$time    = preg_match( '/^(\d{4})-(\d\d)-(\d\d)$/', $expires, $m ) && checkdate( (int) $m[2], (int) $m[3], (int) $m[1] ) ? (int) strtotime( $expires . 'T23:59:59Z' ) : 0;
		if ( $time <= time() || $time > time() + 367 * DAY_IN_SECONDS ) {
			self::refuse( __( 'The expiry date has to be after today and at most a year away.', 'pixelated-origin-lock' ) );
		}
		$values['expires'] = gmdate( 'Y-m-d\TH:i:s\Z', $time );
		$languages         = self::words( (string) ( $input['preferred_languages'] ?? '' ) );
		foreach ( $languages as $language ) {
			if ( ! preg_match( '/^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})*$/', $language ) ) {
				/* translators: %s: what was typed */
				self::refuse( sprintf( __( '"%s" is not a language code. Use codes such as en or en-AU, separated by commas.', 'pixelated-origin-lock' ), $language ) );
			}
		}
		$values['preferred_languages'] = implode( ', ', $languages );
		if ( strlen( (string) wp_json_encode( $values ) ) > self::MAX_BYTES ) {
			self::refuse( __( 'The file is too long for Cloudflare®. Leave out some of the optional links.', 'pixelated-origin-lock' ) );
		}
		ksort( $values );
		return $values;
	}

	/**
	 * One entry as a URI.
	 *
	 * @param string $field Field.
	 * @param string $line  As typed.
	 * @throws OriginLockException When it is not one the field can hold.
	 */
	private static function uri( string $field, string $line ): string {
		if ( 'contact' === $field ) {
			$email = (string) preg_replace( '/^mailto:/i', '', $line );
			if ( is_email( $email ) ) {
				return 'mailto:' . $email;
			}
			if ( preg_match( '/^tel:\+?[0-9().\-]{5,30}$/i', $line ) ) {
				return $line;
			}
			$phone = (string) preg_replace( '/[\s().]+/', '-', $line );
			if ( preg_match( '/^\+[0-9\-]{7,30}$/', $phone ) ) {
				return 'tel:' . trim( $phone, '-' );
			}
		}
		$key = 'encryption' === $field && preg_match( '/^(dns|openpgp4fpr):[!-~]+$/i', $line );
		if ( $key || ( preg_match( '#^https://[^\s/]+\.[^\s/]+#i', $line ) && false !== filter_var( $line, FILTER_VALIDATE_URL ) ) ) {
			return $line;
		}
		self::refuse(
			'contact' === $field
				/* translators: %s: what was typed */
				? sprintf( __( '"%s" is not an email address, a web address that starts with https://, or a phone number that starts with +.', 'pixelated-origin-lock' ), $line )
				/* translators: 1: what was typed, 2: field name, such as Policy */
				: sprintf( __( '"%1$s" under %2$s is not a web address that starts with https://.', 'pixelated-origin-lock' ), $line, self::label( $field ) )
		);
	}

	/**
	 * Stop with what is wrong.
	 *
	 * @param string $problem Problem, in plain words.
	 * @return never
	 * @throws OriginLockException Always.
	 */
	private static function refuse( string $problem ): void {
		throw new OriginLockException( 'fix_security_txt_invalid', array( 'problem' => $problem ) );
	}

	/**
	 * A comma-separated list's entries.
	 *
	 * @param string $text Text.
	 * @return string[]
	 */
	private static function words( string $text ): array {
		return array_values( array_filter( array_map( 'trim', explode( ',', $text ) ), 'strlen' ) );
	}

	/**
	 * Values as name => text, in the order of the file; empty ones left out.
	 *
	 * @param array<string, mixed>|null $values Values.
	 * @return array<string, string>
	 */
	public static function rows( ?array $values ): array {
		$rows = array();
		if ( $values ) {
			foreach ( array_keys( self::LISTS ) as $field ) {
				$rows[ $field ] = implode( "\n", $values[ $field ] );
				if ( 'contact' === $field ) {
					$rows['expires'] = $values['expires'];
				} elseif ( 'acknowledgments' === $field ) {
					$rows['preferred_languages'] = $values['preferred_languages'];
				}
			}
		}
		return array_filter( $rows, 'strlen' );
	}

	/**
	 * A field's name in the file, which is also its name in Cloudflare.
	 *
	 * @param string $field Field.
	 */
	public static function label( string $field ): string {
		$other = array(
			'expires'             => 'Expires',
			'preferred_languages' => 'Preferred-Languages',
		);
		return self::LISTS[ $field ] ?? $other[ $field ] ?? $field;
	}

	/**
	 * Address the file is published at.
	 */
	public static function url(): string {
		return 'https://' . (string) wp_parse_url( home_url(), PHP_URL_HOST ) . '/.well-known/security.txt';
	}

	/**
	 * The security check.
	 *
	 * @param array{on: bool, expires: string} $state What Cloudflare has.
	 * @return array{status: string, title: string, meaning: string}
	 */
	public static function check( array $state ): array {
		if ( empty( $state['on'] ) ) {
			return array(
				'status'  => SecurityChecks::OPTIONAL,
				'title'   => __( 'Cloudflare® does not publish a security.txt file for this domain', 'pixelated-origin-lock' ),
				'meaning' => __( 'A security.txt file tells researchers how to report a security problem with your site. Cloudflare® can publish one for you. If your server already has one, hide this check.', 'pixelated-origin-lock' ),
			);
		}
		$time = (int) strtotime( (string) $state['expires'] );
		$date = wp_date( (string) get_option( 'date_format' ), $time );
		if ( $time <= time() ) {
			return array(
				'status'  => SecurityChecks::LOOK,
				'title'   => __( 'Your security.txt file has expired', 'pixelated-origin-lock' ),
				/* translators: %s: date */
				'meaning' => sprintf( __( 'It expired on %s, so researchers may not trust the contact details in it. Check that they are still right and choose a new date.', 'pixelated-origin-lock' ), $date ),
			);
		}
		$soon = $time < time() + self::RENEW_DAYS * DAY_IN_SECONDS;
		return array(
			'status'  => $soon ? SecurityChecks::LOOK : SecurityChecks::OK,
			'title'   => $soon ? __( 'Your security.txt file expires soon', 'pixelated-origin-lock' ) : __( 'Your security.txt file is published', 'pixelated-origin-lock' ),
			'meaning' => $soon
				/* translators: %s: date */
				? sprintf( __( 'It expires on %s. Check that the contact details are still right and choose a new date.', 'pixelated-origin-lock' ), $date )
				/* translators: %s: date */
				: sprintf( __( 'Researchers can find out how to report a security problem. It expires on %s; this check reminds you a month before.', 'pixelated-origin-lock' ), $date ),
		);
	}
}
