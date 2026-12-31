<?php
/**
 * Fixes a person can apply in Cloudflare from the security checks.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Cloudflare;

use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\Logger;
use Pixelated\OriginLock\Settings;
use Pixelated\OriginLock\Support\Crypto;
use Pixelated\OriginLock\Support\Http;
use Pixelated\OriginLock\Support\Store;

/**
 * Reads a setting, changes it after a preview, checks it and can put it
 * back. Always one fix at a time, and only when a person who manages the
 * plugin clicks: never from a schedule or an ability.
 *
 * The saved token stays read-only. Changing something takes a temporary
 * token, kept encrypted per person for HOLD at most. Nothing here is
 * exported or imported, and contact details are never logged.
 */
final class Fixes {

	public const SECURITY_TXT = 'security-txt';
	public const ALWAYS_HTTPS = 'always-https';
	public const MIN_TLS      = 'min-tls';

	/**
	 * What was fixed: the zone, and per fix the time and the values before and after.
	 */
	public const OPTION = 'pxol_fixes';

	/**
	 * Temporary tokens by user ID.
	 */
	public const TOKENS = 'pxol_fix_tokens';

	/**
	 * Seconds a temporary token can be used.
	 */
	public const HOLD = HOUR_IN_SECONDS;

	/**
	 * Seconds Cloudflare may still list a finding after its fix (it checks
	 * domains on the Free plan every 7 days).
	 */
	private const LINGER = 8 * DAY_IN_SECONDS;

	/**
	 * Simple settings: fix => Cloudflare's setting and the value to set.
	 */
	private const ZONE_SETTINGS = array(
		self::ALWAYS_HTTPS => array( 'always_use_https', 'on' ),
		self::MIN_TLS      => array( 'min_tls_version', '1.2' ),
	);

	/**
	 * Whether there is a fix for a check.
	 *
	 * @param string $id Check id.
	 */
	public static function supports( string $id ): bool {
		return self::SECURITY_TXT === $id || isset( self::ZONE_SETTINGS[ $id ] );
	}

	/**
	 * Keep a temporary token for this person, after reading with it.
	 *
	 * @param string $id    Fix it is for.
	 * @param string $token Token.
	 * @throws OriginLockException When it is not usable.
	 */
	public static function hold_token( string $id, string $token ): void {
		ApiClient::assert_token_format( $token );
		$value = self::read( new ApiClient( $token ), $id );
		$all   = self::tokens();

		$all[ get_current_user_id() ] = array(
			'token'   => Crypto::encrypt( $token ),
			'zone'    => self::zone(),
			'expires' => time() + self::HOLD,
		);
		Store::set( self::TOKENS, $all );

		$proposal = self::proposal( $id );
		if ( $proposal ) {
			// What the preview shows as "now" is what this token sees.
			$proposal['before'] = $value;
			$proposal['known']  = true;
			self::keep_proposal( $proposal );
		}
	}

	/**
	 * Delete this person's temporary token.
	 */
	public static function forget_token(): void {
		$all = self::tokens();
		unset( $all[ get_current_user_id() ] );
		self::save_tokens( $all );
	}

	/**
	 * Hourly task: delete temporary tokens past their time.
	 */
	public static function purge_tokens(): void {
		if ( Store::get( self::TOKENS ) ) {
			self::save_tokens( self::tokens() );
		}
	}

	/**
	 * When this person's temporary token stops being used, or 0 without one.
	 */
	public static function token_until(): int {
		$held = self::tokens()[ get_current_user_id() ] ?? null;
		return $held && self::zone() === $held['zone'] ? (int) $held['expires'] : 0;
	}

	/**
	 * Temporary tokens still within their time.
	 *
	 * @return array<int, array{token: string, zone: string, expires: int}>
	 */
	private static function tokens(): array {
		$all = Store::get( self::TOKENS, array() );
		return array_filter( is_array( $all ) ? $all : array(), static fn( $held ) => (int) ( $held['expires'] ?? 0 ) > time() );
	}

	/**
	 * Save the temporary tokens, or delete the option when there are none.
	 *
	 * @param array<int, array{token: string, zone: string, expires: int}> $all Tokens.
	 */
	private static function save_tokens( array $all ): void {
		if ( $all ) {
			Store::set( self::TOKENS, $all );
		} else {
			Store::delete( self::TOKENS );
		}
	}

	/**
	 * A client with this person's temporary token.
	 *
	 * @throws OriginLockException When there is none.
	 */
	private static function writer(): ApiClient {
		$token = self::token_until() ? Crypto::decrypt( self::tokens()[ get_current_user_id() ]['token'] ) : null;
		if ( null === $token ) {
			throw new OriginLockException( 'fix_token_needed' );
		}
		return new ApiClient( $token );
	}

	/**
	 * The value in Cloudflare now, as far as a token at hand may read it.
	 *
	 * @param string $id Fix.
	 * @return array{known: bool, value: mixed}
	 */
	public static function current( string $id ): array {
		try {
			return array(
				'known' => true,
				'value' => self::read( self::token_until() ? self::writer() : ApiClient::from_storage(), $id ),
			);
		} catch ( OriginLockException $e ) {
			return array(
				'known' => false,
				'value' => null,
			);
		}
	}

	/**
	 * Prepare a fix for this person to look at. Changes nothing.
	 *
	 * @param string                $id    Fix.
	 * @param array<string, string> $input Answers (security.txt only).
	 * @throws OriginLockException When the answers cannot be used, there is nothing to fix or the site is not ready.
	 */
	public static function propose( string $id, array $input = array() ): void {
		$after = self::SECURITY_TXT === $id ? SecurityTxt::from_input( $input ) : self::ZONE_SETTINGS[ $id ][1];
		$now   = self::current( $id );
		if ( $now['known'] && self::good( $id, $now['value'], $after ) ) {
			throw new OriginLockException( 'fix_not_needed' );
		}
		self::assert_ready( $id );
		self::keep_proposal(
			array(
				'id'     => $id,
				'zone'   => self::zone(),
				'after'  => $after,
				'before' => $now['value'],
				'known'  => $now['known'],
			)
		);
	}

	/**
	 * The fix this person is looking at, or null.
	 *
	 * @param string $id Fix.
	 * @return array{id: string, zone: string, after: mixed, before: mixed, known: bool}|null
	 */
	public static function proposal( string $id ): ?array {
		$kept = get_transient( self::proposal_key() );
		return is_array( $kept ) && $id === $kept['id'] && self::zone() === $kept['zone'] ? $kept : null;
	}

	/**
	 * Forget the prepared fix.
	 */
	public static function cancel(): void {
		delete_transient( self::proposal_key() );
	}

	/**
	 * Keep a prepared fix for half an hour.
	 *
	 * @param array<string, mixed> $proposal Fix.
	 */
	private static function keep_proposal( array $proposal ): void {
		set_transient( self::proposal_key(), $proposal, 30 * MINUTE_IN_SECONDS );
	}

	/**
	 * Transient that keeps this person's prepared fix.
	 */
	private static function proposal_key(): string {
		return 'pxol_fix_' . get_current_user_id();
	}

	/**
	 * Apply the prepared fix.
	 *
	 * @param string $id Fix.
	 * @return array{saved: bool, live: bool|null} Whether Cloudflare gives the new value back, and whether the site shows it (null: not known).
	 * @throws OriginLockException When it was not applied.
	 */
	public static function apply( string $id ): array {
		$proposal = self::proposal( $id );
		if ( ! $proposal || ! $proposal['known'] ) {
			throw new OriginLockException( 'fix_expired' );
		}
		$api = self::writer();
		$now = self::read( $api, $id );
		if ( $now !== $proposal['before'] ) {
			self::cancel();
			throw new OriginLockException( 'fix_changed' );
		}
		if ( self::good( $id, $now, $proposal['after'] ) ) {
			self::cancel();
			throw new OriginLockException( 'fix_not_needed' );
		}
		self::assert_ready( $id );
		self::write( $api, $id, $proposal['after'] );
		self::record( $id, $now, $proposal['after'] );
		self::cancel();
		Logger::log( Logger::INFO, Logger::CH_CLOUDFLARE, 'Changed a Cloudflare® setting from the security checks.', array( 'setting' => $id ) );

		$saved = false;
		try {
			$read  = self::read( $api, $id );
			$saved = $read === $proposal['after'];
			self::record( $id, $now, $read ); // As Cloudflare writes it, so that undo recognises it.
		} catch ( OriginLockException $e ) {
			Logger::log( Logger::WARNING, Logger::CH_CLOUDFLARE, 'Could not read the changed setting back: ' . $e->error_code(), array( 'setting' => $id ) );
		}
		SecurityChecks::refresh();
		return array(
			'saved' => $saved,
			'live'  => self::live( $id, $proposal['after'] ),
		);
	}

	/**
	 * Put back what was there before a fix, unless it was changed since.
	 *
	 * @param string $id Fix.
	 * @throws OriginLockException When it was not undone.
	 */
	public static function undo( string $id ): void {
		$fixed = self::fixed( $id );
		if ( ! $fixed ) {
			throw new OriginLockException( 'fix_expired' );
		}
		$api = self::writer();
		if ( self::read( $api, $id ) !== $fixed['after'] ) {
			throw new OriginLockException( 'fix_changed_since' );
		}
		self::write( $api, $id, $fixed['before'] );
		$items = self::items();
		unset( $items[ $id ] );
		self::save_items( $items );
		Logger::log( Logger::INFO, Logger::CH_CLOUDFLARE, 'Put a Cloudflare® setting back from the security checks.', array( 'setting' => $id ) );
		SecurityChecks::refresh();
	}

	/**
	 * What a fix changed, or null when it was not applied to this domain.
	 *
	 * @param string $id Fix.
	 * @return array{time: int, before: mixed, after: mixed}|null
	 */
	public static function fixed( string $id ): ?array {
		return self::items()[ $id ] ?? null;
	}

	/**
	 * When a fix was applied, while Cloudflare may still list the finding; otherwise 0.
	 *
	 * @param string $id Fix, or ''.
	 */
	public static function waiting( string $id ): int {
		$time = (int) ( self::fixed( $id )['time'] ?? 0 );
		return $time > time() - self::LINGER ? $time : 0;
	}

	/**
	 * Fixes applied to the connected domain.
	 *
	 * @return array<string, array{time: int, before: mixed, after: mixed}>
	 */
	private static function items(): array {
		$kept = Store::get( self::OPTION, array() );
		return is_array( $kept ) && isset( $kept['items'] ) && self::zone() === $kept['zone'] ? (array) $kept['items'] : array();
	}

	/**
	 * Save the fixes applied to the connected domain.
	 *
	 * @param array<string, array{time: int, before: mixed, after: mixed}> $items Fixes.
	 */
	private static function save_items( array $items ): void {
		Store::set(
			self::OPTION,
			array(
				'zone'  => self::zone(),
				'items' => $items,
			)
		);
	}

	/**
	 * Remember a fix.
	 *
	 * @param string $id     Fix.
	 * @param mixed  $before Value before.
	 * @param mixed  $after  Value after.
	 */
	private static function record( string $id, $before, $after ): void {
		$items        = self::items();
		$items[ $id ] = array(
			'time'   => time(),
			'before' => $before,
			'after'  => $after,
		);
		self::save_items( $items );
	}

	/**
	 * Whether a value needs no fix. TLS 1.3 only is stricter than ours: never lower it.
	 *
	 * @param string $id    Fix.
	 * @param mixed  $now   Value now.
	 * @param mixed  $after Value the fix sets.
	 */
	private static function good( string $id, $now, $after ): bool {
		return $now === $after || ( self::MIN_TLS === $id && version_compare( (string) $now, (string) $after, '>=' ) );
	}

	/**
	 * Always Use HTTPS breaks a site that does not work over HTTPS, so check
	 * that first.
	 *
	 * @param string $id Fix.
	 * @throws OriginLockException When the site is not ready.
	 */
	private static function assert_ready( string $id ): void {
		if ( self::ALWAYS_HTTPS !== $id ) {
			return;
		}
		$problem = '';
		if ( 'https' !== wp_parse_url( home_url(), PHP_URL_SCHEME ) || 'https' !== wp_parse_url( (string) get_option( 'siteurl' ), PHP_URL_SCHEME ) ) {
			$problem = __( 'WordPress is set to use http:// (Settings > General).', 'pixelated-origin-lock' );
		} elseif ( SslMode::OFF === ( SslMode::last()['value'] ?? '' ) ) {
			$problem = __( 'The Cloudflare® SSL/TLS mode is off.', 'pixelated-origin-lock' );
		} else {
			try {
				$answer = Http::request( home_url( '/' ), array( 'timeout' => 10 ) );
				if ( str_starts_with( strtolower( $answer['headers']['location'] ?? '' ), 'http://' ) ) {
					$problem = __( 'The https:// address sends visitors back to http://, so they would go round in circles.', 'pixelated-origin-lock' );
				} elseif ( $answer['status'] >= 500 ) {
					/* translators: %d: HTTP status code */
					$problem = sprintf( __( 'The https:// address answers with error %d.', 'pixelated-origin-lock' ), $answer['status'] );
				}
			} catch ( OriginLockException $e ) {
				$problem = __( 'This server could not open the https:// address of the site.', 'pixelated-origin-lock' );
			}
		}
		if ( '' !== $problem ) {
			throw new OriginLockException( 'fix_https_not_ready', array( 'problem' => $problem ) );
		}
	}

	/**
	 * Whether the site itself shows the fix; null when that cannot be told.
	 *
	 * @param string $id    Fix.
	 * @param mixed  $after Value set.
	 */
	private static function live( string $id, $after ): ?bool {
		try {
			if ( self::SECURITY_TXT === $id ) {
				$answer = Http::request( SecurityTxt::url(), array( 'timeout' => 10 ) );
				return 200 === $answer['status'] && str_contains( $answer['body'], $after['contact'][0] );
			}
			if ( self::ALWAYS_HTTPS === $id ) {
				$answer = Http::request( 'http://' . wp_parse_url( home_url(), PHP_URL_HOST ) . '/', array( 'timeout' => 10 ) );
				return $answer['status'] >= 300 && $answer['status'] < 400 && str_starts_with( strtolower( $answer['headers']['location'] ?? '' ), 'https://' );
			}
		} catch ( OriginLockException $e ) {
			return null;
		}
		return null;
	}

	/**
	 * Read a fix's setting.
	 *
	 * @param ApiClient $api Client.
	 * @param string    $id  Fix.
	 * @return mixed A string, or for security.txt its values or null when there are none.
	 * @throws OriginLockException When it cannot be read or changed.
	 */
	private static function read( ApiClient $api, string $id ) {
		if ( self::SECURITY_TXT === $id ) {
			return SecurityTxt::normalise( self::ask( static fn() => $api->security_txt( self::zone() ) ) );
		}
		$setting = self::ask( static fn() => $api->zone_setting( self::zone(), self::ZONE_SETTINGS[ $id ][0] ) );
		if ( ! is_scalar( $setting['value'] ?? null ) ) {
			throw new OriginLockException( 'cf_unexpected_response', array( 'detail' => 'No value for ' . $id ) );
		}
		if ( false === ( $setting['editable'] ?? true ) ) {
			throw new OriginLockException( 'fix_not_editable' );
		}
		return (string) $setting['value'];
	}

	/**
	 * Write a fix's setting.
	 *
	 * @param ApiClient $api   Client.
	 * @param string    $id    Fix.
	 * @param mixed     $value Value; null deletes the security.txt values.
	 */
	private static function write( ApiClient $api, string $id, $value ): void {
		self::ask(
			static function () use ( $api, $id, $value ) {
				if ( self::SECURITY_TXT === $id ) {
					$api->save_security_txt( self::zone(), $value );
				} else {
					$api->save_zone_setting( self::zone(), self::ZONE_SETTINGS[ $id ][0], (string) $value );
				}
			}
		);
	}

	/**
	 * Ask Cloudflare. A refusal is about the temporary token here, so it gets
	 * its own message instead of the one about the saved token.
	 *
	 * @param callable $ask Request.
	 * @return mixed
	 * @throws OriginLockException On any failure.
	 */
	private static function ask( callable $ask ) {
		try {
			return $ask();
		} catch ( OriginLockException $e ) {
			if ( in_array( $e->error_code(), array( 'cf_token_invalid', 'cf_permission_denied' ), true ) ) {
				throw new OriginLockException( 'fix_token_refused', array_merge( $e->context(), array( 'zone' => (string) Settings::get( 'cf_zone_name' ) ) ) );
			}
			throw $e;
		}
	}

	/**
	 * The connected zone's ID.
	 */
	private static function zone(): string {
		return (string) Settings::get( 'cf_zone_id' );
	}
}
