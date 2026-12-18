<?php
/**
 * Connects the site to Cloudflare with an API token.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Cloudflare;

use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\KeyManager;
use Pixelated\OriginLock\Logger;
use Pixelated\OriginLock\Notices;
use Pixelated\OriginLock\Scheduler;
use Pixelated\OriginLock\Settings;

/**
 * One step from token to working rule: check the token, find this domain,
 * save both, then create a new key and put it in the Cloudflare rule
 * (replacing the key in an existing Origin Lock rule).
 *
 * The step-by-step result is kept in the cf_diagnosis state, so the page can
 * show which part passed or failed.
 */
final class Connector {

	/**
	 * Connect with a token, or with the saved token when $token is ''.
	 *
	 * @param string $token API token, or '' to use the saved one.
	 * @return array{zone: string, hosts: string[]}
	 * @throws OriginLockException When any step fails (after recording the diagnosis).
	 */
	public static function connect( string $token ): array {
		if ( '' === $token ) {
			$api = ApiClient::from_storage();
		} else {
			ApiClient::assert_token_format( $token );
			$api = new ApiClient( $token );
		}
		$host = (string) wp_parse_url( home_url(), PHP_URL_HOST );

		try {
			$api->verify();
			$zone = $api->find_zone( $host );
		} catch ( OriginLockException $e ) {
			self::record( $api->diagnose( $host ) );
			throw $e;
		}

		if ( '' !== $token ) {
			ApiClient::store_token( $token );
		}
		Settings::update(
			array(
				'cf_zone_id'    => $zone['id'],
				'cf_zone_name'  => $zone['name'],
				'cf_account_id' => $zone['account'],
				'key_source'    => Settings::KEY_SOURCE_API,
			)
		);
		Notices::remove( 'cf_token_unreadable' );
		Notices::remove( 'cf_token_missing' );

		try {
			KeyManager::rotate_via_api( new TransformRule( $api ) );
		} catch ( OriginLockException $e ) {
			self::record( $api->diagnose( $host, $zone['id'] ) );
			throw $e;
		}

		$checks = $api->diagnose( $host, $zone['id'] );
		foreach ( $checks as &$check ) {
			if ( ApiClient::rules_label() === $check['label'] && 'pass' === $check['status'] ) {
				$check['message'] = __( 'The header rule was created in Cloudflare® with the new key.', 'pixelated-origin-lock' );
			}
		}
		unset( $check );
		self::record( $checks );
		SslMode::check();
		$hosts = (array) Settings::get( 'cf_rule_hosts' );
		$hosts = $hosts ? $hosts : TransformRule::default_hosts();
		Logger::log( Logger::INFO, Logger::CH_CLOUDFLARE, 'Connected to Cloudflare®: token saved and the header rule created with a new key.', array( 'zone' => $zone['name'] ) );
		return array(
			'zone'  => $zone['name'],
			'hosts' => array_values( $hosts ),
		);
	}

	/**
	 * The Cloudflare account the domain belongs to, for direct links into
	 * the dashboard. Sites connected before it was saved ask Cloudflare once
	 * (with the required Zone Read permission), at most once a day if that fails.
	 */
	public static function account_id(): string {
		$account = (string) Settings::get( 'cf_account_id' );
		if ( '' !== $account || ! self::connected() ) {
			return $account;
		}
		$tried = (int) \Pixelated\OriginLock\Scheduler::state( 'cf_account_lookup' );
		if ( $tried > time() - DAY_IN_SECONDS ) {
			return '';
		}
		\Pixelated\OriginLock\Scheduler::set_state( 'cf_account_lookup', time() );
		try {
			$read = ApiClient::from_storage()->read_optional( '/zones/' . rawurlencode( (string) Settings::get( 'cf_zone_id' ) ) );
		} catch ( \Pixelated\OriginLock\Errors\OriginLockException $e ) {
			return '';
		}
		$account = strtolower( (string) ( $read['result']['account']['id'] ?? '' ) );
		if ( preg_match( '/^[a-f0-9]{32}$/', $account ) ) {
			Settings::update( array( 'cf_account_id' => $account ) );
			return $account;
		}
		return '';
	}

	/**
	 * Whether the site is connected: a token, a known domain and a key.
	 */
	public static function connected(): bool {
		return ApiClient::has_token() && '' !== (string) Settings::get( 'cf_zone_id' ) && KeyManager::has_key();
	}

	/**
	 * Keep the step-by-step result for the page.
	 *
	 * @param array<int, array<string, string>> $checks Checks.
	 */
	private static function record( array $checks ): void {
		Scheduler::set_state(
			'cf_diagnosis',
			array(
				'time'   => time(),
				'checks' => $checks,
			)
		);
	}
}
