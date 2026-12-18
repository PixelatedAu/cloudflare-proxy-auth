<?php
/**
 * The Cloudflare rule that injects the secret header.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Cloudflare;

use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\Logger;
use Pixelated\OriginLock\Settings;

/**
 * Creates, updates and removes the "Modify Request Header" transform rule
 * that adds the secret header to every request Cloudflare forwards.
 */
final class TransformRule {

	public const REF = 'pxol_origin_auth';

	/**
	 * API client.
	 *
	 * @var ApiClient
	 */
	private ApiClient $api;

	/**
	 * Constructor.
	 *
	 * @param ApiClient $api Client.
	 */
	public function __construct( ApiClient $api ) {
		$this->api = $api;
	}

	/**
	 * The hostnames the rule applies to by default: the site's own.
	 *
	 * The hosts of the site address and WordPress address, each with its
	 * "www." counterpart (so a www-to-bare redirect done by WordPress still
	 * receives the key). Only these exact hosts are used, so the key is never
	 * sent to other servers that share the Cloudflare zone. The list can be
	 * changed in the settings.
	 *
	 * @return string[]
	 */
	public static function default_hosts(): array {
		$hosts = array();
		foreach ( array( home_url(), site_url() ) as $url ) {
			$host = Settings::sanitize_host( (string) wp_parse_url( $url, PHP_URL_HOST ) );
			if ( '' === $host ) {
				continue;
			}
			$hosts[] = $host;
			$hosts[] = str_starts_with( $host, 'www.' ) ? substr( $host, 4 ) : 'www.' . $host;
		}
		/**
		 * Filters the hostnames the Cloudflare header rule applies to by default.
		 *
		 * @param string[] $hosts Hostnames.
		 */
		$hosts = (array) apply_filters( 'pxol_default_rule_hosts', $hosts );
		return array_values( array_unique( array_filter( array_map( array( Settings::class, 'sanitize_host' ), $hosts ) ) ) );
	}

	/**
	 * Cloudflare filter expression for a list of hosts.
	 *
	 * @param string[] $hosts Hostnames.
	 */
	public static function expression( array $hosts ): string {
		if ( ! $hosts ) {
			return 'true';
		}
		$quoted = array_map( static fn( $host ) => '"' . addcslashes( $host, '"\\' ) . '"', $hosts );
		return '(http.host in {' . implode( ' ', $quoted ) . '})';
	}

	/**
	 * The rule definition.
	 *
	 * @param string   $header Header name.
	 * @param string   $key    Key value.
	 * @param string[] $hosts  Hostnames.
	 * @return array<string, mixed>
	 */
	public static function definition( string $header, string $key, array $hosts ): array {
		return array(
			'ref'               => self::REF,
			'description'       => 'Pixelated Origin Lock: adds the secret origin header (managed by WordPress, do not edit)',
			'expression'        => self::expression( $hosts ),
			'action'            => 'rewrite',
			'action_parameters' => array(
				'headers' => array(
					$header => array(
						'operation' => 'set',
						'value'     => $key,
					),
				),
			),
			'enabled'           => true,
		);
	}

	/**
	 * Create or update the rule so Cloudflare sends this key.
	 *
	 * @param string $key Key value.
	 * @throws OriginLockException On API failure.
	 */
	public function sync( string $key ): void {
		$zone_id = $this->zone_id();
		$hosts   = (array) Settings::get( 'cf_rule_hosts' );
		$hosts   = $hosts ? $hosts : self::default_hosts();
		$rule    = self::definition( (string) Settings::get( 'header_name' ), $key, $hosts );

		$ruleset = $this->api->get_entrypoint( $zone_id );
		if ( null === $ruleset ) {
			$this->api->create_entrypoint( $zone_id, array( $rule ) );
			Logger::log( Logger::INFO, Logger::CH_CLOUDFLARE, 'Created the Cloudflare® request-header ruleset with the origin header rule.', array( 'hosts' => $hosts ) );
			return;
		}

		$existing = self::find_rule( $ruleset );
		if ( $existing ) {
			$this->api->update_rule( $zone_id, (string) $ruleset['id'], (string) $existing['id'], $rule );
			Logger::log( Logger::INFO, Logger::CH_CLOUDFLARE, 'Updated the origin header rule in Cloudflare®.', array( 'hosts' => $hosts ) );
			return;
		}

		$this->api->add_rule( $zone_id, (string) $ruleset['id'], $rule );
		Logger::log( Logger::INFO, Logger::CH_CLOUDFLARE, 'Added the origin header rule to Cloudflare®.', array( 'hosts' => $hosts ) );
	}

	/**
	 * Read the deployed rule's state.
	 *
	 * @param string $expected_key Key the rule should hold.
	 * @return array{exists: bool, enabled: bool, header: string, matches_key: bool, expression: string}
	 * @throws OriginLockException On API failure.
	 */
	public function status( string $expected_key = '' ): array {
		$ruleset = $this->api->get_entrypoint( $this->zone_id() );
		$rule    = $ruleset ? self::find_rule( $ruleset ) : null;
		if ( ! $rule ) {
			return array(
				'exists'      => false,
				'enabled'     => false,
				'header'      => '',
				'matches_key' => false,
				'expression'  => '',
			);
		}
		$headers = (array) ( $rule['action_parameters']['headers'] ?? array() );
		$header  = (string) array_key_first( $headers );
		$value   = (string) ( $headers[ $header ]['value'] ?? '' );
		return array(
			'exists'      => true,
			'enabled'     => ! empty( $rule['enabled'] ),
			'header'      => $header,
			'matches_key' => '' !== $expected_key && hash_equals( $expected_key, $value ),
			'expression'  => (string) ( $rule['expression'] ?? '' ),
		);
	}

	/**
	 * Remove the rule, if present.
	 *
	 * @throws OriginLockException On API failure.
	 */
	public function remove(): void {
		$zone_id = $this->zone_id();
		$ruleset = $this->api->get_entrypoint( $zone_id );
		$rule    = $ruleset ? self::find_rule( $ruleset ) : null;
		if ( $rule ) {
			$this->api->delete_rule( $zone_id, (string) $ruleset['id'], (string) $rule['id'] );
			Logger::log( Logger::INFO, Logger::CH_CLOUDFLARE, 'Removed the origin header rule from Cloudflare®.' );
		}
	}

	/**
	 * Find this plugin's rule in a ruleset.
	 *
	 * @param array<string, mixed> $ruleset Ruleset.
	 * @return array<string, mixed>|null
	 */
	public static function find_rule( array $ruleset ): ?array {
		foreach ( (array) ( $ruleset['rules'] ?? array() ) as $rule ) {
			if ( isset( $rule['ref'] ) && self::REF === $rule['ref'] ) {
				return $rule;
			}
		}
		return null;
	}

	/**
	 * The configured zone ID, detecting it from the site's host if needed.
	 *
	 * @throws OriginLockException When the zone cannot be found.
	 */
	private function zone_id(): string {
		$zone_id = (string) Settings::get( 'cf_zone_id' );
		if ( '' !== $zone_id ) {
			return $zone_id;
		}
		$zone = $this->api->find_zone( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
		Settings::update(
			array(
				'cf_zone_id'    => $zone['id'],
				'cf_zone_name'  => $zone['name'],
				'cf_account_id' => $zone['account'],
			)
		);
		return $zone['id'];
	}
}
