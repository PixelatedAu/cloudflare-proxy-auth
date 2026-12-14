<?php
/**
 * Minimal Cloudflare API v4 client.
 *
 * @package Pixelated\OriginLock
 */

namespace Pixelated\OriginLock\Cloudflare;

use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\Logger;
use Pixelated\OriginLock\Settings;
use Pixelated\OriginLock\Support\Crypto;
use Pixelated\OriginLock\Support\Http;
use Pixelated\OriginLock\Support\Store;

/**
 * Talks to the Cloudflare API with a scoped API token.
 *
 * Only API tokens are accepted (never the account-wide Global API Key).
 * The token needs Zone > Transform Rules > Edit and Zone > Zone > Read.
 */
final class ApiClient {

	public const BASE         = 'https://api.cloudflare.com/client/v4';
	public const TOKEN_OPTION = 'pxol_cf_token';
	public const PHASE        = 'http_request_late_transform';

	/**
	 * API token.
	 *
	 * @var string
	 */
	private string $token;

	/**
	 * Constructor.
	 *
	 * @param string $token API token.
	 */
	public function __construct( string $token ) {
		$this->token = $token;
	}

	/**
	 * Build a client from the token in wp-config.php or the database.
	 *
	 * @throws OriginLockException When no usable token is stored.
	 */
	public static function from_storage(): self {
		if ( defined( 'PXOL_CLOUDFLARE_API_TOKEN' ) && '' !== (string) PXOL_CLOUDFLARE_API_TOKEN ) {
			return new self( (string) PXOL_CLOUDFLARE_API_TOKEN );
		}
		$stored = (string) Store::get( self::TOKEN_OPTION, '' );
		if ( '' === $stored ) {
			throw new OriginLockException( 'cf_token_missing' );
		}
		$token = Crypto::decrypt( $stored );
		if ( null === $token ) {
			throw new OriginLockException( 'cf_token_unreadable' );
		}
		return new self( $token );
	}

	/**
	 * Whether a token is available (without decrypting it).
	 */
	public static function has_token(): bool {
		return ( defined( 'PXOL_CLOUDFLARE_API_TOKEN' ) && '' !== (string) PXOL_CLOUDFLARE_API_TOKEN )
			|| '' !== (string) Store::get( self::TOKEN_OPTION, '' );
	}

	/**
	 * Whether the token is defined in wp-config.php.
	 */
	public static function token_from_constant(): bool {
		return defined( 'PXOL_CLOUDFLARE_API_TOKEN' ) && '' !== (string) PXOL_CLOUDFLARE_API_TOKEN;
	}

	/**
	 * Encrypt and store a token.
	 *
	 * @param string $token Token.
	 */
	public static function store_token( string $token ): void {
		Store::set( self::TOKEN_OPTION, Crypto::encrypt( $token ) );
	}

	/**
	 * Delete the stored token.
	 */
	public static function forget_token(): void {
		Store::delete( self::TOKEN_OPTION );
	}

	/**
	 * Basic format check, rejecting the Global API Key.
	 *
	 * @param string $token Candidate.
	 * @throws OriginLockException When it is not an API token.
	 */
	public static function assert_token_format( string $token ): void {
		if ( preg_match( '/^[a-f0-9]{37}$/', $token ) ) {
			throw new OriginLockException( 'cf_token_invalid', array( 'detail' => 'Global API Key supplied' ) );
		}
		if ( ! preg_match( '/^[A-Za-z0-9_\-]{30,200}$/', $token ) ) {
			throw new OriginLockException( 'cf_token_invalid', array( 'detail' => 'Unexpected token format' ) );
		}
	}

	/**
	 * Check the token is valid and active.
	 *
	 * @throws OriginLockException When it is not.
	 */
	public function verify(): void {
		try {
			$result = $this->call( 'GET', '/user/tokens/verify', null, 'verify token' );
			if ( isset( $result['status'] ) && 'active' !== $result['status'] ) {
				throw new OriginLockException( 'cf_token_invalid', array( 'detail' => 'status ' . $result['status'] ) );
			}
		} catch ( OriginLockException $e ) {
			if ( 'cf_token_invalid' !== $e->error_code() ) {
				throw $e;
			}
			// Account-owned tokens cannot use /user/tokens/verify; listing zones proves they work.
			$this->call( 'GET', '/zones?per_page=1', null, 'list zones' );
		}
	}

	/**
	 * Find the zone that serves a hostname, trying parent domains in turn.
	 *
	 * @param string $host Hostname, e.g. www.example.com.au.
	 * @return array{id: string, name: string}
	 * @throws OriginLockException When no zone matches.
	 */
	public function find_zone( string $host ): array {
		$labels = explode( '.', strtolower( $host ) );
		$count  = count( $labels );
		while ( $count >= 2 ) {
			$name   = implode( '.', $labels );
			$result = $this->call( 'GET', '/zones?name=' . rawurlencode( $name ), null, 'find zone' );
			if ( is_array( $result ) && ! empty( $result[0]['id'] ) ) {
				return array(
					'id'   => (string) $result[0]['id'],
					'name' => (string) $result[0]['name'],
				);
			}
			array_shift( $labels );
			--$count;
		}
		throw new OriginLockException( 'cf_zone_not_found', array( 'host' => $host ) );
	}

	/**
	 * Get the zone's request-header transform ruleset, or null if it has none.
	 *
	 * @param string $zone_id Zone ID.
	 * @return array<string, mixed>|null
	 */
	public function get_entrypoint( string $zone_id ): ?array {
		return $this->call( 'GET', "/zones/{$zone_id}/rulesets/phases/" . self::PHASE . '/entrypoint', null, 'read transform rules', true );
	}

	/**
	 * Create the zone's request-header transform ruleset with these rules.
	 *
	 * Only used when the zone has no ruleset yet: PUT replaces every rule.
	 *
	 * @param string                           $zone_id Zone ID.
	 * @param array<int, array<string, mixed>> $rules   Rules.
	 * @return array<string, mixed>
	 */
	public function create_entrypoint( string $zone_id, array $rules ): array {
		return (array) $this->call( 'PUT', "/zones/{$zone_id}/rulesets/phases/" . self::PHASE . '/entrypoint', array( 'rules' => $rules ), 'create transform ruleset' );
	}

	/**
	 * Add a rule to a ruleset.
	 *
	 * @param string               $zone_id    Zone ID.
	 * @param string               $ruleset_id Ruleset ID.
	 * @param array<string, mixed> $rule       Rule.
	 * @return array<string, mixed>
	 */
	public function add_rule( string $zone_id, string $ruleset_id, array $rule ): array {
		return (array) $this->call( 'POST', "/zones/{$zone_id}/rulesets/{$ruleset_id}/rules", $rule, 'add transform rule' );
	}

	/**
	 * Update a rule.
	 *
	 * @param string               $zone_id    Zone ID.
	 * @param string               $ruleset_id Ruleset ID.
	 * @param string               $rule_id    Rule ID.
	 * @param array<string, mixed> $rule       Rule.
	 * @return array<string, mixed>
	 */
	public function update_rule( string $zone_id, string $ruleset_id, string $rule_id, array $rule ): array {
		return (array) $this->call( 'PATCH', "/zones/{$zone_id}/rulesets/{$ruleset_id}/rules/{$rule_id}", $rule, 'update transform rule' );
	}

	/**
	 * Delete a rule.
	 *
	 * @param string $zone_id    Zone ID.
	 * @param string $ruleset_id Ruleset ID.
	 * @param string $rule_id    Rule ID.
	 */
	public function delete_rule( string $zone_id, string $ruleset_id, string $rule_id ): void {
		$this->call( 'DELETE', "/zones/{$zone_id}/rulesets/{$ruleset_id}/rules/{$rule_id}", null, 'delete transform rule', true );
	}

	/**
	 * Make an API call and return its "result".
	 *
	 * @param string                    $method       HTTP method.
	 * @param string                    $path         Path below /client/v4.
	 * @param array<string, mixed>|null $body         JSON body.
	 * @param string                    $action       Human description for errors.
	 * @param bool                      $allow_absent Return null on 404 instead of throwing.
	 * @return mixed
	 * @throws OriginLockException On any failure.
	 */
	private function call( string $method, string $path, ?array $body, string $action, bool $allow_absent = false ) {
		$args = array(
			'method'  => $method,
			'timeout' => 20,
			'headers' => array(
				'Authorization' => 'Bearer ' . $this->token,
				'Content-Type'  => 'application/json',
			),
		);
		if ( null !== $body ) {
			$args['body'] = wp_json_encode( $body );
		}

		$response = Http::request( self::BASE . $path, $args );
		$status   = $response['status'];
		$data     = json_decode( $response['body'], true );
		$errors   = is_array( $data ) && isset( $data['errors'] ) && is_array( $data['errors'] ) ? $data['errors'] : array();
		$detail   = implode( '; ', array_map( static fn( $err ) => ( $err['code'] ?? '' ) . ' ' . ( $err['message'] ?? '' ), $errors ) );
		$context  = array(
			'action' => $action,
			'status' => $status,
			'detail' => '' !== trim( $detail ) ? trim( $detail ) : 'HTTP ' . $status,
			'zone'   => Settings::get( 'cf_zone_name' ),
		);

		Logger::log( Logger::DEBUG, Logger::CH_CLOUDFLARE, sprintf( 'Cloudflare API %s %s → %d', $method, strtok( $path, '?' ), $status ), array( 'action' => $action ) );

		if ( $status >= 200 && $status < 300 && is_array( $data ) && ! empty( $data['success'] ) ) {
			return $data['result'] ?? null;
		}
		if ( 404 === $status && $allow_absent ) {
			return null;
		}
		if ( preg_match( '/location:\s*([0-9a-f:.]+)/i', $detail, $m ) ) {
			throw new OriginLockException( 'cf_token_ip_restricted', array_merge( $context, array( 'ip' => $m[1] ) ) );
		}
		if ( 401 === $status || self::has_error_code( $errors, array( 9109, 10000, 6003, 6111 ) ) ) {
			throw new OriginLockException( 'cf_token_invalid', $context );
		}
		if ( 403 === $status ) {
			throw new OriginLockException( 'cf_permission_denied', $context );
		}
		if ( 429 === $status ) {
			throw new OriginLockException( 'cf_rate_limited', $context );
		}
		if ( $status >= 500 ) {
			throw new OriginLockException( 'cf_api_unavailable', $context );
		}
		if ( ! is_array( $data ) ) {
			throw new OriginLockException( 'cf_unexpected_response', $context );
		}
		throw new OriginLockException( 'cf_api_error', $context );
	}

	/**
	 * Whether any error has one of the given codes.
	 *
	 * @param array<int, array<string, mixed>> $errors Errors.
	 * @param int[]                            $codes  Codes.
	 */
	private static function has_error_code( array $errors, array $codes ): bool {
		foreach ( $errors as $error ) {
			if ( isset( $error['code'] ) && in_array( (int) $error['code'], $codes, true ) ) {
				return true;
			}
		}
		return false;
	}
}
