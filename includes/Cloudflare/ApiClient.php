<?php
/**
 * Minimal Cloudflare API v4 client.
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
 * Talks to the Cloudflare API with a scoped API token.
 *
 * Only API tokens are accepted (never the account-wide Global API Key).
 * The token needs Zone > Transform Rules > Edit and Zone > Zone > Read;
 * Zone > Zone Settings > Read (SSL/TLS mode) and Zone > Analytics > Read
 * (Cloudflare activity) are optional.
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
		Activity::forget();
		SecurityChecks::forget();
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
			$this->call( 'GET', '/zones?per_page=1', null, 'list domains' );
		}
	}

	/**
	 * Find the zone that serves a hostname, trying parent domains in turn.
	 *
	 * @param string $host Hostname, e.g. www.example.com.au.
	 * @return array{id: string, name: string, account: string}
	 * @throws OriginLockException When no zone matches.
	 */
	public function find_zone( string $host ): array {
		$labels = explode( '.', strtolower( $host ) );
		$count  = count( $labels );
		$tried  = array();
		while ( $count >= 2 ) {
			$name    = implode( '.', $labels );
			$tried[] = $name;
			$result  = $this->call( 'GET', '/zones?name=' . rawurlencode( $name ), null, 'find domain' );
			if ( is_array( $result ) && ! empty( $result[0]['id'] ) ) {
				return array(
					'id'      => (string) $result[0]['id'],
					'name'    => (string) $result[0]['name'],
					'account' => (string) ( $result[0]['account']['id'] ?? '' ),
				);
			}
			array_shift( $labels );
			--$count;
		}
		$visible = $this->visible_zones();
		throw new OriginLockException(
			null === $visible || $visible ? 'cf_zone_not_found' : 'cf_token_sees_no_zones',
			array(
				'host'    => $host,
				'tried'   => $tried,
				'visible' => null === $visible ? 'could not be listed' : ( $visible ? implode( ', ', $visible ) : 'none' ),
				'request' => 'GET /zones?name=…',
				'detail'  => 'Cloudflare® answered successfully, with no matching zone.',
			)
		);
	}

	/**
	 * Names of the zones this token can see (first 50), or null if they cannot be listed.
	 *
	 * @return string[]|null
	 */
	public function visible_zones(): ?array {
		try {
			$result = $this->call( 'GET', '/zones?per_page=50', null, 'list domains' );
		} catch ( OriginLockException $e ) {
			return null;
		}
		return array_values( array_filter( array_map( static fn( $zone ) => (string) ( $zone['name'] ?? '' ), (array) $result ) ) );
	}

	/**
	 * Step-by-step check of the connection, the token, the domain and the
	 * Transform Rules permission, to tell network problems from token problems.
	 * Never throws.
	 *
	 * @param string $host    Site hostname.
	 * @param string $zone_id Known zone ID, if any.
	 * @return array<int, array{label: string, status: string, message: string, detail: string}>
	 */
	public function diagnose( string $host, string $zone_id = '' ): array {
		$checks  = array();
		$add     = static function ( string $label, string $status, string $message, string $detail = '' ) use ( &$checks ) {
			$checks[] = array(
				'label'   => $label,
				'status'  => $status,
				'message' => $message,
				'detail'  => $detail,
			);
		};
		$skip    = static function ( array $labels ) use ( $add ) {
			foreach ( $labels as $label ) {
				$add( $label, 'skip', __( 'Not checked, because the step above failed.', 'pixelated-origin-lock' ) );
			}
		};
		$l_net   = __( 'Reach the Cloudflare® API', 'pixelated-origin-lock' );
		$l_token = __( 'Token is valid and active', 'pixelated-origin-lock' );
		$l_zone  = __( 'Token can see this domain', 'pixelated-origin-lock' );
		$l_rules = self::rules_label();
		$l_ssl   = __( 'Token can read the SSL/TLS mode (optional)', 'pixelated-origin-lock' );

		// 1 and 2: network and token.
		try {
			$verify = $this->raw( 'GET', '/user/tokens/verify' );
		} catch ( OriginLockException $e ) {
			$entry = \Pixelated\OriginLock\Errors\ErrorCatalog::get( $e->error_code(), $e->context() );
			$add( $l_net, 'fail', $entry['title'] . ' ' . $entry['explanation'], (string) ( $e->context()['detail'] ?? '' ) );
			$skip( array( $l_token, $l_zone, $l_rules, $l_ssl ) );
			return $checks;
		}
		$add( $l_net, 'pass', __( 'This server can connect to api.cloudflare.com.', 'pixelated-origin-lock' ) );

		if ( $verify['ok'] ) {
			$result  = (array) $verify['result'];
			$status  = (string) ( $result['status'] ?? 'active' );
			$expires = (string) ( $result['expires_on'] ?? '' );
			if ( 'active' !== $status ) {
				/* translators: %s: token status from Cloudflare */
				$add( $l_token, 'fail', sprintf( __( 'Cloudflare® says the token is "%s", not active.', 'pixelated-origin-lock' ), $status ), $verify['detail'] );
				$skip( array( $l_zone, $l_rules, $l_ssl ) );
				return $checks;
			}
			/* translators: %s: expiry date */
			$add( $l_token, 'pass', '' !== $expires ? sprintf( __( 'Active (expires %s).', 'pixelated-origin-lock' ), $expires ) : __( 'Active, with no expiry date.', 'pixelated-origin-lock' ) );
		} else {
			// Account-owned tokens cannot use /user/tokens/verify; listing zones still proves they work.
			$zones = $this->raw( 'GET', '/zones?per_page=1' );
			if ( ! $zones['ok'] ) {
				/* translators: %d: HTTP status */
				$add( $l_token, 'fail', sprintf( __( 'Cloudflare® did not accept the token (HTTP %d).', 'pixelated-origin-lock' ), $verify['status'] ), $verify['detail'] );
				$skip( array( $l_zone, $l_rules, $l_ssl ) );
				return $checks;
			}
			$add( $l_token, 'pass', __( 'Accepted (account-owned token).', 'pixelated-origin-lock' ) );
		}

		// 3: the domain.
		if ( '' === $zone_id ) {
			try {
				$zone    = $this->find_zone( $host );
				$zone_id = $zone['id'];
				/* translators: 1: zone name, 2: zone ID */
				$add( $l_zone, 'pass', sprintf( __( 'Found %1$s (Zone ID %2$s).', 'pixelated-origin-lock' ), $zone['name'], $zone['id'] ) );
			} catch ( OriginLockException $e ) {
				$entry = \Pixelated\OriginLock\Errors\ErrorCatalog::get( $e->error_code(), $e->context() );
				$add( $l_zone, 'fail', $entry['explanation'], (string) ( $e->context()['detail'] ?? '' ) );
				$skip( array( $l_rules, $l_ssl ) );
				return $checks;
			}
		} else {
			/* translators: %s: domain */
			$add( $l_zone, 'pass', sprintf( __( 'Found %s.', 'pixelated-origin-lock' ), Settings::get( 'cf_zone_name' ) ? Settings::get( 'cf_zone_name' ) : $host ) );
		}

		// 4: Transform Rules.
		$rules = $this->raw( 'GET', "/zones/{$zone_id}/rulesets/phases/" . self::PHASE . '/entrypoint' );
		if ( $rules['ok'] || 404 === $rules['status'] ) {
			$add( $l_rules, 'pass', __( 'The token can read this domain\'s Transform Rules. (Permission to change them is confirmed when the rule is created.)', 'pixelated-origin-lock' ) );
		} elseif ( 403 === $rules['status'] ) {
			$add( $l_rules, 'fail', __( 'The token is not allowed to use Transform Rules on this domain. Add the permission Rules & Configuration > Transform Rules > Edit to the token.', 'pixelated-origin-lock' ), $rules['detail'] );
		} else {
			/* translators: %d: HTTP status */
			$add( $l_rules, 'fail', sprintf( __( 'Cloudflare® answered with HTTP %d.', 'pixelated-origin-lock' ), $rules['status'] ), $rules['detail'] );
		}

		// 5 (optional): the SSL/TLS mode.
		$ssl = $this->ssl_mode( $zone_id );
		if ( '' !== $ssl['value'] ) {
			/* translators: %s: SSL/TLS mode */
			$add( $l_ssl, 'pass', sprintf( __( 'Yes. The Cloudflare® SSL/TLS mode for this domain is %s.', 'pixelated-origin-lock' ), SslMode::label( $ssl['value'] ) ) );
		} elseif ( 'no_permission' === $ssl['error'] ) {
			$add( $l_ssl, 'warn', __( 'Not allowed. This is optional: Token permissions (Settings > Key and Cloudflare®) shows how to add DNS & Zones > Zone Settings > Read, so the plugin can check that Cloudflare® verifies this server\'s certificate ("Full (strict)").', 'pixelated-origin-lock' ), $ssl['detail'] );
		} else {
			$add( $l_ssl, 'warn', __( 'Cloudflare® did not return the SSL/TLS mode. This is optional and does not affect blocking.', 'pixelated-origin-lock' ), $ssl['detail'] );
		}
		return $checks;
	}

	/**
	 * Read the zone's SSL/TLS encryption mode (needs Zone Settings Read).
	 *
	 * Never throws for a missing permission: that is an expected answer.
	 *
	 * @param string $zone_id Zone ID.
	 * @return array{value: string, error: string, detail: string}
	 * @throws OriginLockException When the request could not be made at all (network).
	 */
	public function ssl_mode( string $zone_id ): array {
		$response = $this->raw( 'GET', "/zones/{$zone_id}/settings/ssl" );
		$value    = is_array( $response['result'] ) ? (string) ( $response['result']['value'] ?? '' ) : '';
		if ( $response['ok'] && '' !== $value ) {
			return array(
				'value'  => $value,
				'error'  => '',
				'detail' => '',
			);
		}
		return array(
			'value'  => '',
			'error'  => 403 === $response['status'] || self::has_error_code( $response['errors'], array( 9109 ) ) ? 'no_permission' : 'failed',
			'detail' => $response['detail'],
		);
	}

	/**
	 * Run a query against Cloudflare's GraphQL Analytics API (needs the
	 * optional Zone > Analytics > Read permission).
	 *
	 * GraphQL answers HTTP 200 with an "errors" list for most problems, so
	 * the message decides: a missing permission becomes cf_analytics_permission.
	 *
	 * @param string               $query     Query.
	 * @param array<string, mixed> $variables Variables.
	 * @param string               $action    What is being done (for messages).
	 * @return array<string, mixed> The "data" part of the answer.
	 * @throws OriginLockException On any failure.
	 */
	public function graphql( string $query, array $variables, string $action ): array {
		$response = $this->raw(
			'POST',
			'/graphql',
			array(
				'query'     => $query,
				'variables' => $variables,
			)
		);
		$status   = $response['status'];
		$body     = $response['body'];
		$errors   = isset( $body['errors'] ) && is_array( $body['errors'] ) ? $body['errors'] : array();
		$messages = implode( '; ', array_filter( array_map( static fn( $err ) => is_array( $err ) ? (string) ( $err['message'] ?? '' ) : '', $errors ) ) );
		$context  = array(
			'action'  => $action,
			'status'  => $status,
			'detail'  => '' !== $messages ? $messages : $response['detail'],
			'request' => 'POST /graphql',
			'zone'    => Settings::get( 'cf_zone_name' ),
		);

		if ( 401 === $status || ( 400 === $status && self::has_error_code( $response['errors'], array( 6003, 6111, 9109, 10000 ) ) ) ) {
			throw new OriginLockException( 'cf_token_invalid', $context );
		}
		if ( 403 === $status || preg_match( '/not authori[sz]ed|authentication|permission|does not have access/i', $messages ) ) {
			throw new OriginLockException( 'cf_analytics_permission', $context );
		}
		if ( 429 === $status || preg_match( '/rate limit|budget/i', $messages ) ) {
			throw new OriginLockException( 'cf_rate_limited', $context );
		}
		if ( $status >= 500 ) {
			throw new OriginLockException( 'cf_api_unavailable', $context );
		}
		if ( ! $response['json'] ) {
			throw new OriginLockException( 'cf_unexpected_response', $context );
		}
		if ( $errors || ! isset( $body['data'] ) || ! is_array( $body['data'] ) ) {
			throw new OriginLockException( 'cf_api_error', $context );
		}
		return $body['data'];
	}

	/**
	 * Read something an optional permission covers. A missing permission or
	 * an absent resource is an expected answer, not an error.
	 *
	 * @param string $path Path below /client/v4.
	 * @return array{result: mixed, error: string, detail: string} error is '', no_permission, absent, token_invalid or failed.
	 * @throws OriginLockException When the request could not be made at all (network).
	 */
	public function read_optional( string $path ): array {
		$response = $this->raw( 'GET', $path );
		if ( $response['ok'] ) {
			return array(
				'result' => $response['result'],
				'error'  => '',
				'detail' => '',
			);
		}
		$status = $response['status'];
		if ( 404 === $status ) {
			$error = 'absent';
		} elseif ( 403 === $status || self::has_error_code( $response['errors'], array( 9109, 10000 ) ) ) {
			$error = 'no_permission';
		} elseif ( 401 === $status || self::has_error_code( $response['errors'], array( 6003, 6111 ) ) ) {
			$error = 'token_invalid';
		} else {
			$error = 'failed';
		}
		return array(
			'result' => null,
			'error'  => $error,
			'detail' => $response['detail'],
		);
	}

	/**
	 * Label of the Transform Rules step in diagnose().
	 */
	public static function rules_label(): string {
		return __( 'Token can manage Transform Rules', 'pixelated-origin-lock' );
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
	 * One of the zone's settings: its value, and whether the plan allows
	 * changing it (editable).
	 *
	 * @param string $zone_id Zone ID.
	 * @param string $setting Setting.
	 * @return array<string, mixed>
	 */
	public function zone_setting( string $zone_id, string $setting ): array {
		return (array) $this->call( 'GET', "/zones/{$zone_id}/settings/{$setting}", null, 'read a zone setting' );
	}

	/**
	 * Change one of the zone's settings. Needs Zone Settings > Edit, which
	 * only a temporary token has (see Fixes).
	 *
	 * @param string $zone_id Zone ID.
	 * @param string $setting Setting.
	 * @param string $value   Value.
	 */
	public function save_zone_setting( string $zone_id, string $setting, string $value ): void {
		$this->call( 'PATCH', "/zones/{$zone_id}/settings/{$setting}", array( 'value' => $value ), 'change a zone setting' );
	}

	/**
	 * The zone's security.txt values, or null when there are none.
	 *
	 * @param string $zone_id Zone ID.
	 * @return mixed
	 */
	public function security_txt( string $zone_id ) {
		return $this->call( 'GET', "/zones/{$zone_id}/security-center/securitytxt", null, 'read security.txt', true );
	}

	/**
	 * Replace the zone's security.txt values, or delete them. Cloudflare
	 * clears every field that is left out. Needs Zone Settings > Edit.
	 *
	 * @param string                    $zone_id Zone ID.
	 * @param array<string, mixed>|null $values  Every field, or null to delete.
	 */
	public function save_security_txt( string $zone_id, ?array $values ): void {
		$path = "/zones/{$zone_id}/security-center/securitytxt";
		if ( null === $values ) {
			$this->call( 'DELETE', $path, null, 'delete security.txt', true );
		} else {
			$this->call( 'PUT', $path, $values, 'save security.txt' );
		}
	}

	/**
	 * Send a request and return what Cloudflare said, without judging it.
	 *
	 * @param string     $method HTTP method.
	 * @param string     $path   Path below /client/v4.
	 * @param array|null $body   JSON body.
	 * @return array{ok: bool, status: int, result: mixed, errors: array, detail: string, json: bool, body: array}
	 * @throws OriginLockException When the request could not be made at all (network).
	 */
	private function raw( string $method, string $path, ?array $body = null ): array {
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
		$detail   = trim( implode( '; ', array_map( static fn( $err ) => trim( ( $err['code'] ?? '' ) . ' ' . ( $err['message'] ?? '' ) ), $errors ) ) );
		if ( '' === $detail && ! is_array( $data ) ) {
			$detail = 'Not JSON: ' . substr( wp_strip_all_tags( $response['body'] ), 0, 200 );
		}

		Logger::log( Logger::DEBUG, Logger::CH_CLOUDFLARE, sprintf( 'Cloudflare® API %s %s → %d', $method, strtok( $path, '?' ), $status ), array( 'detail' => $detail ) );

		return array(
			'ok'     => $status >= 200 && $status < 300 && is_array( $data ) && ! empty( $data['success'] ),
			'status' => $status,
			'result' => is_array( $data ) ? ( $data['result'] ?? null ) : null,
			'errors' => $errors,
			'detail' => '' !== $detail ? $detail : 'HTTP ' . $status,
			'json'   => is_array( $data ),
			'body'   => is_array( $data ) ? $data : array(),
		);
	}

	/**
	 * Send a request and turn any failure into a catalogue error.
	 *
	 * @param string     $method       HTTP method.
	 * @param string     $path         Path below /client/v4.
	 * @param array|null $body         JSON body.
	 * @param string     $action       What is being done (for messages).
	 * @param bool       $allow_absent Return null on 404 instead of failing.
	 * @return mixed The result.
	 * @throws OriginLockException On any failure.
	 */
	private function call( string $method, string $path, ?array $body, string $action, bool $allow_absent = false ) {
		$response = $this->raw( $method, $path, $body );
		$status   = $response['status'];
		$errors   = $response['errors'];
		$detail   = $response['detail'];
		$context  = array(
			'action'  => $action,
			'status'  => $status,
			'detail'  => $detail,
			'request' => $method . ' ' . strtok( $path, '?' ),
			'zone'    => Settings::get( 'cf_zone_name' ),
		);

		if ( $response['ok'] ) {
			return $response['result'];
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
		if ( ! $response['json'] ) {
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
