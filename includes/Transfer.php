<?php
/**
 * Settings import and export.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock;

use Pixelated\OriginLock\Errors\OriginLockException;

/**
 * Copies settings from one site to another as a JSON file.
 *
 * Only settings that describe how a site is set up, not what secures it,
 * are exported: never the API token, keys, Cloudflare zone or account,
 * server addresses, the detected connection variable, or whether
 * protection is on. An import is checked against a strict list of groups
 * and keys: anything else, a protection mode included, makes the whole
 * file invalid, so a file cannot be edited to turn protection on.
 */
final class Transfer {

	public const PLUGIN = 'pixelated-origin-lock';
	public const FORMAT = 1;

	/** Largest file accepted, in bytes. */
	public const MAX_BYTES = 65536;

	/** How long a file waits to be reviewed. */
	public const REVIEW_TTL = 30 * MINUTE_IN_SECONDS;

	/** Top-level keys of an export file. */
	private const TOP_KEYS = array( 'plugin', 'format', 'version', 'exported', 'site', 'settings' );

	/** Settings per group (the Access group is handled on its own). */
	private const GROUP_KEYS = array(
		'method'       => array( 'method', 'layer' ),
		'key'          => array( 'header_name', 'rotate_daily', 'rotate_every', 'rotate_unit', 'ip_auto_refresh' ),
		'access'       => array( 'roles', 'users' ),
		'alerts'       => array( 'email_alerts' ),
		'logging'      => array( 'log_level', 'log_retention_days', 'log_blocked', 'activity_days', 'visitor_ips', 'log_logins', 'login_days' ),
		'deactivation' => array( 'on_deactivate' ),
	);

	/**
	 * Group names, as on the Settings tabs.
	 *
	 * @return array<string, string>
	 */
	public static function groups(): array {
		return array(
			'method'       => __( 'Method', 'pixelated-origin-lock' ),
			'key'          => __( 'Key and Cloudflare®', 'pixelated-origin-lock' ),
			'access'       => __( 'Access', 'pixelated-origin-lock' ),
			'alerts'       => __( 'Email alerts', 'pixelated-origin-lock' ),
			'logging'      => __( 'Logging', 'pixelated-origin-lock' ),
			'deactivation' => __( 'Deactivation', 'pixelated-origin-lock' ),
		);
	}

	/**
	 * This site's settings as an export.
	 *
	 * @return array<string, mixed>
	 */
	public static function export(): array {
		$s      = Settings::all();
		$emails = array();
		foreach ( (array) $s['access_users'] as $id ) {
			$user = get_userdata( (int) $id );
			if ( $user && '' !== $user->user_email ) {
				$emails[] = strtolower( $user->user_email );
			}
		}
		return array(
			'plugin'   => self::PLUGIN,
			'format'   => self::FORMAT,
			'version'  => VERSION,
			'exported' => gmdate( 'c' ),
			'site'     => home_url( '/' ),
			'settings' => array(
				'method'       => array(
					'method' => (string) $s['method'],
					'layer'  => (string) $s['layer'],
				),
				'key'          => array(
					'header_name'     => (string) $s['header_name'],
					'rotate_daily'    => (bool) $s['rotate_daily'],
					'rotate_every'    => (int) $s['rotate_every'],
					'rotate_unit'     => (string) $s['rotate_unit'],
					'ip_auto_refresh' => (bool) $s['ip_auto_refresh'],
				),
				'access'       => array(
					'roles' => array_values( array_map( 'strval', (array) $s['access_roles'] ) ),
					'users' => array_values( array_unique( $emails ) ),
				),
				'alerts'       => array(
					'email_alerts' => (bool) $s['email_alerts'],
				),
				'logging'      => array(
					'log_level'          => (string) $s['log_level'],
					'log_retention_days' => (int) $s['log_retention_days'],
					'log_blocked'        => (bool) $s['log_blocked'],
					'activity_days'      => (int) $s['activity_days'],
					'visitor_ips'        => (bool) $s['visitor_ips'],
					'log_logins'         => (bool) $s['log_logins'],
					'login_days'         => (int) $s['login_days'],
				),
				'deactivation' => array(
					'on_deactivate' => (string) $s['on_deactivate'],
				),
			),
		);
	}

	/**
	 * The export as pretty-printed JSON.
	 */
	public static function export_json(): string {
		return (string) wp_json_encode( self::export(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
	}

	/**
	 * Read and check an export file. Anything not on the list of groups and
	 * keys, or any value that is not allowed, rejects the whole file.
	 *
	 * @param string $json File contents.
	 * @return array<string, array<string, mixed>> Settings by group.
	 * @throws OriginLockException When the file is not a valid export.
	 */
	public static function parse( string $json ): array {
		$json = trim( $json );
		if ( '' === $json ) {
			throw new OriginLockException( 'import_invalid', array( 'detail' => __( 'The file is empty.', 'pixelated-origin-lock' ) ) );
		}
		if ( strlen( $json ) > self::MAX_BYTES ) {
			throw new OriginLockException( 'import_invalid', array( 'detail' => __( 'The file is too large to be an Origin Lock export.', 'pixelated-origin-lock' ) ) );
		}
		$data = json_decode( $json, true, 8 );
		if ( ! is_array( $data ) || array_is_list( $data ) ) {
			throw new OriginLockException( 'import_invalid', array( 'detail' => __( 'It is not a JSON object.', 'pixelated-origin-lock' ) ) );
		}
		self::only_keys( $data, self::TOP_KEYS, '' );
		if ( self::PLUGIN !== ( $data['plugin'] ?? null ) ) {
			throw new OriginLockException( 'import_invalid', array( 'detail' => __( 'It is not an Origin Lock export ("plugin" is missing or different).', 'pixelated-origin-lock' ) ) );
		}
		if ( self::FORMAT !== ( $data['format'] ?? null ) ) {
			throw new OriginLockException( 'import_invalid', array( 'detail' => __( 'Its format is not one this version of Origin Lock reads. Export it again from an up-to-date copy.', 'pixelated-origin-lock' ) ) );
		}
		foreach ( array( 'version', 'exported', 'site' ) as $key ) {
			if ( isset( $data[ $key ] ) && ( ! is_string( $data[ $key ] ) || strlen( $data[ $key ] ) > 200 ) ) {
				throw new OriginLockException( 'import_invalid', array( 'detail' => self::bad( $key ) ) );
			}
		}
		$settings = $data['settings'] ?? null;
		if ( ! is_array( $settings ) || ! $settings || array_is_list( $settings ) ) {
			throw new OriginLockException( 'import_invalid', array( 'detail' => __( 'It has no settings.', 'pixelated-origin-lock' ) ) );
		}
		self::only_keys( $settings, array_keys( self::GROUP_KEYS ), 'settings.' );

		$out = array();
		foreach ( $settings as $group => $values ) {
			$path = 'settings.' . $group;
			if ( ! is_array( $values ) || ! $values || array_is_list( $values ) ) {
				throw new OriginLockException( 'import_invalid', array( 'detail' => self::bad( $path ) ) );
			}
			self::only_keys( $values, self::GROUP_KEYS[ $group ], $path . '.' );
			foreach ( $values as $key => $value ) {
				if ( ! self::valid( (string) $key, $value ) ) {
					throw new OriginLockException( 'import_invalid', array( 'detail' => self::bad( $path . '.' . $key ) ) );
				}
			}
			if ( isset( $values['rotate_every'] ) !== isset( $values['rotate_unit'] ) || ( isset( $values['rotate_every'] ) && ! Settings::rotation_valid( $values['rotate_every'], $values['rotate_unit'] ) ) ) {
				throw new OriginLockException( 'import_invalid', array( 'detail' => self::bad( $path . '.rotate_every' ) ) );
			}
			if ( 'access' === $group ) {
				$values['roles'] = array_values( array_unique( $values['roles'] ?? array() ) );
				$values['users'] = array_values( array_unique( array_map( 'strtolower', $values['users'] ?? array() ) ) );
			}
			$out[ (string) $group ] = $values;
		}
		return $out;
	}

	/**
	 * Refuse keys that are not on the list.
	 *
	 * @param array<string, mixed> $values  Values.
	 * @param string[]             $allowed Allowed keys.
	 * @param string               $prefix  Path for the message.
	 * @throws OriginLockException On an unknown key.
	 */
	private static function only_keys( array $values, array $allowed, string $prefix ): void {
		foreach ( array_keys( $values ) as $key ) {
			if ( ! in_array( $key, $allowed, true ) ) {
				/* translators: %s: name of a setting in the file, such as settings.method.mode */
				throw new OriginLockException( 'import_invalid', array( 'detail' => sprintf( __( 'It contains "%s", which an Origin Lock export never has.', 'pixelated-origin-lock' ), $prefix . $key ) ) );
			}
		}
	}

	/**
	 * Message for a value that is not allowed.
	 *
	 * @param string $path Setting path.
	 */
	private static function bad( string $path ): string {
		/* translators: %s: name of a setting in the file, such as settings.logging.log_level */
		return sprintf( __( 'The value of "%s" is not allowed.', 'pixelated-origin-lock' ), $path );
	}

	/**
	 * Whether one value is allowed (strict types: an export is never hand-typed).
	 *
	 * @param string $key   Key.
	 * @param mixed  $value Value.
	 */
	private static function valid( string $key, $value ): bool {
		switch ( $key ) {
			case 'method':
				return in_array( $value, array( Settings::METHOD_KEY, Settings::METHOD_IP, Settings::METHOD_BOTH ), true );
			case 'layer':
				return in_array( $value, array( Settings::LAYER_PHP, Settings::LAYER_HTACCESS ), true );
			case 'header_name':
				return is_string( $value ) && Settings::is_valid_header_name( $value );
			case 'rotate_every':
				return is_int( $value );
			case 'rotate_unit':
				return is_string( $value ) && isset( Settings::rotation_units()[ $value ] );
			case 'rotate_daily':
			case 'ip_auto_refresh':
			case 'email_alerts':
			case 'log_blocked':
			case 'log_logins':
			case 'visitor_ips':
				return is_bool( $value );
			case 'log_level':
				return in_array( $value, Logger::levels(), true );
			case 'log_retention_days':
				return is_int( $value ) && $value >= 1 && $value <= 3650;
			case 'activity_days':
				return is_int( $value ) && $value >= 7 && $value <= 90;
			case 'login_days':
				return is_int( $value ) && $value >= 1 && $value <= 365;
			case 'on_deactivate':
				return in_array( $value, array( Settings::ON_DEACTIVATE_REMOVE, Settings::ON_DEACTIVATE_KEEP ), true );
			case 'roles':
				return is_array( $value ) && array_is_list( $value ) && count( $value ) <= 50
					&& count( array_filter( $value, static fn( $r ) => is_string( $r ) && '' !== $r && sanitize_key( $r ) === $r ) ) === count( $value );
			case 'users':
				return is_array( $value ) && array_is_list( $value ) && count( $value ) <= 200
					&& count( array_filter( $value, static fn( $e ) => is_string( $e ) && is_email( $e ) ) ) === count( $value );
		}
		return false;
	}

	/**
	 * Keep a checked file for the person reviewing it.
	 *
	 * @param array<string, array<string, mixed>> $groups Parsed settings.
	 * @param array<string, string>               $meta   Where it came from (site, version, exported).
	 */
	public static function hold( array $groups, array $meta ): void {
		set_transient(
			self::transient(),
			array(
				'groups' => $groups,
				'meta'   => $meta,
			),
			self::REVIEW_TTL
		);
	}

	/**
	 * The file waiting for review, if any.
	 *
	 * @return array{groups: array<string, array<string, mixed>>, meta: array<string, string>}|null
	 */
	public static function held(): ?array {
		$held = get_transient( self::transient() );
		return is_array( $held ) && isset( $held['groups'] ) ? $held : null;
	}

	/**
	 * Forget the file waiting for review.
	 */
	public static function release(): void {
		delete_transient( self::transient() );
	}

	/**
	 * Per-user name of the waiting file.
	 */
	private static function transient(): string {
		return 'pxol_import_' . get_current_user_id();
	}

	/**
	 * What importing would change, group by group, for the review screen and
	 * for applying.
	 *
	 * @param array<string, array<string, mixed>> $groups Parsed settings.
	 * @return array<string, array{label: string, rows: list<array{0: string, 1: string, 2: string, 3: bool}>, changes: array<string, mixed>, changed: bool, available: bool, notes: string[]}>
	 */
	public static function review( array $groups ): array {
		$current = Settings::all();
		$labels  = self::groups();
		$out     = array();
		foreach ( array_keys( self::GROUP_KEYS ) as $group ) {
			if ( ! isset( $groups[ $group ] ) ) {
				continue;
			}
			$entry = 'access' === $group ? self::review_access( $groups['access'], $current ) : self::review_plain( $groups[ $group ], $current );

			$entry['label']   = $labels[ $group ];
			$entry['changed'] = (bool) array_filter( $entry['rows'], static fn( $row ) => $row[3] );
			$out[ $group ]    = $entry;
		}
		return $out;
	}

	/**
	 * Review a group of plain settings.
	 *
	 * @param array<string, mixed> $values  From the file.
	 * @param array<string, mixed> $current This site.
	 * @return array{rows: list<array{0: string, 1: string, 2: string, 3: bool}>, changes: array<string, mixed>, available: bool, notes: string[]}
	 */
	private static function review_plain( array $values, array $current ): array {
		$rows  = array();
		$names = self::setting_names();
		$notes = array();
		foreach ( $values as $key => $value ) {
			if ( 'rotate_unit' === $key ) {
				continue;
			}
			if ( 'rotate_every' === $key ) {
				$now    = self::display( 'rotate_every', $current['rotate_every'] . ' ' . $current['rotate_unit'] );
				$new    = self::display( 'rotate_every', $value . ' ' . $values['rotate_unit'] );
				$rows[] = array( $names[ $key ], $now, $new, $now !== $new );
				continue;
			}
			$now    = self::display( $key, $current[ $key ] );
			$new    = self::display( $key, $value );
			$rows[] = array( $names[ $key ], $now, $new, $now !== $new );
		}
		if ( isset( $values['header_name'] ) && $values['header_name'] !== $current['header_name'] ) {
			$notes[] = Settings::KEY_SOURCE_API === $current['key_source']
				? __( 'The header rule in Cloudflare® is updated to the new name.', 'pixelated-origin-lock' )
				: __( 'This site uses a manual key: update the header name in the header rule in Cloudflare® too. While protection is on, the name is not changed (every visitor would be blocked); turn protection off first.', 'pixelated-origin-lock' );
		}
		if ( isset( $values['method'] ) || isset( $values['layer'] ) ) {
			$notes[] = __( 'While protection is on, the new method and blocking location are tested first; if they would block visitors, nothing in this group changes.', 'pixelated-origin-lock' );
		}
		return array(
			'rows'      => $rows,
			'changes'   => $values,
			'available' => true,
			'notes'     => $notes,
		);
	}

	/**
	 * Review the Access group: roles that are administrator-level here, and
	 * people matched by email address who are administrators here.
	 *
	 * @param array<string, mixed> $values  From the file (roles, users as emails).
	 * @param array<string, mixed> $current This site.
	 * @return array{rows: list<array{0: string, 1: string, 2: string, 3: bool}>, changes: array<string, mixed>, available: bool, notes: string[]}
	 */
	private static function review_access( array $values, array $current ): array {
		$file_roles = (array) ( $values['roles'] ?? array() );
		$file_users = (array) ( $values['users'] ?? array() );
		$admin      = Access::admin_roles();
		$roles      = array_values( array_filter( $file_roles, static fn( $r ) => isset( $admin[ $r ] ) ) );
		$users      = array();
		$missing    = array_values( array_diff( $file_roles, $roles ) );
		foreach ( $file_users as $email ) {
			$user = get_user_by( 'email', $email );
			if ( $user && user_can( $user, 'manage_options' ) ) {
				$users[] = (int) $user->ID;
			} else {
				$missing[] = $email;
			}
		}

		$notes     = array();
		$available = true;
		if ( ( $file_roles || $file_users ) && ! $roles && ! $users ) {
			$available = false;
			$notes[]   = __( 'None of these roles or people are administrators on this site, so the Access settings cannot be used here.', 'pixelated-origin-lock' );
		} else {
			if ( $missing ) {
				/* translators: %s: list of role names and email addresses */
				$notes[] = sprintf( __( 'Left out, because they are not administrator-level roles or administrators on this site: %s.', 'pixelated-origin-lock' ), implode( ', ', $missing ) );
			}
			$me = wp_get_current_user();
			if ( ( $roles || $users ) && ! Access::user_allowed( $me, $roles, $users, current_user_can( 'manage_options' ) ) ) {
				$users[] = (int) $me->ID;
				$notes[] = __( 'You are not in the imported list, so you are added to it: otherwise you would lose access to Origin Lock as soon as it was applied.', 'pixelated-origin-lock' );
			}
		}

		$now = self::access_display( (array) $current['access_roles'], array_map( 'intval', (array) $current['access_users'] ) );
		$new = $available ? self::access_display( $roles, $users ) : array( '—', '—' );
		return array(
			'rows'      => array(
				array( __( 'Roles', 'pixelated-origin-lock' ), $now[0], $new[0], $now[0] !== $new[0] ),
				array( __( 'Users', 'pixelated-origin-lock' ), $now[1], $new[1], $now[1] !== $new[1] ),
			),
			'changes'   => array(
				'access_roles' => $roles,
				'access_users' => array_values( array_unique( $users ) ),
			),
			'available' => $available,
			'notes'     => $notes,
		);
	}

	/**
	 * Roles and people, in words. Usernames are not shown: names and email
	 * addresses only.
	 *
	 * @param string[] $roles Roles.
	 * @param int[]    $users User IDs.
	 * @return array{0: string, 1: string}
	 */
	private static function access_display( array $roles, array $users ): array {
		if ( ! $roles && ! $users ) {
			$all = __( 'All administrators', 'pixelated-origin-lock' );
			return array( $all, $all );
		}
		$names       = wp_roles()->role_names;
		$role_labels = array_map( static fn( $r ) => isset( $names[ $r ] ) ? translate_user_role( $names[ $r ] ) : $r, $roles );
		$people      = array();
		foreach ( $users as $id ) {
			$user = get_userdata( $id );
			if ( $user ) {
				$people[] = $user->display_name . ' <' . $user->user_email . '>';
			}
		}
		$none = __( 'None', 'pixelated-origin-lock' );
		return array( $role_labels ? implode( ', ', $role_labels ) : $none, $people ? implode( ', ', $people ) : $none );
	}

	/**
	 * Names of the settings, as on the Settings tabs.
	 *
	 * @return array<string, string>
	 */
	public static function setting_names(): array {
		return array(
			'method'             => __( 'Method', 'pixelated-origin-lock' ),
			'layer'              => __( 'Blocking location', 'pixelated-origin-lock' ),
			'header_name'        => __( 'Header name', 'pixelated-origin-lock' ),
			'rotate_daily'       => __( 'Change the key automatically', 'pixelated-origin-lock' ),
			'rotate_every'       => __( 'How often', 'pixelated-origin-lock' ),
			'ip_auto_refresh'    => __( 'Keep the Cloudflare® IP list up to date', 'pixelated-origin-lock' ),
			'email_alerts'       => __( 'Email alerts', 'pixelated-origin-lock' ),
			'log_level'          => __( 'Detail level', 'pixelated-origin-lock' ),
			'log_retention_days' => __( 'Keep logs for', 'pixelated-origin-lock' ),
			'log_blocked'        => __( 'Log blocked requests', 'pixelated-origin-lock' ),
			'activity_days'      => __( 'Keep Cloudflare® requests for', 'pixelated-origin-lock' ),
			'visitor_ips'        => __( 'Keep visitors\' IP addresses', 'pixelated-origin-lock' ),
			'log_logins'         => __( 'Record logins', 'pixelated-origin-lock' ),
			'login_days'         => __( 'Keep login records for', 'pixelated-origin-lock' ),
			'on_deactivate'      => __( 'When the plugin is deactivated', 'pixelated-origin-lock' ),
		);
	}

	/**
	 * A value in words.
	 *
	 * @param string $key   Setting.
	 * @param mixed  $value Value.
	 */
	private static function display( string $key, $value ): string {
		if ( is_bool( $value ) ) {
			return $value ? __( 'On', 'pixelated-origin-lock' ) : __( 'Off', 'pixelated-origin-lock' );
		}
		$words = array(
			'method'        => array(
				Settings::METHOD_KEY  => __( 'Secret header (key)', 'pixelated-origin-lock' ),
				Settings::METHOD_IP   => __( 'Cloudflare® IP addresses', 'pixelated-origin-lock' ),
				Settings::METHOD_BOTH => __( 'Secret header and Cloudflare® IP addresses', 'pixelated-origin-lock' ),
			),
			'layer'         => array(
				Settings::LAYER_HTACCESS => __( '.htaccess (web server)', 'pixelated-origin-lock' ),
				Settings::LAYER_PHP      => __( 'WordPress (PHP)', 'pixelated-origin-lock' ),
			),
			'on_deactivate' => array(
				Settings::ON_DEACTIVATE_REMOVE => __( 'Stop blocking', 'pixelated-origin-lock' ),
				Settings::ON_DEACTIVATE_KEEP   => __( 'Keep blocking', 'pixelated-origin-lock' ),
			),
		);
		if ( isset( $words[ $key ][ $value ] ) ) {
			return $words[ $key ][ $value ];
		}
		if ( in_array( $key, array( 'log_retention_days', 'activity_days', 'login_days' ), true ) ) {
			/* translators: %d: number of days */
			return sprintf( _n( '%d day', '%d days', (int) $value, 'pixelated-origin-lock' ), (int) $value );
		}
		if ( 'rotate_every' === $key ) {
			list( $every, $unit ) = explode( ' ', (string) $value ) + array( '', '' );
			$units                = array(
				/* translators: %d: number of hours */
				Settings::UNIT_HOURS => _n( 'Every %d hour', 'Every %d hours', (int) $every, 'pixelated-origin-lock' ),
				/* translators: %d: number of days */
				Settings::UNIT_DAYS  => _n( 'Every %d day', 'Every %d days', (int) $every, 'pixelated-origin-lock' ),
				/* translators: %d: number of weeks */
				Settings::UNIT_WEEKS => _n( 'Every %d week', 'Every %d weeks', (int) $every, 'pixelated-origin-lock' ),
			);
			return sprintf( $units[ $unit ] ?? '%d', (int) $every );
		}
		if ( 'log_level' === $key ) {
			return ucfirst( (string) $value );
		}
		return (string) $value;
	}
}
