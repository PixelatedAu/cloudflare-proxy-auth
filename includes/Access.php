<?php
/**
 * Who may manage the plugin.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock;

/**
 * Grants the plugin's own capability to chosen users and roles.
 *
 * With no list configured, anyone who can manage options (administrators)
 * has access. If the configured users and roles no longer match anyone,
 * access falls back to administrators so the plugin cannot become orphaned.
 */
final class Access {

	public const CAP = 'pxol_manage';

	/**
	 * Hook into capability checks.
	 */
	public static function register(): void {
		add_filter( 'user_has_cap', array( self::class, 'filter_caps' ), 10, 4 );
		add_filter( 'map_meta_cap', array( self::class, 'protect_plugin' ), 10, 4 );
	}

	/**
	 * Only people who manage the plugin may deactivate (or activate) it.
	 * WordPress checks these capabilities for the Plugins screen links,
	 * single and bulk actions, and the REST API.
	 *
	 * @param string[]          $caps    Primitive capabilities required.
	 * @param string            $cap     Capability being checked.
	 * @param int               $user_id User ID.
	 * @param array<int, mixed> $args    Extra arguments (the plugin file).
	 * @return string[]
	 */
	public static function protect_plugin( $caps, $cap, $user_id, $args ) {
		if ( ! in_array( $cap, array( 'deactivate_plugin', 'activate_plugin' ), true ) || ( $args[0] ?? '' ) !== plugin_basename( PLUGIN_FILE ) ) {
			return $caps;
		}
		if ( ! user_can( (int) $user_id, self::CAP ) ) {
			$caps[] = 'do_not_allow';
		}
		return $caps;
	}

	/**
	 * Roles that can see Origin Lock without any access setting: those with
	 * WordPress's manage_options capability (Administrator, and any custom
	 * role given it). Only these are offered on Settings > Access.
	 *
	 * @return array<string, string> Role => name.
	 */
	public static function admin_roles(): array {
		$out = array();
		foreach ( wp_roles()->role_objects as $role => $object ) {
			if ( $object->has_cap( 'manage_options' ) ) {
				$out[ $role ] = wp_roles()->role_names[ $role ] ?? $role;
			}
		}
		return $out;
	}

	/**
	 * Whether access is limited to chosen users or roles (that still match
	 * someone), rather than every administrator.
	 */
	public static function restricted(): bool {
		$roles = (array) Settings::get( 'access_roles' );
		$users = array_map( 'intval', (array) Settings::get( 'access_users' ) );
		return ( $roles || $users ) && self::lists_match_anyone( $roles, $users );
	}

	/**
	 * Who manages the plugin, for other administrators to read: role names
	 * and people's names. Login usernames are never shown; someone with no
	 * name other than their username is counted instead.
	 */
	public static function managers_label(): string {
		if ( ! self::restricted() ) {
			return __( 'administrators', 'pixelated-origin-lock' );
		}
		$parts = array();
		$names = wp_roles()->role_names;
		foreach ( (array) Settings::get( 'access_roles' ) as $role ) {
			if ( isset( $names[ $role ] ) ) {
				/* translators: %s: role name, such as Editor */
				$parts[] = sprintf( __( '%s (role)', 'pixelated-origin-lock' ), translate_user_role( $names[ $role ] ) );
			}
		}
		$unnamed = 0;
		foreach ( array_map( 'intval', (array) Settings::get( 'access_users' ) ) as $id ) {
			$user = get_userdata( $id );
			if ( ! $user ) {
				continue;
			}
			$name = trim( $user->first_name . ' ' . $user->last_name );
			if ( '' === $name && '' !== (string) $user->display_name && $user->display_name !== $user->user_login && $user->display_name !== $user->user_nicename ) {
				$name = (string) $user->display_name;
			}
			if ( '' === $name || count( $parts ) >= 6 ) {
				++$unnamed;
				continue;
			}
			$parts[] = $name;
		}
		if ( $unnamed ) {
			$parts[] = sprintf(
				/* translators: %d: number of people */
				_n( '%d other person', '%d other people', $unnamed, 'pixelated-origin-lock' ),
				$unnamed
			);
		}
		return wp_sprintf( '%l', $parts );
	}

	/**
	 * Grant or deny the plugin capability.
	 *
	 * @param array<string, bool> $allcaps All capabilities of the user.
	 * @param string[]            $caps    Required primitive capabilities.
	 * @param array<int, mixed>   $args    Requested capability and arguments.
	 * @param \WP_User            $user    The user.
	 * @return array<string, bool>
	 */
	public static function filter_caps( $allcaps, $caps, $args, $user ) {
		if ( ! in_array( self::CAP, (array) $caps, true ) ) {
			return $allcaps;
		}
		$allcaps[ self::CAP ] = self::user_allowed( $user, Settings::get( 'access_roles' ), Settings::get( 'access_users' ), ! empty( $allcaps['manage_options'] ) );
		return $allcaps;
	}

	/**
	 * Whether a user may manage the plugin under the given lists.
	 *
	 * @param \WP_User $user        User.
	 * @param string[] $roles       Allowed roles.
	 * @param int[]    $users       Allowed user IDs.
	 * @param bool     $is_admin    Whether the user can manage options.
	 */
	public static function user_allowed( \WP_User $user, array $roles, array $users, bool $is_admin ): bool {
		if ( ! $roles && ! $users ) {
			return $is_admin;
		}
		if ( ! self::lists_match_anyone( $roles, $users ) ) {
			return $is_admin;
		}
		if ( in_array( (int) $user->ID, array_map( 'intval', $users ), true ) ) {
			return true;
		}
		return (bool) array_intersect( (array) $user->roles, $roles );
	}

	/**
	 * Whether the lists still match at least one existing user.
	 *
	 * @param string[] $roles Roles.
	 * @param int[]    $users User IDs.
	 */
	public static function lists_match_anyone( array $roles, array $users ): bool {
		static $cache = array();
		$cache_key    = wp_json_encode( array( $roles, $users ) );
		if ( ! isset( $cache[ $cache_key ] ) ) {
			$cache[ $cache_key ] = self::query_lists_match( $roles, $users );
		}
		return $cache[ $cache_key ];
	}

	/**
	 * Uncached check for lists_match_anyone().
	 *
	 * @param string[] $roles Roles.
	 * @param int[]    $users User IDs.
	 */
	private static function query_lists_match( array $roles, array $users ): bool {
		foreach ( $users as $id ) {
			if ( get_userdata( (int) $id ) ) {
				return true;
			}
		}
		if ( $roles ) {
			$count = get_users(
				array(
					'role__in' => $roles,
					'number'   => 1,
					'fields'   => 'ID',
				)
			);
			return ! empty( $count );
		}
		return false;
	}

	/**
	 * Everyone who may manage the plugin: the chosen users and roles, or all
	 * administrators when no list is set (or the lists match nobody).
	 *
	 * @return \WP_User[]
	 */
	public static function managers(): array {
		$roles = (array) Settings::get( 'access_roles' );
		$users = array_map( 'intval', (array) Settings::get( 'access_users' ) );
		if ( ( ! $roles && ! $users ) || ! self::lists_match_anyone( $roles, $users ) ) {
			return get_users( array( 'capability__in' => array( 'manage_options' ) ) );
		}
		$found = array();
		foreach ( $users as $id ) {
			$user = get_userdata( $id );
			if ( $user ) {
				$found[ $user->ID ] = $user;
			}
		}
		if ( $roles ) {
			foreach ( get_users( array( 'role__in' => $roles ) ) as $user ) {
				$found[ $user->ID ] = $user;
			}
		}
		return array_values( $found );
	}

	/**
	 * Whether the current user is an administrator who may not manage the
	 * plugin (access is restricted to others). They can see what was
	 * blocked (the dashboard widget and Cloudflare activity, read-only) and
	 * who manages the plugin, but change nothing.
	 */
	public static function viewer(): bool {
		return ! self::current_user_can() && current_user_can( 'manage_options' );
	}

	/**
	 * Whether the current user may manage the plugin.
	 */
	public static function current_user_can(): bool {
		return current_user_can( self::CAP );
	}
}
