<?php
/**
 * What Origin Lock found about the plugins it works alongside.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Integrations;

use Pixelated\OriginLock\Settings;
use Pixelated\OriginLock\Support\IpUtils;

/**
 * Puts together what integrations say and what Origin Lock checks itself,
 * for Settings > Other plugins and the get-other-plugins ability. Read-only, and
 * worked out from the current request each time, so nothing is stored.
 */
final class Report {

	public const LOOK        = Finding::LOOK;
	public const INFO        = Finding::INFO;
	public const OK          = 'ok';
	public const NOT_CHECKED = 'not_checked';

	/**
	 * Build the report.
	 *
	 * @param array<string, mixed> $server $_SERVER.
	 * @return array{verified: bool, server: array<int, array<string, string>>, plugins: array<int, array<string, mixed>>, application_passwords: array{available: bool, supported: bool, people: int}}
	 */
	public static function build( array $server ): array {
		$site    = Site::current();
		$plugins = array();
		foreach ( Registry::active() as $id => $integration ) {
			$plugins[] = self::plugin( $id, $integration, $site, $server );
		}
		$plugins = self::raise_xmlrpc_conflicts( $plugins );
		return array(
			'verified'              => VisitorAddress::verified( $server ),
			'server'                => self::server_items( $server ),
			'plugins'               => $plugins,
			'application_passwords' => self::application_passwords(),
		);
	}

	/**
	 * Label of a status.
	 *
	 * @param string $status Status.
	 */
	public static function status_label( string $status ): string {
		$labels = array(
			self::LOOK        => __( 'Needs a look', 'pixelated-origin-lock' ),
			self::INFO        => __( 'Good to know', 'pixelated-origin-lock' ),
			self::OK          => __( 'OK', 'pixelated-origin-lock' ),
			self::NOT_CHECKED => __( 'Not checked', 'pixelated-origin-lock' ),
		);
		return $labels[ $status ] ?? $status;
	}

	/**
	 * One plugin.
	 *
	 * @param string               $id          Integration id.
	 * @param Integration          $integration The integration.
	 * @param Site                 $site        This site.
	 * @param array<string, mixed> $server      $_SERVER.
	 * @return array<string, mixed>
	 */
	private static function plugin( string $id, Integration $integration, Site $site, array $server ): array {
		$ask       = static fn( callable $question, $fallback ) => Registry::ask( $integration, $question, $fallback );
		$connected = $ask( static fn() => $integration->connected(), null );
		$login     = self::own_url( (string) $ask( static fn() => $integration->login_url(), '' ) );

		$fix   = $ask( static fn() => $integration->address_fix(), null );
		$items = self::address_items( $ask( static fn() => $integration->visitor_address(), null ), $fix ? self::with_caution( $fix, $site, $server ) : null, $server );
		if ( '' !== $login ) {
			$items[] = self::item(
				'login-moved',
				self::INFO,
				__( 'It moved the login page', 'pixelated-origin-lock' ),
				/* translators: %s: address of the login page */
				sprintf( __( 'People log in at %s instead of wp-login.php. A Cloudflare® rule that protects the login page has to name this address too.', 'pixelated-origin-lock' ), $login )
			);
		}
		foreach ( (array) $ask( static fn() => $integration->findings( $site ), array() ) as $finding ) {
			if ( $finding instanceof Finding ) {
				// A finding can repeat the address directions, which need the same caution.
				$steps   = $fix && $finding->fix && $finding->fix->text === $fix->text ? self::with_caution( $finding->fix, $site, $server ) : $finding->fix;
				$items[] = self::item( $finding->id, self::LOOK === $finding->status ? self::LOOK : self::INFO, $finding->title, $finding->meaning, $steps );
			}
		}
		// What needs a look comes first; otherwise the order stays.
		$items = self::sorted( $items );

		$needs = array();
		if ( false !== $connected ) {
			$ways = Need::ways();
			foreach ( (array) $ask( static fn() => $integration->needs(), array() ) as $need ) {
				if ( $need instanceof Need && isset( $ways[ $need->way ] ) ) {
					$needs[] = array(
						'way'    => $need->way,
						'label'  => $ways[ $need->way ],
						'reason' => $need->reason,
					);
				}
			}
		}

		return array(
			'id'        => $id,
			'name'      => (string) $ask( static fn() => $integration->name(), $id ),
			'kind'      => Integration::TOOL === $ask( static fn() => $integration->kind(), '' ) ? Integration::TOOL : Integration::SECURITY,
			'version'   => (string) $ask( static fn() => $integration->version(), '' ),
			'connected' => $connected,
			'login_url' => $login,
			'items'     => $items,
			'needs'     => $needs,
		);
	}

	/**
	 * What needs a look first; otherwise the order stays.
	 *
	 * @param array<int, array<string, string>> $items Items.
	 * @return array<int, array<string, string>>
	 */
	private static function sorted( array $items ): array {
		usort( $items, static fn( $a, $b ) => ( self::LOOK === $b['status'] ) <=> ( self::LOOK === $a['status'] ) );
		return $items;
	}

	/**
	 * Turning XML-RPC off is fine, unless an active tool relies on it.
	 *
	 * @param array<int, array<string, mixed>> $plugins Plugins.
	 * @return array<int, array<string, mixed>>
	 */
	private static function raise_xmlrpc_conflicts( array $plugins ): array {
		$tools = array();
		foreach ( $plugins as $plugin ) {
			if ( in_array( Need::XMLRPC_JETPACK, array_column( $plugin['needs'], 'way' ), true ) ) {
				$tools[] = $plugin['name'];
			}
		}
		if ( ! $tools ) {
			return $plugins;
		}
		foreach ( $plugins as &$plugin ) {
			foreach ( $plugin['items'] as &$item ) {
				if ( CommonFindings::XMLRPC_OFF === $item['id'] ) {
					$item['status'] = self::LOOK;
					/* translators: %s: names of plugins, e.g. "Jetpack" */
					$item['meaning'] = sprintf( __( '%s is active here and connects through xmlrpc.php, so its connection may not work.', 'pixelated-origin-lock' ), implode( ', ', $tools ) );
					$item['fix']     = __( 'Allow XML-RPC there again if you use that connection. Otherwise, leave it as it is.', 'pixelated-origin-lock' );
				}
			}
			unset( $item );
			$plugin['items'] = self::sorted( $plugin['items'] );
		}
		unset( $plugin );
		return $plugins;
	}

	/**
	 * Directions for reading the visitor's address, with what has to be true
	 * first: the address comes from a request header, which anyone who
	 * reaches the server without Cloudflare can make up.
	 *
	 * @param Fix                  $fix    Directions.
	 * @param Site                 $site   This site.
	 * @param array<string, mixed> $server $_SERVER.
	 */
	private static function with_caution( Fix $fix, Site $site, array $server ): Fix {
		$first = '';
		if ( VisitorAddress::arrives_locally( $server ) ) {
			$first = __( 'First make sure nobody can reach the server without Cloudflare® (see "Requests reach WordPress from the server itself" above). Until then, attackers could make up an address.', 'pixelated-origin-lock' );
		} elseif ( ! $site->blocking ) {
			$first = __( 'First turn on blocking in Origin Lock. Until then, attackers who bypass Cloudflare® could make up an address.', 'pixelated-origin-lock' );
		}
		return '' === $first ? $fix : new Fix( $first . ' ' . $fix->text, $fix->page, $fix->label, $fix->network );
	}

	/**
	 * Whether a plugin records visitors' own addresses.
	 *
	 * @param string|null          $seen   Address it records for this request.
	 * @param Fix|null             $fix    Its directions.
	 * @param array<string, mixed> $server $_SERVER.
	 * @return array<int, array<string, string>>
	 */
	private static function address_items( ?string $seen, ?Fix $fix, array $server ): array {
		if ( null === $seen ) {
			return array();
		}
		switch ( VisitorAddress::compare( $seen, $server ) ) {
			case VisitorAddress::VISITOR:
				return array( self::item( 'visitor-address', self::OK, __( 'It sees each visitor\'s own address', 'pixelated-origin-lock' ), __( 'Its lockouts and blocks apply to the right person.', 'pixelated-origin-lock' ) ) );
			case VisitorAddress::CLOUDFLARE:
				return array( self::item( 'visitor-address', self::LOOK, __( 'It sees a Cloudflare® address instead of the visitor\'s', 'pixelated-origin-lock' ), __( 'Many visitors share each Cloudflare® address, so blocking one attacker can lock out real visitors, and you too.', 'pixelated-origin-lock' ), $fix ) );
			case VisitorAddress::OTHER:
				return array( self::item( 'visitor-address', self::LOOK, __( 'It sees a different address from the visitor\'s', 'pixelated-origin-lock' ), __( 'The address does not match the one Cloudflare® gave for you, so its lockouts and blocks may apply to the wrong people. It may belong to your server, or to a proxy in front of it.', 'pixelated-origin-lock' ), $fix ) );
		}
		$why = VisitorAddress::verified( $server )
			? __( 'It gave no usable address for this request.', 'pixelated-origin-lock' )
			: __( 'This page did not verifiably reach WordPress through Cloudflare®, so there is nothing reliable to compare with.', 'pixelated-origin-lock' );
		return array( self::item( 'visitor-address', self::NOT_CHECKED, __( 'Which address it sees could not be checked', 'pixelated-origin-lock' ), $why ) );
	}

	/**
	 * What the server itself passes to WordPress.
	 *
	 * @param array<string, mixed> $server $_SERVER.
	 * @return array<int, array<string, string>>
	 */
	private static function server_items( array $server ): array {
		$items = array();
		$local = VisitorAddress::arrives_locally( $server );
		if ( $local ) {
			$items[] = self::item(
				'arrives-locally',
				self::LOOK,
				__( 'Requests reach WordPress from the server itself', 'pixelated-origin-lock' ),
				__( 'This happens with Cloudflare Tunnel™, or a proxy such as nginx on the same server. Origin Lock lets the server\'s own requests through, so in this setup it cannot tell visitors who bypassed Cloudflare® apart. With a tunnel, make sure the server\'s firewall accepts no web traffic from outside. With a local proxy, ask your host to pass on the address each connection came from.', 'pixelated-origin-lock' )
			);
		}
		$remote = IpUtils::normalize( (string) ( $server['REMOTE_ADDR'] ?? '' ) );
		switch ( VisitorAddress::compare( $remote, $server ) ) {
			case VisitorAddress::VISITOR:
				$items[] = self::item( 'server-address', self::OK, __( 'Your server gives plugins each visitor\'s own address', 'pixelated-origin-lock' ), __( 'Plugins that do not know about Cloudflare® work correctly too.', 'pixelated-origin-lock' ) );
				break;
			case VisitorAddress::CLOUDFLARE:
				$items[] = self::item(
					'server-address',
					self::INFO,
					__( 'Your server gives plugins a Cloudflare® address, not the visitor\'s', 'pixelated-origin-lock' ),
					Settings::uses_ip( (string) Settings::get( 'method' ) )
						? __( 'This is normal behind Cloudflare®, and Origin Lock needs it for its Cloudflare® IP check. Any plugin that limits or blocks visitors by address needs its own setting to read the visitor\'s address; the ones Origin Lock knows are checked below.', 'pixelated-origin-lock' )
						: __( 'This is normal behind Cloudflare®. Any plugin that limits or blocks visitors by address needs its own setting to read the visitor\'s address; the ones Origin Lock knows are checked below. Your host can also restore visitor addresses for the whole server (for example with mod_remoteip).', 'pixelated-origin-lock' )
				);
				break;
			case VisitorAddress::OTHER:
				$items[] = self::item( 'server-address', self::INFO, __( 'Your server gives plugins an address that is not the visitor\'s', 'pixelated-origin-lock' ), __( 'It does not match the address Cloudflare® gave for you; it may belong to a proxy or load balancer in front of the server. Any plugin that limits or blocks visitors by address needs its own setting to read the visitor\'s address.', 'pixelated-origin-lock' ) );
				break;
			case VisitorAddress::UNKNOWN:
				if ( $local ) {
					break; // Already explained above.
				}
				$items[] = self::item( 'server-address', self::NOT_CHECKED, __( 'Which address your server gives plugins could not be checked', 'pixelated-origin-lock' ), __( 'This page did not verifiably reach WordPress through Cloudflare®. Finish setting up Origin Lock, then open this page through your site\'s normal address.', 'pixelated-origin-lock' ) );
		}
		return $items;
	}

	/**
	 * How many people have application passwords, which the WordPress mobile
	 * app and AI or MCP connections sign in with.
	 *
	 * @return array{available: bool, supported: bool, people: int}
	 */
	private static function application_passwords(): array {
		$people = 0;
		if ( \WP_Application_Passwords::is_in_use() ) {
			$query  = new \WP_User_Query(
				array(
					'fields'      => 'ID',
					'number'      => 1,
					'count_total' => true,
					'meta_query'  => array( // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_query -- Only on this settings page, and only when application passwords exist.
						array(
							'key'     => \WP_Application_Passwords::USERMETA_KEY_APPLICATION_PASSWORDS,
							'value'   => 'a:0:{}',
							'compare' => '!=',
						),
					),
				)
			);
			$people = (int) $query->get_total();
		}
		return array(
			'available' => wp_is_application_passwords_available(),
			'supported' => wp_is_application_passwords_supported(),
			'people'    => $people,
		);
	}

	/**
	 * An address on this site, or '' for anything else.
	 *
	 * @param string $url Address.
	 */
	private static function own_url( string $url ): string {
		$host = wp_parse_url( $url, PHP_URL_HOST );
		return $host && in_array( $host, array( wp_parse_url( home_url(), PHP_URL_HOST ), wp_parse_url( site_url(), PHP_URL_HOST ) ), true ) ? $url : '';
	}

	/**
	 * Build an item.
	 *
	 * @param string   $id      Item id.
	 * @param string   $status  Status.
	 * @param string   $title   Title.
	 * @param string   $meaning Meaning.
	 * @param Fix|null $fix     Fix.
	 * @return array<string, string>
	 */
	private static function item( string $id, string $status, string $title, string $meaning, ?Fix $fix = null ): array {
		return array(
			'id'        => $id,
			'status'    => $status,
			'title'     => $title,
			'meaning'   => $meaning,
			'fix'       => $fix ? $fix->text : '',
			'url'       => $fix ? $fix->url() : '',
			'url_label' => $fix ? $fix->label : '',
		);
	}
}
