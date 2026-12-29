<?php
/**
 * Picks out stopped requests that may have been a mistake.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Cloudflare;

use Pixelated\OriginLock\LoginRecord;
use Pixelated\OriginLock\Support\Store;

defined( 'ABSPATH' ) || exit;

/**
 * Most stopped requests are automated attacks. An event is notable when it
 * shows enough signs of a real person, or names a service WordPress sites
 * use. The signs are our own simple rules, shown with each event: Cloudflare's
 * bot score needs an Enterprise plan. Works from stored data only.
 */
final class NotableEvents {

	public const HIDDEN_OPTION = 'pxol_hidden_events';
	public const DAYS          = 7;

	public const PROBABLY = 'probably';
	public const MAYBE    = 'maybe';
	public const SERVICE  = 'service';

	/**
	 * Most requests of one kind in DAYS that still count as "a few".
	 */
	private const FEW = 10;

	/**
	 * How long after a challenge a pass, or a login, still belongs to it.
	 */
	private const SOON = 30 * MINUTE_IN_SECONDS;

	/**
	 * Network names of hosting companies, where scripts run and people do not browse from.
	 */
	private const HOSTING = '/amazon|aws|google|microsoft|azure|digitalocean|ovh|hetzner|linode|akamai|contabo|vultr|choopa|constant company|alibaba|aliyun|tencent|huawei cloud|oracle|m247|leaseweb|scaleway|online s\.?a\.?s|ionos|godaddy|namecheap|hostinger|cloudflare|fastly|quadranet|colocrossing|psychz|hosting|hosted|server|cloud|data ?cent(er|re)|datacamp|colo\b|vps|dedicated/i';

	/**
	 * Services WordPress sites use, by what their user agent contains.
	 */
	private const SERVICES = array(
		'jetpack'       => 'Jetpack',
		'wordpress.com' => 'WordPress.com',
		'managewp'      => 'ManageWP',
		'mainwp'        => 'MainWP',
		'uptimerobot'   => 'UptimeRobot',
		'pingdom'       => 'Pingdom',
		'statuscake'    => 'StatusCake',
		'stripe/'       => 'Stripe',
		'paypal'        => 'PayPal',
		'woocommerce'   => 'WooCommerce',
		'zapier'        => 'Zapier',
		'mailchimp'     => 'Mailchimp',
	);

	/**
	 * Notable events, the likeliest first, then the newest.
	 *
	 * @param array<int, array<string, mixed>>|null $events Stored events (defaults to Activity::history()).
	 * @param int|null                              $now    Current time (tests).
	 * @return array<int, array{id: string, event: array<string, mixed>, count: int, first: int, last: int, verdict: string, service: string, signs: array<string, bool|null>, ips: string[], accounts: array<int, array{user_id: int, minutes: int|null}>, hidden: bool}>
	 */
	public static function all( ?array $events = null, ?int $now = null ): array {
		$now    = $now ?? time();
		$since  = $now - self::DAYS * DAY_IN_SECONDS;
		$events = array_filter( $events ?? Activity::history(), static fn( $e ) => (int) $e['time'] >= $since );
		$groups = array();
		$passes = array();
		foreach ( $events as $event ) {
			$who = self::who( $event );
			if ( preg_match( '/challenge.*(solved|passed)|(solved|passed).*challenge/i', (string) $event['action'] ) ) {
				$passes[] = array( $who, (string) ( $event['ip'] ?? '' ), (int) $event['time'] );
				continue;
			}
			if ( ! Activity::stopped( (string) $event['action'] ) || BlockExplainer::is_probe( (string) $event['path'] ) || ( str_contains( strtolower( (string) $event['path'] ), 'xmlrpc.php' ) && '' === self::service( $event ) ) ) {
				continue; // Nobody asks for private files by mistake, and people do not open xmlrpc.php.
			}
			$part = BlockExplainer::part( (string) $event['path'] );
			$id   = md5( implode( "\n", array( $event['source'], $event['rule'], 'page' === $part ? $event['path'] : $part, str_contains( strtolower( (string) $event['action'] ), 'challenge' ) ? 'challenge' : 'block', $who ) ) );
			if ( ! isset( $groups[ $id ] ) ) {
				$groups[ $id ] = array(
					'id'     => $id,
					'event'  => $event,
					'part'   => $part,
					'who'    => $who,
					'times'  => array(),
					'ips'    => array(),
					'weight' => 0,
				);
			}
			$groups[ $id ]['times'][] = (int) $event['time'];
			if ( '' !== ( $event['ip'] ?? '' ) ) {
				$groups[ $id ]['ips'][ $event['ip'] ] = true;
			}
			$groups[ $id ]['weight'] += max( 1, (int) ( $event['weight'] ?? 1 ) ); // Sampled events stand for several.
			if ( (int) $event['time'] > (int) $groups[ $id ]['event']['time'] ) {
				$groups[ $id ]['event'] = $event;
			}
		}
		if ( ! $groups ) {
			return array();
		}

		$countries = LoginRecord::staff_countries();
		$logins    = LoginRecord::rows( $since, 1000, true );
		$hidden    = self::hidden_ids();
		$out       = array();
		foreach ( $groups as $group ) {
			$event   = $group['event'];
			$service = self::service( $event );
			$ips     = array_map( 'strval', array_keys( $group['ips'] ) );
			$signs   = array(
				'known'   => array() !== array_intersect( $ips, array_column( $logins, 'ip' ) ),
				'passed'  => self::soon_after( $group['times'], self::passes_by( $passes, $group['who'], $ips ) ),
				'browser' => self::browser( (string) ( $event['agent'] ?? '' ) ),
				'network' => '' === (string) ( $event['network'] ?? '' ) ? null : ! preg_match( self::HOSTING, (string) $event['network'] ),
				'country' => $countries ? in_array( strtoupper( (string) $event['country'] ), $countries, true ) : null,
				'few'     => $group['weight'] <= self::FEW,
			);
			$verdict = self::verdict( $signs, $service, 'page' === $group['part'] );
			if ( '' === $verdict ) {
				continue;
			}
			$out[] = array(
				'id'       => $group['id'],
				'event'    => $event,
				'count'    => count( $group['times'] ),
				'first'    => min( $group['times'] ),
				'last'     => max( $group['times'] ),
				'verdict'  => $verdict,
				'service'  => $service,
				'signs'    => $signs,
				'ips'      => $ips,
				'accounts' => in_array( $group['part'], array( 'login', 'admin' ), true ) ? self::accounts( $group['times'], strtoupper( (string) $event['country'] ), $logins, $ips ) : array(),
				'hidden'   => in_array( $group['id'], $hidden, true ) || max( $group['times'] ) <= self::hidden_upto( $group['id'], $hidden ),
			);
		}
		$order = array( self::PROBABLY, self::SERVICE, self::MAYBE );
		usort( $out, static fn( $a, $b ) => array( array_search( $a['verdict'], $order, true ), -$a['last'] ) <=> array( array_search( $b['verdict'], $order, true ), -$b['last'] ) );
		return $out;
	}

	/**
	 * What the signs add up to, or '' when it was most likely automated.
	 *
	 * @param array<string, bool|null> $signs   Signs; null is unknown.
	 * @param string                   $service Service named, or ''.
	 * @param bool                     $page    Whether it was a public page, which scanners ask for most.
	 */
	public static function verdict( array $signs, string $service, bool $page ): string {
		if ( '' !== $service ) {
			return self::SERVICE;
		}
		if ( true !== $signs['browser'] ) {
			return '';
		}
		$yes = count( array_filter( $signs ) );
		if ( $signs['passed'] || ! empty( $signs['known'] ) || $yes >= 4 ) {
			return self::PROBABLY;
		}
		return 3 === $yes && ! $page && false !== $signs['country'] ? self::MAYBE : '';
	}

	/**
	 * Whether a user agent is an up-to-date browser's. Null when not known.
	 *
	 * @param string $agent User agent.
	 */
	public static function browser( string $agent ): ?bool {
		if ( '' === $agent ) {
			return null;
		}
		if ( ! str_starts_with( $agent, 'Mozilla/5.0 (' ) || preg_match( '/bot|crawl|spider|headless|python|curl|scan|https?:|compatible;/i', $agent ) ) {
			return false;
		}
		// Scanners often name browsers that are years old.
		if ( preg_match( '#(?:Chrome|Firefox)/(\d+)#', $agent, $m ) ) {
			return (int) $m[1] >= 109;
		}
		return 1 === preg_match( '#(Version/(1[5-9]|[2-9]\d)[\d.]* .*Safari/|FxiOS/|CriOS/|EdgiOS/)#', $agent );
	}

	/**
	 * The service a user agent names, or ''.
	 *
	 * @param array<string, mixed> $event Stored event.
	 */
	private static function service( array $event ): string {
		$agent = strtolower( (string) ( $event['agent'] ?? '' ) );
		foreach ( self::SERVICES as $needle => $name ) {
			if ( str_contains( $agent, $needle ) ) {
				return $name;
			}
		}
		return '';
	}

	/**
	 * What two events by the same visitor share, whether or not IP addresses
	 * are known: home and mobile connections change theirs.
	 *
	 * @param array<string, mixed> $event Stored event.
	 */
	private static function who( array $event ): string {
		return implode( "\n", array( $event['country'], $event['network'] ?? '', $event['agent'] ?? '' ) );
	}

	/**
	 * When a visitor passed a challenge: one with the same IP address where
	 * both are known, else one from the same country and network with the same
	 * browser.
	 *
	 * @param array<int, array{0: string, 1: string, 2: int}> $passes Visitor, IP address and time.
	 * @param string                                          $who    Visitor.
	 * @param string[]                                        $ips    The visitor's IP addresses.
	 * @return int[]
	 */
	private static function passes_by( array $passes, string $who, array $ips ): array {
		$same = array_filter( $passes, static fn( $pass ) => $ips && '' !== $pass[1] ? in_array( $pass[1], $ips, true ) : $pass[0] === $who );
		return array_column( $same, 2 );
	}

	/**
	 * Whether any of some times follows one of the others closely.
	 *
	 * @param int[] $times  Stopped requests.
	 * @param int[] $passes Passed challenges.
	 */
	private static function soon_after( array $times, array $passes ): bool {
		foreach ( $passes as $pass ) {
			foreach ( $times as $time ) {
				if ( $pass >= $time && $pass - $time <= self::SOON ) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * Accounts that signed in from the same IP address (minutes is null), or
	 * else from the same country soon after a request was stopped: a hint at
	 * who it was. With more than three, it says nothing.
	 *
	 * @param int[]                            $times   Stopped requests.
	 * @param string                           $country Country code.
	 * @param array<int, array<string, mixed>> $logins  Successful logins.
	 * @param string[]                         $ips     IP addresses of the stopped requests.
	 * @return array<int, array{user_id: int, minutes: int|null}>
	 */
	private static function accounts( array $times, string $country, array $logins, array $ips ): array {
		$out  = array();
		$same = array_unique( array_column( array_filter( $logins, static fn( $login ) => in_array( $login['ip'], $ips, true ) ), 'user_id' ) );
		if ( $same ) {
			$out    = array_fill_keys( $same, null );
			$logins = array();
		}
		foreach ( $logins as $login ) {
			foreach ( $times as $time ) {
				$after = $login['time'] + MINUTE_IN_SECONDS - 1 - $time; // The record has whole minutes.
				if ( '' !== $country && $login['country'] === $country && $after >= 0 && $after <= self::SOON ) {
					$minutes                  = intdiv( $after, MINUTE_IN_SECONDS );
					$out[ $login['user_id'] ] = min( $out[ $login['user_id'] ] ?? $minutes, $minutes );
				}
			}
		}
		if ( count( $out ) > 3 ) {
			return array();
		}
		return array_map(
			static fn( $id, $minutes ) => array(
				'user_id' => (int) $id,
				'minutes' => $minutes,
			),
			array_keys( $out ),
			$out
		);
	}

	/**
	 * Hidden events: an id, or id@time when only requests up to then are hidden.
	 *
	 * @return string[]
	 */
	public static function hidden_ids(): array {
		return array_map( 'strval', (array) Store::get( self::HIDDEN_OPTION, array() ) );
	}

	/**
	 * Until when an event is hidden on its own, without later ones like it.
	 *
	 * @param string   $id     Event id.
	 * @param string[] $hidden Entries of hidden_ids().
	 */
	private static function hidden_upto( string $id, array $hidden ): int {
		foreach ( $hidden as $entry ) {
			if ( str_starts_with( $entry, $id . '@' ) ) {
				return (int) substr( $entry, strlen( $id ) + 1 );
			}
		}
		return 0;
	}

	/**
	 * Hide an event, or show it again.
	 *
	 * @param string $id   Event id.
	 * @param bool   $hide Whether to hide it.
	 * @param int    $upto Hide only requests up to this time; 0 hides later ones like it too.
	 */
	public static function set_hidden( string $id, bool $hide, int $upto = 0 ): void {
		if ( ! preg_match( '/^[a-f0-9]{32}$/', $id ) ) {
			return;
		}
		$ids = array_values( array_filter( self::hidden_ids(), static fn( $entry ) => ! str_starts_with( $entry, $id ) ) );
		if ( $hide ) {
			$ids[] = $upto > 0 ? $id . '@' . $upto : $id;
		}
		Store::set( self::HIDDEN_OPTION, array_slice( $ids, -200 ) );
	}
}
