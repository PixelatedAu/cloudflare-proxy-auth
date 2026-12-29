<?php
/**
 * What Cloudflare blocked on this site, read from its GraphQL Analytics API.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Cloudflare;

use Pixelated\OriginLock\Access;
use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\Logger;
use Pixelated\OriginLock\Settings;
use Pixelated\OriginLock\Support\Store;

/**
 * Keeps a snapshot of Cloudflare's request counts (exact) and its security
 * event log for the last 7 days (sampled on most plans), refreshed at most
 * every 15 minutes, and looks up single requests by Ray ID.
 *
 * Read-only and needs the optional Zone > Analytics > Read permission.
 * Visitors' IP addresses are requested and stored only with the visitor_ips
 * setting, and only people who manage the plugin see them.
 */
final class Activity {

	public const OPTION      = 'pxol_activity';
	public const MAX_AGE     = 15 * MINUTE_IN_SECONDS;
	public const EVENT_LIMIT = 500;

	/**
	 * Seconds between refreshes someone asks for. One is a single query, and
	 * Cloudflare allows 300 in 5 minutes for all of a person's tokens together.
	 */
	public const REFRESH_WAIT = MINUTE_IN_SECONDS;

	/**
	 * Rows on each page of "Latest" on the activity page.
	 */
	public const LATEST_PER_PAGE = 25;

	/**
	 * Days of hourly block counts kept for the dashboard chart. Each refresh
	 * reads the last week, so a longer history builds up over time.
	 */
	public const HISTORY_DAYS = 14;

	/**
	 * Counts and events for the last day and week, one GraphQL request.
	 */
	private const QUERY = 'query($zone: String!, $day: Time!, $week: Time!, $now: Time!) {
	viewer { zones(filter: { zoneTag: $zone }) {
		day: httpRequestsAdaptiveGroups(filter: { datetime_geq: $day, datetime_leq: $now }, limit: 50) { count dimensions { securityAction } }
		week: httpRequestsAdaptiveGroups(filter: { datetime_geq: $week, datetime_leq: $now }, limit: 50) { count dimensions { securityAction } }
		hours: httpRequestsAdaptiveGroups(filter: { datetime_geq: $week, datetime_leq: $now, securityAction: "block" }, limit: 200) { count dimensions { datetimeHour } }
		managed: httpRequestsAdaptiveGroups(filter: { datetime_geq: $week, datetime_leq: $now, securityAction: "managed_challenge" }, limit: 200) { count dimensions { datetimeHour } }
		challenge: httpRequestsAdaptiveGroups(filter: { datetime_geq: $week, datetime_leq: $now, securityAction: "challenge" }, limit: 200) { count dimensions { datetimeHour } }
		jschallenge: httpRequestsAdaptiveGroups(filter: { datetime_geq: $week, datetime_leq: $now, securityAction: "jschallenge" }, limit: 200) { count dimensions { datetimeHour } }
		events: firewallEventsAdaptive(filter: { datetime_geq: $week, datetime_leq: $now }, limit: 500, orderBy: [datetime_DESC]) {
			rayName datetime action source description clientRequestHTTPMethodName clientRequestPath clientCountryName sampleInterval /*more*/ /*ip*/
		}
	} }
}';

	/**
	 * More of what Cloudflare recorded about an event, shown as it was sent:
	 * GraphQL field => stored name. Never clientRequestQuery (it can hold
	 * personal details); clientIP only with the visitor_ips setting (ask()). Asked for together with the
	 * rest; an account that may not read one of them gets the event without.
	 */
	public const MORE_FIELDS = array(
		'ruleId'               => 'rule_id',
		'edgeResponseStatus'   => 'status',
		'clientASNDescription' => 'network',
		'userAgent'            => 'agent',
	);

	/**
	 * Blocks of the same request this close together (seconds) show as one
	 * row under "Latest".
	 */
	public const GROUP_GAP = 10 * MINUTE_IN_SECONDS;

	/**
	 * One request by Ray ID: the security event (if any) and the request itself.
	 */
	private const RAY_QUERY = 'query($zone: String!, $from: Time!, $to: Time!, $ray: String!) {
	viewer { zones(filter: { zoneTag: $zone }) {
		event: firewallEventsAdaptive(filter: { datetime_geq: $from, datetime_leq: $to, rayName: $ray }, limit: 5, orderBy: [datetime_ASC]) {
			datetime action source description clientRequestHTTPMethodName clientRequestPath clientCountryName /*more*/ /*ip*/
		}
		request: httpRequestsAdaptive(filter: { datetime_geq: $from, datetime_leq: $to, rayName: $ray }, limit: 1) {
			datetime securityAction securitySource edgeResponseStatus clientRequestHTTPMethodName clientRequestPath clientCountryName /*ip*/
		}
	} }
}';

	/**
	 * Whether the plugin can read Cloudflare's analytics at all (connected
	 * with an API token).
	 */
	public static function available(): bool {
		return Connector::connected();
	}

	/**
	 * The stored snapshot for the connected domain, or null.
	 *
	 * @return array<string, mixed>|null
	 */
	public static function last(): ?array {
		$snapshot = Store::get( self::OPTION, null );
		if ( ! is_array( $snapshot ) || ( $snapshot['zone_id'] ?? '' ) !== (string) Settings::get( 'cf_zone_id' ) ) {
			return null;
		}
		return $snapshot;
	}

	/**
	 * Every event kept, up to the activity_days setting; the snapshot has
	 * only the last 7 days. Newest first.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	public static function history(): array {
		$last = self::last();
		if ( ! $last ) {
			return array();
		}
		$kept = EventHistory::all();
		return array_map( array( self::class, 'for_reader' ), $kept ? $kept : (array) ( $last['events'] ?? array() ) );
	}

	/**
	 * An event as the current user may see it: only people who manage the
	 * plugin see visitors' IP addresses.
	 *
	 * @param array<string, mixed> $event Stored event.
	 * @return array<string, mixed>
	 */
	public static function for_reader( array $event ): array {
		if ( '' !== ( $event['ip'] ?? '' ) && ! self::shows_ips() ) {
			$event['ip'] = '';
		}
		return $event;
	}

	/**
	 * Whether visitors' IP addresses are shown to the current user.
	 */
	public static function shows_ips(): bool {
		return (bool) Settings::get( 'visitor_ips' ) && Access::current_user_can();
	}

	/**
	 * Whether Cloudflare refused to give IP addresses for this domain lately.
	 */
	public static function ips_refused(): bool {
		return (int) ( self::last()['no_ip_until'] ?? 0 ) > time();
	}

	/**
	 * Remove the IP addresses from everything kept (when they are turned off).
	 */
	public static function forget_ips(): void {
		EventHistory::forget_ips();
		$last = Store::get( self::OPTION, null );
		if ( is_array( $last ) && is_array( $last['events'] ?? null ) ) {
			$last['events'] = array_map( static fn( $event ) => array( 'ip' => '' ) + $event, $last['events'] );
			unset( $last['no_ip_until'] ); // Ask again when they are turned back on.
			Store::set( self::OPTION, $last );
		}
	}

	/**
	 * Seconds until someone may ask for another refresh; 0 when now. A
	 * refresh refused for the token may be repeated at once, after a fix.
	 */
	public static function refresh_wait(): int {
		$last = self::last();
		if ( ! $last || in_array( $last['error'] ?? '', array( 'no_permission', 'token_invalid' ), true ) ) {
			return 0;
		}
		return min( self::REFRESH_WAIT, max( 0, (int) ( $last['time'] ?? 0 ) + self::REFRESH_WAIT - time() ) );
	}

	/**
	 * Forget the snapshot and the kept events (on disconnect and uninstall).
	 */
	public static function forget(): void {
		EventHistory::clear();
		Store::delete( self::OPTION );
	}

	/**
	 * Refresh when the snapshot is older than 15 minutes. Never throws.
	 *
	 * @return array<string, mixed>|null
	 */
	public static function refresh_if_stale(): ?array {
		$last = self::last();
		if ( $last && time() - (int) ( $last['time'] ?? 0 ) < self::MAX_AGE ) {
			return $last;
		}
		return self::refresh();
	}

	/**
	 * Hourly task: keep the snapshot fresh for the dashboard widget, but stop
	 * asking daily-at-most while the token lacks the permission.
	 */
	public static function scheduled_refresh(): void {
		if ( ! self::available() ) {
			return;
		}
		$last = self::last();
		if ( $last && 'no_permission' === ( $last['error'] ?? '' ) && time() - (int) $last['time'] < DAY_IN_SECONDS ) {
			return;
		}
		self::refresh_if_stale();
	}

	/**
	 * Read counts and events now and store them. On failure the previous
	 * numbers are kept and the error is recorded. Never throws.
	 *
	 * @return array<string, mixed>|null Snapshot, or null when not connected.
	 */
	public static function refresh(): ?array {
		if ( ! self::available() ) {
			return null;
		}
		$zone_id  = (string) Settings::get( 'cf_zone_id' );
		$now      = time();
		$previous = self::last();
		if ( null === $previous ) {
			EventHistory::clear(); // What is kept belongs to another domain.
		}
		$snapshot = array(
			'zone_id'         => $zone_id,
			'zone'            => (string) Settings::get( 'cf_zone_name' ),
			'time'            => $now,
			'fetched'         => (int) ( $previous['fetched'] ?? 0 ),
			'error'           => '',
			'detail'          => '',
			'day'             => $previous['day'] ?? null,
			'week'            => $previous['week'] ?? null,
			'events'          => $previous['events'] ?? null,
			'hours'           => $previous['hours'] ?? array(),
			'since'           => (int) ( $previous['since'] ?? 0 ),
			// Challenged requests per hour, kept like the blocked ones; counted since an update, so with their own start.
			'challenge_hours' => $previous['challenge_hours'] ?? array(),
			'challenge_since' => (int) ( $previous['challenge_since'] ?? 0 ),
			// Until when to leave MORE_FIELDS out, after Cloudflare refused them.
			'basic_until'     => (int) ( $previous['basic_until'] ?? 0 ),
			'no_ip_until'     => (int) ( $previous['no_ip_until'] ?? 0 ), // The same for clientIP.
		);

		try {
			$basic = $snapshot['basic_until'] > $now;
			$no_ip = $snapshot['no_ip_until'] > $now;
			$data  = self::ask(
				ApiClient::from_storage(),
				self::QUERY,
				array(
					'zone' => $zone_id,
					'day'  => self::iso( $now - DAY_IN_SECONDS ),
					'week' => self::iso( $now - WEEK_IN_SECONDS ),
					'now'  => self::iso( $now ),
				),
				'read Cloudflare® activity',
				$basic,
				$no_ip
			);
			if ( $basic && $snapshot['basic_until'] <= $now ) {
				$snapshot['basic_until'] = $now + WEEK_IN_SECONDS;
			}
			if ( $no_ip && $snapshot['no_ip_until'] <= $now ) {
				$snapshot['no_ip_until'] = $now + WEEK_IN_SECONDS;
			}
			$zone     = (array) ( $data['viewer']['zones'][0] ?? array() );
			$snapshot = array_merge(
				$snapshot,
				array(
					'fetched'         => $now,
					'day'             => self::counts( (array) ( $zone['day'] ?? array() ) ),
					'week'            => self::counts( (array) ( $zone['week'] ?? array() ) ),
					'events'          => array_map( array( self::class, 'event' ), array_slice( (array) ( $zone['events'] ?? array() ), 0, self::EVENT_LIMIT ) ),
					'hours'           => self::merge_hours( (array) $snapshot['hours'], (array) ( $zone['hours'] ?? array() ), $now ),
					'since'           => $snapshot['since'] ? min( $snapshot['since'], $now - WEEK_IN_SECONDS ) : $now - WEEK_IN_SECONDS,
					'challenge_hours' => self::merge_hours( (array) $snapshot['challenge_hours'], self::sum_hours( array( $zone['managed'] ?? array(), $zone['challenge'] ?? array(), $zone['jschallenge'] ?? array() ) ), $now ),
					'challenge_since' => $snapshot['challenge_since'] ? min( $snapshot['challenge_since'], $now - WEEK_IN_SECONDS ) : $now - WEEK_IN_SECONDS,
				)
			);
			EventHistory::add( $snapshot['events'] );
		} catch ( OriginLockException $e ) {
			$snapshot['error']  = self::error_kind( $e->error_code() );
			$snapshot['detail'] = (string) ( $e->context()['detail'] ?? $e->error_code() );
			Logger::log( Logger::NOTICE, Logger::CH_CLOUDFLARE, 'Could not read Cloudflare® activity.', array( 'error' => $e->error_code() ) + $e->context() );
		}

		Store::set( self::OPTION, $snapshot );
		return $snapshot;
	}

	/**
	 * Run a query with MORE_FIELDS and, when the visitor_ips setting is on,
	 * the IP address. When Cloudflare refuses it, run it again without the
	 * address, then without MORE_FIELDS too, so an account that may not read
	 * one of them loses only that detail.
	 *
	 * @param ApiClient             $api       Client.
	 * @param string                $query     Query with the marker for the fields.
	 * @param array<string, string> $variables Variables.
	 * @param string                $action    What is being done, for messages.
	 * @param bool                  $basic     Whether to leave MORE_FIELDS out; set when they were refused.
	 * @param bool                  $no_ip     Whether to leave the IP address out; set when it was refused.
	 * @return array<string, mixed>
	 * @throws OriginLockException When the query fails without them too.
	 */
	private static function ask( ApiClient $api, string $query, array $variables, string $action, bool &$basic, bool &$no_ip ): array {
		$fields = implode( ' ', array_keys( self::MORE_FIELDS ) );
		$tries  = array();
		if ( Settings::get( 'visitor_ips' ) && ! $no_ip ) {
			$tries[] = array( $basic ? '' : $fields, 'clientIP' );
		}
		if ( ! $basic ) {
			$tries[] = array( $fields, '' );
		}
		$tries[] = array( '', '' );
		foreach ( $tries as $i => list( $more, $ip ) ) {
			try {
				$data = $api->graphql( str_replace( array( ' /*more*/', ' /*ip*/' ), array( '' !== $more ? ' ' . $more : '', '' !== $ip ? ' ' . $ip : '' ), $query ), $variables, $action );
				break;
			} catch ( OriginLockException $e ) {
				if ( count( $tries ) - 1 === $i || ! in_array( $e->error_code(), array( 'cf_api_error', 'cf_analytics_permission' ), true ) ) {
					throw $e;
				}
			}
		}
		// It worked, so only what was left out was the trouble.
		$no_ip = $no_ip || ( '' === $ip && '' !== $tries[0][1] );
		$basic = $basic || '' === $more;
		return $data;
	}

	/**
	 * Add newly read hourly block counts to the stored ones. An hour read
	 * again keeps the larger count (the oldest hour of a read is partial),
	 * and hours older than HISTORY_DAYS are dropped.
	 *
	 * @param array<int|string, mixed> $stored Hour start (Unix time) => blocked requests.
	 * @param array<int, mixed>        $rows   httpRequestsAdaptiveGroups rows with datetimeHour.
	 * @param int                      $now    Current time.
	 * @return array<int, int>
	 */
	public static function merge_hours( array $stored, array $rows, int $now ): array {
		$hours = array();
		foreach ( $stored as $hour => $count ) {
			$hours[ (int) $hour ] = (int) $count;
		}
		foreach ( $rows as $row ) {
			$hour = is_array( $row ) ? (int) strtotime( (string) ( $row['dimensions']['datetimeHour'] ?? '' ) ) : 0;
			if ( $hour > 0 ) {
				$hours[ $hour ] = max( $hours[ $hour ] ?? 0, (int) ( $row['count'] ?? 0 ) );
			}
		}
		$cutoff = $now - ( self::HISTORY_DAYS + 1 ) * DAY_IN_SECONDS;
		$hours  = array_filter( $hours, static fn( $hour ) => $hour >= $cutoff, ARRAY_FILTER_USE_KEY );
		ksort( $hours );
		return $hours;
	}

	/**
	 * Several lists of hourly rows added together, hour by hour, as rows.
	 *
	 * @param array<int, mixed> $lists httpRequestsAdaptiveGroups row lists.
	 * @return array<int, array{count: int, dimensions: array{datetimeHour: string}}>
	 */
	public static function sum_hours( array $lists ): array {
		$sums = array();
		foreach ( $lists as $rows ) {
			foreach ( (array) $rows as $row ) {
				$hour = is_array( $row ) ? (string) ( $row['dimensions']['datetimeHour'] ?? '' ) : '';
				if ( '' !== $hour ) {
					$sums[ $hour ] = ( $sums[ $hour ] ?? 0 ) + (int) ( $row['count'] ?? 0 );
				}
			}
		}
		$rows = array();
		foreach ( $sums as $hour => $count ) {
			$rows[] = array(
				'count'      => $count,
				'dimensions' => array( 'datetimeHour' => $hour ),
			);
		}
		return $rows;
	}

	/**
	 * Requests Cloudflare challenged on each of the last days, like
	 * daily_blocks(). Unknown (null) before the plugin started counting them.
	 *
	 * @param int $days Number of days, ending today.
	 * @return array<string, int|null>|null Date (Y-m-d) => count, oldest first; null without a snapshot.
	 */
	public static function daily_challenges( int $days = self::HISTORY_DAYS ): ?array {
		$last = self::last();
		if ( ! $last || empty( $last['since'] ) ) {
			return null;
		}
		return self::by_day( (array) ( $last['challenge_hours'] ?? array() ), (int) ( $last['challenge_since'] ?? 0 ) ? (int) $last['challenge_since'] : PHP_INT_MAX, $days );
	}

	/**
	 * Requests Cloudflare blocked on each of the last days, by the site's
	 * own calendar days. A day before the stored history began is null
	 * (unknown), not zero.
	 *
	 * @param int $days Number of days, ending today.
	 * @return array<string, int|null>|null Date (Y-m-d) => count, oldest first; null without a snapshot.
	 */
	public static function daily_blocks( int $days = self::HISTORY_DAYS ): ?array {
		$last = self::last();
		if ( ! $last || empty( $last['since'] ) ) {
			return null;
		}
		return self::by_day( (array) ( $last['hours'] ?? array() ), (int) $last['since'], $days );
	}

	/**
	 * Hourly counts summed into the site's calendar days.
	 *
	 * @param array<int|string, mixed> $hours Hour start (Unix time) => count.
	 * @param int                      $since Counts are known from this time on.
	 * @param int                      $days  Number of days, ending today.
	 * @return array<string, int|null> Date (Y-m-d) => count, oldest first.
	 */
	public static function by_day( array $hours, int $since, int $days ): array {
		$out   = array();
		$today = new \DateTimeImmutable( 'today', wp_timezone() );
		for ( $i = $days - 1; $i >= 0; $i-- ) {
			$day                            = $today->modify( '-' . $i . ' days' );
			$out[ $day->format( 'Y-m-d' ) ] = $day->modify( '+1 day' )->getTimestamp() <= $since ? null : 0;
		}
		foreach ( $hours as $hour => $count ) {
			$date = wp_date( 'Y-m-d', (int) $hour );
			if ( is_string( $date ) && array_key_exists( $date, $out ) ) {
				$out[ $date ] = (int) $out[ $date ] + (int) $count;
			}
		}
		return $out;
	}

	/**
	 * Short error kind for a catalogue code.
	 *
	 * @param string $code Error code.
	 */
	private static function error_kind( string $code ): string {
		$kinds = array(
			'cf_analytics_permission' => 'no_permission',
			'cf_token_invalid'        => 'token_invalid',
			'cf_rate_limited'         => 'rate_limited',
		);
		return $kinds[ $code ] ?? 'failed';
	}

	/**
	 * Blocked, challenged and total requests from grouped counts.
	 *
	 * @param array<int, mixed> $groups httpRequestsAdaptiveGroups rows.
	 * @return array{blocked: int, challenged: int, total: int}
	 */
	public static function counts( array $groups ): array {
		$counts = array(
			'blocked'    => 0,
			'challenged' => 0,
			'total'      => 0,
		);
		foreach ( $groups as $group ) {
			$count            = (int) ( $group['count'] ?? 0 );
			$action           = strtolower( (string) ( $group['dimensions']['securityAction'] ?? '' ) );
			$counts['total'] += $count;
			if ( 'block' === $action ) {
				$counts['blocked'] += $count;
			} elseif ( str_contains( $action, 'challenge' ) && ! preg_match( '/solved|bypass|passed/', $action ) ) {
				$counts['challenged'] += $count;
			}
		}
		return $counts;
	}

	/**
	 * One stored event: never the query string, and the visitor's IP address
	 * only while the visitor_ips setting is on.
	 *
	 * @param mixed $row firewallEventsAdaptive row.
	 * @return array{ray: string, time: int, action: string, source: string, rule: string, method: string, path: string, country: string, weight: int, rule_id: string, status: string, network: string, agent: string, ip: string}
	 */
	public static function event( $row ): array {
		$row = is_array( $row ) ? $row : array();
		return array(
			'ray'     => strtolower( substr( (string) ( $row['rayName'] ?? '' ), 0, 32 ) ),
			'time'    => (int) strtotime( (string) ( $row['datetime'] ?? '' ) ),
			'action'  => substr( (string) ( $row['action'] ?? '' ), 0, 40 ),
			'source'  => substr( (string) ( $row['source'] ?? '' ), 0, 40 ),
			'rule'    => substr( (string) ( $row['description'] ?? '' ), 0, 200 ),
			'method'  => substr( (string) ( $row['clientRequestHTTPMethodName'] ?? '' ), 0, 10 ),
			'path'    => substr( (string) ( $row['clientRequestPath'] ?? '' ), 0, 300 ),
			'country' => substr( (string) ( $row['clientCountryName'] ?? '' ), 0, 60 ),
			'weight'  => max( 1, (int) ( $row['sampleInterval'] ?? 1 ) ),
			'rule_id' => substr( (string) ( $row['ruleId'] ?? '' ), 0, 64 ),
			'status'  => substr( (string) ( $row['edgeResponseStatus'] ?? '' ), 0, 3 ),
			'network' => mb_substr( (string) ( $row['clientASNDescription'] ?? '' ), 0, 100 ),
			'agent'   => mb_substr( (string) ( $row['userAgent'] ?? '' ), 0, 200 ),
			'ip'      => Settings::get( 'visitor_ips' ) ? self::ip( $row ) : '',
		);
	}

	/**
	 * The visitor's IP address in a row from Cloudflare, or ''.
	 *
	 * @param array<string, mixed> $row Row.
	 */
	private static function ip( array $row ): string {
		return (string) filter_var( (string) ( $row['clientIP'] ?? '' ), FILTER_VALIDATE_IP );
	}

	/**
	 * What Cloudflare recorded about an event, in its own words and field
	 * names, for people who want to look the values up.
	 *
	 * @param array<string, mixed> $event Stored event.
	 * @return array<string, string> Field => value, without empty ones.
	 */
	public static function original( array $event ): array {
		$fields = array(
			'action'      => (string) ( $event['action'] ?? '' ),
			'source'      => (string) ( $event['source'] ?? '' ),
			'description' => (string) ( $event['rule'] ?? '' ),
		);
		foreach ( self::MORE_FIELDS + array( 'clientIP' => 'ip' ) as $field => $name ) {
			$fields[ $field ] = (string) ( $event[ $name ] ?? '' ); // Events stored before 0.9.5 have none.
		}
		return array_filter( $fields, static fn( $value ) => '' !== $value && '0' !== $value );
	}

	/**
	 * Blocked and challenged requests in the 7 days before the last 7, from
	 * the hourly counts. Null while the history does not reach that far.
	 *
	 * @param array<string, mixed> $snapshot Snapshot.
	 * @param int|null             $now      Current time (tests).
	 * @return array{blocked: int|null, challenged: int|null}
	 */
	public static function week_before( array $snapshot, ?int $now = null ): array {
		$now  = $now ?? time();
		$to   = $now - WEEK_IN_SECONDS;
		$from = $to - WEEK_IN_SECONDS;
		$sum  = static function ( string $hours, string $since ) use ( $snapshot, $from, $to ): ?int {
			$start = (int) ( $snapshot[ $since ] ?? 0 );
			if ( ! $start || $start > $from + HOUR_IN_SECONDS ) {
				return null;
			}
			return (int) array_sum( array_filter( (array) ( $snapshot[ $hours ] ?? array() ), static fn( $hour ) => $hour >= $from && $hour < $to, ARRAY_FILTER_USE_KEY ) );
		};
		return array(
			'blocked'    => $sum( 'hours', 'since' ),
			'challenged' => $sum( 'challenge_hours', 'challenge_since' ),
		);
	}

	/**
	 * Whether an event's action stopped the request (blocked or challenged).
	 *
	 * @param string $action Action.
	 */
	public static function stopped( string $action ): bool {
		$action = strtolower( $action );
		return 'block' === $action
			|| str_contains( $action, 'connection' )
			|| ( str_contains( $action, 'challenge' ) && ! preg_match( '/solved|bypass|passed/', $action ) );
	}

	/**
	 * The name of the rule that stopped a request, or of the Cloudflare
	 * feature when the event names no rule.
	 *
	 * @param array<string, mixed> $event Stored event.
	 */
	public static function rule_name( array $event ): string {
		return '' !== (string) $event['rule'] ? (string) $event['rule'] : BlockExplainer::source_name( (string) $event['source'] );
	}

	/**
	 * Shares by kind and the top paths, rules, countries and features, from
	 * the sampled events that stopped a request. Each event counts as many
	 * requests as Cloudflare's sample stands for. A row's "challenged" is
	 * the part of its weight that was challenged; the rest was blocked.
	 *
	 * @param array<int, array<string, mixed>> $events Stored events.
	 * @param int                              $n      Rows in each list.
	 * @return array{weight: int, sampled: int, kinds: array<string, int>, kind_rows: array<int, array{key: string, weight: int, challenged: int}>, paths: array<int, array{key: string, weight: int, challenged: int}>, rules: array<int, array{key: string, weight: int, challenged: int, source: string}>, countries: array<int, array{key: string, weight: int, challenged: int}>, ips: array<int, array{key: string, weight: int, challenged: int}>, agents: array<int, array{key: string, weight: int, challenged: int}>, sources: array<int, array{key: string, weight: int, challenged: int, source: string}>, latest: array<int, array<string, mixed>>, stopped: array<int, array<string, mixed>>, repeats: array<int, array<string, mixed>>}
	 */
	public static function summary( array $events, int $n = 10 ): array {
		$stopped    = self::stopped_events( $events );
		$lists      = array_fill_keys( array( 'kind', 'path', 'rule', 'country', 'feature', 'ip', 'agent' ), array() );
		$challenged = $lists;
		$from       = array(); // Rule => source => weight, as a name can come from several sources.
		$weight     = 0;
		foreach ( $stopped as $event ) {
			$w       = (int) $event['weight'];
			$weight += $w;
			$source  = (string) $event['source'];
			$values  = EventFilter::values( $event );
			foreach ( array_keys( $lists ) as $list ) {
				self::tally( $lists[ $list ], $values[ $list ], $w );
				if ( 'challenged' === $values['action'] ) {
					self::tally( $challenged[ $list ], $values[ $list ], $w );
				}
			}
			$from[ $values['rule'] ][ $source ] = ( $from[ $values['rule'] ][ $source ] ?? 0 ) + $w;
		}
		$top = static fn( string $name ): array => array_map(
			static fn( $row ) => $row + array( 'challenged' => $challenged[ $name ][ $row['key'] ] ?? 0 ),
			self::top( $lists[ $name ], $n )
		);
		return array(
			'weight'    => $weight,
			'sampled'   => count( $stopped ),
			'kinds'     => array_merge( array_fill_keys( array_keys( BlockExplainer::kinds() ), 0 ), $lists['kind'] ),
			'kind_rows' => $top( 'kind' ),
			'paths'     => $top( 'path' ),
			'rules'     => array_map(
				static fn( $row ) => $row + array( 'source' => (string) array_search( max( $from[ $row['key'] ] ), $from[ $row['key'] ], true ) ),
				$top( 'rule' )
			),
			'countries' => $top( 'country' ),
			'ips'       => $top( 'ip' ),
			'agents'    => $top( 'agent' ),
			'sources'   => array_map(
				static fn( $row ) => array(
					'key'    => BlockExplainer::source_name( $row['key'] ),
					'source' => $row['key'],
				) + $row,
				$top( 'feature' )
			),
			'latest'    => array_slice( $stopped, 0, 25 ),
			'stopped'   => $stopped,
			'repeats'   => self::repeats( $stopped ),
		);
	}

	/**
	 * The latest blocks with repeats folded together: the same request
	 * (method, path, country, and IP address when known) stopped the same way
	 * by the same rule, each within GROUP_GAP of the one before. Scanners
	 * usually send an attack two or three times in a row. Newest first.
	 *
	 * @param array<int, array<string, mixed>> $stopped Events that stopped a request.
	 * @return array<int, array<string, mixed>> The newest event of each group, plus count, rays and times (newest first), first (oldest time) and group (a name for it that stays the same as repeats are added).
	 */
	public static function repeats( array $stopped ): array {
		usort( $stopped, static fn( $a, $b ) => (int) $b['time'] <=> (int) $a['time'] );
		$groups = array();
		$open   = array(); // Key => index of the newest group with that key.
		foreach ( $stopped as $event ) {
			$key = self::repeat_key( $event );
			$at  = $open[ $key ] ?? null;
			if ( null !== $at && $groups[ $at ]['first'] - (int) $event['time'] <= self::GROUP_GAP ) {
				++$groups[ $at ]['count'];
				$groups[ $at ]['rays'][]  = (string) $event['ray'];
				$groups[ $at ]['times'][] = (int) $event['time'];
				$groups[ $at ]['first']   = (int) $event['time'];
				continue;
			}
			$groups[]     = $event + array(
				'count' => 1,
				'rays'  => array( (string) $event['ray'] ),
				'times' => array( (int) $event['time'] ),
				'first' => (int) $event['time'],
			);
			$open[ $key ] = count( $groups ) - 1;
		}
		return array_map( static fn( $group ) => $group + array( 'group' => end( $group['rays'] ) . '-' . self::repeat_key( $group ) ), $groups );
	}

	/**
	 * What repeats of a request share, as a short code.
	 *
	 * @param array<string, mixed> $event Stored event.
	 */
	private static function repeat_key( array $event ): string {
		return substr( md5( implode( "\n", array( $event['method'] ?? '', $event['path'] ?? '', $event['action'] ?? '', $event['rule'] ?? '', $event['source'] ?? '', $event['country'] ?? '', $event['ip'] ?? '' ) ) ), 0, 12 );
	}

	/**
	 * The single events of one row of repeats(), newest first.
	 *
	 * @param array<int, array<string, mixed>> $stopped Events that stopped a request.
	 * @param string                           $name    The row's "group".
	 * @return array<int, array<string, mixed>>
	 */
	public static function repeats_of( array $stopped, string $name ): array {
		foreach ( self::repeats( $stopped ) as $group ) {
			if ( $group['group'] !== $name ) {
				continue;
			}
			$key = self::repeat_key( $group );
			$out = array_values( array_filter( $stopped, static fn( $event ) => (int) $event['time'] >= $group['first'] && (int) $event['time'] <= (int) $group['time'] && self::repeat_key( $event ) === $key ) );
			usort( $out, static fn( $a, $b ) => (int) $b['time'] <=> (int) $a['time'] );
			return $out;
		}
		return array();
	}

	/**
	 * The events that stopped a request.
	 *
	 * @param array<int, array<string, mixed>> $events Stored events.
	 * @return array<int, array<string, mixed>>
	 */
	public static function stopped_events( array $events ): array {
		return array_values( array_filter( $events, static fn( $e ) => self::stopped( (string) $e['action'] ) ) );
	}

	/**
	 * Add to a tally.
	 *
	 * @param array<string, int> $tally Tally.
	 * @param string             $key   Key.
	 * @param int                $w     Weight.
	 */
	private static function tally( array &$tally, string $key, int $w ): void {
		if ( '' !== $key ) {
			$tally[ $key ] = ( $tally[ $key ] ?? 0 ) + $w;
		}
	}

	/**
	 * The biggest entries of a tally, ties by name.
	 *
	 * @param array<string, int> $tally Tally.
	 * @param int                $n     How many.
	 * @return array<int, array{key: string, weight: int}>
	 */
	private static function top( array $tally, int $n = 10 ): array {
		uksort(
			$tally,
			static fn( $a, $b ) => array( $tally[ $b ], (string) $a ) <=> array( $tally[ $a ], (string) $b )
		);
		$out = array();
		foreach ( array_slice( $tally, 0, $n, true ) as $key => $w ) {
			$out[] = array(
				'key'    => (string) $key,
				'weight' => $w,
			);
		}
		return $out;
	}

	/**
	 * Look up one request by its Ray ID, searching up to 30 days back.
	 *
	 * Short windows first: Cloudflare samples more coarsely over longer
	 * periods, so one 30-day search can miss a request a 7-day one finds.
	 * At most 3 GraphQL requests, and one or two more when MORE_FIELDS or IP addresses are refused.
	 *
	 * @param string $input What was pasted.
	 * @return array{ray: string, found: bool, event: array<string, mixed>|null, request: array<string, mixed>|null}
	 * @throws OriginLockException When the Ray ID is malformed or Cloudflare cannot be asked.
	 */
	public static function lookup_ray( string $input ): array {
		$ray = BlockExplainer::parse_ray( $input );
		if ( null === $ray ) {
			throw new OriginLockException( 'ray_id_invalid' );
		}
		if ( ! self::available() ) {
			throw new OriginLockException( 'cf_token_missing' );
		}
		$api   = ApiClient::from_storage();
		$zone  = (string) Settings::get( 'cf_zone_id' );
		$now   = time();
		$basic = (int) ( self::last()['basic_until'] ?? 0 ) > $now;
		$no_ip = self::ips_refused();
		foreach ( array( array( 0, 7 ), array( 7, 21 ), array( 21, 30 ) ) as $window ) {
			// Stay a few minutes inside Cloudflare's 30-day limit.
			$from    = $now - $window[1] * DAY_IN_SECONDS + ( 30 === $window[1] ? 5 * MINUTE_IN_SECONDS : 0 );
			$data    = self::ask(
				$api,
				self::RAY_QUERY,
				array(
					'zone' => $zone,
					'from' => self::iso( $from ),
					'to'   => self::iso( $now - $window[0] * DAY_IN_SECONDS ),
					'ray'  => $ray,
				),
				'look up a Ray ID™',
				$basic,
				$no_ip
			);
			$found   = (array) ( $data['viewer']['zones'][0] ?? array() );
			$event   = $found['event'][0] ?? null;
			$request = $found['request'][0] ?? null;
			if ( $event || $request ) {
				return array(
					'ray'     => $ray,
					'found'   => true,
					'event'   => is_array( $event ) ? self::for_reader( self::event( $event + array( 'rayName' => $ray ) ) ) : null,
					'request' => is_array( $request ) ? array(
						'time'    => (int) strtotime( (string) ( $request['datetime'] ?? '' ) ),
						'ip'      => self::shows_ips() ? self::ip( $request ) : '',
						'action'  => (string) ( $request['securityAction'] ?? '' ),
						'source'  => (string) ( $request['securitySource'] ?? '' ),
						'status'  => (int) ( $request['edgeResponseStatus'] ?? 0 ),
						'method'  => (string) ( $request['clientRequestHTTPMethodName'] ?? '' ),
						'path'    => (string) ( $request['clientRequestPath'] ?? '' ),
						'country' => (string) ( $request['clientCountryName'] ?? '' ),
					) : null,
				);
			}
		}
		return array(
			'ray'     => $ray,
			'found'   => false,
			'event'   => null,
			'request' => null,
		);
	}

	/**
	 * Plain-language verdict for a lookup.
	 *
	 * @param array<string, mixed> $result lookup_ray() result.
	 * @return array{headline: string, advice: string, when: int, method: string, path: string, country: string, rule: string}
	 */
	public static function explain( array $result ): array {
		$event   = $result['event'] ?? null;
		$request = $result['request'] ?? null;
		$facts   = $event ? $event : ( $request ? $request : array() );
		$out     = array(
			'headline' => '',
			'advice'   => '',
			'when'     => (int) ( $facts['time'] ?? 0 ),
			'method'   => (string) ( $facts['method'] ?? '' ),
			'path'     => (string) ( $facts['path'] ?? '' ),
			'country'  => (string) ( $facts['country'] ?? '' ),
			'ip'       => (string) ( $facts['ip'] ?? '' ),
			'agent'    => (string) ( $event['agent'] ?? '' ),
			'rule'     => (string) ( $event['rule'] ?? '' ),
		);

		if ( empty( $result['found'] ) ) {
			$out['headline'] = __( 'Cloudflare® has no record of this Ray ID™ for this domain.', 'pixelated-origin-lock' );
			$out['advice']   = __( 'Cloudflare® keeps a sample of requests for 30 days, so it may not have kept this one. The Ray ID™ may also belong to another website. If the person can make it happen again, ask for the new Ray ID™ straight away.', 'pixelated-origin-lock' );
			return $out;
		}

		$source = (string) ( $event['source'] ?? ( $request['source'] ?? '' ) );
		$action = (string) ( $event['action'] ?? ( $request['action'] ?? '' ) );
		if ( $event && self::stopped( $action ) ) {
			/* translators: 1: what happened (e.g. "Blocked"), 2: Cloudflare feature */
			$out['headline'] = sprintf( __( '%1$s by %2$s.', 'pixelated-origin-lock' ), BlockExplainer::action_text( $action ), self::in_sentence( BlockExplainer::source_name( $source ) ) );
			$out['advice']   = BlockExplainer::is_probe( $out['path'] )
				? __( 'The path is a private file no WordPress site serves, so this was almost certainly a scanner. Nothing to do.', 'pixelated-origin-lock' )
				: BlockExplainer::source_fix( $source );
			return $out;
		}

		$status = (int) ( $request['status'] ?? 0 );
		if ( $event ) {
			/* translators: 1: what happened (e.g. "Logged only"), 2: Cloudflare feature */
			$out['headline'] = sprintf( __( '%1$s: %2$s.', 'pixelated-origin-lock' ), BlockExplainer::action_text( $action ), self::in_sentence( BlockExplainer::source_name( $source ) ) );
			$out['advice']   = __( 'A security rule matched this request but did not stop it.', 'pixelated-origin-lock' );
		} elseif ( $status >= 500 ) {
			/* translators: %d: HTTP status code */
			$out['headline'] = sprintf( __( 'Not blocked by Cloudflare®: the site answered with an error (HTTP %d).', 'pixelated-origin-lock' ), $status );
			$out['advice']   = __( 'Errors in the 500s come from this server or from the Cloudflare® connection to it, not from a security rule. Check the server\'s error log for that time.', 'pixelated-origin-lock' );
		} elseif ( 403 === $status ) {
			$out['headline'] = __( 'Not blocked by Cloudflare®: Cloudflare® passed the request on, and this site blocked it (HTTP 403).', 'pixelated-origin-lock' );
			$out['advice']   = __( 'Something on this server blocked the request, such as a security plugin or a rule in .htaccess. Origin Lock only blocks requests that bypass Cloudflare®, so it was not Origin Lock.', 'pixelated-origin-lock' );
		} else {
			/* translators: %d: HTTP status code */
			$out['headline'] = sprintf( __( 'Not blocked: Cloudflare® passed the request on, and the site answered with HTTP %d.', 'pixelated-origin-lock' ), $status );
			$out['advice']   = __( 'If the person still saw a block page, it may have been for a different request, such as an image or a form. Ask for the Ray ID™ on the page they saw.', 'pixelated-origin-lock' );
		}
		return $out;
	}

	/**
	 * A feature name as it reads mid-sentence: "One of your custom security
	 * rules" becomes "one of your...", while names such as "Bot Fight Mode"
	 * keep their capitals.
	 *
	 * @param string $name Name from BlockExplainer::source_name().
	 */
	private static function in_sentence( string $name ): string {
		return (string) preg_replace_callback( '/^(One|An|A) /', static fn( $m ) => strtolower( $m[1] ) . ' ', $name );
	}

	/**
	 * A country's name from its two-letter code, when PHP can tell.
	 *
	 * @param string $code Code, e.g. AU.
	 */
	public static function country_name( string $code ): string {
		if ( 2 === strlen( $code ) && 'XX' !== strtoupper( $code ) && class_exists( '\Locale' ) ) {
			$name = \Locale::getDisplayRegion( '-' . strtoupper( $code ), get_user_locale() );
			if ( is_string( $name ) && '' !== $name && strtoupper( $code ) !== $name ) {
				return $name;
			}
		}
		return $code;
	}

	/**
	 * Time in the form GraphQL expects.
	 *
	 * @param int $time Unix time.
	 */
	private static function iso( int $time ): string {
		return gmdate( 'Y-m-d\TH:i:s\Z', $time );
	}
}
