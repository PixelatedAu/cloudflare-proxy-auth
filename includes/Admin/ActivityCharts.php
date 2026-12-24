<?php
/**
 * Charts on the Cloudflare activity page.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

use Pixelated\OriginLock\Cloudflare\Activity;
use Pixelated\OriginLock\Logger;
use Pixelated\OriginLock\Settings;

/**
 * Blocks by hour, blocked and challenged by day, and the share of all
 * requests stopped. Exact counts from the activity snapshot and the log;
 * the shares on the rest of the page come from the sampled security log.
 */
final class ActivityCharts {

	public const HOURS = 7 * 24;

	/**
	 * Blocked requests in each of the last HOURS hours: what Cloudflare®
	 * blocked and what Origin Lock blocked itself.
	 *
	 * @param array<string, mixed> $snapshot Activity snapshot.
	 * @param int|null             $now      Current time (tests).
	 * @return array<string, mixed> A ColumnChart chart without its heading.
	 */
	public static function hourly( array $snapshot, ?int $now = null ): array {
		$now   = $now ?? time();
		$last  = $now - $now % HOUR_IN_SECONDS;
		$first = $last - ( self::HOURS - 1 ) * HOUR_IN_SECONDS;
		$since = (int) ( $snapshot['since'] ?? 0 );
		$cf    = (array) ( $snapshot['hours'] ?? array() );

		$retention = max( 1, (int) Settings::get( 'log_retention_days' ) );
		$kept_from = $now - $retention * DAY_IN_SECONDS;
		$origin    = Logger::blocked_hourly( $first );

		$columns = array();
		$values  = array(
			'cloudflare' => array(),
			'origin'     => array(),
		);
		$day     = '';
		for ( $hour = $first; $hour <= $last; $hour += HOUR_IN_SECONDS ) {
			$date                          = (string) wp_date( 'Y-m-d', $hour );
			$columns[ $hour ]              = array(
				/* translators: 1: date, 2: hour range, e.g. "14:00–15:00" */
				'name' => sprintf( __( '%1$s, %2$s', 'pixelated-origin-lock' ), (string) wp_date( 'D j M', $hour ), wp_date( 'H:i', $hour ) . '–' . wp_date( 'H:i', $hour + HOUR_IN_SECONDS ) ),
				// Name each day at its first hour; a part day at the start goes unnamed.
				'x'    => $date !== $day && ( '' !== $day || '0' === wp_date( 'G', $hour ) ) ? (string) wp_date( 'D', $hour ) : '',
			);
			$day                           = $date;
			$values['cloudflare'][ $hour ] = $hour + HOUR_IN_SECONDS <= $since ? null : (int) ( $cf[ $hour ] ?? 0 );
			$values['origin'][ $hour ]     = $hour + HOUR_IN_SECONDS <= $kept_from ? null : (int) ( $origin[ $hour ] ?? 0 );
		}

		$series = array();
		if ( $since ) {
			$series['cloudflare'] = array(
				'label'  => __( 'Blocked by Cloudflare®', 'pixelated-origin-lock' ),
				'class'  => 'pxol-s1',
				'values' => $values['cloudflare'],
			);
		}
		$series['origin'] = array(
			'label'  => BlocksChart::origin_label(),
			'class'  => 'pxol-s2',
			'values' => $values['origin'],
		);
		return array(
			'series'        => $series,
			'columns'       => $columns,
			'table_caption' => __( 'Blocked requests per hour', 'pixelated-origin-lock' ),
			'table_head'    => __( 'Hour', 'pixelated-origin-lock' ),
			'dense'         => true,
		);
	}

	/**
	 * What Cloudflare® blocked and challenged on each of the last 14 days.
	 *
	 * @return array<string, mixed>|null A ColumnChart chart without its heading; null without a snapshot.
	 */
	public static function daily_actions(): ?array {
		$blocked    = Activity::daily_blocks( BlocksChart::DAYS );
		$challenged = Activity::daily_challenges( BlocksChart::DAYS );
		if ( null === $blocked || null === $challenged ) {
			return null;
		}
		$columns = array();
		$count   = count( $blocked );
		$i       = 0;
		foreach ( array_keys( $blocked ) as $date ) {
			$time             = (int) strtotime( $date . ' 12:00:00' );
			$columns[ $date ] = array(
				'name' => (string) wp_date( get_option( 'date_format' ), $time, new \DateTimeZone( 'UTC' ) ),
				'x'    => 0 === $i % 2 || $count - 1 === $i ? (string) wp_date( 'j', $time, new \DateTimeZone( 'UTC' ) ) : '',
			);
			++$i;
		}
		return array(
			'series'        => array(
				'blocked'    => array(
					'label'  => __( 'Blocked', 'pixelated-origin-lock' ),
					'class'  => 'pxol-s1',
					'values' => $blocked,
				),
				'challenged' => array(
					'label'  => __( 'Challenged', 'pixelated-origin-lock' ),
					'class'  => 'pxol-s3',
					'values' => $challenged,
				),
			),
			'columns'       => $columns,
			'table_caption' => __( 'Requests Cloudflare® blocked or challenged per day', 'pixelated-origin-lock' ),
			'table_head'    => __( 'Date', 'pixelated-origin-lock' ),
		);
	}

	/**
	 * All requests in the last 7 days, split into blocked, challenged and
	 * let through.
	 *
	 * @param array<string, int> $week Activity::counts() for the week.
	 * @return array<int, array{label: string, class: string, value: int}>
	 */
	public static function traffic_parts( array $week ): array {
		$blocked    = (int) ( $week['blocked'] ?? 0 );
		$challenged = (int) ( $week['challenged'] ?? 0 );
		return array(
			array(
				'label' => __( 'Blocked', 'pixelated-origin-lock' ),
				'class' => 'pxol-s1',
				'value' => $blocked,
			),
			array(
				'label' => __( 'Challenged', 'pixelated-origin-lock' ),
				'class' => 'pxol-s3',
				'value' => $challenged,
			),
			array(
				'label' => __( 'Let through', 'pixelated-origin-lock' ),
				'class' => 'pxol-s4',
				'value' => max( 0, (int) ( $week['total'] ?? 0 ) - $blocked - $challenged ),
			),
		);
	}

	/**
	 * Requests stopped by each Cloudflare feature, for the pie. A feature
	 * keeps its colour and place whatever its share; the rarer ones, and
	 * those without a colour, make up "Other features".
	 *
	 * @param array<int, array{key: string, weight: int, source: string}> $sources Activity::summary()['sources'], all of them.
	 * @return array<int, array{label: string, class: string, value: int}>
	 */
	public static function feature_parts( array $sources ): array {
		$classes = array(
			'firewallmanaged' => 'pxol-s1',
			'firewallcustom'  => 'pxol-s2',
			'botfight'        => 'pxol-s3',
			'bic'             => 'pxol-s5',
			'securitylevel'   => 'pxol-s6',
			'ratelimit'       => 'pxol-s7',
		);
		$parts   = array();
		$other   = array();
		foreach ( $sources as $row ) {
			if ( isset( $classes[ $row['source'] ] ) ) {
				$parts[ $row['source'] ] = array(
					'label' => $row['key'],
					'class' => $classes[ $row['source'] ],
					'value' => $row['weight'],
				);
			} else {
				$other[] = $row;
			}
		}
		$parts = array_values( array_merge( array_intersect_key( $classes, $parts ), $parts ) );
		if ( $other ) {
			$parts[] = array(
				'label' => 1 === count( $other ) ? $other[0]['key'] : __( 'Other features', 'pixelated-origin-lock' ),
				'class' => 'pxol-s4',
				'value' => array_sum( array_column( $other, 'weight' ) ),
			);
		}
		return $parts;
	}
}
