<?php
/**
 * The login record on the Activity tab.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

use Pixelated\OriginLock\Access;
use Pixelated\OriginLock\Cloudflare\Activity;
use Pixelated\OriginLock\Cloudflare\EventFilter;
use Pixelated\OriginLock\LoginRecord;
use Pixelated\OriginLock\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Logins that reached WordPress, for the people who manage the plugin.
 */
final class LoginsTable {

	/**
	 * Rows on the page; the CSV has them all.
	 */
	private const SHOWN = 200;

	/**
	 * Print the card.
	 */
	public static function render(): void {
		if ( ! Access::current_user_can() || ! Settings::get( 'log_logins' ) ) {
			return;
		}
		$rows = LoginRecord::rows( 0, self::SHOWN );
		echo '<div class="pxol-card pxol-wide">';
		$ips  = (bool) Settings::get( 'visitor_ips' );
		$days = (int) Settings::get( 'login_days' );
		/* translators: %d: number of days */
		$about  = sprintf( _n( 'Logins to accounts on this site in the last %d day: the ones Cloudflare® let through.', 'Logins to accounts on this site in the last %d days: the ones Cloudflare® let through.', $days, 'pixelated-origin-lock' ), $days ) . ' ';
		$about .= $ips ? __( 'Names that are not an account here are not recorded. An IP address that was also stopped links to its requests under Latest.', 'pixelated-origin-lock' ) : __( 'IP addresses are not recorded, nor names that are not an account here.', 'pixelated-origin-lock' );
		// Addresses that Latest has something about.
		$seen = $ips && Activity::available() ? array_flip( array_filter( array_column( Activity::stopped_events( Activity::history() ), 'ip' ) ) ) : array();
		ScrollTable::open( 'pxol-logins', __( 'Logins', 'pixelated-origin-lock' ), 'h2', false, $about, $rows ? 'logins' : '' );
		if ( ! $rows ) {
			echo '<p>' . esc_html__( 'None recorded yet.', 'pixelated-origin-lock' ) . '</p>';
		} else {
			echo '<table class="widefat striped"><thead><tr>';
			foreach ( array_filter( array( __( 'When', 'pixelated-origin-lock' ), __( 'Account', 'pixelated-origin-lock' ), __( 'Country', 'pixelated-origin-lock' ), $ips ? __( 'IP address', 'pixelated-origin-lock' ) : '', __( 'Result', 'pixelated-origin-lock' ) ) ) as $head ) {
				echo '<th scope="col">' . esc_html( $head ) . '</th>';
			}
			echo '</tr></thead><tbody>';
			foreach ( $rows as $row ) {
				echo '<tr><td><span title="' . esc_attr( (string) wp_date( 'D j M, H:i', $row['time'] ) ) . '">' . esc_html( Dashboard::ago( $row['time'] ) ) . '</span></td><td>' . esc_html( self::account( $row['user_id'] ) ) . '</td>';
				echo '<td>' . esc_html( '' !== $row['country'] ? Activity::country_name( $row['country'] ) : __( 'Not known', 'pixelated-origin-lock' ) ) . '</td>';
				if ( $ips ) {
					echo '<td>';
					if ( isset( $seen[ $row['ip'] ] ) ) {
						echo '<a href="' . esc_url( LatestTable::url( new EventFilter( array( 'ip' => $row['ip'] ) ) ) ) . '">' . esc_html( $row['ip'] ) . '</a>';
					} else {
						echo esc_html( '' !== $row['ip'] ? $row['ip'] : __( 'Not recorded', 'pixelated-origin-lock' ) );
					}
					echo '</td>';
				}
				echo '<td>' . esc_html( self::result( $row['success'] ) );
				/* translators: %s: number of times */
				echo $row['times'] > 1 ? ' <span class="pxol-badge pxol-badge-off">' . esc_html( sprintf( _n( '%s time', '%s times', $row['times'], 'pixelated-origin-lock' ), number_format_i18n( $row['times'] ) ) ) . '</span>' : '';
				echo '</td></tr>';
			}
			echo '</tbody></table>';
		}
		ScrollTable::close();
		echo '</div>';
	}

	/**
	 * An account's username.
	 *
	 * @param int $user_id Account.
	 */
	private static function account( int $user_id ): string {
		$user = get_userdata( $user_id );
		return $user ? (string) $user->user_login : __( 'Deleted account', 'pixelated-origin-lock' );
	}

	/**
	 * Whether it worked, in words.
	 *
	 * @param bool $success Whether it worked.
	 */
	private static function result( bool $success ): string {
		return $success ? __( 'Signed in', 'pixelated-origin-lock' ) : __( 'Failed', 'pixelated-origin-lock' );
	}

	/**
	 * The table as CSV rows.
	 *
	 * @return array<int, array<int, int|string>> The header first.
	 */
	public static function csv(): array {
		/* translators: %s: time zone */
		$out = array( array( sprintf( __( 'Time (%s)', 'pixelated-origin-lock' ), wp_timezone_string() ), __( 'Account', 'pixelated-origin-lock' ), __( 'Country', 'pixelated-origin-lock' ), __( 'Result', 'pixelated-origin-lock' ), __( 'Times', 'pixelated-origin-lock' ) ) );
		$ips = (bool) Settings::get( 'visitor_ips' );
		if ( $ips ) {
			$out[0][] = __( 'IP address', 'pixelated-origin-lock' );
		}
		foreach ( LoginRecord::rows( 0, 20000 ) as $row ) {
			$line  = array( (string) wp_date( 'Y-m-d H:i', $row['time'] ), self::account( $row['user_id'] ), Activity::country_name( $row['country'] ), self::result( $row['success'] ), $row['times'] );
			$out[] = $ips ? array_merge( $line, array( $row['ip'] ) ) : $line;
		}
		return $out;
	}
}
