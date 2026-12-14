<?php
/**
 * Email alerts to the people who manage the plugin.
 *
 * @package Pixelated\OriginLock
 */

namespace Pixelated\OriginLock;

/**
 * Sends short, plain-language emails about events that need a person's
 * attention. Recipients are the plugin's managers (see Access::managers()).
 */
final class Notifier {

	/**
	 * Minimum time between two emails about the same event.
	 */
	public const THROTTLE = 6 * HOUR_IN_SECONDS;

	/**
	 * Email addresses that receive alerts.
	 *
	 * @return string[]
	 */
	public static function recipients(): array {
		$emails = array();
		foreach ( Access::managers() as $user ) {
			if ( is_email( $user->user_email ) ) {
				$emails[] = $user->user_email;
			}
		}
		/**
		 * Filters who receives Origin Lock alert emails.
		 *
		 * @param string[] $emails Addresses.
		 */
		$emails = (array) apply_filters( 'pxol_alert_recipients', array_values( array_unique( $emails ) ) );
		return array_values( array_filter( $emails, 'is_email' ) );
	}

	/**
	 * Tell the managers that a visitor to the WordPress dashboard saw the
	 * site as not properly protected. Sent at most once every six hours.
	 *
	 * @param string   $message  Summary.
	 * @param string[] $problems Problems found.
	 * @return bool Whether the managers have been told (now or within the last six hours).
	 */
	public static function protection_problem( string $message, array $problems ): bool {
		$sent = (array) Scheduler::state( 'alerts_sent' );
		if ( isset( $sent['protection_problem'] ) && time() - (int) $sent['protection_problem'] < self::THROTTLE ) {
			return true;
		}
		$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		/* translators: %s: site name */
		$subject = sprintf( __( '[%s] Origin Lock: the site is not properly protected', 'pixelated-origin-lock' ), $site );
		$body    = $message . "\n\n" . implode( "\n", array_map( static fn( $p ) => '- ' . $p, $problems ) ) . "\n\n";
		/* translators: %s: URL */
		$body .= sprintf( __( 'See what to do: %s', 'pixelated-origin-lock' ), admin_url( 'admin.php?page=pxol' ) );
		return self::send( 'protection_problem', $subject, $body );
	}

	/**
	 * Tell the managers that the .htaccess rules had to be put back.
	 *
	 * @param string $what     missing|changed.
	 * @param bool   $restored Whether putting them back worked.
	 * @param string $file     Path of .htaccess.
	 */
	public static function htaccess_repaired( string $what, bool $restored, string $file ): bool {
		$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		$url  = admin_url( 'admin.php?page=pxol' );

		$cause = 'missing' === $what
			? __( 'The protection rules had been removed from the .htaccess file.', 'pixelated-origin-lock' )
			: __( 'The protection rules in the .htaccess file had been edited by someone or something other than the plugin.', 'pixelated-origin-lock' );

		if ( $restored ) {
			/* translators: %s: site name */
			$subject = sprintf( __( '[%s] Origin Lock restored its .htaccess rules', 'pixelated-origin-lock' ), $site );
			$result  = __( 'The plugin has put the rules back, so the site is protected again.', 'pixelated-origin-lock' );
		} else {
			/* translators: %s: site name */
			$subject = sprintf( __( '[%s] Origin Lock could not restore its .htaccess rules', 'pixelated-origin-lock' ), $site );
			$result  = __( 'The plugin could not put the rules back. WordPress pages are still checked by the plugin, but images, scripts and other files can be reached without going through Cloudflare until this is fixed.', 'pixelated-origin-lock' );
		}

		$lines = array(
			$cause,
			$result,
			'',
			/* translators: %s: file path */
			sprintf( __( 'File: %s', 'pixelated-origin-lock' ), $file ),
			'',
			__( 'Common causes: another plugin (such as a security or caching plugin) rewrote .htaccess, a host or deployment tool replaced the file, or someone edited it by hand.', 'pixelated-origin-lock' ),
			__( 'If you meant to turn the protection off, use "Turn off" in the Origin Lock menu instead of editing the file. Otherwise the plugin will keep restoring the rules.', 'pixelated-origin-lock' ),
			'',
			/* translators: %s: admin URL */
			sprintf( __( 'Details: %s', 'pixelated-origin-lock' ), $url ),
		);

		return self::send( 'htaccess_repaired_' . ( $restored ? 'ok' : 'failed' ), $subject, implode( "\n", $lines ) );
	}

	/**
	 * Send an alert, at most once per THROTTLE for the same event.
	 *
	 * @param string $event   Event key used for throttling.
	 * @param string $subject Subject.
	 * @param string $body    Plain-text body.
	 */
	public static function send( string $event, string $subject, string $body ): bool {
		if ( ! Settings::get( 'email_alerts' ) ) {
			return false;
		}
		$sent = (array) Scheduler::state( 'alerts_sent' );
		if ( isset( $sent[ $event ] ) && time() - (int) $sent[ $event ] < self::THROTTLE ) {
			Logger::log( Logger::DEBUG, Logger::CH_SYSTEM, 'Alert email not sent again so soon.', array( 'event' => $event ) );
			return false;
		}
		$to = self::recipients();
		if ( ! $to ) {
			Logger::log( Logger::WARNING, Logger::CH_SYSTEM, 'No one to email about an alert: no manager has a valid email address.', array( 'event' => $event ) );
			return false;
		}

		$body .= "\n\n-- \n" . __( 'Sent by Pixelated Origin Lock for Cloudflare. You can turn these emails off in Origin Lock > Settings.', 'pixelated-origin-lock' );
		$ok    = wp_mail( $to, $subject, $body );

		$sent[ $event ] = time();
		Scheduler::set_state( 'alerts_sent', $sent );
		Logger::log(
			$ok ? Logger::INFO : Logger::WARNING,
			Logger::CH_SYSTEM,
			$ok ? 'Alert email sent.' : 'Alert email could not be sent; check that this site can send email.',
			array(
				'event'      => $event,
				'recipients' => count( $to ),
			)
		);
		return $ok;
	}
}
