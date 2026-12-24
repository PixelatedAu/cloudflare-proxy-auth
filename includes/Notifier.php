<?php
/**
 * Email alerts to the people who manage the plugin.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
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
	 * Tell the managers that the .htaccess rules had to be put back. With
	 * .htaccess debug mode on, the file as it was before the fix is attached
	 * (with Origin Lock's keys removed) and the email starts with a warning
	 * to turn the mode off.
	 *
	 * @param string      $what     missing|changed.
	 * @param bool        $restored Whether putting them back worked.
	 * @param string      $file     Path of .htaccess.
	 * @param string|null $before   The file's contents before the fix.
	 */
	public static function htaccess_repaired( string $what, bool $restored, string $file, ?string $before = null ): bool {
		$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		$url  = admin_url( 'admin.php?page=pxol' );

		$cause = 'missing' === $what
			? __( 'The Origin Lock rules had been removed from the .htaccess file.', 'pixelated-origin-lock' )
			: __( 'The Origin Lock rules in the .htaccess file had been edited by someone or something other than the plugin.', 'pixelated-origin-lock' );

		if ( $restored ) {
			/* translators: %s: site name */
			$subject = sprintf( __( '[%s] Origin Lock restored its .htaccess rules', 'pixelated-origin-lock' ), $site );
			$result  = __( 'The plugin has put the rules back, so the site is protected again.', 'pixelated-origin-lock' );
		} else {
			/* translators: %s: site name */
			$subject = sprintf( __( '[%s] Origin Lock could not restore its .htaccess rules', 'pixelated-origin-lock' ), $site );
			$result  = __( 'The plugin could not put the rules back. WordPress pages are still checked by the plugin, but images, scripts and other files can be reached without going through Cloudflare® until this is fixed.', 'pixelated-origin-lock' );
		}

		$lines = array(
			$cause,
			$result,
			'',
			/* translators: %s: file path */
			sprintf( __( 'File: %s', 'pixelated-origin-lock' ), $file ),
			'',
			__( 'Common causes: another plugin (such as a security or caching plugin) rewrote .htaccess, a host or deployment tool replaced the file, or someone edited it by hand.', 'pixelated-origin-lock' ),
			__( 'If you meant to turn the protection off, choose "Off" under "Change mode" on the Origin Lock dashboard instead of editing the file. Otherwise the plugin will keep restoring the rules.', 'pixelated-origin-lock' ),
			'',
			/* translators: %s: admin URL */
			sprintf( __( 'Details: %s', 'pixelated-origin-lock' ), $url ),
		);

		$event = 'htaccess_repaired_' . ( $restored ? 'ok' : 'failed' );
		if ( null === $before || ! HtaccessDebug::active() ) {
			if ( null !== $before ) {
				array_splice( $lines, -2, 0, array( '', __( 'To see what changed, turn on ".htaccess debug mode" in Origin Lock > Settings > .htaccess. The next email like this one will include a copy of the file as it was before the fix.', 'pixelated-origin-lock' ) ) );
			}
			return self::send( $event, $subject, implode( "\n", $lines ) );
		}

		$attachment = HtaccessDebug::attachment( $before, $file );
		if ( null === $attachment ) {
			Logger::log( Logger::WARNING, Logger::CH_HTACCESS, '.htaccess debug mode is on, but the copy of .htaccess could not be saved for the email; it was sent without it.' );
			return self::send( $event, $subject, implode( "\n", $lines ) );
		}
		array_splice( $lines, -2, 0, array( '', __( 'Attached: a copy of .htaccess as it was before the fix. Compare it with the current file to see what changed.', 'pixelated-origin-lock' ) ) );
		$warning = sprintf(
			/* translators: 1: link to the settings page, 2: date and time */
			__( '.htaccess debug mode is on, so this email includes a copy of your .htaccess file. Origin Lock\'s keys have been removed from it, but other settings in the file have not. Turn debug mode off as soon as you have found the cause: %1$s (it turns itself off on %2$s). Do not forward this email.', 'pixelated-origin-lock' ),
			admin_url( 'admin.php?page=pxol-settings&tab=htaccess' ),
			HtaccessDebug::date( HtaccessDebug::until() )
		);
		try {
			$sent = self::send( $event, $subject, implode( "\n", $lines ), array( $attachment ), $warning );
		} finally {
			HtaccessDebug::cleanup( $attachment );
		}
		if ( $sent ) {
			Logger::log( Logger::NOTICE, Logger::CH_HTACCESS, '.htaccess debug mode: a copy of .htaccess from before the fix was attached to the alert email.' );
		}
		return $sent;
	}

	/**
	 * An HTML email: a warning box, then the plain-text body with its links
	 * made clickable.
	 *
	 * @param string $warning Warning text (a URL in it becomes a link).
	 * @param string $body    Plain-text body.
	 */
	public static function html( string $warning, string $body ): string {
		$box = '<div style="border:2px solid #d63638;background:#fcf0f1;color:#1d2327;padding:12px 16px;margin:0 0 20px;border-radius:4px">'
			. '<strong style="color:#8a2424">&#9888; ' . esc_html__( 'Turn off .htaccess debug mode as soon as possible', 'pixelated-origin-lock' ) . '</strong><br>'
			. make_clickable( esc_html( $warning ) )
			. '</div>';
		return '<div style="font-family:-apple-system,BlinkMacSystemFont,\'Segoe UI\',Roboto,sans-serif;font-size:14px;line-height:1.5">'
			. $box
			. '<div style="white-space:pre-wrap">' . make_clickable( esc_html( $body ) ) . '</div></div>';
	}

	/**
	 * The plain-text version of a warning email: the warning set off at the
	 * top, then the body.
	 *
	 * @param string $warning Warning text.
	 * @param string $body    Plain-text body.
	 */
	public static function plain( string $warning, string $body ): string {
		$title = __( 'Turn off .htaccess debug mode as soon as possible', 'pixelated-origin-lock' );
		$rule  = str_repeat( '=', 60 );
		return implode( "\n", array( $rule, '!! ' . strtoupper( $title ) . ' !!', '', wordwrap( $warning, 72 ), $rule, '', $body ) );
	}

	/**
	 * Send an alert, at most once per THROTTLE for the same event.
	 *
	 * With a warning, the email is sent as HTML: the warning in a red box at
	 * the top, then the plain-text body.
	 *
	 * @param string   $event       Event key used for throttling.
	 * @param string   $subject     Subject.
	 * @param string   $body        Plain-text body.
	 * @param string[] $attachments File paths to attach.
	 * @param string   $warning     Warning shown in a box at the top.
	 */
	public static function send( string $event, string $subject, string $body, array $attachments = array(), string $warning = '' ): bool {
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

		$body   .= "\n\n-- \n" . __( 'Sent by Pixelated Origin Lock for Cloudflare®. You can turn these emails off in Origin Lock > Settings.', 'pixelated-origin-lock' );
		$headers = array();
		$alt     = null;
		if ( '' !== $warning ) {
			// HTML with a plain-text alternative, so the warning stands out in
			// mail clients that only show plain text too.
			$headers = array( 'Content-Type: text/html; charset=UTF-8' );
			$text    = self::plain( $warning, $body );
			$body    = self::html( $warning, $body );
			$alt     = static function ( $phpmailer ) use ( $text ): void {
				$phpmailer->AltBody = $text; // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- PHPMailer property.
			};
			add_action( 'phpmailer_init', $alt );
		}
		try {
			$ok = wp_mail( $to, $subject, $body, $headers, $attachments );
		} finally {
			if ( $alt ) {
				remove_action( 'phpmailer_init', $alt );
			}
		}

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
