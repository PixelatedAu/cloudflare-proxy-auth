<?php
/**
 * The page that walks a person through fixing one security check.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

use Pixelated\OriginLock\Access;
use Pixelated\OriginLock\Cloudflare\Connector;
use Pixelated\OriginLock\Cloudflare\DashboardLinks;
use Pixelated\OriginLock\Cloudflare\FindingGuide;
use Pixelated\OriginLock\Cloudflare\Fixes;
use Pixelated\OriginLock\Cloudflare\SecurityTxt;
use Pixelated\OriginLock\Settings;

/**
 * Takes the place of the Checks tab while open (?pxol_fix=). Answers, then
 * a preview, then access, then Apply; plain forms, so it works without
 * JavaScript. The same steps by hand are always there too.
 */
final class FixPanel {

	public const PARAM = 'pxol_fix';

	/**
	 * The fix the address asks for, or ''.
	 */
	public static function open(): string {
		$id = isset( $_GET[ self::PARAM ] ) ? sanitize_key( wp_unslash( $_GET[ self::PARAM ] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only navigation.
		return Fixes::supports( $id ) && Access::current_user_can() && Connector::connected() ? $id : '';
	}

	/**
	 * Address of a fix's page.
	 *
	 * @param string $id Fix.
	 */
	public static function url( string $id ): string {
		return Dashboard::url( Dashboard::CHECKS, array( self::PARAM => $id ) );
	}

	/**
	 * Transient that keeps what this person typed, for when it needs a correction.
	 */
	public static function draft_key(): string {
		return 'pxol_fix_draft_' . get_current_user_id();
	}

	/**
	 * Name of a fix.
	 *
	 * @param string $id Fix.
	 */
	private static function title( string $id ): string {
		$titles = array(
			Fixes::SECURITY_TXT => __( 'Publish a security.txt file', 'pixelated-origin-lock' ),
			Fixes::ALWAYS_HTTPS => __( 'Turn on Always Use HTTPS', 'pixelated-origin-lock' ),
			Fixes::MIN_TLS      => __( 'Refuse TLS versions older than 1.2', 'pixelated-origin-lock' ),
		);
		return $titles[ $id ] ?? '';
	}

	/**
	 * Print the page.
	 *
	 * @param string $id Fix.
	 */
	public static function render( string $id ): void {
		$guide    = (array) FindingGuide::get( $id );
		$proposal = Fixes::proposal( $id );
		$fixed    = Fixes::fixed( $id );

		echo '<div class="pxol-card pxol-wide pxol-fix"><p><a href="' . esc_url( Dashboard::url( Dashboard::CHECKS ) ) . '">&larr; ' . esc_html__( 'Back to the checks', 'pixelated-origin-lock' ) . '</a></p>';
		echo '<h2>' . esc_html( self::title( $id ) ) . '</h2>';
		/* translators: %s: domain */
		echo '<p>' . esc_html( sprintf( __( 'For the domain %s in Cloudflare®.', 'pixelated-origin-lock' ), (string) Settings::get( 'cf_zone_name' ) ) ) . '</p>';
		self::notes( $guide );

		if ( $proposal ) {
			self::preview( $id, $proposal );
		} else {
			if ( $fixed ) {
				self::undo( $id, $fixed );
			}
			self::prepare( $id );
		}

		echo '<details class="pxol-details"' . ( $proposal && ! Fixes::token_until() ? ' open' : '' ) . '><summary>' . esc_html__( 'Do it yourself in Cloudflare® instead', 'pixelated-origin-lock' ) . '</summary>';
		self::steps( $guide );
		if ( $proposal && Fixes::SECURITY_TXT === $id ) {
			echo '<table class="widefat striped pxol-table"><tbody>';
			foreach ( SecurityTxt::rows( $proposal['after'] ) as $field => $text ) {
				echo '<tr><th scope="row">' . esc_html( SecurityTxt::label( $field ) ) . '</th><td>';
				foreach ( explode( "\n", $text ) as $line ) {
					View::copy_field( $line );
				}
				echo '</td></tr>';
			}
			echo '</tbody></table>';
		}
		echo '<p>' . DashboardLinks::html( Fixes::SECURITY_TXT === $id ? DashboardLinks::SECURITY_CONFIG : DashboardLinks::EDGE_CERTS ) . '</p></details></div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Built from escaped parts.
	}

	/**
	 * When to leave a check and what to be careful with.
	 *
	 * @param array<string, mixed> $guide Guide.
	 */
	public static function notes( array $guide ): void {
		if ( '' !== $guide['leave'] ) {
			echo '<p><strong>' . esc_html__( 'Do you need it?', 'pixelated-origin-lock' ) . '</strong> ' . esc_html( $guide['leave'] ) . '</p>';
		}
		if ( '' !== $guide['careful'] ) {
			echo '<p><strong>' . esc_html__( 'Before you change it:', 'pixelated-origin-lock' ) . '</strong> ' . esc_html( $guide['careful'] ) . '</p>';
		}
	}

	/**
	 * How to fix a check by hand, and how to undo that.
	 *
	 * @param array<string, mixed> $guide Guide.
	 */
	public static function steps( array $guide ): void {
		echo '<ol class="pxol-steps">';
		foreach ( $guide['steps'] as $step ) {
			echo '<li>' . View::place_links( esc_html( $step ) ) . '</li>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped, then links added.
		}
		echo '</ol>';
		foreach ( $guide['values'] as $label => $value ) {
			echo '<p><strong>' . esc_html( $label ) . '</strong><br>';
			View::copy_field( $value );
			echo '</p>';
		}
		if ( '' !== $guide['undo'] ) {
			echo '<p><strong>' . esc_html__( 'To undo it:', 'pixelated-origin-lock' ) . '</strong> ' . esc_html( $guide['undo'] ) . '</p>';
		}
		/* translators: %s: date */
		echo '<p class="description">' . esc_html( sprintf( __( 'Steps compared with the Cloudflare® documentation on %s. Menus may have changed since.', 'pixelated-origin-lock' ), wp_date( (string) get_option( 'date_format' ), (int) strtotime( FindingGuide::CHECKED . ' 12:00' ) ) ) ) . '</p>';
	}

	/**
	 * First step: the answers, or for a simple setting what it is now.
	 *
	 * @param string $id Fix.
	 */
	private static function prepare( string $id ): void {
		$now = Fixes::current( $id );
		if ( Fixes::SECURITY_TXT !== $id ) {
			if ( $now['known'] ) {
				/* translators: %s: value of a setting */
				echo '<p>' . esc_html( sprintf( __( 'In Cloudflare® now: %s.', 'pixelated-origin-lock' ), self::value( $id, $now['value'] ) ) ) . '</p>';
			}
			echo '<p>';
			View::button( 'pxol_fix_review', __( 'Review the change', 'pixelated-origin-lock' ), 'primary', array( self::PARAM => $id ) );
			echo '</p>';
			return;
		}

		$saved = $now['value'];
		$draft = get_transient( self::draft_key() );
		$draft = is_array( $draft ) ? $draft : array();
		$date  = static fn( int $days ) => gmdate( 'Y-m-d', time() + $days * DAY_IN_SECONDS );
		$text  = static fn( string $field, string $suggest = '' ) => (string) ( $draft[ $field ] ?? ( $saved ? ( is_array( $saved[ $field ] ) ? implode( "\n", $saved[ $field ] ) : $saved[ $field ] ) : $suggest ) );
		$area  = static function ( string $field, string $help, string $value, bool $required = false ): void {
			$name = 'pxol-txt-' . $field;
			echo '<p><label for="' . esc_attr( $name ) . '"><strong>' . esc_html( SecurityTxt::label( $field ) ) . '</strong> ' . ( $required ? esc_html__( '(required)', 'pixelated-origin-lock' ) : esc_html__( '(optional)', 'pixelated-origin-lock' ) ) . '</label><br>';
			echo '<textarea id="' . esc_attr( $name ) . '" name="pxol_txt[' . esc_attr( $field ) . ']" rows="2" class="large-text code" autocapitalize="none" spellcheck="false" aria-describedby="' . esc_attr( $name ) . '-help"' . ( $required ? ' required' : '' ) . '>' . esc_textarea( $value ) . '</textarea>';
			echo '<span class="description" id="' . esc_attr( $name ) . '-help">' . esc_html( $help ) . '</span></p>';
		};

		if ( ! $now['known'] ) {
			echo '<p>' . esc_html__( 'The plugin could not read whether Cloudflare® already has a file saved. You will see it before anything is replaced.', 'pixelated-origin-lock' ) . '</p>';
		}
		View::form_open( 'pxol_fix_review' );
		echo '<input type="hidden" name="' . esc_attr( self::PARAM ) . '" value="' . esc_attr( $id ) . '">';
		/* translators: %s: example email address */
		$area( 'contact', sprintf( __( 'Where researchers can report a problem: an email address such as %s, a web address, or a phone number that starts with +. One on each line, the best one first. It will be public.', 'pixelated-origin-lock' ), 'security@' . (string) Settings::get( 'cf_zone_name' ) ), $text( 'contact' ), true );

		// A saved date that has passed, or is close, is why people come back: suggest a new one.
		$expires = (string) ( $draft['expires'] ?? '' );
		if ( '' === $expires ) {
			$expires = $saved && substr( $saved['expires'], 0, 10 ) > $date( 60 ) && substr( $saved['expires'], 0, 10 ) <= $date( 366 ) ? substr( $saved['expires'], 0, 10 ) : $date( 360 );
		}
		echo '<p><label for="pxol-txt-expires"><strong>Expires</strong> ' . esc_html__( '(required)', 'pixelated-origin-lock' ) . '</label><br><input type="date" id="pxol-txt-expires" name="pxol_txt[expires]" value="' . esc_attr( $expires ) . '" min="' . esc_attr( $date( 1 ) ) . '" max="' . esc_attr( $date( 366 ) ) . '" aria-describedby="pxol-txt-expires-help" required><br>';
		echo '<span class="description" id="pxol-txt-expires-help">' . esc_html__( 'After this date researchers no longer trust the file. At most a year away; the security checks remind you a month before.', 'pixelated-origin-lock' ) . '</span></p>';

		echo '<p><label for="pxol-txt-lang"><strong>Preferred-Languages</strong> ' . esc_html__( '(optional)', 'pixelated-origin-lock' ) . '</label><br><input type="text" id="pxol-txt-lang" name="pxol_txt[preferred_languages]" class="regular-text code" value="' . esc_attr( $text( 'preferred_languages', strtolower( strtok( get_locale(), '_' ) ) ) ) . '" aria-describedby="pxol-txt-lang-help"><br>';
		echo '<span class="description" id="pxol-txt-lang-help">' . esc_html__( 'Languages you can read reports in, as codes separated by commas: en, de.', 'pixelated-origin-lock' ) . '</span></p>';
		$area( 'policy', __( 'A page on your site that says how you handle reports, if you have one.', 'pixelated-origin-lock' ), $text( 'policy' ) );

		$more = array( 'canonical', 'encryption', 'acknowledgments', 'hiring' );
		echo '<details class="pxol-details"' . ( array_filter( $more, static fn( $field ) => 'canonical' !== $field && '' !== $text( $field ) ) ? ' open' : '' ) . '><summary>' . esc_html__( 'More optional links', 'pixelated-origin-lock' ) . '</summary>';
		$area( 'canonical', __( 'Address of the file itself. The suggested one is right for most sites.', 'pixelated-origin-lock' ), $text( 'canonical', SecurityTxt::url() ) );
		$area( 'encryption', __( 'Where to find the key for encrypted messages to you. A link, never the key itself.', 'pixelated-origin-lock' ), $text( 'encryption' ) );
		$area( 'acknowledgments', __( 'A page that thanks people who reported a problem.', 'pixelated-origin-lock' ), $text( 'acknowledgments' ) );
		$area( 'hiring', __( 'Security jobs at your organisation.', 'pixelated-origin-lock' ), $text( 'hiring' ) );
		echo '</details>';
		submit_button( __( 'Review the change', 'pixelated-origin-lock' ) );
		echo '</form>';
	}

	/**
	 * Second step: now and after, access, Apply.
	 *
	 * @param string               $id       Fix.
	 * @param array<string, mixed> $proposal From Fixes::proposal().
	 */
	private static function preview( string $id, array $proposal ): void {
		$unknown = __( 'Not known yet', 'pixelated-origin-lock' );
		echo '<h3>' . esc_html__( 'What will change', 'pixelated-origin-lock' ) . '</h3>';
		echo '<table class="widefat striped pxol-fix-preview"><thead><tr><td></td><th scope="col">' . esc_html__( 'Now', 'pixelated-origin-lock' ) . '</th><th scope="col">' . esc_html__( 'After', 'pixelated-origin-lock' ) . '</th></tr></thead><tbody>';
		if ( Fixes::SECURITY_TXT === $id ) {
			$state = static fn( $values ) => $values ? ( $values['enabled'] ? __( 'Yes', 'pixelated-origin-lock' ) : __( 'No, saved but turned off', 'pixelated-origin-lock' ) ) : __( 'No', 'pixelated-origin-lock' );
			$rows  = array( array( __( 'Published by Cloudflare®', 'pixelated-origin-lock' ), $state( $proposal['before'] ), $state( $proposal['after'] ) ) );
			$old   = SecurityTxt::rows( $proposal['before'] );
			$new   = SecurityTxt::rows( $proposal['after'] );
			foreach ( array_keys( $new + $old ) as $field ) {
				$rows[] = array( SecurityTxt::label( $field ), $old[ $field ] ?? '–', $new[ $field ] ?? __( 'Removed', 'pixelated-origin-lock' ) );
			}
		} else {
			$rows = array( array( Fixes::ALWAYS_HTTPS === $id ? 'Always Use HTTPS' : 'Minimum TLS Version', self::value( $id, $proposal['before'] ), self::value( $id, $proposal['after'] ) ) );
		}
		foreach ( $rows as $row ) {
			echo '<tr><th scope="row">' . esc_html( $row[0] ) . '</th><td>' . nl2br( esc_html( $proposal['known'] ? $row[1] : $unknown ) ) . '</td><td>' . nl2br( esc_html( $row[2] ) ) . '</td></tr>';
		}
		echo '</tbody></table>';
		if ( Fixes::SECURITY_TXT === $id ) {
			/* translators: %s: address of the file */
			echo '<p>' . esc_html( sprintf( __( 'Cloudflare® publishes it at %s, in place of any file your server has there.', 'pixelated-origin-lock' ), SecurityTxt::url() ) ) . '</p>';
		}

		self::access( $id );
		$ready = Fixes::token_until() && $proposal['known'];
		echo '<p>';
		if ( $ready ) {
			View::button( 'pxol_fix_apply', __( 'Apply in Cloudflare®', 'pixelated-origin-lock' ), 'primary', array( self::PARAM => $id ) );
		}
		View::button( 'pxol_fix_cancel', __( 'Change or cancel', 'pixelated-origin-lock' ), 'secondary', array( self::PARAM => $id ) );
		echo '</p>';
		if ( $ready ) {
			echo '<p class="description">' . esc_html__( 'You can undo it here afterwards. The change stays in Cloudflare® if you remove this plugin.', 'pixelated-origin-lock' ) . '</p>';
		}
	}

	/**
	 * The fix that was applied, and Undo.
	 *
	 * @param string               $id    Fix.
	 * @param array<string, mixed> $fixed From Fixes::fixed().
	 */
	private static function undo( string $id, array $fixed ): void {
		/* translators: %s: date and time */
		echo '<h3>' . esc_html( sprintf( __( 'Changed from here on %s', 'pixelated-origin-lock' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $fixed['time'] ) ) ) . '</h3>';
		if ( Fixes::SECURITY_TXT === $id ) {
			$text = $fixed['before'] ? __( 'Undo puts the values from before that back.', 'pixelated-origin-lock' ) : __( 'Undo deletes the file from Cloudflare®, because there was none before.', 'pixelated-origin-lock' );
		} else {
			/* translators: %s: value of a setting */
			$text = sprintf( __( 'Undo sets it back to: %s.', 'pixelated-origin-lock' ), self::value( $id, $fixed['before'] ) );
		}
		echo '<p>' . esc_html( $text ) . '</p>';
		if ( Fixes::token_until() ) {
			self::access( $id );
			View::button( 'pxol_fix_undo', __( 'Undo', 'pixelated-origin-lock' ), 'secondary', array( self::PARAM => $id ), $text . ' ' . __( 'Continue?', 'pixelated-origin-lock' ) );
		} else {
			echo '<details class="pxol-details"><summary>' . esc_html__( 'Undo it', 'pixelated-origin-lock' ) . '</summary>';
			self::access( $id );
			echo '</details>';
		}
		echo '<hr>';
	}

	/**
	 * Access to change the setting: the token form, or how long it lasts.
	 *
	 * @param string $id Fix.
	 */
	private static function access( string $id ): void {
		$until = Fixes::token_until();
		if ( $until ) {
			/* translators: %s: time of day */
			echo '<div class="pxol-fix-access"><p>' . esc_html( sprintf( __( 'You gave a temporary token. The plugin can use it until %s and then deletes it.', 'pixelated-origin-lock' ), wp_date( (string) get_option( 'time_format' ), $until ) ) ) . '</p>';
			View::button( 'pxol_fix_forget', __( 'Delete it now', 'pixelated-origin-lock' ), 'small', array( self::PARAM => $id ) );
			echo '</div>';
			return;
		}
		$zone = (string) Settings::get( 'cf_zone_name' );
		echo '<h3>' . esc_html__( 'Give access for an hour', 'pixelated-origin-lock' ) . '</h3>';
		echo '<p>' . esc_html__( 'The token the plugin keeps cannot change this setting, and that is safer. For this change, create a second token that lasts only briefly.', 'pixelated-origin-lock' ) . '</p><ol class="pxol-steps">';
		echo '<li><a class="pxol-cf-link" href="' . esc_url( DashboardLinks::fix_token( (string) wp_parse_url( home_url(), PHP_URL_HOST ) ) ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'Open the Cloudflare® token form', 'pixelated-origin-lock' ) . ' <span class="dashicons dashicons-external" aria-hidden="true"></span><span class="screen-reader-text"> ' . esc_html__( '(opens in a new tab)', 'pixelated-origin-lock' ) . '</span></a> ' . esc_html__( 'The permission is filled in: DNS & Zones > Zone Settings > Edit.', 'pixelated-origin-lock' ) . '</li>';
		View::step_items(
			array(
				/* translators: %s: domain */
				sprintf( __( 'Under Policies, choose "Include", "Specific zone" and %s.', 'pixelated-origin-lock' ), $zone ),
				__( 'Set an end date (TTL), such as tomorrow. Cloudflare® then cancels the token by itself.', 'pixelated-origin-lock' ),
				__( 'Create the token, copy it and paste it here.', 'pixelated-origin-lock' ),
			)
		);
		echo '</ol>';
		View::form_open( 'pxol_fix_token' );
		echo '<input type="hidden" name="' . esc_attr( self::PARAM ) . '" value="' . esc_attr( $id ) . '">';
		echo '<p><label for="pxol-fix-token"><strong>' . esc_html__( 'Temporary token', 'pixelated-origin-lock' ) . '</strong></label><br><input type="password" id="pxol-fix-token" name="pxol_fix_token" class="regular-text code" autocomplete="off" aria-describedby="pxol-fix-token-help" required> ';
		submit_button( __( 'Use this token', 'pixelated-origin-lock' ), 'secondary', 'submit', false );
		echo '<br><span class="description" id="pxol-fix-token-help">' . esc_html__( 'Kept encrypted, used only on these fix pages, and deleted after an hour. Nothing changes yet. It allows changing the other settings of the domain too, so do not make it last longer than you need.', 'pixelated-origin-lock' ) . '</span></p></form>';
	}

	/**
	 * A simple setting's value in words.
	 *
	 * @param string $id    Fix.
	 * @param mixed  $value Value.
	 */
	private static function value( string $id, $value ): string {
		if ( Fixes::MIN_TLS === $id ) {
			return 'TLS ' . $value;
		}
		return 'on' === $value ? __( 'On', 'pixelated-origin-lock' ) : __( 'Off', 'pixelated-origin-lock' );
	}
}
