<?php
/**
 * Checks before the plugin is deleted.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock;

use Pixelated\OriginLock\Cloudflare\ApiClient;
use Pixelated\OriginLock\Cloudflare\DashboardLinks;
use Pixelated\OriginLock\Cloudflare\TransformRule;

/**
 * Deleting the plugin removes everything it can by itself. When something is
 * left that only a person can remove (a rule or API token in Cloudflare, a
 * line in wp-config.php, .htaccess rules that could not be removed), deletion
 * stops and lists those steps, with a link to delete once they are done.
 */
final class Uninstaller {

	/**
	 * Request flag set by the "I've done these" link.
	 */
	public const ACK = 'pxol_uninstall_ack';

	/**
	 * Run from uninstall.php.
	 */
	public static function run(): void {
		if ( ! self::user_may_uninstall() ) {
			self::stop(
				__( 'Only the people chosen to manage Origin Lock (Origin Lock > Settings > Access) can delete it.', 'pixelated-origin-lock' ),
				array(),
				array(),
				false
			);
			return;
		}

		$check = self::check();
		if ( $check['manual'] && ! self::acknowledged() ) {
			self::stop(
				__( 'Origin Lock has not been deleted yet. A few things it set up can only be removed by you:', 'pixelated-origin-lock' ),
				$check['manual'],
				$check['automatic'],
				true
			);
			return;
		}
		Lifecycle::uninstall();
	}

	/**
	 * What will be removed automatically and what a person has to do.
	 * Does not change anything in Cloudflare; .htaccess rules are removed
	 * here already, because that is what the person asked for.
	 *
	 * @return array{manual: array<int, array{text: string, link: string}>, automatic: string[]}
	 */
	public static function check(): array {
		$manual    = array();
		$automatic = array(
			__( 'Delete the plugin\'s settings, keys, stored API token, log table and scheduled tasks.', 'pixelated-origin-lock' ),
		);
		$settings  = Settings::all();

		// .htaccess.
		try {
			if ( Htaccess::remove_block() ) {
				$automatic[] = __( 'Remove the Origin Lock rules from .htaccess (already done).', 'pixelated-origin-lock' );
			}
		} catch ( \Throwable $e ) {
			$manual[] = self::step(
				sprintf(
				/* translators: 1: file path, 2: begin marker, 3: end marker, 4: error */
					__( 'Remove the Origin Lock rules from %1$s: delete everything from "%2$s" to "%3$s", including those two lines. The plugin could not do it: %4$s', 'pixelated-origin-lock' ),
					Htaccess::path(),
					'# BEGIN ' . Rules::MARKER,
					'# END ' . Rules::MARKER,
					$e->getMessage()
				)
			);
		}

		// Must-use loader.
		try {
			if ( MuLoader::remove() ) {
				$automatic[] = __( 'Remove the must-use loader that kept Origin Lock running (already done).', 'pixelated-origin-lock' );
			}
		} catch ( \Throwable $e ) {
			$manual[] = self::step(
				sprintf(
					/* translators: %s: file path */
					__( 'Delete %s (the loader that keeps Origin Lock running). WordPress could not delete it.', 'pixelated-origin-lock' ),
					MuLoader::path()
				)
			);
		}

		// Cloudflare.
		$header = (string) $settings['header_name'];
		if ( Settings::KEY_SOURCE_API === $settings['key_source'] && ApiClient::has_token() ) {
			try {
				$status = ( new TransformRule( ApiClient::from_storage() ) )->status();
				if ( $status['exists'] ) {
					$automatic[] = __( 'Delete the header rule the plugin created in Cloudflare®.', 'pixelated-origin-lock' );
				}
			} catch ( \Throwable $e ) {
				$manual[] = self::step(
					sprintf(
						/* translators: 1: header name, 2: error */
						__( 'In the Cloudflare® dashboard, open this domain, go to Rules > Transform Rules > Request Header, and delete the header rule that sets %1$s (its name starts with "Pixelated Origin Lock"). The plugin could not reach Cloudflare® to do it: %2$s', 'pixelated-origin-lock' ),
						$header,
						$e->getMessage()
					),
					DashboardLinks::TRANSFORM_RULES
				);
			}
			$manual[] = self::step( __( 'Delete the API token you created for this plugin: in Cloudflare®, go to My Profile > API Tokens, find the token (for example "Origin Lock") and choose Delete. Nothing will use it any more, and an unused token is a needless risk.', 'pixelated-origin-lock' ), DashboardLinks::API_TOKENS );
		} elseif ( KeyManager::has_key() ) {
			$manual[] = self::step(
				sprintf(
					/* translators: %s: header name */
					__( 'In the Cloudflare® dashboard, open this domain, go to Rules > Transform Rules > Request Header, and delete the header rule you created that sets %s. Left in place it is harmless, but it keeps sending the old key to your server.', 'pixelated-origin-lock' ),
					$header
				),
				DashboardLinks::TRANSFORM_RULES
			);
		}

		// wp-config.php.
		foreach ( array( 'PXOL_CLOUDFLARE_API_TOKEN', 'PXOL_EMERGENCY_DISABLE' ) as $constant ) {
			if ( defined( $constant ) ) {
				$manual[] = self::step(
					sprintf(
						/* translators: %s: constant name */
						__( 'Remove the line that defines %s from wp-config.php.', 'pixelated-origin-lock' ),
						$constant
					)
				);
			}
		}

		return array(
			'manual'    => $manual,
			'automatic' => $automatic,
		);
	}

	/**
	 * A manual step, optionally with a Cloudflare dashboard link.
	 *
	 * @param string $text Instruction.
	 * @param string $link DashboardLinks key, or ''.
	 * @return array{text: string, link: string}
	 */
	private static function step( string $text, string $link = '' ): array {
		return array(
			'text' => $text,
			'link' => $link,
		);
	}

	/**
	 * Whether the current user may delete the plugin under the access settings.
	 */
	public static function user_may_uninstall(): bool {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return true;
		}
		$user = wp_get_current_user();
		if ( ! $user->exists() ) {
			return true;
		}
		return Access::user_allowed( $user, (array) Settings::get( 'access_roles' ), (array) Settings::get( 'access_users' ), user_can( $user, 'manage_options' ) );
	}

	/**
	 * Whether the person confirmed the manual steps are done.
	 */
	public static function acknowledged(): bool {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return (bool) getenv( 'PXOL_UNINSTALL_CONFIRMED' );
		}
		// Core has verified the bulk-plugins nonce for this request before uninstalling.
		return ! empty( $_REQUEST[ self::ACK ] ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
	}

	/**
	 * Link that deletes the plugin with the steps confirmed.
	 */
	public static function confirm_url(): string {
		$basename = plugin_basename( PLUGIN_FILE );
		return wp_nonce_url(
			add_query_arg(
				array(
					'action'        => 'delete-selected',
					'verify-delete' => '1',
					'checked[]'     => $basename,
					self::ACK       => '1',
				),
				admin_url( 'plugins.php' )
			),
			'bulk-plugins'
		);
	}

	/**
	 * The explanation as HTML.
	 *
	 * @param string                                        $intro       Lead sentence.
	 * @param array<int, array{text: string, link: string}> $manual Steps for the person.
	 * @param string[]                                      $automatic   What the plugin does itself.
	 * @param bool                                          $can_confirm Whether to offer the "done" link.
	 */
	public static function html( string $intro, array $manual, array $automatic, bool $can_confirm ): string {
		$html = '<strong>' . esc_html( $intro ) . '</strong>';
		if ( $manual ) {
			$html .= '<ol>';
			foreach ( $manual as $step ) {
				$html .= '<li>' . esc_html( $step['text'] ) . ( '' !== $step['link'] ? ' ' . DashboardLinks::html( $step['link'] ) : '' ) . '</li>';
			}
			$html .= '</ol>';
		}
		if ( $automatic ) {
			$html .= '<br>' . esc_html__( 'When you delete the plugin, it will also:', 'pixelated-origin-lock' ) . '<ul style="list-style:disc;margin-left:2em">';
			foreach ( $automatic as $step ) {
				$html .= '<li>' . esc_html( $step ) . '</li>';
			}
			$html .= '</ul>';
		}
		if ( $can_confirm ) {
			$html .= '<a class="button button-primary" href="' . esc_url( self::confirm_url() ) . '">' . esc_html__( 'I have done these steps: delete the plugin', 'pixelated-origin-lock' ) . '</a> ';
			$html .= '<a class="button" href="' . esc_url( admin_url( 'plugins.php' ) ) . '">' . esc_html__( 'Not now', 'pixelated-origin-lock' ) . '</a>';
		}
		return $html;
	}

	/**
	 * Stop the deletion and explain why, in the way the request expects.
	 *
	 * @param string                                        $intro       Lead sentence.
	 * @param array<int, array{text: string, link: string}> $manual Steps for the person.
	 * @param string[]                                      $automatic   What the plugin does itself.
	 * @param bool                                          $can_confirm Whether to offer the "done" link.
	 */
	private static function stop( string $intro, array $manual, array $automatic, bool $can_confirm ): void {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			$lines = array( $intro );
			foreach ( $manual as $i => $step ) {
				$lines[] = ( $i + 1 ) . '. ' . $step['text'] . ( '' !== $step['link'] ? ' ' . DashboardLinks::url( $step['link'] ) : '' );
			}
			if ( $can_confirm ) {
				$lines[] = 'When they are done, run the command again with PXOL_UNINSTALL_CONFIRMED=1 in front of it.';
			}
			\WP_CLI::error( implode( "\n", $lines ) );
		}

		$html = self::html( $intro, $manual, $automatic, $can_confirm );
		if ( wp_doing_ajax() ) {
			$basename = plugin_basename( PLUGIN_FILE );
			wp_send_json_error(
				array(
					'delete'       => 'plugin',
					'slug'         => dirname( $basename ),
					'plugin'       => $basename,
					'errorCode'    => 'pxol_manual_steps',
					'errorMessage' => $html,
				)
			);
		}
		wp_die( wp_kses_post( '<h1>' . esc_html__( 'Before Origin Lock is deleted', 'pixelated-origin-lock' ) . '</h1><p>' . $html . '</p>' ), esc_html__( 'Origin Lock', 'pixelated-origin-lock' ), array( 'response' => 200 ) );
	}
}
