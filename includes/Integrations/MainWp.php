<?php
/**
 * MainWP integration.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Integrations;

/**
 * MainWP Child (checked against 6.5.1).
 */
final class MainWp extends Integration {

	/**
	 * Contract version.
	 */
	public function contract(): int {
		return 1;
	}

	/**
	 * Id.
	 */
	public function id(): string {
		return 'mainwp';
	}

	/**
	 * Name.
	 */
	public function name(): string {
		return 'MainWP';
	}

	/**
	 * Connects an outside service.
	 */
	public function kind(): string {
		return self::TOOL;
	}

	/**
	 * Whether it is running.
	 */
	public function active(): bool {
		return defined( 'MAINWP_CHILD_FILE' );
	}

	/**
	 * Version, from the plugin's header.
	 */
	public function version(): string {
		$data = get_file_data( (string) constant( 'MAINWP_CHILD_FILE' ), array( 'version' => 'Version' ) );
		return (string) $data['version'];
	}

	/**
	 * The test the plugin itself uses.
	 */
	public function connected(): ?bool {
		return (bool) get_option( 'mainwp_child_pubkey' );
	}

	/**
	 * Its dashboard posts signed requests.
	 *
	 * @return Need[]
	 */
	public function needs(): array {
		return array(
			new Need( Need::ADMIN_AJAX, __( 'Signed requests from your MainWP dashboard: updates, backups and everything else done there', 'pixelated-origin-lock' ) ),
			new Need( Need::SIGNED_REQUESTS, __( 'Checks before a backup', 'pixelated-origin-lock' ) ),
		);
	}

	/**
	 * One-click login.
	 *
	 * @param Site $site This site.
	 * @return Finding[]
	 */
	public function findings( Site $site ): array {
		unset( $site );
		return $this->connected() ? array( CommonFindings::one_click_login( $this->name() ) ) : array();
	}
}
