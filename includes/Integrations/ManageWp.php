<?php
/**
 * ManageWP integration.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Integrations;

/**
 * ManageWP Worker (checked against 4.9.39).
 */
final class ManageWp extends Integration {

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
		return 'managewp';
	}

	/**
	 * Name.
	 */
	public function name(): string {
		return 'ManageWP';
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
		return function_exists( 'mwp_init' );
	}

	/**
	 * Version.
	 */
	public function version(): string {
		return (string) ( $GLOBALS['MMB_WORKER_VERSION'] ?? '' );
	}

	/**
	 * Read from its options: its own functions for this also write. The
	 * public key can outlive a connection, so it is not evidence.
	 */
	public function connected(): ?bool {
		return (bool) get_option( 'mwp_communication_key' ) || (bool) get_option( 'mwp_communication_keys' );
	}

	/**
	 * Its requests carry a signature that the plugin checks.
	 *
	 * @return Need[]
	 */
	public function needs(): array {
		return array( new Need( Need::SIGNED_REQUESTS, __( 'Updates, backups and everything else done from ManageWP', 'pixelated-origin-lock' ) ) );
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
