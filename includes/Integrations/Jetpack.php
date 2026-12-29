<?php
/**
 * Jetpack integration.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Integrations;

/**
 * Jetpack (checked against 16.5.3).
 */
final class Jetpack extends Integration {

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
		return 'jetpack';
	}

	/**
	 * Name.
	 */
	public function name(): string {
		return 'Jetpack';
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
		return defined( 'JETPACK__VERSION' );
	}

	/**
	 * Version.
	 */
	public function version(): string {
		return (string) constant( 'JETPACK__VERSION' );
	}

	/**
	 * Read from its options: Jetpack's own check can delete its tokens. Its
	 * token can also be kept elsewhere, so without one the answer is unknown.
	 */
	public function connected(): ?bool {
		$options = get_option( 'jetpack_options' );
		$private = get_option( 'jetpack_private_options' );
		if ( ! is_array( $options ) || empty( $options['id'] ) ) {
			return false;
		}
		return is_array( $private ) && ! empty( $private['blog_token'] ) ? true : null;
	}

	/**
	 * WordPress.com talks to the site through XML-RPC and the REST API.
	 *
	 * @return Need[]
	 */
	public function needs(): array {
		return array(
			new Need( Need::XMLRPC_JETPACK, __( 'The connection with WordPress.com', 'pixelated-origin-lock' ) ),
			new Need( Need::SIGNED_REST, __( 'Requests from WordPress.com', 'pixelated-origin-lock' ) ),
			new Need( Need::ADMIN_AJAX, __( 'Uploading files from WordPress.com', 'pixelated-origin-lock' ) ),
		);
	}
}
