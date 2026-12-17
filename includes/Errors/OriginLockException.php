<?php
/**
 * Exception carrying a catalogue error code.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Errors;

/**
 * A known, explainable failure. The code maps to ErrorCatalog for the
 * plain-language explanation and fix shown to the user.
 */
class OriginLockException extends \RuntimeException {

	/**
	 * Catalogue code.
	 *
	 * @var string
	 */
	private string $error_code;

	/**
	 * Values for the catalogue message placeholders, plus diagnostic data.
	 *
	 * @var array<string, mixed>
	 */
	private array $context;

	/**
	 * Constructor.
	 *
	 * @param string               $error_code Catalogue code.
	 * @param array<string, mixed> $context    Placeholders and diagnostics.
	 * @param \Throwable|null      $previous   Underlying error.
	 */
	public function __construct( string $error_code, array $context = array(), ?\Throwable $previous = null ) {
		$this->error_code = $error_code;
		$this->context    = $context;
		parent::__construct( ErrorCatalog::get( $error_code, $context )['title'], 0, $previous );
	}

	/**
	 * Catalogue code.
	 */
	public function error_code(): string {
		return $this->error_code;
	}

	/**
	 * Context values.
	 *
	 * @return array<string, mixed>
	 */
	public function context(): array {
		return $this->context;
	}
}
