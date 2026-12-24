<?php
/**
 * What integrations are told about the site.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Integrations;

use Pixelated\OriginLock\Guard;
use Pixelated\OriginLock\Pause;
use Pixelated\OriginLock\Settings;

/**
 * The few facts an integration may use to decide what to report. No keys,
 * tokens or addresses.
 */
final class Site {

	/**
	 * Create the facts.
	 *
	 * @param bool $blocking      Whether Origin Lock is blocking right now (not off, monitoring or paused).
	 * @param bool $uses_htaccess Whether Origin Lock blocks in .htaccess.
	 */
	public function __construct(
		public readonly bool $blocking,
		public readonly bool $uses_htaccess
	) {}

	/**
	 * This site, from the settings.
	 */
	public static function current(): self {
		$settings = Settings::all();
		$blocking = Settings::MODE_ENFORCE === $settings['mode'] && ! Pause::active() && ! Guard::bypassed();
		return new self( $blocking, $blocking && Settings::LAYER_HTACCESS === $settings['layer'] );
	}
}
