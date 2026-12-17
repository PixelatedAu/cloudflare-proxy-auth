<?php
/**
 * Uninstall: removes all plugin data.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

require_once __DIR__ . '/pixelated-origin-lock.php';

\Pixelated\OriginLock\Uninstaller::run();
