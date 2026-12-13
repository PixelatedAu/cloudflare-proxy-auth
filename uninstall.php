<?php
/**
 * Uninstall: removes all plugin data.
 *
 * @package Pixelated\OriginLock
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

require_once __DIR__ . '/pixelated-origin-lock.php';

\Pixelated\OriginLock\Lifecycle::uninstall();
