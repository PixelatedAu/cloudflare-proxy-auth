<?php
/**
 * PHPUnit bootstrap: loads the WordPress test suite and this plugin.
 *
 * @package CloudflareProxyAuth
 */

$root = dirname( __DIR__ );

require_once $root . '/vendor/yoast/phpunit-polyfills/phpunitpolyfills-autoload.php';

putenv( 'WP_PHPUNIT__TESTS_CONFIG=' . __DIR__ . '/wp-tests-config.php' ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.runtime_configuration_putenv -- Required by wp-phpunit.

$tests_dir = getenv( 'WP_PHPUNIT__DIR' );
if ( ! $tests_dir ) {
	$tests_dir = $root . '/vendor/wp-phpunit/wp-phpunit';
}

require_once $tests_dir . '/includes/functions.php';

tests_add_filter(
	'muplugins_loaded',
	static function () use ( $root ) {
		require $root . '/pixelated-origin-lock.php';
	}
);

require $tests_dir . '/includes/bootstrap.php';
require __DIR__ . '/TestCase.php';
