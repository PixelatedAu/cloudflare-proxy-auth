<?php
/**
 * Smoke tests for the plugin bootstrap.
 *
 * @package CloudflareProxyAuth
 */

namespace CloudflareProxyAuth\Tests;

use WP_UnitTestCase;

/**
 * Plugin bootstrap tests.
 */
class PluginTest extends WP_UnitTestCase {

	/**
	 * The plugin file is loaded inside WordPress.
	 */
	public function test_plugin_is_loaded() {
		$this->assertTrue( defined( 'CloudflareProxyAuth\VERSION' ) );
		$this->assertSame( '0.1.0', \CloudflareProxyAuth\VERSION );
	}
}
