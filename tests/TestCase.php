<?php
/**
 * Shared test helpers.
 *
 * @package Pixelated\OriginLock
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Htaccess;
use WP_UnitTestCase;

/**
 * Base test case with an HTTP mock and a clean plugin state.
 */
abstract class TestCase extends WP_UnitTestCase {

	/**
	 * Recorded outgoing requests.
	 *
	 * @var array<int, array{url: string, args: array}>
	 */
	protected array $requests = array();

	/**
	 * Response handler for outgoing requests.
	 *
	 * @var callable|null
	 */
	private $http_handler = null;

	/**
	 * Reset state before each test.
	 */
	public function set_up(): void {
		parent::set_up();
		\Pixelated\OriginLock\Schema::install();
		foreach ( \Pixelated\OriginLock\Support\Store::all_names() as $name ) {
			if ( 'pxol_db_version' !== $name ) {
				delete_option( $name );
			}
		}
		$this->requests     = array();
		$this->http_handler = static function () {
			return new \WP_Error( 'http_request_failed', 'cURL error 7: Failed to connect' );
		};
		add_filter( 'pre_http_request', array( $this, 'intercept_http' ), 10, 3 );
		\Pixelated\OriginLock\Cloudflare\OriginCertificate::$reader = static fn() => array(
			'connected' => false,
			'cert'      => null,
			'trusted'   => false,
			'address'   => '',
			'error'     => 'not in tests',
		);
		Htaccess::$path_override                                    = sys_get_temp_dir() . '/pxol-test-' . wp_generate_password( 8, false ) . '.htaccess';
		\Pixelated\OriginLock\MustUse::$mu_dir_override             = sys_get_temp_dir() . '/pxol-mu-' . wp_generate_password( 8, false );
		$_SERVER['SERVER_SOFTWARE']                                 = 'Apache/2.4.58 (Ubuntu)';
		unset( $_SERVER['LSWS_EDITION'] );
	}

	/**
	 * Clean up.
	 */
	public function tear_down(): void {
		remove_filter( 'pre_http_request', array( $this, 'intercept_http' ), 10 );
		\Pixelated\OriginLock\Cloudflare\OriginCertificate::$reader = null;
		if ( Htaccess::$path_override && file_exists( Htaccess::$path_override ) ) {
			chmod( Htaccess::$path_override, 0644 );
			unlink( Htaccess::$path_override );
		}
		Htaccess::$path_override = null;
		foreach ( array( \Pixelated\OriginLock\MustUse::$mu_dir_override, \Pixelated\OriginLock\MustUse::$plugins_dir_override ) as $dir ) {
			if ( $dir && is_dir( $dir ) ) {
				exec( 'rm -rf ' . escapeshellarg( $dir ) );
			}
		}
		\Pixelated\OriginLock\MustUse::$mu_dir_override      = null;
		\Pixelated\OriginLock\MustUse::$plugins_dir_override = null;
		\Pixelated\OriginLock\MustUse::$source_override      = null;
		\Pixelated\OriginLock\MustUse::$active_override      = null;
		\Pixelated\OriginLock\MustUse::$later                = null;
		\Pixelated\OriginLock\MustUse::$activator            = null;
		parent::tear_down();
	}

	/**
	 * Set how outgoing requests are answered.
	 *
	 * @param callable $handler fn( string $url, array $args ): array|\WP_Error.
	 */
	protected function mock_http( callable $handler ): void {
		$this->http_handler = $handler;
	}

	/**
	 * Answer outgoing requests (pre_http_request filter).
	 *
	 * @param mixed  $pre  Pre value.
	 * @param array  $args Arguments.
	 * @param string $url  URL.
	 * @return array|\WP_Error
	 */
	public function intercept_http( $pre, $args, $url ) {
		$this->requests[] = array(
			'url'  => $url,
			'args' => $args,
		);
		return ( $this->http_handler )( $url, $args );
	}

	/**
	 * Build a fake HTTP response.
	 *
	 * @param int                  $status  Status.
	 * @param mixed                $body    Body (arrays are JSON encoded).
	 * @param array<string,string> $headers Headers.
	 */
	protected static function response( int $status, $body, array $headers = array() ): array {
		return array(
			'headers'  => new \WpOrg\Requests\Utility\CaseInsensitiveDictionary( $headers ),
			'body'     => is_string( $body ) ? $body : wp_json_encode( $body ),
			'response' => array(
				'code'    => $status,
				'message' => '',
			),
			'cookies'  => array(),
			'filename' => null,
		);
	}

	/**
	 * A Cloudflare API success envelope.
	 *
	 * @param mixed $result Result.
	 */
	protected static function cf_ok( $result ): array {
		return self::response(
			200,
			array(
				'success'  => true,
				'errors'   => array(),
				'messages' => array(),
				'result'   => $result,
			)
		);
	}

	/**
	 * A Cloudflare API error envelope.
	 *
	 * @param int    $status  Status.
	 * @param int    $code    Error code.
	 * @param string $message Message.
	 */
	protected static function cf_error( int $status, int $code, string $message ): array {
		return self::response(
			$status,
			array(
				'success' => false,
				'errors'  => array(
					array(
						'code'    => $code,
						'message' => $message,
					),
				),
				'result'  => null,
			)
		);
	}
}
