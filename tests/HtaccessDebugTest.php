<?php
/**
 * .htaccess debug mode and the admin menu count.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Admin\Admin;
use Pixelated\OriginLock\Configurator;
use Pixelated\OriginLock\Htaccess;
use Pixelated\OriginLock\HtaccessDebug;
use Pixelated\OriginLock\KeyManager;
use Pixelated\OriginLock\Notices;
use Pixelated\OriginLock\Scheduler;
use Pixelated\OriginLock\Settings;

/**
 * HtaccessDebug, its email and Admin::attention_count().
 */
class HtaccessDebugTest extends TestCase {

	/**
	 * Emails captured through pre_wp_mail, with each attachment's contents.
	 *
	 * @var array<int, array<string, mixed>>
	 */
	private array $mails = array();

	/**
	 * Capture mail.
	 */
	public function set_up(): void {
		parent::set_up();
		$this->mails = array();
		add_filter( 'pre_wp_mail', array( $this, 'capture_mail' ), 10, 2 );
		self::factory()->user->create(
			array(
				'role'       => 'administrator',
				'user_email' => 'boss@example.org',
			)
		);
	}

	/**
	 * Stop capturing mail.
	 */
	public function tear_down(): void {
		remove_filter( 'pre_wp_mail', array( $this, 'capture_mail' ), 10 );
		parent::tear_down();
	}

	/**
	 * Record a mail instead of sending it; read attachments before they are deleted.
	 *
	 * @param mixed $result Short-circuit value.
	 * @param array $atts   Mail arguments.
	 */
	public function capture_mail( $result, $atts ) {
		unset( $result );
		$atts['attached'] = array_map( static fn( $path ) => (string) file_get_contents( $path ), (array) $atts['attachments'] );
		$this->mails[]    = $atts;
		return true;
	}

	/**
	 * Enforce with the .htaccess layer and a written block; returns the key.
	 */
	private function enforce_htaccess(): string {
		$key = KeyManager::create_pending();
		KeyManager::promote_pending( 'test' );
		Settings::update(
			array(
				'mode'  => Settings::MODE_ENFORCE,
				'layer' => Settings::LAYER_HTACCESS,
			)
		);
		file_put_contents( Htaccess::path(), "# BEGIN WordPress\n# END WordPress\n" );
		Configurator::refresh_htaccess();
		return $key;
	}

	/**
	 * On, off and switching itself off after DAYS days.
	 */
	public function test_enable_disable_expire() {
		$this->assertFalse( HtaccessDebug::active() );
		HtaccessDebug::enable();
		$this->assertTrue( HtaccessDebug::active() );
		$this->assertEqualsWithDelta( time() + HtaccessDebug::DAYS * DAY_IN_SECONDS, HtaccessDebug::until(), 5 );
		$this->assertArrayHasKey( HtaccessDebug::NOTICE, Notices::all() );

		HtaccessDebug::maybe_expire();
		$this->assertTrue( HtaccessDebug::active() );

		Settings::update( array( 'htaccess_debug_until' => time() - 1 ) );
		HtaccessDebug::maybe_expire();
		$this->assertFalse( HtaccessDebug::active() );
		$this->assertSame( 0, HtaccessDebug::until() );
		$this->assertArrayNotHasKey( HtaccessDebug::NOTICE, Notices::all() );

		HtaccessDebug::enable();
		HtaccessDebug::disable( 'test' );
		$this->assertFalse( HtaccessDebug::active() );
		$this->assertArrayNotHasKey( HtaccessDebug::NOTICE, Notices::all() );
	}

	/**
	 * Only used with the .htaccess layer; the saved time is never negative.
	 */
	public function test_only_applies_to_htaccess_layer() {
		Settings::update( array( 'layer' => Settings::LAYER_PHP ) );
		$this->assertFalse( HtaccessDebug::applies() );
		Settings::update( array( 'layer' => Settings::LAYER_HTACCESS ) );
		$this->assertTrue( HtaccessDebug::applies() );
		Settings::update( array( 'htaccess_debug_until' => -5 ) );
		$this->assertSame( 0, Settings::get( 'htaccess_debug_until' ) );
	}

	/**
	 * Keys are replaced with labels and other header values are removed.
	 */
	public function test_redact() {
		$key      = $this->enforce_htaccess();
		$contents = (string) file_get_contents( Htaccess::path() );
		$this->assertStringContainsString( $key, $contents );

		$contents .= "\nRewriteCond %{HTTP:X-Other-Secret} !^(hunter2|swordfish)$\nRewriteCond %{HTTP_HOST} ^example\\.com$\n";
		$redacted  = HtaccessDebug::redact( $contents );
		$this->assertStringNotContainsString( $key, $redacted );
		$this->assertStringNotContainsString( preg_quote( $key, '/' ), $redacted );
		$this->assertStringContainsString( '[current Origin Lock key removed]', $redacted );
		$this->assertStringNotContainsString( 'hunter2', $redacted );
		$this->assertStringNotContainsString( 'swordfish', $redacted );
		$this->assertStringContainsString( 'RewriteCond %{HTTP:X-Other-Secret} !^([value removed]|[value removed])$', $redacted );
		$this->assertStringContainsString( 'RewriteCond %{HTTP_HOST} ^example\\.com$', $redacted );
		$this->assertStringContainsString( '# BEGIN WordPress', $redacted );
	}

	/**
	 * Without debug mode the email suggests it and has no attachment.
	 */
	public function test_email_without_debug_mode() {
		$this->enforce_htaccess();
		file_put_contents( Htaccess::path(), "# Replaced by a deploy tool\n" );
		Scheduler::repair_htaccess();

		$this->assertCount( 1, $this->mails );
		$this->assertEmpty( $this->mails[0]['attachments'] );
		$this->assertStringContainsString( '.htaccess debug mode', $this->mails[0]['message'] );
		$this->assertStringNotContainsString( 'text/html', implode( "\n", (array) $this->mails[0]['headers'] ) );
	}

	/**
	 * With debug mode on, the file as it was before the fix is attached
	 * (keys removed), the email is HTML with the warning box, and the
	 * temporary copy is deleted afterwards.
	 */
	public function test_email_with_debug_mode() {
		$key = $this->enforce_htaccess();
		HtaccessDebug::enable();
		$edited = str_replace( 'RewriteRule ^ - [F,L]', '# RewriteRule ^ - [F,L]', (string) file_get_contents( Htaccess::path() ) ) . "# Added by another plugin\n";
		file_put_contents( Htaccess::path(), $edited );
		Scheduler::repair_htaccess();

		$this->assertCount( 1, $this->mails );
		$mail = $this->mails[0];
		$this->assertCount( 1, $mail['attachments'] );
		$this->assertStringContainsString( 'htaccess-before-restore-', $mail['attachments'][0] );
		$this->assertFileDoesNotExist( $mail['attachments'][0] );
		$this->assertFileDoesNotExist( dirname( $mail['attachments'][0] ) );

		$attached = $mail['attached'][0];
		$this->assertStringContainsString( '# Added by another plugin', $attached );
		$this->assertStringContainsString( '# RewriteRule ^ - [F,L]', $attached );
		$this->assertStringNotContainsString( $key, $attached );
		$this->assertStringContainsString( '[current Origin Lock key removed]', $attached );

		$this->assertContains( 'Content-Type: text/html; charset=UTF-8', (array) $mail['headers'] );
		$this->assertStringContainsString( 'Turn off .htaccess debug mode as soon as possible', $mail['message'] );
		$this->assertStringContainsString( 'page=pxol-settings&#038;tab=htaccess', $mail['message'] );
		$this->assertStringContainsString( 'Do not forward this email', $mail['message'] );
		$this->assertStringNotContainsString( $key, $mail['message'] );
	}

	/**
	 * The debug email carries a plain-text alternative with the warning set
	 * off at the top; the next alert is plain text only again.
	 */
	public function test_debug_email_has_plain_text_alternative() {
		remove_filter( 'pre_wp_mail', array( $this, 'capture_mail' ), 10 );
		reset_phpmailer_instance();
		$this->enforce_htaccess();
		HtaccessDebug::enable();
		file_put_contents( Htaccess::path(), "# Replaced\n" );
		Scheduler::repair_htaccess();

		$mailer = tests_retrieve_phpmailer_instance();
		// phpcs:disable WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- PHPMailer properties.
		$this->assertSame( 'multipart/alternative', $mailer->ContentType );
		$this->assertStringContainsString( 'Turn off .htaccess debug mode as soon as possible', $mailer->Body );
		$this->assertStringContainsString( '!! TURN OFF .HTACCESS DEBUG MODE AS SOON AS POSSIBLE !!', $mailer->AltBody );
		$this->assertStringContainsString( 'Do not forward', $mailer->AltBody );
		$this->assertStringContainsString( 'page=pxol-settings&tab=htaccess', $mailer->AltBody );
		$this->assertStringContainsString( 'Attached: a copy of .htaccess', $mailer->AltBody );
		$this->assertStringNotContainsString( '<', $mailer->AltBody );
		$this->assertLessThan( strpos( $mailer->AltBody, 'The Origin Lock rules' ), strpos( $mailer->AltBody, 'Do not forward' ) );

		reset_phpmailer_instance();
		\Pixelated\OriginLock\Notifier::send( 'other', 'Subject', 'Plain body' );
		$this->assertSame( '', tests_retrieve_phpmailer_instance()->AltBody );
		// phpcs:enable
	}

	/**
	 * Windows line endings in .htaccess are not reported as an edit.
	 */
	public function test_crlf_is_not_a_change() {
		$this->enforce_htaccess();
		file_put_contents( Htaccess::path(), str_replace( "\n", "\r\n", (string) file_get_contents( Htaccess::path() ) ) );
		Scheduler::repair_htaccess();
		$this->assertCount( 0, $this->mails );
		$this->assertArrayNotHasKey( 'htaccess_repaired', Notices::all() );
	}

	/**
	 * The menu count covers only the messages at the top of the dashboard
	 * (not the setup prompt, the SSL hint or security checks), and the
	 * bubble is added to the Origin Lock menu.
	 */
	public function test_menu_count() {
		global $menu, $submenu;
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$this->assertSame( 0, Admin::attention_count() );

		Notices::add(
			'htaccess_repaired',
			array(
				'file' => '/x/.htaccess',
				'time' => 'now',
			)
		);
		HtaccessDebug::enable();
		$this->assertSame( 2, Admin::attention_count() );
		$this->assertCount( 3, Admin::top_messages(), 'The setup prompt is shown, not counted' );

		// Messages lower on the page do not count.
		\Pixelated\OriginLock\Scheduler::set_state(
			'ssl_mode',
			array(
				'time'  => time(),
				'value' => '',
				'error' => 'no_permission',
			)
		);
		$this->assertSame( 2, Admin::attention_count(), 'The SSL permission hint is in the connection card' );
		ob_start();
		\Pixelated\OriginLock\Admin\View::top_messages();
		$this->assertSame( 3, substr_count( (string) ob_get_clean(), 'class="notice ' ), 'The dashboard shows what is counted, plus the setup prompt' );

		// phpcs:disable WordPress.WP.GlobalVariablesOverride.Prohibited -- Test fixture.
		$menu    = array( array( 'Origin Lock', 'manage_options', Admin::PAGE_DASHBOARD ) );
		$submenu = array( Admin::PAGE_DASHBOARD => array( array( 'Dashboard', 'manage_options', Admin::PAGE_DASHBOARD ), array( 'Settings', 'manage_options', 'pxol-settings' ) ) );
		// phpcs:enable
		$bubble = new \ReflectionMethod( Admin::class, 'add_count_bubble' );
		$bubble->setAccessible( true );
		$bubble->invoke( null );
		$this->assertStringContainsString( '<span class="awaiting-mod count-2"><span class="pending-count" aria-hidden="true">2</span></span>', $menu[0][0] );
		$this->assertStringContainsString( '2 messages need attention', $menu[0][0] );
		$this->assertStringContainsString( 'count-2', $submenu[ Admin::PAGE_DASHBOARD ][0][0] );
		$this->assertSame( 'Settings', $submenu[ Admin::PAGE_DASHBOARD ][1][0] );

		// Nothing waiting: no bubble.
		Notices::remove( 'htaccess_repaired' );
		HtaccessDebug::disable();
		$menu = array( array( 'Origin Lock', 'manage_options', Admin::PAGE_DASHBOARD ) ); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Test fixture.
		$bubble->invoke( null );
		$this->assertSame( 'Origin Lock', $menu[0][0] );
	}
}
