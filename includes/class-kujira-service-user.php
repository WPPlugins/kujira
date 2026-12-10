<?php
/**
 * The service user (§6.1): what the agent does is under its name, not under
 * whoever connected the site. It can't log in and never has unfiltered_html.
 *
 * @package Kujira
 */

defined( 'ABSPATH' ) || exit;

/**
 * One account, kujira-agent, created on connect and removed on disconnect.
 */
final class Kujira_Service_User {

	const LOGIN = 'kujira-agent';

	/** How deep we are inside a call that came signed from Kujira. */
	private static $running = 0;

	/**
	 * Hooks.
	 */
	public static function register() {
		// Without this, an injection could publish a <script> that runs in an
		// administrator's browser (§5.3).
		add_filter(
			'map_meta_cap',
			static function ( $caps, $cap, $user_id ) {
				if ( 'unfiltered_html' === $cap && (int) $user_id === self::id() ) {
					return array( 'do_not_allow' );
				}
				return $caps;
			},
			10,
			3
		);
		// No password, cookie or application password opens this account.
		add_filter(
			'wp_authenticate_user',
			static function ( $user ) {
				if ( $user instanceof WP_User && self::LOGIN === $user->user_login ) {
					return new WP_Error( 'kujira_service_user', __( 'This account cannot sign in.', 'kujira' ) );
				}
				return $user;
			}
		);
		add_filter(
			'wp_is_application_passwords_available_for_user',
			static function ( $available, $user ) {
				return ( $user instanceof WP_User && self::LOGIN === $user->user_login ) ? false : $available;
			},
			10,
			2
		);
	}

	/**
	 * Whether the code running now was started by a signed call from Kujira. A
	 * session or cookie of the account is never enough on its own.
	 *
	 * @return bool
	 */
	public static function in_channel() {
		return self::$running > 0;
	}

	/**
	 * Whether this account is the one the plugin made: only the one whose id it
	 * kept when creating it. A name proves nothing.
	 *
	 * @param WP_User $user User.
	 * @return bool
	 */
	private static function is_ours( $user ) {
		$known = (int) get_option( Kujira_Store::SERVICE_USER, 0 );
		return $known && (int) $user->ID === $known;
	}

	/**
	 * The user's id, or 0.
	 *
	 * @return int
	 */
	public static function id() {
		static $id = 0;
		// A miss isn't remembered: the user may be created later in this request.
		if ( ! $id ) {
			$user = get_user_by( 'login', self::LOGIN );
			$id   = ( $user && self::is_ours( $user ) ) ? (int) $user->ID : 0;
		}
		return $id;
	}

	/**
	 * Only what the edition needs: writing content and, with WooCommerce, the
	 * store. An administrator only where the site can be administered.
	 *
	 * @return string
	 */
	private static function role() {
		if ( defined( 'KUJIRA_FULL' ) ) {
			return 'administrator';
		}
		return get_role( 'shop_manager' ) ? 'shop_manager' : 'editor';
	}

	/**
	 * Creates the user if it isn't there.
	 *
	 * @return int|WP_Error
	 */
	public static function ensure() {
		$existing = self::id();
		if ( $existing ) {
			WP_Session_Tokens::get_instance( $existing )->destroy_all();
			( new WP_User( $existing ) )->set_role( self::role() );
			update_option( Kujira_Store::SERVICE_USER, $existing, false );
			return $existing;
		}
		if ( username_exists( self::LOGIN ) ) {
			return new WP_Error( 'kujira_user_taken', __( 'There is already a user called kujira-agent that Kujira did not create. Delete it and connect again.', 'kujira' ) );
		}
		$created = wp_insert_user(
			array(
				'user_login'   => self::LOGIN,
				'user_pass'    => wp_generate_password( 64, true, true ),
				'display_name' => 'Kujira',
				'role'         => self::role(),
			)
		);
		if ( ! is_wp_error( $created ) ) {
			update_option( Kujira_Store::SERVICE_USER, $created, false );
		}
		return $created;
	}

	/**
	 * Runs something as the service user.
	 *
	 * @param callable $work What to run.
	 * @return mixed
	 */
	public static function run( $work ) {
		$previous = get_current_user_id();
		wp_set_current_user( self::id() );
		++self::$running;
		// An application password made from here would outlive the channel.
		add_filter( 'wp_is_application_passwords_available_for_user', '__return_false', 99 );
		try {
			return $work();
		} finally {
			if ( 0 === --self::$running ) {
				remove_filter( 'wp_is_application_passwords_available_for_user', '__return_false', 99 );
			}
			wp_set_current_user( $previous );
		}
	}

	/**
	 * Removes the user and hands its content to whoever connected the site.
	 */
	public static function remove() {
		$id = self::id();
		if ( ! $id ) {
			return;
		}
		$heir = Kujira_Store::connected_by();
		if ( ! $heir || ! get_user_by( 'id', $heir ) ) {
			$admins = get_users(
				array(
					'role'    => 'administrator',
					'exclude' => array( $id ),
					'number'  => 1,
					'fields'  => 'ID',
				)
			);
			$heir   = $admins ? (int) $admins[0] : 0;
		}
		require_once ABSPATH . 'wp-admin/includes/user.php';
		// With no one to inherit, keeping the account beats deleting the content.
		if ( $heir ) {
			wp_delete_user( $id, $heir );
		}
	}
}
