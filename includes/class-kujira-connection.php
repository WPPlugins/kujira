<?php
/**
 * Connecting and disconnecting (§2).
 *
 * @package Kujira
 */

defined( 'ABSPATH' ) || exit;

/**
 * Redeem a code, create the service user, ask Kujira to switch the channel on.
 */
final class Kujira_Connection {

	/**
	 * The site's public address, as Kujira knows it.
	 *
	 * @return string
	 */
	public static function site_url() {
		return untrailingslashit( home_url() );
	}

	/**
	 * Redeems a code and activates the channel.
	 *
	 * @param string      $code     Pairing code.
	 * @param string|null $verifier PKCE verifier, in the redirect flow.
	 * @return true|WP_Error
	 */
	public static function pair( $code, $verifier = null ) {
		$payload = array(
			'code'     => $code,
			'site_url' => self::site_url(),
		);
		if ( null !== $verifier ) {
			$payload['code_verifier'] = $verifier;
		}
		$result = Kujira_Client::pair( $payload );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		if ( 200 !== $result['status'] || empty( $result['body']['secret'] ) || empty( $result['body']['channel_id'] ) ) {
			return new WP_Error( 'kujira_pair', __( 'The code is invalid or has expired.', 'kujira' ) );
		}
		Kujira_Store::save_pairing( (int) $result['body']['channel_id'], (string) $result['body']['secret'], get_current_user_id() );

		$user = Kujira_Service_User::ensure();
		if ( is_wp_error( $user ) ) {
			Kujira_Store::wipe();
			return $user;
		}
		return self::activate();
	}

	/**
	 * Asks Kujira to switch the channel on: it then calls this site's hello.
	 *
	 * @return true|WP_Error
	 */
	public static function activate() {
		$result = Kujira_Client::signed_post( '/wordpress/activate', '', 30 );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		if ( 200 !== $result['status'] ) {
			$reason = isset( $result['body']['reason'] ) ? (string) $result['body']['reason'] : (string) $result['status'];
			return new WP_Error(
				'kujira_activate',
				/* translators: %s: the reason code. */
				sprintf( __( 'Kujira could not check this site (%s).', 'kujira' ), $reason )
			);
		}
		// The config comes in the answer, saved here in the same request: a
		// push from Kujira would land while this request is still running.
		if ( isset( $result['body']['config'] ) ) {
			Kujira_Store::accept_config( $result['body']['config'] );
		}
		Kujira_Store::set_state( 'active' );
		return true;
	}

	/**
	 * Forgets the connection on this side and tells Kujira, best effort.
	 */
	public static function disconnect() {
		if ( Kujira_Store::channel_id() && '' !== Kujira_Store::secret() ) {
			Kujira_Client::signed_post( '/wordpress/disconnect', '', 10 );
		}
		Kujira_Service_User::remove();
		Kujira_Store::wipe();
	}
}
