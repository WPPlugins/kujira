<?php
/**
 * What Kujira did here, for the plugin's screen.
 *
 * @package Kujira
 */

defined( 'ABSPATH' ) || exit;

/**
 * The last entries, newest first.
 */
final class Kujira_Activity {

	const OPTION = 'kujira_activity';
	const MAX    = 200;

	/**
	 * Adds an entry.
	 *
	 * @param string   $what    What was done, e.g. "POST /wp/v2/posts".
	 * @param bool     $ok      Whether it worked.
	 * @param int|null $post_id The content it touched, if any.
	 */
	public static function add( $what, $ok, $post_id = null ) {
		$entries = self::all();
		array_unshift(
			$entries,
			array(
				'time'    => time(),
				'what'    => substr( $what, 0, 200 ),
				'ok'      => (bool) $ok,
				'post_id' => $post_id ? (int) $post_id : null,
			)
		);
		update_option( self::OPTION, array_slice( $entries, 0, self::MAX ), false );
	}

	/**
	 * Every entry.
	 *
	 * @return array
	 */
	public static function all() {
		$entries = get_option( self::OPTION, array() );
		return is_array( $entries ) ? $entries : array();
	}

	/**
	 * What an entry means, for a person: the action, not the route.
	 *
	 * @param string $what e.g. "POST /wp/v2/posts" or "ability woo/get-order".
	 * @return string
	 */
	public static function describe( $what ) {
		if ( 0 === strpos( $what, 'ability ' ) ) {
			/* translators: %s: the ability name. */
			return sprintf( __( 'Ran %s', 'kujira' ), substr( $what, 8 ) );
		}
		$parts  = explode( ' ', $what, 2 );
		$method = $parts[0];
		$route  = isset( $parts[1] ) ? strtolower( $parts[1] ) : '';
		$item   = (bool) preg_match( '#/\d+/?$#', $route );
		$rules  = array(
			'#^/wp/v2/posts#'                                  => array( __( 'Published a post', 'kujira' ), __( 'Edited a post', 'kujira' ), __( 'Deleted a post', 'kujira' ), __( 'Trashed a post', 'kujira' ) ),
			'#^/wp/v2/pages#'                                  => array( __( 'Created a page', 'kujira' ), __( 'Edited a page', 'kujira' ), __( 'Deleted a page', 'kujira' ), __( 'Trashed a page', 'kujira' ) ),
			'#^/wp/v2/media#'                                  => array( __( 'Uploaded a file', 'kujira' ), __( 'Edited a file', 'kujira' ), __( 'Deleted a file', 'kujira' ) ),
			'#^/wp/v2/comments#'                               => array( __( 'Replied to a comment', 'kujira' ), __( 'Moderated a comment', 'kujira' ), __( 'Deleted a comment', 'kujira' ), __( 'Trashed a comment', 'kujira' ) ),
			'#^/wp/v2/settings#'                               => array( __( 'Changed the settings', 'kujira' ), __( 'Changed the settings', 'kujira' ), __( 'Changed the settings', 'kujira' ) ),
			'#^/wp/v2/users#'                                  => array( __( 'Created a user', 'kujira' ), __( 'Edited a user', 'kujira' ), __( 'Deleted a user', 'kujira' ) ),
			'#^/wp/v2/plugins#'                                => array( __( 'Installed a plugin', 'kujira' ), __( 'Changed a plugin', 'kujira' ), __( 'Deleted a plugin', 'kujira' ) ),
			'#^/kujira-actions/v1/plugins/update#'             => array( __( 'Updated a plugin', 'kujira' ) ),
			'#^/kujira-actions/v1/themes/update#'              => array( __( 'Updated a theme', 'kujira' ) ),
			'#^/kujira-actions/v1/core/update#'                => array( __( 'Updated WordPress', 'kujira' ) ),
			'#^/kujira-actions/v1/security/quarantine#'        => array( __( 'Quarantined a file', 'kujira' ) ),
			'#^/kujira-actions/v1/security/logout-all#'        => array( __( 'Logged everyone out', 'kujira' ) ),
			'#^/kujira-actions/v1/security/demote-user#'       => array( __( 'Lowered a user\'s role', 'kujira' ) ),
			'#^/kujira-actions/v1/security/deactivate-plugin#' => array( __( 'Deactivated a plugin', 'kujira' ) ),
			'#^/kujira-actions/v1/security/block-ip#'          => array( __( 'Blocked an IP', 'kujira' ) ),
			'#^/kujira-actions/v1/security/maintenance#'       => array( __( 'Changed maintenance mode', 'kujira' ) ),
			'#^/wc/v3/orders/\d+/refunds#'                    => array( __( 'Issued a refund', 'kujira' ) ),
			'#^/wc/v3/orders#'                                 => array( __( 'Created an order', 'kujira' ), __( 'Edited an order', 'kujira' ), __( 'Deleted an order', 'kujira' ), __( 'Trashed an order', 'kujira' ) ),
			'#^/wc/v3/products#'                               => array( __( 'Created a product', 'kujira' ), __( 'Edited a product', 'kujira' ), __( 'Deleted a product', 'kujira' ), __( 'Trashed a product', 'kujira' ) ),
		);
		foreach ( $rules as $pattern => $labels ) {
			if ( ! preg_match( $pattern, $route ) ) {
				continue;
			}
			if ( 'TRASH' === $method && isset( $labels[3] ) ) {
				return $labels[3];
			}
			if ( 'DELETE' === $method && isset( $labels[2] ) ) {
				return $labels[2];
			}
			if ( $item && isset( $labels[1] ) ) {
				return $labels[1];
			}
			return $labels[0];
		}
		return $what;
	}
}
