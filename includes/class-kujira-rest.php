<?php
/**
 * The routes Kujira calls (§2.3). Every one is signed: without that, hello
 * alone would tell anyone the versions this site runs.
 *
 * @package Kujira
 */

defined( 'ABSPATH' ) || exit;

/**
 * Registers kujira/v1 and authenticates each request.
 */
final class Kujira_Rest {

	const NAMESPACE_V1 = 'kujira/v1';

	/**
	 * Hooks.
	 */
	public static function register() {
		add_action( 'rest_api_init', array( __CLASS__, 'routes' ) );
	}

	/**
	 * Registers the routes.
	 */
	public static function routes() {
		$routes = array(
			array( '/hello', 'POST', array( __CLASS__, 'hello' ) ),
			array( '/config', 'PUT', array( __CLASS__, 'config' ) ),
			array( '/secret', 'POST', array( __CLASS__, 'secret' ) ),
			array( '/overview', 'POST', array( 'Kujira_Tools', 'overview' ) ),
			array( '/query', 'POST', array( 'Kujira_Tools', 'query' ) ),
			array( '/rest', 'POST', array( 'Kujira_Tools', 'rest' ) ),
		);
		// An ability can do anything its plugin decided, administration included.
		if ( defined( 'KUJIRA_FULL' ) ) {
			$routes[] = array( '/abilities', 'POST', array( 'Kujira_Tools', 'abilities' ) );
			$routes[] = array( '/abilities/run', 'POST', array( 'Kujira_Tools', 'ability_run' ) );
		}
		foreach ( $routes as $route ) {
			register_rest_route(
				self::NAMESPACE_V1,
				$route[0],
				array(
					'methods'             => $route[1],
					'callback'            => $route[2],
					'permission_callback' => array( __CLASS__, 'authorize' ),
				)
			);
		}
	}

	/**
	 * Is this request really from Kujira, recent and never seen before?
	 *
	 * @param WP_REST_Request $request Request.
	 * @return true|WP_Error The same error whatever failed.
	 */
	public static function authorize( WP_REST_Request $request ) {
		$denied  = new WP_Error( 'kujira_unauthorized', 'Unauthorized', array( 'status' => 401 ) );
		$channel = Kujira_Store::channel_id();
		if ( ! $channel ) {
			return $denied;
		}
		// The bytes that were signed: sanitizing this would change them.
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput
		$path    = isset( $_SERVER['REQUEST_URI'] ) ? wp_unslash( $_SERVER['REQUEST_URI'] ) : '';
		$headers = array(
			'channel'   => $request->get_header( 'x-kujira-channel' ),
			'timestamp' => $request->get_header( 'x-kujira-timestamp' ),
			'nonce'     => $request->get_header( 'x-kujira-nonce' ),
			'signature' => $request->get_header( 'x-kujira-signature' ),
		);
		$method  = $request->get_method();
		$body    = (string) $request->get_body();

		$nonce    = Kujira_Signature::verify( Kujira_Store::secret(), $channel, $method, $path, $body, $headers );
		$promoted = false;
		if ( null === $nonce && '' !== Kujira_Store::secret_next() ) {
			$nonce    = Kujira_Signature::verify( Kujira_Store::secret_next(), $channel, $method, $path, $body, $headers );
			$promoted = null !== $nonce;
		}
		if ( null === $nonce || ! Kujira_Store::claim_nonce( $nonce ) ) {
			return $denied;
		}
		if ( $promoted ) {
			Kujira_Store::promote_secret();
		}
		return true;
	}

	/**
	 * Proves this site holds the secret just handed out.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public static function hello( WP_REST_Request $request ) {
		$params    = (array) $request->get_json_params();
		$challenge = isset( $params['challenge'] ) ? (string) $params['challenge'] : '';
		if ( ! preg_match( '/^[0-9a-f]{64}$/', $challenge ) ) {
			return new WP_Error( 'kujira_bad_request', 'Bad challenge', array( 'status' => 400 ) );
		}
		return rest_ensure_response(
			array(
				'proof'          => Kujira_Signature::hello_proof( Kujira_Store::secret(), Kujira_Store::channel_id(), $challenge ),
				'wp_version'     => get_bloginfo( 'version' ),
				'php_version'    => PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION . '.' . PHP_RELEASE_VERSION,
				'plugin_version' => KUJIRA_VERSION,
				// So Kujira can say what this one cannot do instead of trying.
				'edition'        => defined( 'KUJIRA_FULL' ) ? 'full' : 'basic',
			)
		);
	}

	/**
	 * Stores the channel's configuration (§3).
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public static function config( WP_REST_Request $request ) {
		$result = Kujira_Store::accept_config( $request->get_json_params() );
		if ( 'bad' === $result ) {
			return new WP_Error( 'kujira_bad_request', 'Bad config', array( 'status' => 400 ) );
		}
		if ( 'stale' === $result ) {
			return rest_ensure_response(
				array(
					'ok'      => true,
					'ignored' => 'stale',
				)
			);
		}
		return rest_ensure_response( array( 'ok' => true ) );
	}

	/**
	 * Takes a new secret. It waits next to the current one until Kujira uses
	 * it: if the answer got lost, Kujira keeps signing with the old one and
	 * the channel doesn't break.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public static function secret( WP_REST_Request $request ) {
		$params    = (array) $request->get_json_params();
		$secret    = isset( $params['secret'] ) ? (string) $params['secret'] : '';
		$challenge = isset( $params['challenge'] ) ? (string) $params['challenge'] : '';
		if ( ! preg_match( '/^[A-Za-z0-9_-]{43}$/', $secret ) || ! preg_match( '/^[0-9a-f]{64}$/', $challenge ) ) {
			return new WP_Error( 'kujira_bad_request', 'Bad secret', array( 'status' => 400 ) );
		}
		update_option( Kujira_Store::SECRET_NEXT, $secret, false );
		return rest_ensure_response(
			array( 'proof' => Kujira_Signature::hello_proof( $secret, Kujira_Store::channel_id(), $challenge ) )
		);
	}
}
