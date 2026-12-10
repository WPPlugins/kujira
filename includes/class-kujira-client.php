<?php
/**
 * Calls from the site to Kujira. Nothing leaves until an admin connects.
 *
 * @package Kujira
 */

defined( 'ABSPATH' ) || exit;

/**
 * A thin wrapper over the WordPress HTTP API.
 */
final class Kujira_Client {

	/**
	 * Redeems a pairing code. Authenticated by the code itself.
	 *
	 * @param array $payload code, site_url and, in the redirect flow, code_verifier.
	 * @return array|WP_Error Status and decoded body.
	 */
	public static function pair( $payload ) {
		$response = wp_remote_post(
			KUJIRA_API_URL . '/wordpress/pair',
			array(
				'timeout' => 15,
				'headers' => array( 'Content-Type' => 'application/json' ),
				'body'    => wp_json_encode( $payload ),
			)
		);
		return self::result( $response );
	}

	/**
	 * A signed POST. If Kujira rejects it while a rotated secret is waiting,
	 * Kujira already holds the new one: retry with it and keep it.
	 *
	 * @param string $path    Path, e.g. /wordpress/activate.
	 * @param string $body    Body, exactly as it will be sent.
	 * @param int    $timeout Seconds.
	 * @return array|WP_Error Status and decoded body.
	 */
	public static function signed_post( $path, $body = '', $timeout = 15 ) {
		$result = self::send( Kujira_Store::secret(), $path, $body, $timeout );
		if ( ! is_wp_error( $result ) && 401 === $result['status'] && '' !== Kujira_Store::secret_next() ) {
			$retry = self::send( Kujira_Store::secret_next(), $path, $body, $timeout );
			if ( ! is_wp_error( $retry ) && 401 !== $retry['status'] ) {
				Kujira_Store::promote_secret();
			}
			return $retry;
		}
		return $result;
	}

	/**
	 * Sends one signed request.
	 *
	 * @param string $secret  Secret.
	 * @param string $path    Path.
	 * @param string $body    Body.
	 * @param int    $timeout Seconds.
	 * @return array|WP_Error
	 */
	private static function send( $secret, $path, $body, $timeout ) {
		$headers = Kujira_Signature::sign( $secret, Kujira_Store::channel_id(), 'POST', $path, $body );
		if ( '' !== $body ) {
			$headers['Content-Type'] = 'application/json';
		}
		return self::result(
			wp_remote_post(
				KUJIRA_API_URL . $path,
				array(
					'timeout' => $timeout,
					'headers' => $headers,
					'body'    => $body,
				)
			)
		);
	}

	/**
	 * Normalizes a response.
	 *
	 * @param array|WP_Error $response Response.
	 * @return array|WP_Error
	 */
	private static function result( $response ) {
		if ( is_wp_error( $response ) ) {
			return $response;
		}
		$decoded = json_decode( wp_remote_retrieve_body( $response ), true );
		return array(
			'status' => (int) wp_remote_retrieve_response_code( $response ),
			'body'   => is_array( $decoded ) ? $decoded : array(),
		);
	}
}
