<?php
/**
 * Request signing. Must match kj-backend wordpress-signature.ts byte for byte
 * (docs/plugin-wordpress.md §2.1).
 *
 * @package Kujira
 */

defined( 'ABSPATH' ) || exit;

/**
 * One key per direction, derived from the site secret, so a request signed by
 * one side can never be reflected back at the other.
 */
final class Kujira_Signature {

	const TO_SITE   = 'to-site';
	const TO_KUJIRA = 'to-kujira';

	/** How old a signed request may be. */
	const MAX_AGE = 300;

	/** How far ahead of us it may claim to be: only clock drift. */
	const MAX_SKEW = 30;

	/**
	 * The key for one direction.
	 *
	 * @param string $secret    Site secret.
	 * @param string $direction TO_SITE or TO_KUJIRA.
	 * @return string Raw bytes.
	 */
	public static function direction_key( $secret, $direction ) {
		return hash_hkdf( 'sha256', $secret, 32, 'kujira-wordpress/' . $direction, '' );
	}

	/**
	 * The signed text.
	 *
	 * @param string     $method    HTTP method.
	 * @param string     $path      Path plus query, exactly as sent.
	 * @param int|string $channel   Channel id.
	 * @param string     $timestamp Unix seconds.
	 * @param string     $nonce     32 hex characters.
	 * @param string     $body      The bytes exactly as sent.
	 * @return string
	 */
	private static function canonical( $method, $path, $channel, $timestamp, $nonce, $body ) {
		return implode(
			"\n",
			array( strtoupper( $method ), $path, (string) $channel, $timestamp, $nonce, hash( 'sha256', $body ) )
		);
	}

	/**
	 * Headers for a request to Kujira.
	 *
	 * @param string $secret  Site secret.
	 * @param int    $channel Channel id.
	 * @param string $method  HTTP method.
	 * @param string $path    Path plus query.
	 * @param string $body    Body.
	 * @return array<string,string>
	 */
	public static function sign( $secret, $channel, $method, $path, $body ) {
		$timestamp = (string) time();
		$nonce     = bin2hex( random_bytes( 16 ) );
		$mac       = hash_hmac(
			'sha256',
			self::canonical( $method, $path, $channel, $timestamp, $nonce, $body ),
			self::direction_key( $secret, self::TO_KUJIRA )
		);
		return array(
			'X-Kujira-Channel'   => (string) $channel,
			'X-Kujira-Timestamp' => $timestamp,
			'X-Kujira-Nonce'     => $nonce,
			'X-Kujira-Signature' => 'sha256=' . $mac,
		);
	}

	/**
	 * Whether a request is really from Kujira and recent.
	 *
	 * @param string $secret  Site secret.
	 * @param int    $channel Channel id.
	 * @param string $method  HTTP method.
	 * @param string $path    Path plus query, as requested.
	 * @param string $body    Body, as received.
	 * @param array  $headers channel, timestamp, nonce and signature.
	 * @return string|null The nonce, or null for any failure.
	 */
	public static function verify( $secret, $channel, $method, $path, $body, $headers ) {
		$given_channel = isset( $headers['channel'] ) ? (string) $headers['channel'] : '';
		$timestamp     = isset( $headers['timestamp'] ) ? (string) $headers['timestamp'] : '';
		$nonce         = isset( $headers['nonce'] ) ? (string) $headers['nonce'] : '';
		$signature     = isset( $headers['signature'] ) ? (string) $headers['signature'] : '';

		if ( '' === $secret || '' === $signature || $given_channel !== (string) $channel ) {
			return null;
		}
		if ( ! preg_match( '/^[0-9a-f]{32}$/', $nonce ) || ! preg_match( '/^\d{1,12}$/', $timestamp ) ) {
			return null;
		}
		$age = time() - (int) $timestamp;
		if ( $age > self::MAX_AGE || -$age > self::MAX_SKEW ) {
			return null;
		}
		$expected = 'sha256=' . hash_hmac(
			'sha256',
			self::canonical( $method, $path, $channel, $timestamp, $nonce, $body ),
			self::direction_key( $secret, self::TO_SITE )
		);
		return hash_equals( $expected, $signature ) ? $nonce : null;
	}

	/**
	 * The answer to a challenge: only the secret's holder can produce it.
	 *
	 * @param string $secret    Secret.
	 * @param int    $channel   Channel id.
	 * @param string $challenge Challenge.
	 * @return string
	 */
	public static function hello_proof( $secret, $channel, $challenge ) {
		return hash_hmac(
			'sha256',
			'hello' . "\n" . $channel . "\n" . $challenge,
			self::direction_key( $secret, self::TO_KUJIRA )
		);
	}
}
