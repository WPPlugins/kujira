<?php
/**
 * What the plugin keeps: the connection, the channel's configuration and the
 * nonces already seen. Nothing here is a setting of its own (§3).
 *
 * @package Kujira
 */

defined( 'ABSPATH' ) || exit;

/**
 * Options, all prefixed and none autoloaded.
 */
final class Kujira_Store {

	const CHANNEL      = 'kujira_channel_id';
	const SECRET       = 'kujira_secret';
	const SECRET_NEXT  = 'kujira_secret_next';
	const CONFIG       = 'kujira_config';
	const STATE        = 'kujira_state';
	const CONNECTED_BY = 'kujira_connected_by';
	const SERVICE_USER = 'kujira_service_user_id';
	const NONCE_PREFIX = '_kujira_n_';
	const CRON_HOOK    = 'kujira_sweep_nonces';

	/** Every option this plugin owns, for disconnecting and uninstalling. */
	const OPTIONS = array( self::CHANNEL, self::SECRET, self::SECRET_NEXT, self::CONFIG, self::STATE, self::CONNECTED_BY, self::SERVICE_USER, 'kujira_root', Kujira_Activity::OPTION );

	/**
	 * Hooks.
	 */
	public static function register() {
		add_action( self::CRON_HOOK, array( __CLASS__, 'sweep_nonces' ) );
		add_action(
			'init',
			static function () {
				if ( ! wp_next_scheduled( self::CRON_HOOK ) ) {
					wp_schedule_event( time() + HOUR_IN_SECONDS, 'hourly', self::CRON_HOOK );
				}
			}
		);
	}

	/**
	 * The channel this site is paired with, or 0.
	 *
	 * @return int
	 */
	public static function channel_id() {
		return (int) get_option( self::CHANNEL, 0 );
	}

	/**
	 * Who connected the site, or 0.
	 *
	 * @return int
	 */
	public static function connected_by() {
		return (int) get_option( self::CONNECTED_BY, 0 );
	}

	/**
	 * The current secret, or an empty string.
	 *
	 * @return string
	 */
	public static function secret() {
		return (string) get_option( self::SECRET, '' );
	}

	/**
	 * A secret handed over by a rotation, not yet used by Kujira.
	 *
	 * @return string
	 */
	public static function secret_next() {
		return (string) get_option( self::SECRET_NEXT, '' );
	}

	/**
	 * Kujira used the new secret: it is the only valid one from now on.
	 */
	public static function promote_secret() {
		$next = self::secret_next();
		if ( '' !== $next ) {
			update_option( self::SECRET, $next, false );
			delete_option( self::SECRET_NEXT );
		}
	}

	/**
	 * The connection state: '', 'paired' (secret held, not active) or 'active'.
	 *
	 * @return string
	 */
	public static function state() {
		return (string) get_option( self::STATE, '' );
	}

	/**
	 * Sets the connection state.
	 *
	 * @param string $state New state.
	 */
	public static function set_state( $state ) {
		update_option( self::STATE, $state, false );
	}

	/**
	 * Saves what /wordpress/pair returned.
	 *
	 * @param int    $channel Channel id.
	 * @param string $secret  Secret.
	 * @param int    $user_id Who connected the site.
	 */
	public static function save_pairing( $channel, $secret, $user_id ) {
		update_option( self::CHANNEL, (int) $channel, false );
		update_option( self::SECRET, $secret, false );
		delete_option( self::SECRET_NEXT );
		update_option( self::CONNECTED_BY, (int) $user_id, false );
		delete_option( self::CONFIG );
		self::set_state( 'paired' );
	}

	/**
	 * The channel's configuration: config_version, events and groups.
	 *
	 * @return array
	 */
	public static function config() {
		$config = get_option( self::CONFIG, array() );
		return is_array( $config ) ? $config : array();
	}

	/**
	 * The version of the configuration held here.
	 *
	 * @return int
	 */
	public static function config_version() {
		$config = self::config();
		return isset( $config['config_version'] ) ? (int) $config['config_version'] : 0;
	}

	/**
	 * Checks and stores a configuration from Kujira, signed: the PUT /config
	 * body or the answer to activate. A delayed older one must not overwrite
	 * a newer, stricter one.
	 *
	 * @param mixed $params The config as sent.
	 * @return string saved, stale or bad.
	 */
	public static function accept_config( $params ) {
		if (
			! is_array( $params )
			|| ! isset( $params['config_version'], $params['events'], $params['groups'] )
			|| ! is_int( $params['config_version'] )
			|| ! is_array( $params['events'] )
			|| ! is_array( $params['groups'] )
		) {
			return 'bad';
		}
		if ( $params['config_version'] < self::config_version() ) {
			return 'stale';
		}
		$config = array(
			'config_version' => $params['config_version'],
			'events'         => array_values( array_filter( $params['events'], 'is_string' ) ),
			'groups'         => array_filter( $params['groups'], 'is_string' ),
		);
		$agent = self::agent_card( isset( $params['agent'] ) ? $params['agent'] : null );
		if ( $agent ) {
			$config['agent'] = $agent;
		}
		self::save_config( $config );
		return 'saved';
	}

	/**
	 * Who is on the other side, for the screen: plain strings only.
	 *
	 * @param mixed $agent As sent.
	 * @return array|null
	 */
	private static function agent_card( $agent ) {
		if ( ! is_array( $agent ) ) {
			return null;
		}
		$card = array();
		foreach ( array( 'name', 'organization', 'url' ) as $key ) {
			if ( isset( $agent[ $key ] ) && is_string( $agent[ $key ] ) && '' !== $agent[ $key ] ) {
				$card[ $key ] = substr( $agent[ $key ], 0, 300 );
			}
		}
		return $card ? $card : null;
	}

	/**
	 * Stores the channel's configuration.
	 *
	 * @param array $config Configuration.
	 */
	public static function save_config( $config ) {
		update_option( self::CONFIG, $config, false );
	}

	/**
	 * Remembers a nonce, atomically: of two requests with the same one, only
	 * one inserts. add_option() can't say that (it upserts).
	 *
	 * @param string $nonce The nonce, already checked to be 32 hex characters.
	 * @return bool True the first time.
	 */
	public static function claim_nonce( $nonce ) {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$inserted = $wpdb->query(
			$wpdb->prepare(
				"INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no')",
				self::NONCE_PREFIX . $nonce,
				(string) time()
			)
		);
		return 1 === $inserted;
	}

	/**
	 * Forgets the nonces past the signature window.
	 */
	public static function sweep_nonces() {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s AND CAST(option_value AS UNSIGNED) < %d",
				$wpdb->esc_like( self::NONCE_PREFIX ) . '%',
				time() - ( Kujira_Signature::MAX_AGE + 60 )
			)
		);
	}

	/**
	 * Forgets everything: the secret in particular.
	 */
	public static function wipe() {
		global $wpdb;
		foreach ( self::OPTIONS as $option ) {
			delete_option( $option );
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s",
				$wpdb->esc_like( self::NONCE_PREFIX ) . '%'
			)
		);
		wp_clear_scheduled_hook( self::CRON_HOOK );
		Kujira_Events::wipe();
		Kujira_Listeners::wipe();
		Kujira_Security::wipe();
		if ( class_exists( 'Kujira_Actions' ) ) {
			Kujira_Actions::wipe();
		}
	}
}
