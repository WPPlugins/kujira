<?php
/**
 * What happens on the site, queued here and sent to Kujira signed.
 *
 * @package Kujira
 */

defined( 'ABSPATH' ) || exit;

/**
 * The outgoing queue (docs/plugin-wordpress.md §4).
 *
 * An event is queued in the request that causes it and leaves later, from
 * WP-Cron, so a slow or unreachable Kujira never slows the site down. Each
 * one carries an event_id made here: Kujira drops a repeat, and a retry is
 * the same event. Retries back off for 48 hours, then the event is dropped.
 */
final class Kujira_Events {

	const QUEUE      = 'kujira_event_queue';
	const SEND_HOOK  = 'kujira_send_events';
	const LOCK       = 'kujira_sending_events';
	const MAX_QUEUE  = 500;
	/**
	 * What a visitor can set off, capped on its own: a flood of form posts
	 * must not push out a fatal error or an update, nor grow the queue (one
	 * option, read and written whole) to megabytes.
	 */
	const PER_TYPE = array(
		'form.submitted'  => 50,
		'comment.new'     => 50,
		'user.registered' => 50,
		'order.created'   => 100,
		'order.status'    => 100,
	);
	const PER_RUN    = 20;
	const MAX_AGE    = 2 * DAY_IN_SECONDS;
	const FIRST_WAIT = 5;

	/**
	 * Hooks.
	 */
	public static function register() {
		add_action( self::SEND_HOOK, array( __CLASS__, 'send' ) );
	}

	/**
	 * Whether the channel listens to this event type. Nothing leaves before
	 * the site is active and the channel has sent what it listens to.
	 *
	 * @param string $type Event type.
	 * @return bool
	 */
	public static function wanted( $type ) {
		if ( 'active' !== Kujira_Store::state() ) {
			return false;
		}
		$config = Kujira_Store::config();
		return isset( $config['events'] ) && is_array( $config['events'] ) && in_array( $type, $config['events'], true );
	}

	/**
	 * Queues an event if the channel listens to it.
	 *
	 * @param string $type Event type.
	 * @param array  $data Its fields.
	 */
	public static function queue( $type, array $data ) {
		if ( ! self::wanted( $type ) ) {
			return;
		}
		$queue   = self::all();
		$queue[] = array(
			'id'       => bin2hex( random_bytes( 16 ) ),
			'type'     => $type,
			'data'     => $data,
			'at'       => time(),
			'attempts' => 0,
			'next'     => 0,
		);
		// Over its type's cap, the oldest of that type goes: within a flood the
		// newest is the most useful to act on.
		if ( isset( self::PER_TYPE[ $type ] ) ) {
			$same = array_keys( wp_list_pluck( $queue, 'type' ), $type, true );
			$over = count( $same ) - self::PER_TYPE[ $type ];
			for ( $i = 0; $i < $over; $i++ ) {
				unset( $queue[ $same[ $i ] ] );
			}
			$queue = array_values( $queue );
		}
		if ( count( $queue ) > self::MAX_QUEUE ) {
			$queue = array_slice( $queue, -self::MAX_QUEUE );
		}
		update_option( self::QUEUE, $queue, false );
		self::schedule( self::FIRST_WAIT );
	}

	/**
	 * Sends what is due. Runs from WP-Cron; one run at a time.
	 */
	public static function send() {
		if ( 'active' !== Kujira_Store::state() || ! Kujira_Store::channel_id() ) {
			return;
		}
		if ( get_transient( self::LOCK ) ) {
			return;
		}
		set_transient( self::LOCK, 1, 2 * MINUTE_IN_SECONDS );

		$now     = time();
		$sent    = 0;
		$keep    = array();
		$version = Kujira_Store::config_version();
		$queue   = self::all();
		$seen    = wp_list_pluck( $queue, 'id' );
		foreach ( $queue as $event ) {
			if ( $now - (int) $event['at'] > self::MAX_AGE ) {
				continue;
			}
			if ( $sent >= self::PER_RUN || (int) $event['next'] > $now ) {
				$keep[] = $event;
				continue;
			}
			++$sent;
			$body   = wp_json_encode(
				array(
					'event_id'       => $event['id'],
					'type'           => $event['type'],
					'data'           => (object) $event['data'],
					'config_version' => $version,
				)
			);
			$result = Kujira_Client::signed_post( '/wordpress/events', $body, 10 );
			$status = is_wp_error( $result ) ? 0 : (int) $result['status'];
			// 2xx: taken. Other 4xx: Kujira will never take it (bad signature,
			// the channel is off, malformed) and repeating it changes nothing.
			$later = 0 === $status || 408 === $status || 429 === $status || $status >= 500;
			if ( ! $later ) {
				continue;
			}
			// Network, timeout, too many or 5xx: later, waiting longer each time
			// (30 s … 6 h).
			$event['attempts'] = (int) $event['attempts'] + 1;
			$event['next']     = $now + min( 6 * HOUR_IN_SECONDS, 30 * ( 2 ** min( 10, $event['attempts'] ) ) );
			$keep[]            = $event;
		}
		// What another request queued while this run was sending.
		foreach ( self::all() as $e ) {
			if ( ! in_array( $e['id'], $seen, true ) ) {
				$keep[] = $e;
			}
		}
		update_option( self::QUEUE, array_values( $keep ), false );
		delete_transient( self::LOCK );

		if ( $keep ) {
			$next = min( wp_list_pluck( $keep, 'next' ) );
			self::schedule( max( self::FIRST_WAIT, $next - time() ) );
		}
	}

	/**
	 * The queue.
	 *
	 * @return array
	 */
	private static function all() {
		$queue = get_option( self::QUEUE, array() );
		return is_array( $queue ) ? $queue : array();
	}

	/**
	 * Makes sure a send is scheduled within $in seconds.
	 *
	 * @param int $in Seconds.
	 */
	private static function schedule( $in ) {
		$at   = time() + (int) $in;
		$next = wp_next_scheduled( self::SEND_HOOK );
		if ( $next && $next <= $at ) {
			return;
		}
		if ( $next ) {
			wp_unschedule_event( $next, self::SEND_HOOK );
		}
		wp_schedule_single_event( $at, self::SEND_HOOK );
	}

	/**
	 * Forgets the queue (on disconnect).
	 */
	public static function wipe() {
		delete_option( self::QUEUE );
		delete_transient( self::LOCK );
		wp_clear_scheduled_hook( self::SEND_HOOK );
	}
}
