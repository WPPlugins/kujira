<?php
/**
 * The site's hooks that become events for the agent.
 *
 * @package Kujira
 */

defined( 'ABSPATH' ) || exit;

/**
 * Hooks only what the channel listens to (docs/plugin-wordpress.md §4).
 *
 * Kujira decides what is trusted, not the plugin: the three closed-format
 * events (content.status, updates.available, site.health) carry ids, slugs,
 * versions and states only; everything else arrives at the agent as text from
 * third parties. Free text is cut short here anyway.
 */
final class Kujira_Listeners {

	const DAILY_HOOK   = 'kujira_daily_checks';
	const UPDATES_SEEN = 'kujira_updates_seen';
	const HEALTH_SEEN  = 'kujira_health_seen';

	/** Post types that are WordPress's own plumbing, not content. */
	const SKIP_TYPES = array( 'revision', 'nav_menu_item', 'customize_changeset', 'oembed_cache', 'user_request', 'wp_global_styles', 'wp_navigation', 'wp_font_family', 'wp_font_face' );

	/**
	 * The statuses Kujira knows. Any other (a plugin's own, like WooCommerce's
	 * wc-*) would be dropped there as malformed, and malformed events count
	 * towards the channel's brake: so they never leave.
	 */
	const STATUSES = array( 'publish', 'future', 'draft', 'pending', 'private', 'trash', 'new', 'inherit' );

	/** Form fields whose name says they hold a secret: never sent. */
	const SENSITIVE = '/pass|contrase|clave|secret|token|pin$|card|tarjeta|cvv|cvc|caducidad|expir|iban|cuenta|account|swift|bic$|ssn|dni|nif|nie$/i';

	/** Closed formats, as Kujira checks them. */
	const SLUG    = '/^[a-z0-9][a-z0-9_-]{0,63}$/';
	const VERSION = '/^\d{1,4}(\.\d{1,4}){0,3}(-[a-z0-9.]{1,20})?$/i';

	/**
	 * Hooks.
	 */
	public static function register() {
		add_action( 'transition_post_status', array( __CLASS__, 'post_status' ), 10, 3 );
		add_action( 'wp_insert_comment', array( __CLASS__, 'comment' ), 10, 2 );
		add_action( 'user_register', array( __CLASS__, 'user' ) );
		add_action( 'woocommerce_new_order', array( __CLASS__, 'order_created' ) );
		add_action( 'woocommerce_order_status_changed', array( __CLASS__, 'order_status' ), 10, 3 );
		add_action( 'wpcf7_mail_sent', array( __CLASS__, 'cf7' ) );
		add_action( 'wpforms_process_complete', array( __CLASS__, 'wpforms' ), 10, 4 );
		add_action( 'gform_after_submission', array( __CLASS__, 'gravity' ), 10, 2 );
		add_action( self::DAILY_HOOK, array( __CLASS__, 'daily' ) );
		add_action(
			'init',
			static function () {
				if ( 'active' === Kujira_Store::state() && ! wp_next_scheduled( self::DAILY_HOOK ) ) {
					wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', self::DAILY_HOOK );
				}
			}
		);
		register_shutdown_function( array( __CLASS__, 'fatal' ) );
	}

	/**
	 * Text from someone else, cut short and without control characters.
	 *
	 * @param mixed $text Text.
	 * @param int   $max  Characters.
	 * @return string
	 */
	private static function clip( $text, $max = 1000 ) {
		$text = wp_strip_all_tags( (string) $text );
		$text = preg_replace( '/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/u', '', $text );
		return function_exists( 'mb_substr' ) ? mb_substr( $text, 0, $max ) : substr( $text, 0, $max );
	}

	/**
	 * content.status: a post, page or custom type changes state.
	 *
	 * @param string  $to   New status.
	 * @param string  $from Old status.
	 * @param WP_Post $post Post.
	 */
	public static function post_status( $to, $from, $post ) {
		if ( $to === $from || 'auto-draft' === $to || ! $post instanceof WP_Post ) {
			return;
		}
		if ( in_array( $post->post_type, self::SKIP_TYPES, true ) || wp_is_post_revision( $post ) ) {
			return;
		}
		if ( ! in_array( $to, self::STATUSES, true ) || ! in_array( $from, self::STATUSES, true ) ) {
			return;
		}
		if ( ! preg_match( '/^[a-z0-9_-]{1,20}$/', (string) $post->post_type ) ) {
			return;
		}
		// What the agent did itself comes back as its receipt, not as news.
		if ( Kujira_Service_User::id() && Kujira_Service_User::id() === get_current_user_id() ) {
			return;
		}
		Kujira_Events::queue(
			'content.status',
			array(
				'post_id'   => (int) $post->ID,
				'post_type' => (string) $post->post_type,
				'from'      => (string) $from,
				'to'        => (string) $to,
			)
		);
	}

	/**
	 * comment.new: only the ones waiting for moderation. An approved comment
	 * needs nothing, and spam is already handled.
	 *
	 * @param int        $id      Comment id.
	 * @param WP_Comment $comment Comment.
	 */
	public static function comment( $id, $comment ) {
		if ( ! $comment instanceof WP_Comment || '0' !== (string) $comment->comment_approved ) {
			return;
		}
		Kujira_Events::queue(
			'comment.new',
			array(
				'comment_id' => (int) $id,
				'post_id'    => (int) $comment->comment_post_ID,
				'type'       => '' === $comment->comment_type ? 'comment' : (string) $comment->comment_type,
				'author'     => self::clip( $comment->comment_author, 100 ),
				'content'    => self::clip( $comment->comment_content, 2000 ),
			)
		);
	}

	/**
	 * user.registered.
	 *
	 * @param int $user_id User id.
	 */
	public static function user( $user_id ) {
		$user = get_userdata( $user_id );
		if ( ! $user || Kujira_Service_User::id() === (int) $user_id ) {
			return;
		}
		Kujira_Events::queue(
			'user.registered',
			array(
				'user_id' => (int) $user_id,
				'login'   => self::clip( $user->user_login, 60 ),
				'name'    => self::clip( $user->display_name, 100 ),
				'roles'   => array_values( array_map( 'strval', (array) $user->roles ) ),
			)
		);
	}

	/**
	 * order.created (WooCommerce).
	 *
	 * @param int $order_id Order id.
	 */
	public static function order_created( $order_id ) {
		if ( ! function_exists( 'wc_get_order' ) ) {
			return;
		}
		$order = wc_get_order( $order_id );
		if ( ! $order ) {
			return;
		}
		Kujira_Events::queue(
			'order.created',
			array(
				'order_id' => (int) $order_id,
				'status'   => (string) $order->get_status(),
				'total'    => (string) $order->get_total(),
				'currency' => (string) $order->get_currency(),
				'items'    => count( $order->get_items() ),
				'note'     => self::clip( $order->get_customer_note(), 500 ),
			)
		);
	}

	/**
	 * order.status (WooCommerce).
	 *
	 * @param int    $order_id Order id.
	 * @param string $from     Old status.
	 * @param string $to       New status.
	 */
	public static function order_status( $order_id, $from, $to ) {
		Kujira_Events::queue(
			'order.status',
			array(
				'order_id' => (int) $order_id,
				'from'     => self::clip( $from, 40 ),
				'to'       => self::clip( $to, 40 ),
			)
		);
	}

	/**
	 * The fields of a form, cut short. Anything that looks like a password or a
	 * card never leaves.
	 *
	 * @param array $fields Name → value.
	 * @return array
	 */
	private static function fields( array $fields ) {
		$out = array();
		foreach ( $fields as $name => $value ) {
			if ( count( $out ) >= 30 ) {
				break;
			}
			$name = self::clip( $name, 60 );
			if ( '' === $name || '_' === $name[0] || preg_match( self::SENSITIVE, $name ) ) {
				continue;
			}
			$value = is_array( $value ) ? implode( ', ', array_map( 'strval', $value ) ) : (string) $value;
			// A card number in a field with an innocent name.
			if ( preg_match( '/(?:\d[ -]?){13,19}/', $value ) ) {
				continue;
			}
			$out[ $name ] = self::clip( $value, 500 );
		}
		return $out;
	}

	/**
	 * form.submitted from Contact Form 7.
	 *
	 * @param object $form WPCF7_ContactForm.
	 */
	public static function cf7( $form ) {
		if ( ! class_exists( 'WPCF7_Submission' ) ) {
			return;
		}
		$submission = WPCF7_Submission::get_instance();
		self::form( 'cf7', (int) $form->id(), (string) $form->title(), $submission ? (array) $submission->get_posted_data() : array() );
	}

	/**
	 * form.submitted from WPForms.
	 *
	 * @param array $fields    Fields.
	 * @param array $entry     Entry.
	 * @param array $form_data Form.
	 */
	public static function wpforms( $fields, $entry, $form_data ) {
		$values = array();
		foreach ( (array) $fields as $field ) {
			if ( isset( $field['name'], $field['value'] ) && 'password' !== ( isset( $field['type'] ) ? $field['type'] : '' ) ) {
				$values[ $field['name'] ] = $field['value'];
			}
		}
		$id    = isset( $form_data['id'] ) ? (int) $form_data['id'] : 0;
		$title = isset( $form_data['settings']['form_title'] ) ? $form_data['settings']['form_title'] : '';
		self::form( 'wpforms', $id, $title, $values );
	}

	/**
	 * form.submitted from Gravity Forms.
	 *
	 * @param array $entry Entry.
	 * @param array $form  Form.
	 */
	public static function gravity( $entry, $form ) {
		$values = array();
		foreach ( isset( $form['fields'] ) ? (array) $form['fields'] : array() as $field ) {
			if ( ! is_object( $field ) || 'password' === $field->type ) {
				continue;
			}
			$key = (string) $field->id;
			if ( isset( $entry[ $key ] ) ) {
				$values[ $field->label ] = $entry[ $key ];
			}
		}
		self::form( 'gravityforms', isset( $form['id'] ) ? (int) $form['id'] : 0, isset( $form['title'] ) ? $form['title'] : '', $values );
	}

	/**
	 * Queues form.submitted.
	 *
	 * @param string $plugin Which form plugin.
	 * @param int    $id     Form id.
	 * @param string $title  Form title.
	 * @param array  $values Fields.
	 */
	private static function form( $plugin, $id, $title, array $values ) {
		Kujira_Events::queue(
			'form.submitted',
			array(
				'plugin'  => $plugin,
				'form_id' => $id,
				'form'    => self::clip( $title, 100 ),
				'fields'  => (object) self::fields( $values ),
			)
		);
	}

	/**
	 * site.fatal: a PHP error that stopped a request. One per message an hour.
	 */
	public static function fatal() {
		if ( ! Kujira_Events::wanted( 'site.fatal' ) ) {
			return;
		}
		$error = error_get_last();
		if ( ! $error || ! in_array( $error['type'], array( E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR, E_USER_ERROR ), true ) ) {
			return;
		}
		$file    = str_replace( wp_normalize_path( ABSPATH ), '', wp_normalize_path( (string) $error['file'] ) );
		// The first line only: an «Uncaught» carries its whole stack trace after it.
		$first   = strtok( (string) $error['message'], "
" );
		$message = str_replace( wp_normalize_path( ABSPATH ), '', wp_normalize_path( false === $first ? '' : $first ) );
		$key     = 'kujira_fatal_' . md5( $file . $error['line'] . $message );
		if ( get_transient( $key ) ) {
			return;
		}
		set_transient( $key, 1, HOUR_IN_SECONDS );
		Kujira_Events::queue(
			'site.fatal',
			array(
				'message' => self::clip( $message, 1000 ),
				'file'    => self::clip( $file, 200 ),
				'line'    => (int) $error['line'],
			)
		);
	}

	/**
	 * Once a day: available updates and the site's health. Each is sent only
	 * when it changes, so a pending update isn't news every morning.
	 */
	public static function daily() {
		self::updates();
		self::health();
	}

	/**
	 * Asks wordpress.org again when WordPress's own answer is missing or older
	 * than 12 hours.
	 */
	private static function refresh_update_checks() {
		// WordPress keeps what wordpress.org answered in transients that
		// expire, and only refills them from the dashboard or its own
		// twice-daily task. Seen on calltek.es: eight plugin updates pending
		// and update_plugins empty when this ran, so nothing was reported.
		$stale = static function ( $name ) {
			$t = get_site_transient( $name );
			return ! is_object( $t ) || empty( $t->last_checked ) || time() - (int) $t->last_checked > 12 * HOUR_IN_SECONDS;
		};
		if ( $stale( 'update_core' ) && function_exists( 'wp_version_check' ) ) {
			wp_version_check();
		}
		if ( $stale( 'update_plugins' ) && function_exists( 'wp_update_plugins' ) ) {
			wp_update_plugins();
		}
		if ( $stale( 'update_themes' ) && function_exists( 'wp_update_themes' ) ) {
			wp_update_themes();
		}
	}

	/**
	 * updates.available.
	 */
	private static function updates() {
		if ( ! Kujira_Events::wanted( 'updates.available' ) ) {
			return;
		}
		self::refresh_update_checks();
		$data = array();

		$core = get_site_transient( 'update_core' );
		if ( isset( $core->updates ) && is_array( $core->updates ) ) {
			foreach ( $core->updates as $offer ) {
				if ( isset( $offer->response, $offer->current ) && 'upgrade' === $offer->response ) {
					$from = get_bloginfo( 'version' );
					if ( preg_match( self::VERSION, $from ) && preg_match( self::VERSION, (string) $offer->current ) ) {
						$data['core'] = array(
							'from' => $from,
							'to'   => (string) $offer->current,
						);
					}
					break;
				}
			}
		}

		$plugins = get_site_transient( 'update_plugins' );
		$list    = array();
		if ( isset( $plugins->response ) && is_array( $plugins->response ) ) {
			if ( ! function_exists( 'get_plugins' ) ) {
				require_once ABSPATH . 'wp-admin/includes/plugin.php';
			}
			$installed = get_plugins();
			foreach ( $plugins->response as $file => $offer ) {
				$slug = isset( $offer->slug ) ? strtolower( (string) $offer->slug ) : '';
				$from = isset( $installed[ $file ]['Version'] ) ? (string) $installed[ $file ]['Version'] : '';
				$to   = isset( $offer->new_version ) ? (string) $offer->new_version : '';
				if ( preg_match( self::SLUG, $slug ) && preg_match( self::VERSION, $from ) && preg_match( self::VERSION, $to ) ) {
					$list[] = compact( 'slug', 'from', 'to' );
				}
			}
		}
		if ( $list ) {
			$data['plugins'] = array_slice( $list, 0, 200 );
		}

		$themes = get_site_transient( 'update_themes' );
		$list   = array();
		if ( isset( $themes->response ) && is_array( $themes->response ) ) {
			foreach ( $themes->response as $stylesheet => $offer ) {
				$slug  = strtolower( (string) $stylesheet );
				$theme = wp_get_theme( $stylesheet );
				$from  = $theme->exists() ? (string) $theme->get( 'Version' ) : '';
				$to    = isset( $offer['new_version'] ) ? (string) $offer['new_version'] : '';
				if ( preg_match( self::SLUG, $slug ) && preg_match( self::VERSION, $from ) && preg_match( self::VERSION, $to ) ) {
					$list[] = compact( 'slug', 'from', 'to' );
				}
			}
		}
		if ( $list ) {
			$data['themes'] = array_slice( $list, 0, 200 );
		}

		$hash = $data ? md5( wp_json_encode( $data ) ) : '';
		if ( get_option( self::UPDATES_SEEN ) === $hash ) {
			return;
		}
		update_option( self::UPDATES_SEEN, $hash, false );
		if ( $data ) {
			Kujira_Events::queue( 'updates.available', $data );
		}
	}

	/**
	 * site.health: only when it turns critical. Site Health keeps its last
	 * result in a transient when someone opens it or its weekly check runs.
	 */
	private static function health() {
		$result = get_transient( 'health-check-site-status-result' );
		$counts = is_string( $result ) ? json_decode( $result, true ) : null;
		if ( ! is_array( $counts ) ) {
			return;
		}
		$status = ! empty( $counts['critical'] ) ? 'critical' : ( ! empty( $counts['recommended'] ) ? 'recommended' : 'good' );
		$before = get_option( self::HEALTH_SEEN );
		update_option( self::HEALTH_SEEN, $status, false );
		if ( 'critical' === $status && 'critical' !== $before ) {
			Kujira_Events::queue( 'site.health', array( 'status' => 'critical' ) );
		}
	}

	/**
	 * Forgets what was already reported (on disconnect).
	 */
	public static function wipe() {
		delete_option( self::UPDATES_SEEN );
		delete_option( self::HEALTH_SEEN );
		wp_clear_scheduled_hook( self::DAILY_HOOK );
	}
}
