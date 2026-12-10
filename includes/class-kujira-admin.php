<?php
/**
 * The plugin's one screen (§7). Permissions live in Kujira, never here.
 *
 * @package Kujira
 */

defined( 'ABSPATH' ) || exit;

/**
 * Connect, disconnect and what Kujira did.
 */
final class Kujira_Admin {

	const PAGE = 'kujira';

	/**
	 * Hooks.
	 */
	public static function register() {
		add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
		add_action( 'admin_init', array( __CLASS__, 'handle_return' ) );
		add_action( 'admin_post_kujira_connect', array( __CLASS__, 'connect' ) );
		add_action( 'admin_post_kujira_paste', array( __CLASS__, 'paste' ) );
		add_action( 'admin_post_kujira_activate', array( __CLASS__, 'activate' ) );
		add_action( 'admin_post_kujira_disconnect', array( __CLASS__, 'disconnect' ) );
	}

	/**
	 * Adds the page.
	 */
	public static function menu() {
		// WordPress repaints a data: SVG in the menu's colours.
		$icon = 'data:image/svg+xml;base64,' . base64_encode( str_replace( 'currentColor', 'black', (string) file_get_contents( dirname( KUJIRA_FILE ) . '/assets/kujira-mark.svg' ) ) );
		$hook = add_menu_page( 'Kujira', 'Kujira', 'manage_options', self::PAGE, array( __CLASS__, 'render' ), $icon );
		add_action(
			'admin_print_styles-' . $hook,
			static function () {
				wp_enqueue_style( 'kujira-admin', plugins_url( 'assets/admin.css', KUJIRA_FILE ), array(), KUJIRA_VERSION );
			}
		);
	}

	/**
	 * The transient that holds this admin's PKCE pair.
	 *
	 * @return string
	 */
	private static function pkce_key() {
		return 'kujira_pkce_' . get_current_user_id();
	}

	/**
	 * Back to the screen, with a result.
	 *
	 * @param string $notice Message code or text key.
	 */
	private static function back( $notice = '' ) {
		$url = admin_url( 'admin.php?page=' . self::PAGE );
		if ( '' !== $notice ) {
			set_transient( 'kujira_notice_' . get_current_user_id(), $notice, 60 );
		}
		wp_safe_redirect( $url );
		exit;
	}

	/**
	 * What every form checks.
	 *
	 * @param string $action Nonce action.
	 */
	private static function guard( $action ) {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission.', 'kujira' ), 403 );
		}
		check_admin_referer( $action );
	}

	/**
	 * Starts the redirect flow: the verifier stays here.
	 */
	public static function connect() {
		self::guard( 'kujira_connect' );
		$verifier  = rtrim( strtr( base64_encode( random_bytes( 48 ) ), '+/', '-_' ), '=' );
		$state     = bin2hex( random_bytes( 16 ) );
		$challenge = rtrim( strtr( base64_encode( hash( 'sha256', $verifier, true ) ), '+/', '-_' ), '=' );
		set_transient(
			self::pkce_key(),
			array(
				'verifier' => $verifier,
				'state'    => $state,
			),
			10 * MINUTE_IN_SECONDS
		);
		$target = add_query_arg(
			array(
				'site'           => rawurlencode( Kujira_Connection::site_url() ),
				'state'          => $state,
				'code_challenge' => $challenge,
				'return'         => rawurlencode( admin_url( 'admin.php?page=' . self::PAGE ) ),
			),
			KUJIRA_APP_URL . '/connect/wordpress'
		);
		// phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect
		wp_redirect( $target );
		exit;
	}

	/**
	 * Back from Kujira with a code. The state is what makes this safe: only
	 * the admin who started the flow holds it.
	 */
	public static function handle_return() {
		// phpcs:disable WordPress.Security.NonceVerification.Recommended
		if ( ! isset( $_GET['page'], $_GET['kujira_code'], $_GET['kujira_state'] ) || self::PAGE !== $_GET['page'] ) {
			return;
		}
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$code  = sanitize_text_field( wp_unslash( $_GET['kujira_code'] ) );
		$state = sanitize_text_field( wp_unslash( $_GET['kujira_state'] ) );
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
		$pkce = get_transient( self::pkce_key() );
		delete_transient( self::pkce_key() );
		if ( ! is_array( $pkce ) || ! hash_equals( (string) $pkce['state'], $state ) ) {
			self::back( 'bad_state' );
		}
		$result = Kujira_Connection::pair( $code, (string) $pkce['verifier'] );
		self::back( is_wp_error( $result ) ? $result->get_error_message() : 'connected' );
	}

	/**
	 * A code pasted by hand.
	 */
	public static function paste() {
		self::guard( 'kujira_paste' );
		check_admin_referer( 'kujira_paste' );
		$code   = isset( $_POST['code'] ) ? sanitize_text_field( wp_unslash( $_POST['code'] ) ) : '';
		$result = Kujira_Connection::pair( trim( $code ) );
		self::back( is_wp_error( $result ) ? $result->get_error_message() : 'connected' );
	}

	/**
	 * Retries the activation after a failed hello.
	 */
	public static function activate() {
		self::guard( 'kujira_activate' );
		$result = Kujira_Connection::activate();
		self::back( is_wp_error( $result ) ? $result->get_error_message() : 'connected' );
	}

	/**
	 * Disconnects.
	 */
	public static function disconnect() {
		self::guard( 'kujira_disconnect' );
		Kujira_Connection::disconnect();
		self::back( 'disconnected' );
	}

	/**
	 * A form that posts to admin-post.php.
	 *
	 * @param string $action Action.
	 * @param string $label  Button.
	 * @param string $class  Button class.
	 * @param string $extra  Fields already escaped.
	 */
	private static function form( $action, $label, $class = 'button button-primary', $extra = '' ) {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="display:inline-block;margin-right:8px">';
		echo '<input type="hidden" name="action" value="' . esc_attr( $action ) . '">';
		wp_nonce_field( $action );
		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
		echo $extra;
		echo '<button class="' . esc_attr( $class ) . '">' . esc_html( $label ) . '</button></form>';
	}

	/**
	 * The groups, in the order the channel form shows them.
	 *
	 * @return array<string,string>
	 */
	private static function group_labels() {
		return array(
			'READ'             => __( 'Read', 'kujira' ),
			'CONTENT'          => __( 'Content', 'kujira' ),
			'MEDIA'            => __( 'Media', 'kujira' ),
			'COMMENTS'         => __( 'Comments', 'kujira' ),
			'PLUGINS_INSTALL'  => __( 'Plugins', 'kujira' ),
			'PLUGINS_UPDATE'   => __( 'Plugins: update', 'kujira' ),
			'THEMES'           => __( 'Themes', 'kujira' ),
			'CORE_MINOR'       => __( 'Update WordPress', 'kujira' ),
			'SETTINGS'         => __( 'Settings', 'kujira' ),
			'USERS'            => __( 'Users', 'kujira' ),
			'STORE'            => __( 'Store', 'kujira' ),
			'STORE_REFUNDS'    => __( 'Store: refunds', 'kujira' ),
			'SECURITY_CONTAIN' => __( 'Security: contain', 'kujira' ),
			'ABILITIES'        => __( 'Abilities', 'kujira' ),
			'FILES'            => __( 'Files', 'kujira' ),
			'UNFILTERED_HTML'  => __( 'Unfiltered HTML', 'kujira' ),
			'DELETE'           => __( 'Permanent deletion', 'kujira' ),
		);
	}

	/**
	 * What each group lets the agent do.
	 *
	 * @return array<string,string>
	 */
	private static function group_tips() {
		return array(
			'READ'             => __( 'View posts, pages and any custom post type.', 'kujira' ),
			'CONTENT'          => __( 'Create, edit and trash posts, pages and any custom post type.', 'kujira' ),
			'MEDIA'            => __( 'Upload and edit images and files.', 'kujira' ),
			'COMMENTS'         => __( 'Reply to, approve, mark as spam and trash comments.', 'kujira' ),
			'PLUGINS_INSTALL'  => __( 'Install, activate, deactivate and delete plugins.', 'kujira' ),
			'PLUGINS_UPDATE'   => __( 'Update installed plugins.', 'kujira' ),
			'THEMES'           => __( 'Update and switch the theme.', 'kujira' ),
			'CORE_MINOR'       => __( 'Patches: fixes and security for your version (6.7.1 → 6.7.2). Full: also new versions (6.7 → 6.8).', 'kujira' ),
			'SETTINGS'         => __( 'Change the title, the description and other general settings.', 'kujira' ),
			'USERS'            => __( 'Create users and change their roles.', 'kujira' ),
			'STORE'            => __( 'Manage WooCommerce products and orders, and trash them.', 'kujira' ),
			'STORE_REFUNDS'    => __( 'Refund an order.', 'kujira' ),
			'SECURITY_CONTAIN' => __( 'Under attack: log everyone out, block IPs, deactivate plugins or put the site in maintenance.', 'kujira' ),
			'ABILITIES'        => __( 'Use the features other plugins expose to AI.', 'kujira' ),
			'UNFILTERED_HTML'  => __( 'Publish unsanitized code (scripts, iframes). Never without approval.', 'kujira' ),
			'DELETE'           => __( 'What cannot be recovered: emptying the trash, deleting files, users or anything without a trash.', 'kujira' ),
		);
	}

	/**
	 * A pill.
	 *
	 * @param string $text Text.
	 * @param string $kind  ok, wait or bad.
	 * @param string $title On hover.
	 * @return string
	 */
	private static function pill( $text, $kind, $title = '' ) {
		$title = '' === $title ? '' : ' title="' . esc_attr( $title ) . '"';
		return '<span class="kujira__pill kujira__pill--' . esc_attr( $kind ) . '"' . $title . '>' . esc_html( $text ) . '</span>';
	}

	/**
	 * The screen.
	 */
	public static function render() {
		$state  = Kujira_Store::state();
		$notice = get_transient( 'kujira_notice_' . get_current_user_id() );
		delete_transient( 'kujira_notice_' . get_current_user_id() );
		$known = array(
			'connected'    => __( 'Connected.', 'kujira' ),
			'disconnected' => __( 'Disconnected.', 'kujira' ),
			'bad_state'    => __( 'The connection has expired. Start again.', 'kujira' ),
		);

		echo '<div class="wrap kujira">';
		echo '<div class="kujira__head"><h1 class="kujira__title-h"><img class="kujira__logo" src="' . esc_url( plugins_url( 'assets/kujira-logo.svg', KUJIRA_FILE ) ) . '" alt="Kujira"></h1></div><hr class="wp-header-end">';
		if ( $notice ) {
			$text = isset( $known[ $notice ] ) ? $known[ $notice ] : $notice;
			echo '<div class="notice notice-info"><p>' . esc_html( $text ) . '</p></div>';
		}
		$ready = true;
		if ( 0 !== strpos( home_url(), 'https://' ) ) {
			$ready = false;
			echo '<div class="notice notice-error"><p>' . esc_html__( 'The site must use HTTPS.', 'kujira' ) . '</p></div>';
		}
		if ( '' === (string) get_option( 'permalink_structure' ) ) {
			$ready = false;
			echo '<div class="notice notice-error"><p>' . esc_html__( 'Permalinks are required (Settings → Permalinks).', 'kujira' ) . '</p></div>';
		}

		if ( 'active' === $state || 'paired' === $state ) {
			self::render_connected( $state );
		} else {
			self::render_disconnected( $ready );
		}
		echo '</div>';
	}

	/**
	 * Not connected: the button that goes to Kujira, or a code by hand. Both
	 * off while the site can't be connected, so nobody starts a pairing that
	 * will fail at the end.
	 *
	 * @param bool $ready HTTPS and permalinks are in place.
	 */
	private static function render_disconnected( $ready ) {
		$off = $ready ? '' : ' disabled';
		echo '<div class="kujira__card">';
		echo '<div class="kujira__status">';
		echo '<div class="kujira__who"><div class="kujira__title"><span class="kujira__agent">' . esc_html__( 'Not connected', 'kujira' ) . '</span></div>';
		echo '<span class="kujira__meta">' . esc_html( Kujira_Connection::site_url() ) . '</span></div>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="kujira_connect">';
		wp_nonce_field( 'kujira_connect' );
		echo '<button class="button button-primary button-hero"' . esc_attr( $off ) . '>' . esc_html__( 'Connect with Kujira', 'kujira' ) . '</button></form>';
		echo '</div>';

		echo '<details class="kujira__more"><summary>' . esc_html__( 'I have a code', 'kujira' ) . '</summary>';
		echo '<form class="kujira__code" method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="kujira_paste">';
		wp_nonce_field( 'kujira_paste' );
		echo '<label for="kujira-code">' . esc_html__( 'Code', 'kujira' ) . '</label>';
		echo '<span class="kujira__field">';
		echo '<input id="kujira-code" type="text" name="code" class="regular-text" autocomplete="off" spellcheck="false" required' . esc_attr( $off ) . '>';
		echo '<button class="button"' . esc_attr( $off ) . '>' . esc_html__( 'Connect', 'kujira' ) . '</button></span>';
		echo '</form></details>';
		echo '</div>';
	}

	/**
	 * Connected, or paired and waiting to be switched on.
	 *
	 * @param string $state active or paired.
	 */
	private static function render_connected( $state ) {
		$config = Kujira_Store::config();
		$agent  = isset( $config['agent'] ) && is_array( $config['agent'] ) ? $config['agent'] : array();

		// Status.
		echo '<div class="kujira__card kujira__status"><div class="kujira__who">';
		echo '<div class="kujira__title">';
		if ( ! empty( $agent['name'] ) ) {
			echo '<span class="kujira__agent">' . esc_html( $agent['name'] ) . '</span>';
			// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
			echo 'active' === $state ? self::pill( __( 'Connected', 'kujira' ), 'ok' ) : self::pill( __( 'Not activated', 'kujira' ), 'wait' );
		} else {
			// Before the first activation Kujira hasn't said who the agent is.
			echo '<span class="kujira__agent">' . esc_html( 'active' === $state ? __( 'Connected', 'kujira' ) : __( 'Not activated', 'kujira' ) ) . '</span>';
		}
		echo '</div>';
		$meta = array( Kujira_Connection::site_url() );
		if ( ! empty( $agent['organization'] ) ) {
			array_unshift( $meta, $agent['organization'] );
		}
		echo '<span class="kujira__meta">' . esc_html( implode( ' · ', $meta ) ) . '</span></div><div>';
		if ( 'paired' === $state ) {
			self::form( 'kujira_activate', __( 'Activate', 'kujira' ), 'button button-primary button-hero' );
		}
		if ( ! empty( $agent['url'] ) && 0 === strpos( (string) $agent['url'], KUJIRA_APP_URL . '/' ) ) {
			echo ' <a class="button" href="' . esc_url( $agent['url'] ) . '" target="_blank" rel="noopener">' . esc_html__( 'Open in Kujira', 'kujira' ) . '</a>';
		}
		echo '</div></div>';

		// What the agent may do.
		if ( ! empty( $config['groups'] ) && is_array( $config['groups'] ) ) {
			$values = array(
				'ALLOW' => array( __( 'Allow', 'kujira' ), 'ok' ),
				'ASK'   => array( __( 'Ask for approval', 'kujira' ), 'wait' ),
			);
			echo '<div class="kujira__card"><h2>' . esc_html__( 'Agent permissions', 'kujira' ) . '</h2><div class="kujira__groups">';
			$tips = self::group_tips();
			foreach ( self::group_labels() as $group => $label ) {
				// What this edition cannot do is not listed, whatever the channel says.
				if ( ! defined( 'KUJIRA_FULL' ) && 'READ' !== $group && ! in_array( $group, Kujira_Policy::CONTENT_GROUPS, true ) ) {
					continue;
				}
				$of    = static function ( $g ) use ( $config, $values ) {
					return isset( $config['groups'][ $g ], $values[ $config['groups'][ $g ] ] ) ? $values[ $config['groups'][ $g ] ] : null;
				};
				$value = $of( $group );
				$pills = $value ? self::pill( $value[0], $value[1] ) : self::pill( __( 'No', 'kujira' ), 'bad' );
				if ( 'CORE_MINOR' === $group ) {
					// One row for both: the patches and the full update.
					$major = $of( 'CORE_MAJOR' );
					if ( $major && $value && $major[0] === $value[0] ) {
						$pills = self::pill( __( 'Full', 'kujira' ) . ' · ' . $value[0], $value[1] );
					} elseif ( $value || $major ) {
						$pills  = $value ? self::pill( __( 'Patches', 'kujira' ), $value[1], $value[0] ) : '';
						$pills .= $major ? self::pill( __( 'Full', 'kujira' ), $major[1], $major[0] ) : '';
						$pills  = '<span class="kujira__pills">' . $pills . '</span>';
					}
				}
				$tip = isset( $tips[ $group ] ) ? $tips[ $group ] : '';
				echo '<div class="kujira__group"><span class="kujira__label" tabindex="0">' . esc_html( $label );
				if ( $tip ) {
					echo '<span class="dashicons dashicons-info-outline" aria-hidden="true"></span><span class="kujira__tip" role="tooltip">' . esc_html( $tip ) . '</span>';
				}
				// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
				echo '</span>' . $pills . '</div>';
			}
			echo '</div></div>';
		}

		// Activity. Before the first activation there's none to show.
		$entries = Kujira_Activity::all();
		if ( ! $entries && 'paired' === $state ) {
			$entries = null;
		} else {
			echo '<div class="kujira__card"><h2>' . esc_html__( 'Activity', 'kujira' ) . '</h2>';
		}
		if ( null === $entries ) {
			// Nothing.
		} elseif ( ! $entries ) {
			echo '<p class="kujira__empty">' . esc_html__( 'No activity.', 'kujira' ) . '</p>';
		} else {
			echo '<table class="kujira__activity"><tbody>';
			foreach ( array_slice( $entries, 0, 50 ) as $entry ) {
				$link  = $entry['post_id'] ? get_edit_post_link( $entry['post_id'] ) : '';
				$label = Kujira_Activity::describe( $entry['what'] );
				echo '<tr><td class="kujira__when">' . esc_html( wp_date( 'j M, H:i', $entry['time'] ) ) . '</td><td>' . esc_html( $label );
				if ( $link ) {
					echo ' · <a href="' . esc_url( $link ) . '">' . esc_html( get_the_title( $entry['post_id'] ) ) . '</a>';
				}
				echo '</td><td class="kujira__state">';
				// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
				echo $entry['ok'] ? self::pill( __( 'Done', 'kujira' ), 'ok' ) : self::pill( __( 'Not done', 'kujira' ), 'bad' );
				echo '</td></tr>';
			}
			echo '</tbody></table>';
		}
		if ( null !== $entries ) {
			echo '</div>';
		}

		/** What an edition adds to this page. */
		do_action( 'kujira_admin_connected' );

		// Disconnect.
		echo '<div class="kujira__card kujira__danger"><span>' . esc_html__( 'Disconnect the site from Kujira', 'kujira' ) . '</span>';
		self::form( 'kujira_disconnect', __( 'Disconnect', 'kujira' ), 'button' );
		echo '</div>';
	}
}
