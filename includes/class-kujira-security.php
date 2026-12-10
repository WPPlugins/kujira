<?php
/**
 * Signs that someone is attacking the site, or already got in.
 *
 * @package Kujira
 */

defined( 'ABSPATH' ) || exit;

/**
 * The security.* events (docs/plugin-wordpress.md §4.1).
 *
 * Aggregated by windows, never one per request: a sweep of ten thousand
 * requests is one event. Each type leaves at most once every 10 minutes.
 * Paths, user names, user agents and file names are chosen by the attacker,
 * so Kujira treats all of them as third-party text; here they are only cut
 * short. A site that is already taken can silence all of this: these signals
 * help most before and during an attack.
 */
final class Kujira_Security {

	const WINDOW          = 10 * MINUTE_IN_SECONDS;
	const DAILY_HOOK      = 'kujira_security_daily';
	const SEEN_PREFIX     = 'kujira_sec_';
	const LOGINS_META     = '_kujira_seen_logins';
	const FAILURES_IP     = 10;
	const FAILURES_ALL    = 30;
	const PROBES_IP       = 5;
	const USER_LISTING_IP = 20;
	const BURST           = 30;
	const SCAN_FILES      = 3000;
	const SCAN_SECONDS    = 20;

	/** Options whose change gives someone the site. */
	const ACCESS_OPTIONS = array( 'siteurl', 'home', 'admin_email', 'users_can_register', 'default_role' );

	/** Paths nobody asks for except to find a secret or a hole. */
	const PROBE = '#(^|/)(\.env|\.git/|\.svn/|\.htpasswd|wp-config\.php\.(bak|old|save|swp|txt|orig)|wp-config\.php~|phpinfo\.php|info\.php|eval-stdin\.php|xmlrpc\.php\.bak|adminer\.php)[^/]*$|\.(sql|sql\.gz|tar|tar\.gz|zip|bak|old)$#i';

	/** Webshell signatures. */
	const SHELL = '/eval\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(|assert\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)|preg_replace\s*\(\s*[\'"][^\'"]*\/e[a-z]*[\'"]|\$_(GET|POST|REQUEST|COOKIE)\s*\[[^\]]+\]\s*\(|create_function\s*\(.*\$_(GET|POST|REQUEST)/i';

	/** Drop-ins that run before everything else. */
	const DROPINS = array( 'db.php', 'object-cache.php', 'advanced-cache.php', 'sunrise.php', 'maintenance.php', 'db-error.php' );

	/**
	 * Hooks.
	 */
	public static function register() {
		add_action( 'wp_login_failed', array( __CLASS__, 'login_failed' ) );
		add_action( 'xmlrpc_login_error', array( __CLASS__, 'xmlrpc_failed' ) );
		add_action( 'wp_login', array( __CLASS__, 'login' ), 10, 2 );
		add_action( 'user_register', array( __CLASS__, 'user_registered' ) );
		add_action( 'set_user_role', array( __CLASS__, 'role_set' ), 10, 3 );
		add_action( 'add_user_role', array( __CLASS__, 'role_added' ), 10, 2 );
		foreach ( self::ACCESS_OPTIONS as $option ) {
			add_action( "update_option_{$option}", array( __CLASS__, 'option_changed' ), 10, 3 );
		}
		add_action( 'template_redirect', array( __CLASS__, 'not_found' ) );
		add_filter( 'rest_pre_dispatch', array( __CLASS__, 'rest_users' ), 10, 3 );
		add_action( 'wp_insert_post', array( __CLASS__, 'post_created' ), 10, 3 );
		add_action( 'wp_insert_comment', array( __CLASS__, 'comment_created' ) );
		add_action( self::DAILY_HOOK, array( __CLASS__, 'daily' ) );
		add_action(
			'init',
			static function () {
				if ( 'active' === Kujira_Store::state() && ! wp_next_scheduled( self::DAILY_HOOK ) ) {
					wp_schedule_event( time() + 2 * HOUR_IN_SECONDS, 'daily', self::DAILY_HOOK );
				}
			}
		);
	}

	// ── helpers ──────────────────────────────────────────────────────────

	/**
	 * The client's address as the server saw it. Forwarded headers are
	 * written by whoever sends the request, so they are not used.
	 *
	 * @return string
	 */
	private static function ip() {
		$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
		return filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : '';
	}

	/**
	 * Attacker-chosen text, cut short.
	 *
	 * @param mixed $text Text.
	 * @param int   $max  Characters.
	 * @return string
	 */
	private static function clip( $text, $max = 200 ) {
		$text = preg_replace( '/[\x00-\x1F\x7F]/u', '', wp_strip_all_tags( (string) $text ) );
		return function_exists( 'mb_substr' ) ? mb_substr( $text, 0, $max ) : substr( $text, 0, $max );
	}

	/**
	 * A list kept in a transient. (array) false would be [false].
	 *
	 * @param string $key Transient.
	 * @return array
	 */
	private static function listed( $key ) {
		$list = get_transient( $key );
		return is_array( $list ) ? $list : array();
	}

	/**
	 * The address as a counter key: an IPv6 by its /64, which is what one
	 * attacker holds, so rotating inside it neither escapes the count nor
	 * fills the options table with a row per address.
	 *
	 * @param string $ip Address.
	 * @return string
	 */
	private static function ip_key( $ip ) {
		if ( false === strpos( $ip, ':' ) ) {
			return $ip;
		}
		$packed = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		return false === $packed ? $ip : bin2hex( substr( $packed, 0, 8 ) ) . '::/64';
	}

	/**
	 * Adds one to a counter that lives for the window, and returns it.
	 *
	 * @param string $name Counter.
	 * @return int
	 */
	private static function bump( $name ) {
		$key   = self::SEEN_PREFIX . 'c_' . md5( $name );
		$count = (int) get_transient( $key ) + 1;
		set_transient( $key, $count, self::WINDOW );
		return $count;
	}

	/**
	 * Queues a security event, at most one of each type per window. What is
	 * held back is not lost: the counters keep running and the next one
	 * carries them.
	 *
	 * @param string $type Event type.
	 * @param array  $data Fields.
	 * @param string $key  What must not repeat inside the window (defaults to the type).
	 */
	private static function emit( $type, array $data, $key = '' ) {
		if ( ! Kujira_Events::wanted( $type ) ) {
			return;
		}
		$gate = self::SEEN_PREFIX . 'g_' . md5( $type . '|' . $key );
		if ( get_transient( $gate ) ) {
			return;
		}
		set_transient( $gate, 1, self::WINDOW );
		$data['window_minutes'] = (int) ( self::WINDOW / MINUTE_IN_SECONDS );
		Kujira_Events::queue( $type, $data );
	}

	/**
	 * Whether the agent is the one doing this: then it is not an attack.
	 *
	 * @return bool
	 */
	private static function by_kujira() {
		$id = Kujira_Service_User::id();
		return $id && get_current_user_id() === $id;
	}

	// ── login_failures ───────────────────────────────────────────────────

	/**
	 * A failed login.
	 *
	 * @param string $username Who was tried.
	 */
	public static function login_failed( $username ) {
		self::failure( (string) $username, 'login' );
	}

	/**
	 * A failed XML-RPC login.
	 */
	public static function xmlrpc_failed() {
		self::failure( '', 'xmlrpc' );
	}

	/**
	 * Counts a failure, per address and in total, and speaks when a
	 * threshold is crossed.
	 *
	 * @param string $username Who was tried.
	 * @param string $via      login or xmlrpc.
	 */
	private static function failure( $username, $via ) {
		if ( ! Kujira_Events::wanted( 'security.login_failures' ) ) {
			return;
		}
		$ip     = self::ip();
		$by_ip  = self::bump( 'fail_ip_' . self::ip_key( $ip ) );
		$total  = self::bump( 'fail_all' );
		$sample = self::SEEN_PREFIX . 'fail_users';
		$users  = self::listed( $sample );
		if ( '' !== $username && count( $users ) < 5 && ! in_array( $username, $users, true ) ) {
			$users[] = self::clip( $username, 60 );
			set_transient( $sample, $users, self::WINDOW );
		}
		if ( $by_ip < self::FAILURES_IP && $total < self::FAILURES_ALL ) {
			return;
		}
		self::emit(
			'security.login_failures',
			array(
				'failures'        => $total,
				'from_this_ip'    => $by_ip,
				'ip'              => $ip,
				'via'             => $via,
				'usernames_tried' => $users,
			)
		);
	}

	// ── login_new ────────────────────────────────────────────────────────

	/**
	 * An administrator logs in from an address or a browser they hadn't used.
	 *
	 * @param string  $login Login.
	 * @param WP_User $user  User.
	 */
	public static function login( $login, $user ) {
		if ( ! $user instanceof WP_User || ! in_array( 'administrator', (array) $user->roles, true ) ) {
			return;
		}
		$ua    = isset( $_SERVER['HTTP_USER_AGENT'] ) ? self::clip( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ), 200 ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
		$ip    = self::ip();
		$print = md5( $ip . '|' . $ua );
		$seen  = get_user_meta( $user->ID, self::LOGINS_META, true );
		$seen  = is_array( $seen ) ? $seen : array();
		$first = empty( $seen );
		if ( in_array( $print, $seen, true ) ) {
			return;
		}
		$seen[] = $print;
		update_user_meta( $user->ID, self::LOGINS_META, array_slice( $seen, -20 ) );
		// The first one since the plugin is here has nothing to compare with,
		// but a dormant admin whose password was stolen would enter unseen:
		// it is reported, marked as the first.
		self::emit(
			'security.login_new',
			array(
				'user_id'             => (int) $user->ID,
				'login'               => self::clip( $login, 60 ),
				'ip'                  => $ip,
				'user_agent'          => $ua,
				'first_since_install' => $first,
			),
			(string) $user->ID . $print
		);
	}

	// ── admin_created ────────────────────────────────────────────────────

	/**
	 * A new user born an administrator.
	 *
	 * @param int $user_id User id.
	 */
	public static function user_registered( $user_id ) {
		$user = get_userdata( $user_id );
		if ( $user && in_array( 'administrator', (array) $user->roles, true ) ) {
			self::admin( $user, 'created' );
		}
		self::burst( 'users' );
	}

	/**
	 * A user's role set to administrator.
	 *
	 * @param int    $user_id   User id.
	 * @param string $role      New role.
	 * @param array  $old_roles Old roles.
	 */
	public static function role_set( $user_id, $role, $old_roles ) {
		if ( 'administrator' === $role && ! in_array( 'administrator', (array) $old_roles, true ) ) {
			self::admin( get_userdata( $user_id ), 'promoted' );
		}
	}

	/**
	 * Administrator added on top of a user's roles.
	 *
	 * @param int    $user_id User id.
	 * @param string $role    Role.
	 */
	public static function role_added( $user_id, $role ) {
		if ( 'administrator' === $role ) {
			self::admin( get_userdata( $user_id ), 'promoted' );
		}
	}

	/**
	 * Queues admin_created.
	 *
	 * @param WP_User|false $user User.
	 * @param string        $how  created or promoted.
	 */
	private static function admin( $user, $how ) {
		if ( ! $user ) {
			return;
		}
		$by = get_current_user_id();
		self::emit(
			'security.admin_created',
			array(
				'user_id' => (int) $user->ID,
				'login'   => self::clip( $user->user_login, 60 ),
				'how'     => $how,
				'by'      => $by ? (int) $by : null,
				'ip'      => self::ip(),
			),
			(string) $user->ID
		);
	}

	// ── access_options ───────────────────────────────────────────────────

	/**
	 * An option that gives access or moves the site changed, not through
	 * Kujira.
	 *
	 * @param mixed  $old    Old value.
	 * @param mixed  $value  New value.
	 * @param string $option Option.
	 */
	public static function option_changed( $old, $value, $option ) {
		if ( self::by_kujira() ) {
			return;
		}
		self::emit(
			'security.access_options',
			array(
				'option' => (string) $option,
				'from'   => self::clip( is_scalar( $old ) ? $old : wp_json_encode( $old ), 200 ),
				'to'     => self::clip( is_scalar( $value ) ? $value : wp_json_encode( $value ), 200 ),
				'by'     => get_current_user_id() ? (int) get_current_user_id() : null,
				'ip'     => self::ip(),
			),
			(string) $option
		);
	}

	// ── probe ────────────────────────────────────────────────────────────

	/**
	 * A 404 for a path that only someone looking for secrets asks for.
	 */
	public static function not_found() {
		if ( ! is_404() || ! Kujira_Events::wanted( 'security.probe' ) ) {
			return;
		}
		$path = isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_parse_url( wp_unslash( $_SERVER['REQUEST_URI'] ), PHP_URL_PATH ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
		if ( '' === $path || ! preg_match( self::PROBE, $path ) ) {
			return;
		}
		self::probe( self::clip( $path, 120 ), 'files' );
	}

	/**
	 * Listing users over REST without being logged in, in bulk.
	 *
	 * @param mixed           $result  Short-circuit value.
	 * @param WP_REST_Server  $server  Server.
	 * @param WP_REST_Request $request Request.
	 * @return mixed
	 */
	public static function rest_users( $result, $server, $request ) {
		if ( is_user_logged_in() || ! $request instanceof WP_REST_Request ) {
			return $result;
		}
		if ( 0 === strpos( $request->get_route(), '/wp/v2/users' ) && Kujira_Events::wanted( 'security.probe' ) ) {
			$count = self::bump( 'users_ip_' . self::ip_key( self::ip() ) );
			if ( $count >= self::USER_LISTING_IP ) {
				self::probe( '/wp/v2/users', 'user_listing', $count );
			}
		}
		return $result;
	}

	/**
	 * Counts a probe from this address and speaks past the threshold.
	 *
	 * @param string $path   The path asked for.
	 * @param string $family files or user_listing.
	 * @param int    $count  Count already taken, for user listing.
	 */
	private static function probe( $path, $family, $count = 0 ) {
		$ip    = self::ip();
		$count = $count ? $count : self::bump( 'probe_ip_' . self::ip_key( $ip ) );
		$key   = self::SEEN_PREFIX . 'probe_paths_' . md5( self::ip_key( $ip ) );
		$paths = self::listed( $key );
		if ( count( $paths ) < 5 && ! in_array( $path, $paths, true ) ) {
			$paths[] = $path;
			set_transient( $key, $paths, self::WINDOW );
		}
		if ( 'files' === $family && $count < self::PROBES_IP ) {
			return;
		}
		self::emit(
			'security.probe',
			array(
				'ip'       => $ip,
				'family'   => $family,
				'requests' => $count,
				'paths'    => $paths,
			),
			$ip . $family
		);
	}

	// ── spam_burst ───────────────────────────────────────────────────────

	/**
	 * A new post or page, counted in the window.
	 *
	 * @param int     $id     Post id.
	 * @param WP_Post $post   Post.
	 * @param bool    $update An update, not a new one.
	 */
	public static function post_created( $id, $post, $update ) {
		if ( $update || ! $post instanceof WP_Post || ! in_array( $post->post_type, array( 'post', 'page' ), true ) || 'auto-draft' === $post->post_status || self::by_kujira() ) {
			return;
		}
		self::burst( 'posts' );
	}

	/**
	 * A new comment, counted in the window.
	 */
	public static function comment_created() {
		self::burst( 'comments' );
	}

	/**
	 * Speaks once a kind passes the threshold inside the window.
	 *
	 * @param string $kind posts, comments or users.
	 */
	private static function burst( $kind ) {
		if ( ! Kujira_Events::wanted( 'security.spam_burst' ) ) {
			return;
		}
		$count = self::bump( 'burst_' . $kind );
		if ( $count >= self::BURST ) {
			self::emit(
				'security.spam_burst',
				array(
					'kind'  => $kind,
					'count' => $count,
				),
				$kind
			);
		}
	}

	// ── daily: files, unknown code ───────────────────────────────────────

	/**
	 * Once a day: core and plugin files against their official checksums,
	 * suspicious files, and code that isn't from wordpress.org. Each finding
	 * is reported once, until it changes.
	 */
	public static function daily() {
		self::files_modified();
		self::suspicious_files();
		self::unknown_code();
	}

	/**
	 * Reports a finding only if it differs from the last one of its kind.
	 *
	 * @param string $type  Event type.
	 * @param array  $data  Fields.
	 * @param array  $items What was found (compared).
	 */
	private static function once( $type, array $data, array $items ) {
		$option = self::SEEN_PREFIX . 'last_' . str_replace( '.', '_', $type );
		$hash   = $items ? md5( wp_json_encode( $items ) ) : '';
		if ( get_option( $option ) === $hash ) {
			return;
		}
		update_option( $option, $hash, false );
		if ( $items ) {
			self::emit( $type, $data );
		}
	}

	/**
	 * security.files_modified: WordPress's own files and wordpress.org
	 * plugins that don't match their official checksums.
	 */
	private static function files_modified() {
		if ( ! Kujira_Events::wanted( 'security.files_modified' ) ) {
			return;
		}
		$found = array();
		// Runs inside a visitor's request when WP-Cron has no real cron: the
		// whole check gets the scan's time budget, and what doesn't fit waits
		// for tomorrow.
		$clock = time();

		require_once ABSPATH . 'wp-admin/includes/update.php';
		$checksums = get_core_checksums( get_bloginfo( 'version' ), get_locale() );
		if ( ! is_array( $checksums ) ) {
			$checksums = get_core_checksums( get_bloginfo( 'version' ), 'en_US' );
		}
		if ( is_array( $checksums ) ) {
			foreach ( $checksums as $file => $md5 ) {
				if ( time() - $clock > self::SCAN_SECONDS ) {
					break;
				}
				// wp-content is the site's own; its bundled themes and plugins change legitimately.
				if ( 0 === strpos( $file, 'wp-content/' ) ) {
					continue;
				}
				$path = ABSPATH . $file;
				if ( ! file_exists( $path ) ) {
					continue;
				}
				if ( md5_file( $path ) !== $md5 ) {
					$found[] = 'core:' . $file;
					if ( count( $found ) >= 20 ) {
						break;
					}
				}
			}
		}

		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$checked = 0;
		foreach ( get_plugins() as $file => $plugin ) {
			if ( time() - $clock > self::SCAN_SECONDS ) {
				break;
			}
			if ( $checked >= 8 || count( $found ) >= 40 || false === strpos( $file, '/' ) ) {
				continue;
			}
			$slug     = dirname( $file );
			$version  = isset( $plugin['Version'] ) ? $plugin['Version'] : '';
			$response = wp_remote_get( 'https://downloads.wordpress.org/plugin-checksums/' . rawurlencode( $slug ) . '/' . rawurlencode( $version ) . '.json', array( 'timeout' => 5 ) );
			if ( 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
				continue;
			}
			++$checked;
			$json = json_decode( wp_remote_retrieve_body( $response ), true );
			if ( empty( $json['files'] ) || ! is_array( $json['files'] ) ) {
				continue;
			}
			$base = WP_PLUGIN_DIR . '/' . $slug . '/';
			foreach ( $json['files'] as $name => $sums ) {
				if ( 0 !== validate_file( (string) $name ) ) {
					continue;
				}
				$path = $base . $name;
				if ( ! file_exists( $path ) || ! isset( $sums['md5'] ) ) {
					continue;
				}
				$md5s = (array) $sums['md5'];
				if ( ! in_array( md5_file( $path ), $md5s, true ) ) {
					$found[] = 'plugin:' . self::clip( $slug . '/' . $name, 150 );
					break;
				}
			}
		}

		self::once( 'security.files_modified', array( 'files' => $found ), $found );
	}

	/**
	 * security.suspicious_file: PHP in uploads, webshell signatures in files
	 * changed since the last pass, drop-ins and must-use plugins that are new
	 * or changed. Bounded in files and time.
	 */
	private static function suspicious_files() {
		if ( ! Kujira_Events::wanted( 'security.suspicious_file' ) ) {
			return;
		}
		$content = wp_normalize_path( WP_CONTENT_DIR );
		$uploads = wp_normalize_path( wp_get_upload_dir()['basedir'] );
		// Uploads first: the cheapest and where any PHP at all is the finding.
		// Then where code runs first, then where it is installed.
		$roots = array( $uploads, 'dropins', wp_normalize_path( WPMU_PLUGIN_DIR ), wp_normalize_path( WP_PLUGIN_DIR ), wp_normalize_path( get_theme_root() ) );

		$opt     = self::SEEN_PREFIX . 'scan_';
		$since   = (int) get_option( $opt . 'at', 0 );
		$cursor  = get_option( $opt . 'cursor', array() );
		$cursor  = is_array( $cursor ) ? $cursor : array();
		$root_i  = isset( $cursor['root'] ) ? (int) $cursor['root'] : 0;
		$after   = isset( $cursor['after'] ) ? (string) $cursor['after'] : '';
		$started = isset( $cursor['started'] ) ? (int) $cursor['started'] : time();
		$found   = isset( $cursor['found'] ) && is_array( $cursor['found'] ) ? $cursor['found'] : array();
		$clock   = time();
		$budget  = self::SCAN_FILES;

		// A pass that never completes is a finding too: a blind scan must not
		// look like a clean one.
		if ( time() - $started > 3 * DAY_IN_SECONDS ) {
			self::emit( 'security.suspicious_file', array( 'files' => array( array( 'file' => '', 'reason' => 'scan_incomplete' ) ) ), 'incomplete' );
		}

		for ( $r = $root_i; $r < count( $roots ); $r++ ) {
			// Sorted, so the place where a pass stopped can be found again.
			$paths = self::php_files( $roots[ $r ], $clock );
			if ( null === $paths ) {
				// Listing alone ran out of time: try this root again tomorrow.
				return self::save_cursor( $r, $after, $started, $found );
			}
			foreach ( $paths as $path ) {
				if ( '' !== $after && strcmp( $path, $after ) <= 0 ) {
					continue;
				}
				if ( --$budget < 0 || time() - $clock > self::SCAN_SECONDS ) {
					return self::save_cursor( $r, $after, $started, $found );
				}
				$after = $path;
				$hit   = self::judge( new SplFileInfo( $path ), $path, $roots[ $r ], $uploads, $since );
				if ( ! $hit ) {
					continue;
				}
				$item = array(
					// Named from the folder it is in, wherever the site keeps it.
					'file'   => self::clip( 0 === strpos( $path, $content . '/' ) ? basename( $content ) . substr( $path, strlen( $content ) ) : basename( $roots[ $r ] ) . substr( $path, strlen( $roots[ $r ] ) ), 150 ),
					'reason' => $hit,
				);
				if ( count( $found ) < 20 && ! in_array( $item, $found, true ) ) {
					$found[] = $item;
				}
			}
			$after = '';
		}

		update_option( $opt . 'at', $started, false );
		delete_option( $opt . 'cursor' );
		self::once( 'security.suspicious_file', array( 'files' => $found ), $found );
	}

	/**
	 * Where the next pass resumes. The mark of the last complete pass doesn't
	 * move until one completes.
	 *
	 * @param int    $root    Root index.
	 * @param string $after   Last path looked at.
	 * @param int    $started When this pass began.
	 * @param array  $found   Findings so far.
	 */
	private static function save_cursor( $root, $after, $started, array $found ) {
		update_option(
			self::SEEN_PREFIX . 'scan_cursor',
			array(
				'root'    => $root,
				'after'   => $after,
				'started' => $started,
				'found'   => $found,
			),
			false
		);
	}

	/**
	 * The PHP files under a root, sorted. Null if listing ran out of time.
	 *
	 * @param string $root  A directory, or 'dropins'.
	 * @param int    $clock When the pass began.
	 * @return array|null
	 */
	private static function php_files( $root, $clock ) {
		$out = array();
		if ( 'dropins' === $root ) {
			foreach ( self::DROPINS as $name ) {
				if ( file_exists( WP_CONTENT_DIR . '/' . $name ) ) {
					$out[] = wp_normalize_path( WP_CONTENT_DIR . '/' . $name );
				}
			}
			return $out;
		}
		if ( ! is_dir( $root ) ) {
			return $out;
		}
		$files = new RecursiveIteratorIterator(
			new RecursiveDirectoryIterator( $root, FilesystemIterator::SKIP_DOTS ),
			RecursiveIteratorIterator::LEAVES_ONLY
		);
		foreach ( $files as $file ) {
			if ( time() - $clock > self::SCAN_SECONDS ) {
				return null;
			}
			if ( $file->isFile() && preg_match( '/\.(php\d?|phtml|pht|phar|inc)$/i', $file->getFilename() ) ) {
				$out[] = wp_normalize_path( $file->getPathname() );
			}
		}
		sort( $out, SORT_STRING );
		return $out;
	}

	/**
	 * What is wrong with one PHP file, if anything.
	 *
	 * @param SplFileInfo $file    File.
	 * @param string      $path    Normalized path.
	 * @param string      $root    The root it was found under.
	 * @param string      $uploads Uploads dir.
	 * @param int         $since   Last complete pass.
	 * @return string Reason, or '' when nothing.
	 */
	private static function judge( $file, $path, $root, $uploads, $since ) {
		if ( $uploads === $root ) {
			// WordPress's own «Silence is golden» index is not code.
			if ( 'index.php' === $file->getFilename() && $file->getSize() < 200 ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
				$body = (string) @file_get_contents( $path );
				if ( preg_match( '/^<\?php\s*(\/\/[^\n]*\s*)?$/', $body ) ) {
					return '';
				}
			}
			return 'php_in_uploads';
		}
		if ( $file->getMTime() <= $since ) {
			return '';
		}
		if ( 'dropins' === $root ) {
			return $since ? 'dropin_changed' : '';
		}
		if ( wp_normalize_path( WPMU_PLUGIN_DIR ) === $root && $since ) {
			return 'mu_plugin_changed';
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		$head = (string) @file_get_contents( $path, false, null, 0, 200000 );
		return preg_match( self::SHELL, $head ) ? 'webshell_signature' : '';
	}

	/**
	 * security.unknown_code: plugins and themes wordpress.org doesn't know.
	 * The update check already asked it about each one; what it answered
	 * nothing about isn't from there.
	 */
	private static function unknown_code() {
		if ( ! Kujira_Events::wanted( 'security.unknown_code' ) ) {
			return;
		}
		$unknown = array();
		$plugins = get_site_transient( 'update_plugins' );
		if ( isset( $plugins->checked ) && is_array( $plugins->checked ) ) {
			$known = array_merge(
				isset( $plugins->response ) ? array_keys( (array) $plugins->response ) : array(),
				isset( $plugins->no_update ) ? array_keys( (array) $plugins->no_update ) : array()
			);
			foreach ( array_keys( $plugins->checked ) as $file ) {
				if ( ! in_array( $file, $known, true ) ) {
					$unknown[] = 'plugin:' . self::clip( $file, 120 );
				}
			}
		}
		$themes = get_site_transient( 'update_themes' );
		if ( isset( $themes->checked ) && is_array( $themes->checked ) ) {
			$known = array_merge(
				isset( $themes->response ) ? array_keys( (array) $themes->response ) : array(),
				isset( $themes->no_update ) ? array_keys( (array) $themes->no_update ) : array()
			);
			foreach ( array_keys( $themes->checked ) as $stylesheet ) {
				if ( ! in_array( $stylesheet, $known, true ) ) {
					$unknown[] = 'theme:' . self::clip( $stylesheet, 120 );
				}
			}
		}
		$unknown = array_slice( $unknown, 0, 50 );
		self::once( 'security.unknown_code', array( 'items' => $unknown ), $unknown );
	}

	/**
	 * Forgets everything (on disconnect).
	 */
	public static function wipe() {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s",
				$wpdb->esc_like( self::SEEN_PREFIX ) . '%',
				$wpdb->esc_like( '_transient_' . self::SEEN_PREFIX ) . '%',
				$wpdb->esc_like( '_transient_timeout_' . self::SEEN_PREFIX ) . '%'
			)
		);
		delete_metadata( 'user', 0, self::LOGINS_META, '', true );
		wp_clear_scheduled_hook( self::DAILY_HOOK );
	}
}
