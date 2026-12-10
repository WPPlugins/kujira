<?php
/**
 * What the wp_* tools ask the site for (§6). Kujira decides ASK and marks what
 * comes back; here only DENY is refused, as a second check.
 *
 * @package Kujira
 */

defined( 'ABSPATH' ) || exit;

/**
 * One public method per route.
 */
final class Kujira_Tools {

	/** Kujira reads at most 1 MB; leave room for the envelope. */
	const MAX_BYTES = 900000;

	/** The largest file source_url may bring in. */
	const MAX_DOWNLOAD = 20971520;

	/** Query parameters that would change the route or method afterwards. */
	const OVERRIDES = array( 'rest_route', '_method', '_envelope', '_jsonp' );

	/** The only options wp_query can read: never API keys or SMTP passwords. */
	const READABLE_OPTIONS = array(
		'blogname',
		'blogdescription',
		'timezone_string',
		'gmt_offset',
		'date_format',
		'time_format',
		'start_of_week',
		'posts_per_page',
		'show_on_front',
		'page_on_front',
		'page_for_posts',
		'default_comment_status',
		'comment_moderation',
		'permalink_structure',
		'WPLANG',
		'blog_public',
	);

	/**
	 * The envelope every tool answers with.
	 *
	 * @param mixed $data Data.
	 * @return WP_REST_Response|WP_Error
	 */
	private static function reply( $data ) {
		if ( strlen( (string) wp_json_encode( $data ) ) > self::MAX_BYTES ) {
			return new WP_Error( 'kujira_too_large', 'Answer too large: ask for less', array( 'status' => 413 ) );
		}
		return rest_ensure_response(
			array(
				'ok'   => true,
				'data' => $data,
			)
		);
	}

	/**
	 * The refusal when the channel denies a group.
	 *
	 * @return WP_Error
	 */
	private static function denied() {
		return new WP_Error( 'kujira_denied', 'Denied by the channel', array( 'status' => 403 ) );
	}

	/**
	 * Snapshot of the site.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public static function overview( WP_REST_Request $request ) {
		if ( Kujira_Policy::denied( array( 'READ' ) ) ) {
			return self::denied();
		}
		global $wpdb;
		$params = (array) $request->get_json_params();
		require_once ABSPATH . 'wp-admin/includes/plugin.php';

		$active_plugins = (array) get_option( 'active_plugins', array() );
		$auto_plugins   = (array) get_site_option( 'auto_update_plugins', array() );
		$plugin_updates = get_site_transient( 'update_plugins' );
		$plugins        = array();
		$plugin_names   = array();
		foreach ( get_plugins() as $file => $info ) {
			$slug           = false !== strpos( $file, '/' ) ? dirname( $file ) : basename( $file, '.php' );
			$plugin_names[] = array(
				'slug' => $slug,
				'file' => $file,
				'name' => $info['Name'],
			);
			$plugins[]      = array(
				'slug'        => $slug,
				'version'     => $info['Version'],
				'active'      => in_array( $file, $active_plugins, true ),
				'update'      => isset( $plugin_updates->response[ $file ]->new_version ) ? $plugin_updates->response[ $file ]->new_version : null,
				'auto_update' => in_array( $file, $auto_plugins, true ),
			);
		}

		$active_theme  = get_stylesheet();
		$auto_themes   = (array) get_site_option( 'auto_update_themes', array() );
		$theme_updates = get_site_transient( 'update_themes' );
		$themes        = array();
		$theme_names   = array();
		foreach ( wp_get_themes() as $slug => $theme ) {
			$theme_names[] = array(
				'slug' => $slug,
				'name' => $theme->get( 'Name' ),
			);
			$themes[]      = array(
				'slug'        => $slug,
				'version'     => $theme->get( 'Version' ),
				'active'      => $slug === $active_theme,
				'update'      => isset( $theme_updates->response[ $slug ]['new_version'] ) ? $theme_updates->response[ $slug ]['new_version'] : null,
				'auto_update' => in_array( $slug, $auto_themes, true ),
			);
		}

		$posts    = wp_count_posts( 'post' );
		$pages    = wp_count_posts( 'page' );
		$comments = wp_count_comments();
		$users    = count_users();

		$data = array(
			'wp_version'          => get_bloginfo( 'version' ),
			'php_version'         => PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION . '.' . PHP_RELEASE_VERSION,
			'mysql_version'       => $wpdb->db_version(),
			'multisite'           => is_multisite(),
			'plugins'             => $plugins,
			'themes'              => $themes,
			'counts'              => array(
				'posts'            => (int) $posts->publish,
				'pages'            => (int) $pages->publish,
				'comments'         => (int) $comments->approved,
				'comments_pending' => (int) $comments->moderated,
				'users'            => (int) $users['total_users'],
			),
			'health'              => self::health(),
			'cron_late'           => self::cron_late(),
			'woocommerce_version' => defined( 'WC_VERSION' ) ? WC_VERSION : null,
		);
		if ( ! empty( $params['detail'] ) ) {
			$data['detail'] = array(
				'plugins'   => $plugin_names,
				'themes'    => $theme_names,
				'debug_log' => self::debug_log_tail(),
			);
		}
		return self::reply( $data );
	}

	/**
	 * Site Health, from WordPress's last run.
	 *
	 * @return array
	 */
	private static function health() {
		$result = json_decode( (string) get_transient( 'health-check-site-status-result' ), true );
		if ( ! is_array( $result ) ) {
			return array(
				'status'  => null,
				'failing' => array(),
			);
		}
		$status = 'good';
		if ( ! empty( $result['critical'] ) ) {
			$status = 'critical';
		} elseif ( ! empty( $result['recommended'] ) ) {
			$status = 'recommended';
		}
		return array(
			'status'  => $status,
			'failing' => array(),
		);
	}

	/**
	 * How many scheduled events are more than ten minutes late.
	 *
	 * @return int
	 */
	private static function cron_late() {
		$late = 0;
		foreach ( (array) _get_cron_array() as $timestamp => $hooks ) {
			if ( (int) $timestamp < time() - 10 * MINUTE_IN_SECONDS ) {
				$late += count( (array) $hooks );
			}
		}
		return $late;
	}

	/**
	 * The last 50 lines of debug.log, if there is one.
	 *
	 * @return string|null
	 */
	private static function debug_log_tail() {
		$path = is_string( WP_DEBUG_LOG ) ? WP_DEBUG_LOG : WP_CONTENT_DIR . '/debug.log';
		if ( ! is_readable( $path ) ) {
			return null;
		}
		$size = (int) filesize( $path );
		// phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions
		$chunk = @file_get_contents( $path, false, null, max( 0, $size - 65536 ) );
		if ( false === $chunk ) {
			return null;
		}
		return implode( "\n", array_slice( explode( "\n", $chunk ), -50 ) );
	}

	/**
	 * Reads posts, pages, comments, users, orders, products or options.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public static function query( WP_REST_Request $request ) {
		if ( Kujira_Policy::denied( array( 'READ' ) ) ) {
			return self::denied();
		}
		$params  = (array) $request->get_json_params();
		$type    = isset( $params['type'] ) ? (string) $params['type'] : '';
		$filters = isset( $params['filters'] ) && is_array( $params['filters'] ) ? $params['filters'] : array();
		$page    = isset( $params['page'] ) ? max( 1, (int) $params['page'] ) : 1;
		$number  = isset( $filters['per_page'] ) ? min( 50, max( 1, (int) $filters['per_page'] ) ) : 20;

		switch ( $type ) {
			case 'posts':
			case 'pages':
				return self::reply( self::query_posts( 'pages' === $type ? 'page' : 'post', $filters, $page, $number ) );
			case 'comments':
				return self::reply( self::query_comments( $filters, $page, $number ) );
			case 'users':
				return self::reply( self::query_users( $filters, $page, $number ) );
			case 'orders':
				return self::reply( self::query_orders( $filters, $page, $number ) );
			case 'products':
				return self::reply( self::query_products( $filters, $page, $number ) );
			case 'options':
				$out = array();
				foreach ( self::READABLE_OPTIONS as $option ) {
					$out[ $option ] = get_option( $option );
				}
				return self::reply( $out );
		}
		return new WP_Error( 'kujira_bad_request', 'Unknown type', array( 'status' => 400 ) );
	}

	/**
	 * Posts or pages.
	 *
	 * @param string $post_type Post type.
	 * @param array  $filters   Filters.
	 * @param int    $page      Page.
	 * @param int    $number    Per page.
	 * @return array
	 */
	private static function query_posts( $post_type, $filters, $page, $number ) {
		$posts = get_posts(
			array(
				'post_type'        => $post_type,
				'post_status'      => isset( $filters['status'] ) ? sanitize_key( (string) $filters['status'] ) : 'any',
				's'                => isset( $filters['search'] ) ? sanitize_text_field( (string) $filters['search'] ) : '',
				'posts_per_page'   => $number,
				'paged'            => $page,
				'suppress_filters' => false,
			)
		);
		return array_map(
			static function ( $post ) {
				return array(
					'id'       => $post->ID,
					'status'   => $post->post_status,
					'title'    => $post->post_title,
					'date'     => $post->post_date_gmt,
					'modified' => $post->post_modified_gmt,
					'author'   => (int) $post->post_author,
					'excerpt'  => wp_trim_words( wp_strip_all_tags( $post->post_content ), 60 ),
				);
			},
			$posts
		);
	}

	/**
	 * Comments.
	 *
	 * @param array $filters Filters.
	 * @param int   $page    Page.
	 * @param int   $number  Per page.
	 * @return array
	 */
	private static function query_comments( $filters, $page, $number ) {
		$comments = get_comments(
			array(
				'status' => isset( $filters['status'] ) ? sanitize_key( (string) $filters['status'] ) : 'all',
				'number' => $number,
				'paged'  => $page,
			)
		);
		return array_map(
			static function ( $comment ) {
				return array(
					'id'      => (int) $comment->comment_ID,
					'post_id' => (int) $comment->comment_post_ID,
					'author'  => $comment->comment_author,
					'date'    => $comment->comment_date_gmt,
					'status'  => wp_get_comment_status( $comment ),
					'content' => mb_substr( $comment->comment_content, 0, 1000 ),
				);
			},
			$comments
		);
	}

	/**
	 * Users. Never hashes, application passwords, sessions or email.
	 *
	 * @param array $filters Filters.
	 * @param int   $page    Page.
	 * @param int   $number  Per page.
	 * @return array
	 */
	private static function query_users( $filters, $page, $number ) {
		$args = array(
			'number' => $number,
			'paged'  => $page,
		);
		if ( isset( $filters['role'] ) ) {
			$args['role'] = sanitize_key( (string) $filters['role'] );
		}
		return array_map(
			static function ( $user ) {
				return array(
					'id'           => (int) $user->ID,
					'login'        => $user->user_login,
					'display_name' => $user->display_name,
					'roles'        => array_values( (array) $user->roles ),
					'registered'   => $user->user_registered,
				);
			},
			get_users( $args )
		);
	}

	/**
	 * Orders, without personal data: /wc/v3/orders/<id> has the detail.
	 *
	 * @param array $filters Filters.
	 * @param int   $page    Page.
	 * @param int   $number  Per page.
	 * @return array
	 */
	private static function query_orders( $filters, $page, $number ) {
		if ( ! function_exists( 'wc_get_orders' ) ) {
			return array();
		}
		$args = array(
			'limit'    => $number,
			'paged'    => $page,
			'paginate' => false,
		);
		if ( isset( $filters['status'] ) ) {
			$args['status'] = sanitize_key( (string) $filters['status'] );
		}
		return array_map(
			static function ( $order ) {
				$created = $order->get_date_created();
				return array(
					'id'       => $order->get_id(),
					'status'   => $order->get_status(),
					'total'    => $order->get_total(),
					'currency' => $order->get_currency(),
					'items'    => $order->get_item_count(),
					'date'     => $created ? $created->date( DATE_ATOM ) : null,
				);
			},
			wc_get_orders( $args )
		);
	}

	/**
	 * Products.
	 *
	 * @param array $filters Filters.
	 * @param int   $page    Page.
	 * @param int   $number  Per page.
	 * @return array
	 */
	private static function query_products( $filters, $page, $number ) {
		if ( ! function_exists( 'wc_get_products' ) ) {
			return array();
		}
		$args = array(
			'limit' => $number,
			'page'  => $page,
		);
		if ( isset( $filters['status'] ) ) {
			$args['status'] = sanitize_key( (string) $filters['status'] );
		}
		return array_map(
			static function ( $product ) {
				return array(
					'id'     => $product->get_id(),
					'name'   => $product->get_name(),
					'status' => $product->get_status(),
					'price'  => $product->get_price(),
					'stock'  => $product->get_stock_quantity(),
					'sku'    => $product->get_sku(),
				);
			},
			wc_get_products( $args )
		);
	}

	/**
	 * What plugins publish for agents (WordPress 6.9).
	 *
	 * @return WP_REST_Response|WP_Error
	 */
	public static function abilities() {
		if ( Kujira_Policy::denied( array( 'READ' ) ) ) {
			return self::denied();
		}
		if ( ! function_exists( 'wp_get_abilities' ) ) {
			return self::reply( array() );
		}
		$out = array();
		foreach ( wp_get_abilities() as $ability ) {
			$out[] = array(
				'name'         => $ability->get_name(),
				'label'        => $ability->get_label(),
				'description'  => $ability->get_description(),
				'input_schema' => $ability->get_input_schema(),
			);
		}
		return self::reply( $out );
	}

	/**
	 * Runs an ability as the service user.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public static function ability_run( WP_REST_Request $request ) {
		if ( Kujira_Policy::denied( array( 'ABILITIES' ) ) ) {
			return self::denied();
		}
		$params = (array) $request->get_json_params();
		$name   = isset( $params['name'] ) ? (string) $params['name'] : '';
		$input  = isset( $params['input'] ) && is_array( $params['input'] ) ? $params['input'] : array();
		if ( ! function_exists( 'wp_get_ability' ) || ! preg_match( '#^[a-z0-9-]+/[a-z0-9-]+$#', $name ) ) {
			return new WP_Error( 'kujira_not_found', 'Unknown ability', array( 'status' => 404 ) );
		}
		$ability = wp_get_ability( $name );
		if ( ! $ability ) {
			return new WP_Error( 'kujira_not_found', 'Unknown ability', array( 'status' => 404 ) );
		}
		$result = Kujira_Service_User::run(
			static function () use ( $ability, $input ) {
				return $ability->execute( $input );
			}
		);
		Kujira_Activity::add( 'ability ' . $name, ! is_wp_error( $result ) );
		if ( is_wp_error( $result ) ) {
			return self::reply( array( 'error' => $result->get_error_message() ) );
		}
		return self::reply( $result );
	}

	/**
	 * One call to the site's own REST API, without going through the network.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public static function rest( WP_REST_Request $request ) {
		$params = (array) $request->get_json_params();
		$method = isset( $params['method'] ) ? strtoupper( (string) $params['method'] ) : 'GET';
		$route  = isset( $params['route'] ) ? (string) $params['route'] : '';
		$query  = isset( $params['query'] ) && is_array( $params['query'] ) ? $params['query'] : array();
		$body   = isset( $params['body'] ) && is_array( $params['body'] ) ? $params['body'] : null;

		foreach ( array_merge( array_keys( $query ), array_keys( (array) $body ) ) as $key ) {
			if ( in_array( strtolower( (string) $key ), self::OVERRIDES, true ) ) {
				return new WP_Error( 'kujira_bad_request', 'Override not allowed', array( 'status' => 400 ) );
			}
		}
		$force  = array_key_exists( 'force', $query ) || ( is_array( $body ) && array_key_exists( 'force', $body ) );
		$groups = Kujira_Policy::rest_groups( $method, $route, array_merge( array_keys( $query ), array_keys( (array) $body ) ), $force );
		if ( null === $groups ) {
			return new WP_Error( 'kujira_bad_request', 'Route not allowed', array( 'status' => 400 ) );
		}
		if ( Kujira_Policy::denied( $groups ) ) {
			return self::denied();
		}

		$inner = new WP_REST_Request( $method, $route );
		$inner->set_query_params( $query );
		$media = self::prepare_upload( $inner, $method, $route, $body );
		if ( is_wp_error( $media ) ) {
			return $media;
		}
		if ( ! $media && null !== $body ) {
			$inner->set_header( 'content-type', 'application/json' );
			$inner->set_body( (string) wp_json_encode( $body ) );
		}

		$result = Kujira_Service_User::run(
			static function () use ( $inner ) {
				return rest_do_request( $inner );
			}
		);
		$status = $result->get_status();
		$data   = rest_get_server()->response_to_data( $result, isset( $query['_embed'] ) );

		if ( 'GET' !== $method && 'HEAD' !== $method ) {
			$post_id = ( preg_match( '#^/wp/v2/(posts|pages)#', strtolower( $route ) ) && is_array( $data ) && isset( $data['id'] ) ) ? (int) $data['id'] : null;
			$verb = Kujira_Policy::is_trash( $method, $route, $force ) ? 'TRASH' : $method;
			Kujira_Activity::add( $verb . ' ' . $route, $status < 400, $post_id );
		}
		return self::reply(
			array(
				'status' => $status,
				'body'   => $data,
			)
		);
	}

	/**
	 * /wp/v2/media takes the file's bytes as the body, which a JSON call can't
	 * carry. It comes as data_base64 or source_url, plus filename and mime_type.
	 *
	 * @param WP_REST_Request $inner  The inner request.
	 * @param string          $method Method.
	 * @param string          $route  Route.
	 * @param array|null      $body   Body.
	 * @return bool|WP_Error True when it is set up as an upload.
	 */
	private static function prepare_upload( WP_REST_Request $inner, $method, $route, $body ) {
		if ( 'POST' !== $method || ! preg_match( '#^/wp/v2/media/?$#', strtolower( $route ) ) || ! is_array( $body ) ) {
			return false;
		}
		if ( empty( $body['data_base64'] ) && empty( $body['source_url'] ) ) {
			return false;
		}
		if ( ! empty( $body['data_base64'] ) ) {
			$bytes = base64_decode( (string) $body['data_base64'], true );
			if ( false === $bytes ) {
				return new WP_Error( 'kujira_bad_request', 'Bad base64', array( 'status' => 400 ) );
			}
		} else {
			// wp_safe_remote_get refuses local and private addresses.
			$download = wp_safe_remote_get(
				esc_url_raw( (string) $body['source_url'] ),
				array(
					'timeout'             => 20,
					'limit_response_size' => self::MAX_DOWNLOAD,
				)
			);
			if ( is_wp_error( $download ) || 200 !== (int) wp_remote_retrieve_response_code( $download ) ) {
				return new WP_Error( 'kujira_bad_request', 'Could not fetch source_url', array( 'status' => 400 ) );
			}
			$bytes = wp_remote_retrieve_body( $download );
		}
		$filename = sanitize_file_name( isset( $body['filename'] ) ? (string) $body['filename'] : 'upload' );
		$mime     = isset( $body['mime_type'] ) ? sanitize_mime_type( (string) $body['mime_type'] ) : 'application/octet-stream';
		$inner->set_body( $bytes );
		$inner->set_header( 'content-type', $mime );
		$inner->set_header( 'content-disposition', 'attachment; filename="' . $filename . '"' );
		foreach ( array( 'title', 'alt_text', 'caption', 'description', 'post' ) as $field ) {
			if ( isset( $body[ $field ] ) ) {
				$inner->set_param( $field, $body[ $field ] );
			}
		}
		return true;
	}
}
