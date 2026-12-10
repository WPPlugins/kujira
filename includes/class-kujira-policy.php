<?php
/**
 * The second check (§3): what Kujira has as DENY is refused here too. ASK is
 * not checked: the approval lives in Kujira, so an ASK action that reaches the
 * site is already approved. Mirrors classifyRestCall in kj-backend
 * wordpress-act.rules.ts; if they drift, the stricter side wins.
 *
 * @package Kujira
 */

defined( 'ABSPATH' ) || exit;

/**
 * Which groups a call falls in, and whether the channel denies any of them.
 */
final class Kujira_Policy {

	const SETTINGS_WHITELIST = array(
		'title',
		'description',
		'timezone',
		'date_format',
		'time_format',
		'start_of_week',
		'language',
		'use_smilies',
		'default_category',
		'default_post_format',
		'posts_per_page',
		'show_on_front',
		'page_on_front',
		'page_for_posts',
		'default_ping_status',
		'default_comment_status',
		'site_logo',
		'site_icon',
	);

	/** Without full.php the site is never administered from outside: only these can be written. */
	const CONTENT_GROUPS = array( 'CONTENT', 'COMMENTS', 'MEDIA', 'STORE', 'STORE_REFUNDS' );

	/** Known routes, first match wins. Anything else is ABILITIES. */
	const ROUTES = array(
		'#^/kujira-actions/v1/files/(list|read|search|write|move|delete)/?$#' => 'FILES',
		'#^/kujira-actions/v1/plugins/update/?$#'   => 'PLUGINS_UPDATE',
		'#^/kujira-actions/v1/themes/update/?$#'    => 'THEMES',
		'#^/kujira-actions/v1/core/update-minor/?$#' => 'CORE_MINOR',
		'#^/kujira-actions/v1/core/update-major/?$#' => 'CORE_MAJOR',
		'#^/kujira-actions/v1/security/(quarantine|logout-all|demote-user|deactivate-plugin|block-ip|blocked-ips|maintenance)/?$#' => 'SECURITY_CONTAIN',
		'#^/wc/v3/orders/\d+/refunds(/|$)#'         => 'STORE_REFUNDS',
		'#^/wc/v3/(products|orders)(/|$)#'          => 'STORE',
		'#^/wp/v2/comments(/|$)#'                   => 'COMMENTS',
		'#^/wp/v2/users(/|$)#'                      => 'USERS',
		'#^/wp/v2/plugins(/|$)#'                    => 'PLUGINS_INSTALL',
		'#^/wp/v2/themes(/|$)#'                     => 'THEMES',
		'#^/wp/v2/settings/?$#'                     => 'SETTINGS',
		'#^/wp/v2/media(/|$)#'                      => 'MEDIA',
		'#^/wp/v2/(posts|pages)(/|$)#'              => 'CONTENT',
		'#^/wp/v2/(categories|tags|menus|menu-items|menu-locations|navigation|blocks|templates|template-parts|taxonomies|types|statuses)(/|$)#' => 'CONTENT',
	);

	/** What a DELETE without force sends to the trash, where it can be restored. */
	const TRASHABLE = '#^/(wp/v2/(posts|pages|comments)|wc/v3/(products|orders))/\d+/?$#';

	/**
	 * Whether this call only sends something to the trash.
	 *
	 * @param string $method Method.
	 * @param string $route  Route.
	 * @param bool   $force  The call carries force, with any value.
	 * @return bool
	 */
	public static function is_trash( $method, $route, $force ) {
		return 'DELETE' === strtoupper( $method ) && ! $force && (bool) preg_match( self::TRASHABLE, strtolower( $route ) );
	}

	/**
	 * The groups of a REST call, or null when it must not run at all.
	 *
	 * @param string   $method        HTTP method.
	 * @param string   $route         Route.
	 * @param string[] $settings_keys Keys written, for /wp/v2/settings: those of the
	 *                                query as well as the body, the controller reads both.
	 * @param bool     $force         The call carries force, with any value.
	 * @return string[]|null
	 */
	public static function rest_groups( $method, $route, $settings_keys = array(), $force = false ) {
		$verb = strtoupper( $method );
		if ( ! in_array( $verb, array( 'GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE' ), true ) ) {
			return null;
		}
		if ( ! preg_match( '#^/[a-z0-9\-_/]*$#i', $route ) || false !== strpos( $route, '//' ) ) {
			return null;
		}
		// The plugin's own routes rewrite the channel's permissions.
		if ( preg_match( '#^/(kujira|batch)(/|$)#i', $route ) ) {
			return null;
		}

		// A password that keeps working after the channel is gone: never.
		if ( preg_match( '#^/wp/v2/users/[^/]+/application-passwords(/|$)#i', $route ) ) {
			return null;
		}

		$path   = strtolower( $route );
		$domain = null;
		foreach ( self::ROUTES as $pattern => $group ) {
			if ( preg_match( $pattern, $path ) ) {
				$domain = $group;
				break;
			}
		}

		// Reading the site's files is part of root mode, not of «Read».
		if ( 'FILES' === $domain ) {
			return defined( 'KUJIRA_FULL' ) ? array( 'FILES' ) : null;
		}

		if ( 'GET' === $verb || 'HEAD' === $verb ) {
			return null === $domain ? array( 'READ', 'ABILITIES' ) : array( 'READ' );
		}
		$domain = null === $domain ? 'ABILITIES' : $domain;
		if ( ! defined( 'KUJIRA_FULL' ) && ! in_array( $domain, self::CONTENT_GROUPS, true ) ) {
			return null;
		}
		// «Permanent deletion» is only what can't be undone. To the trash goes
		// with its own group, and so does taking a plugin out: installing one is
		// already the bigger power.
		if ( 'DELETE' === $verb ) {
			return ( 'PLUGINS_INSTALL' === $domain || self::is_trash( $verb, $path, $force ) ) ? array( $domain ) : array( $domain, 'DELETE' );
		}
		// WooCommerce's /batch takes {"delete":[ids]} next to create and update.
		if ( preg_match( '#/batch/?$#', $path ) ) {
			return array( $domain, 'DELETE' );
		}
		if ( 'SETTINGS' === $domain ) {
			$unknown = array_diff( $settings_keys, self::SETTINGS_WHITELIST );
			return ( empty( $settings_keys ) || ! empty( $unknown ) ) ? array( 'SETTINGS', 'USERS' ) : array( 'SETTINGS' );
		}
		return array( $domain );
	}

	/**
	 * Whether the channel denies any of these groups. With no configuration
	 * yet, everything is denied.
	 *
	 * @param string[] $groups Groups.
	 * @return bool
	 */
	public static function denied( $groups ) {
		$config = Kujira_Store::config();
		if ( empty( $config['groups'] ) || ! is_array( $config['groups'] ) ) {
			return true;
		}
		foreach ( $groups as $group ) {
			// Only the two values that let it through do; anything else is a no.
			$value = isset( $config['groups'][ $group ] ) ? $config['groups'][ $group ] : 'DENY';
			if ( 'ALLOW' !== $value && 'ASK' !== $value ) {
				return true;
			}
		}
		return false;
	}
}
