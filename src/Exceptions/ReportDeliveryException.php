<?php

/**
 * Exception for a report that did not reach every recipient.
 *
 * @package    ArtisanPack_UI
 * @subpackage SecurityAnalytics
 *
 * @author     Jacob Martella <support@artisanpackui.dev>
 *
 * @since      1.2.1
 */

declare( strict_types=1 );

namespace ArtisanPackUI\SecurityAnalytics\Exceptions;

use RuntimeException;

/**
 * Thrown when a scheduled report could not be mailed to every recipient.
 *
 * @since 1.2.1
 */
class ReportDeliveryException extends RuntimeException
{
}
